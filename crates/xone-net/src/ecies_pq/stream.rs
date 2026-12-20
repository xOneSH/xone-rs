//! The ECIES Stream implementation which wraps over [`AsyncRead`] and [`AsyncWrite`].

use super::codec::ECIESCodec;
use super::kem::{counters, PqOpts};
use alloy_primitives::{
    bytes::{Bytes, BytesMut},
    B512 as PeerId,
};
use futures::{ready, Sink, SinkExt};
use futures::{Stream, TryStreamExt};
use reth_ecies::{ECIESError, ECIESErrorImpl, EgressECIESValue, IngressECIESValue};
use secp256k1::SecretKey;
use std::{
    fmt::Debug,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    time::timeout,
};
use tokio_util::codec::{Decoder, Framed};
use tracing::{instrument, trace};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Write buffer size at which the underlying `Framed` transport starts flushing frames to the
/// socket from `poll_ready`, replacing the tokio-util default of 8KiB.
///
/// `RLPx` callers queue batches of messages (e.g. transaction broadcasts) and drive one flush per
/// batch; the 8KiB default splits such a batch into one write syscall per few messages. A larger
/// boundary batches them into fewer, larger writes. Once grown, the write buffer's capacity is
/// retained for the connection's lifetime, so this also bounds the resident write buffer per
/// connection.
pub const DEFAULT_BACKPRESSURE_BOUNDARY: usize = 64 * 1024;

/// `ECIES` stream over TCP exchanging raw bytes
#[derive(Debug)]
#[pin_project::pin_project]
pub struct ECIESStream<Io> {
    #[pin]
    stream: Framed<Io, ECIESCodec>,
    remote_id: PeerId,
    pq: bool,
}

impl<Io> ECIESStream<Io>
where
    Io: AsyncRead + AsyncWrite + Unpin,
{
    /// Connect to an `ECIES` server
    #[instrument(level = "trace", target = "net::ecies", skip(transport, secret_key))]
    pub async fn connect(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
        pq: PqOpts,
    ) -> Result<Self, ECIESError> {
        Self::connect_with_timeout(transport, secret_key, remote_id, pq, HANDSHAKE_TIMEOUT).await
    }

    /// Wrapper around `connect_no_timeout` which enforces a timeout.
    pub async fn connect_with_timeout(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
        pq: PqOpts,
        timeout_limit: Duration,
    ) -> Result<Self, ECIESError> {
        timeout(
            timeout_limit,
            Self::connect_without_timeout(transport, secret_key, remote_id, pq),
        )
        .await
        .map_err(|_| ECIESError::from(ECIESErrorImpl::StreamTimeout))?
    }

    /// Connect to an `ECIES` server with no timeout.
    pub async fn connect_without_timeout(
        transport: Io,
        secret_key: SecretKey,
        remote_id: PeerId,
        pq: PqOpts,
    ) -> Result<Self, ECIESError> {
        let ecies = ECIESCodec::new_client(secret_key, remote_id, pq)?;

        let mut transport = ecies.framed(transport);
        transport.set_backpressure_boundary(DEFAULT_BACKPRESSURE_BOUNDARY);

        trace!("sending ecies auth ...");
        transport.send(EgressECIESValue::Auth).await?;

        trace!("waiting for ecies ack ...");

        let msg = transport.try_next().await?;

        // `Framed` returns `None` if the underlying stream is no longer readable, and the codec is
        // unable to decode another message from the (partially filled) buffer. This usually happens
        // if the remote drops the TcpStream.
        let msg = msg.ok_or(ECIESErrorImpl::UnreadableStream)?;

        trace!("parsing ecies ack ...");
        if matches!(msg, IngressECIESValue::Ack) {
            let pq = transport.codec().is_pq();
            count(pq);
            Ok(Self {
                stream: transport,
                remote_id,
                pq,
            })
        } else {
            Err(ECIESErrorImpl::InvalidHandshake {
                expected: IngressECIESValue::Ack,
                msg: Some(msg),
            }
            .into())
        }
    }

    /// Listen on a just connected ECIES client
    pub async fn incoming(
        transport: Io,
        secret_key: SecretKey,
        pq: PqOpts,
    ) -> Result<Self, ECIESError> {
        let ecies = ECIESCodec::new_server(secret_key, pq)?;

        trace!("incoming ecies stream");
        let mut transport = ecies.framed(transport);
        transport.set_backpressure_boundary(DEFAULT_BACKPRESSURE_BOUNDARY);
        let msg = transport.try_next().await?;

        trace!("receiving ecies auth");
        let remote_id = match &msg {
            Some(IngressECIESValue::AuthReceive(remote_id)) => *remote_id,
            _ => {
                return Err(ECIESErrorImpl::InvalidHandshake {
                    expected: IngressECIESValue::AuthReceive(Default::default()),
                    msg,
                }
                .into())
            }
        };

        trace!("sending ecies ack");
        transport.send(EgressECIESValue::Ack).await?;

        let pq = transport.codec().is_pq();
        count(pq);
        Ok(Self {
            stream: transport,
            remote_id,
            pq,
        })
    }

    /// Whether the session runs on the BEP-708 v5 (hybrid) key schedule.
    pub const fn is_pq(&self) -> bool {
        self.pq
    }

    /// Get the remote id
    pub const fn remote_id(&self) -> PeerId {
        self.remote_id
    }
}

/// `p2p/rlpx/handshake/{pq,legacy}`.
fn count(pq: bool) {
    use std::sync::atomic::Ordering::Relaxed;
    (if pq { &counters::PQ } else { &counters::LEGACY }).fetch_add(1, Relaxed);
}

impl<Io> ECIESStream<Io> {
    /// Sets the write buffer size at which the underlying transport starts flushing to the socket
    /// from `poll_ready`, overriding [`DEFAULT_BACKPRESSURE_BOUNDARY`].
    ///
    /// A larger boundary batches more frames into a single write syscall when many messages are
    /// sent back to back, at the cost of buffering more encrypted data in memory per connection.
    pub fn set_backpressure_boundary(&mut self, boundary: usize) {
        self.stream.set_backpressure_boundary(boundary);
    }
}

impl<Io> Stream for ECIESStream<Io>
where
    Io: AsyncRead + Unpin,
{
    type Item = Result<BytesMut, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match ready!(self.project().stream.poll_next(cx)) {
            Some(Ok(IngressECIESValue::Message(body))) => Poll::Ready(Some(Ok(body))),
            Some(other) => Poll::Ready(Some(Err(io::Error::other(format!(
                "ECIES stream protocol error: expected message, received {other:?}"
            ))))),
            None => Poll::Ready(None),
        }
    }
}

impl<Io> Sink<Bytes> for ECIESStream<Io>
where
    Io: AsyncWrite + Unpin,
{
    type Error = io::Error;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().stream.poll_ready(cx)
    }

    fn start_send(self: Pin<&mut Self>, item: Bytes) -> Result<(), Self::Error> {
        self.project()
            .stream
            .start_send(EgressECIESValue::Message(item))?;
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().stream.poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.project().stream.poll_close(cx)
    }
}
