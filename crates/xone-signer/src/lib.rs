//! Key custody for the producer and the node.
//!
//! Only the V2 safety unit (`xone-consensus`) and `xone-node` may depend on this crate;
//! `ci/layering.py` enforces it. Keys live in zeroizing types with no `Debug` or `Display`
//! of the bytes, key and password files must be mode 0600, and nothing here logs a secret.

#![forbid(unsafe_code)]
#[cfg(not(unix))]
compile_error!("xone-signer checks Unix file modes; it builds on Unix only");

/// `xone_tls::warn_stand_alone(endpoint, latch, policy)` with a stand-alone latch of this call
/// site's own: one per endpoint kind, apart from the kind's classical-group latch. A process that
/// builds several endpoints of one kind warns once for it. Under `cfg(test)` the latch is per
/// thread, and libtest runs each test on its own thread, so a test sees a fresh latch whatever
/// other tests built before or alongside it.
macro_rules! warn_stand_alone_once {
    ($endpoint:expr, $policy:expr) => {{
        #[cfg(not(test))]
        {
            static STAND_ALONE: xone_tls::WarnOnce = xone_tls::WarnOnce::new(false);
            xone_tls::warn_stand_alone($endpoint, &STAND_ALONE, $policy)
        }
        #[cfg(test)]
        {
            thread_local! {
                static STAND_ALONE: xone_tls::WarnOnce = const { xone_tls::WarnOnce::new(false) };
            }
            STAND_ALONE.with(|once| xone_tls::warn_stand_alone($endpoint, once, $policy))
        }
    }};
}

pub mod custody;
pub mod keystore_dir;
#[cfg(feature = "ledger")]
pub mod ledger;
#[cfg(feature = "ledger")]
pub mod ledger_hid;
pub mod local_keystore;
pub mod pq_hkdf;
pub mod pq_keystore;
pub mod remote;
pub mod secret;
mod secure_file;
pub mod token;

pub use local_keystore::{KeystoreError, LocalSigner};

/// What `f` logs on this thread, at every level, as text.
#[cfg(test)]
pub(crate) fn logged_by(f: impl FnOnce()) -> String {
    use std::cell::RefCell;
    use std::sync::{Mutex, Once};
    use tracing_subscriber::{filter::dynamic_filter_fn, layer::SubscriberExt, Layer};
    thread_local! {
        /// This thread's capture while `logged_by` runs on it; `None` otherwise.
        static CAPTURE: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
    }
    struct ThisThread;
    impl std::io::Write for ThisThread {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            CAPTURE.with(|c| {
                if let Some(buf) = c.borrow_mut().as_mut() {
                    buf.extend_from_slice(b);
                }
            });
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    // One global subscriber for the test binary, not a scoped one per capture. A scoped
    // subscriber misses a callsite that another test thread is registering at the same moment:
    // that thread computes the interest without the new subscriber and stores "never" after the
    // capture rebuilt the cache, so the capture loses the event. A global subscriber takes part
    // in every registration once it is set, and its filter answers per event (this thread
    // capturing or not), so no callsite is cached as never.
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let layer = tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(|| ThisThread)
            .with_filter(dynamic_filter_fn(|_, _| {
                CAPTURE.with(|c| c.try_borrow().is_ok_and(|c| c.is_some()))
            }));
        tracing::subscriber::set_global_default(tracing_subscriber::registry().with(layer))
            .expect("no other global subscriber in the xone-signer unit tests");
    });
    // One capture at a time, as before.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    // A callsite another thread registered before the global subscriber was set keeps "never"
    // until the cache is rebuilt.
    tracing::callsite::rebuild_interest_cache();
    CAPTURE.with(|c| *c.borrow_mut() = Some(Vec::new()));
    f();
    let bytes = CAPTURE.with(|c| c.borrow_mut().take()).expect("set above");
    String::from_utf8(bytes).unwrap()
}
pub use secret::{KeyBytes, Password};
pub use secure_file::{read_secret_file, FileError};
