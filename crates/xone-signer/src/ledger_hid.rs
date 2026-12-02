//! Ledger HID transport over Linux `hidraw`, std only (no libudev, no hidapi).
//!
//! Framing: Zondax `ledger-transport-hid` (`write_apdu` / `read_apdu`, Apache-2.0,
//! <https://github.com/Zondax/ledger-rs/blob/master/ledger-transport-hid/src/lib.rs>) and LedgerHQ
//! ledger-live `hw-transport` `hid-framing.ts`
//! (<https://github.com/LedgerHQ/ledger-live/blob/develop/libs/ledgerjs/packages/hw-transport/src/hid-framing.ts>).
//! Every packet is 64 bytes: channel `0101`, tag `05`, big-endian sequence index, and in the
//! first packet the big-endian 2-byte APDU length; the rest is APDU bytes, zero padded. A write
//! to hidraw adds one leading `00` report id; a read returns the 64 bytes without it.

use crate::ledger::{LedgerError, Transport};
use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

const PACKET: usize = 64;
const CHANNEL: [u8; 2] = [0x01, 0x01];
const TAG: u8 = 0x05;
const LEDGER_VENDOR: &str = "00002C97";
/// Usage page 0xFFA0 (vendor) item at the start of the HID report descriptor: `06 A0 FF`.
#[cfg(target_os = "linux")]
const USAGE_FFA0: [u8; 3] = [0x06, 0xA0, 0xFF];
const READ_TIMEOUT: Duration = Duration::from_secs(60); // a human may need to press a button

fn err(s: impl Into<String>) -> LedgerError {
    LedgerError::Transport(s.into())
}

/// Split an APDU into 64-byte packets.
pub fn encode(apdu: &[u8]) -> Result<Vec<[u8; PACKET]>, LedgerError> {
    let len = u16::try_from(apdu.len()).map_err(|_| err("apdu longer than 65535 bytes"))?;
    let mut data = len.to_be_bytes().to_vec();
    data.extend_from_slice(apdu);
    Ok(data
        .chunks(PACKET - 5)
        .zip(0u16..)
        .map(|(c, i)| {
            let mut p = [0u8; PACKET];
            p[..2].copy_from_slice(&CHANNEL);
            p[2] = TAG;
            p[3..5].copy_from_slice(&i.to_be_bytes());
            p[5..5 + c.len()].copy_from_slice(c);
            p
        })
        .collect())
}

/// Collects response packets until the announced length is complete.
#[derive(Default)]
pub struct Decoder {
    seq: u16,
    want: usize,
    out: Vec<u8>,
}

impl Decoder {
    /// Feed the next packet; `Some(response)` when complete. A wrong channel, tag or sequence
    /// index is refused.
    pub fn push(&mut self, p: &[u8; PACKET]) -> Result<Option<Vec<u8>>, LedgerError> {
        if p[..2] != CHANNEL || p[2] != TAG {
            return Err(err("unexpected channel or tag in response packet"));
        }
        if u16::from_be_bytes([p[3], p[4]]) != self.seq {
            return Err(err("response packet out of sequence"));
        }
        let body = if self.seq == 0 {
            self.want = usize::from(u16::from_be_bytes([p[5], p[6]]));
            &p[7..]
        } else {
            &p[5..]
        };
        self.seq = self.seq.wrapping_add(1);
        let take = body.len().min(self.want - self.out.len());
        self.out.extend_from_slice(&body[..take]);
        Ok((self.out.len() == self.want).then(|| std::mem::take(&mut self.out)))
    }
}

/// `HID_ID=0003:00002C97:00004011` in a hidraw `uevent`: bus 3 (USB), vendor Ledger.
pub fn uevent_is_ledger(uevent: &str) -> bool {
    uevent.lines().any(|l| {
        l.strip_prefix("HID_ID=")
            .and_then(|v| v.split(':').nth(1))
            .is_some_and(|v| v.eq_ignore_ascii_case(LEDGER_VENDOR))
    })
}

/// The `/dev/hidrawN` node of a Ledger device.
#[cfg(target_os = "linux")]
pub fn find_device() -> Result<std::path::PathBuf, LedgerError> {
    let root = std::path::Path::new("/sys/class/hidraw");
    let dirs = std::fs::read_dir(root).map_err(|e| err(format!("no hidraw: {e}")))?;
    let mut names: Vec<_> = dirs.flatten().map(|d| d.file_name()).collect();
    names.sort();
    for n in names {
        let dev = root.join(&n).join("device");
        let Ok(uevent) = std::fs::read_to_string(dev.join("uevent")) else {
            continue;
        };
        if !uevent_is_ledger(&uevent) {
            continue;
        }
        // A Ledger also exposes a U2F interface; keep the vendor 0xFFA0 one when readable.
        if let Ok(d) = std::fs::read(dev.join("report_descriptor")) {
            if !d.starts_with(&USAGE_FFA0) {
                continue;
            }
        }
        return Ok(std::path::Path::new("/dev").join(n));
    }
    Err(err(
        "no Ledger found (plugged in, unlocked, /dev/hidraw* readable? see Ledger udev rules)",
    ))
}

/// A Ledger opened through hidraw.
pub struct HidTransport {
    out: Box<dyn std::io::Write + Send>,
    rx: Receiver<[u8; PACKET]>,
}

impl HidTransport {
    #[cfg(target_os = "linux")]
    pub fn open() -> Result<Self, LedgerError> {
        use std::io::Read;
        let path = find_device()?;
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| err(format!("{}: {e}", path.display())))?;
        let mut rd = f.try_clone().map_err(|e| err(e.to_string()))?;
        let (tx, rx) = std::sync::mpsc::channel();
        // ponytail: std has no poll, so a thread blocks in read; it ends at the next packet or
        // device removal after the transport is dropped. Upgrade to poll(2) if that ever matters.
        std::thread::spawn(move || {
            let mut p = [0u8; PACKET];
            while rd.read_exact(&mut p).is_ok() && tx.send(p).is_ok() {}
        });
        Ok(Self {
            out: Box::new(f),
            rx,
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn open() -> Result<Self, LedgerError> {
        Err(err(
            "the Ledger hidraw transport is supported on Linux only",
        ))
    }
}

impl Transport for HidTransport {
    fn exchange(&mut self, apdu: &[u8]) -> Result<Vec<u8>, LedgerError> {
        for p in encode(apdu)? {
            let mut w = [0u8; PACKET + 1]; // report id 00, then the packet
            w[1..].copy_from_slice(&p);
            self.out.write_all(&w).map_err(|e| err(e.to_string()))?;
        }
        let mut d = Decoder::default();
        loop {
            let p = self.rx.recv_timeout(READ_TIMEOUT).map_err(|e| match e {
                RecvTimeoutError::Timeout => err("timed out waiting for the Ledger"),
                RecvTimeoutError::Disconnected => err("Ledger disconnected"),
            })?;
            if let Some(r) = d.push(&p)? {
                return Ok(r);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn short_apdu_frame_matches_hand_computed() {
        // GET ETH PUBLIC ADDRESS header e0 02 00 00 00: 0101 05 0000 | 0005 | apdu | zeros.
        let f = encode(&[0xe0, 0x02, 0, 0, 0]).unwrap();
        assert_eq!(f.len(), 1);
        assert_eq!(
            hex(&f[0]),
            format!("0101050000{}{}", "0005e002000000", "00".repeat(52))
        );
        // a response `90 00` is framed the same way
        let mut r = [0u8; PACKET];
        r[..9].copy_from_slice(&[1, 1, 5, 0, 0, 0, 2, 0x90, 0]);
        assert_eq!(Decoder::default().push(&r).unwrap(), Some(vec![0x90, 0]));
    }

    #[test]
    fn long_apdu_round_trips_over_two_packets() {
        // 100 bytes + 2 length bytes = 102: packet 0 carries 59, packet 1 carries 43.
        let apdu: Vec<u8> = (0..100).collect();
        let f = encode(&apdu).unwrap();
        assert_eq!(f.len(), 2);
        // 0101 05 0000 | 0064 (length 100) | apdu[0..57] starts 00 01; then 0101 05 0001 | apdu[57]=0x39.
        assert_eq!(hex(&f[0][..9]), "010105000000640001");
        assert_eq!(hex(&f[1][..6]), "010105000139");
        let mut d = Decoder::default();
        assert_eq!(d.push(&f[0]).unwrap(), None);
        // request and response use the same framing, so it decodes back
        assert_eq!(d.push(&f[1]).unwrap(), Some(apdu));
    }

    #[test]
    fn channel_tag_and_sequence_mismatch_refused() {
        let f = encode(&[0; 100]).unwrap();
        let mut bad = f[0];
        bad[0] = 2;
        assert!(Decoder::default().push(&bad).is_err());
        let mut t = f[0];
        t[2] = 0x06;
        assert!(Decoder::default().push(&t).is_err());
        let mut d = Decoder::default();
        d.push(&f[0]).unwrap();
        assert!(d.push(&f[0]).is_err()); // sequence 0 again
    }

    #[test]
    fn uevent_vendor_scan() {
        let u = "DRIVER=hid-generic\nHID_ID=0003:00002C97:00004011\nHID_NAME=Ledger Nano X\n";
        assert!(uevent_is_ledger(u));
        assert!(!uevent_is_ledger("HID_ID=0003:0000046D:0000C52B\n"));
        assert!(!uevent_is_ledger("HID_NAME=00002C97\n"));
    }
}
