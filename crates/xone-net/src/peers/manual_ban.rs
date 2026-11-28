//! Operator peer bans (#867, first part): a bounded set of node identities that an operator banned
//! by hand. It is separate from the automatic reputation bans in [`super::score`]: unbanning here
//! removes only the manual entry and never touches a score, and a score ban never appears here.
//!
//! The set is keyed by node identity (the 64-byte public key), not by address, so the same peer
//! under a new address is still banned. `admits` is the single check that discovery, static and
//! trusted dialing, and inbound admission are meant to call; wiring them to it is not done here.
//! Persistence is a small versioned text file the caller stores atomically.

use std::collections::BTreeSet;

use crate::rlpx::PeerId;

/// At most this many manual bans.
pub const MAX_BANS: usize = 1_024;
const HEADER: &str = "xone-manual-bans v1";

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BanError {
    #[error("manual ban list is full ({MAX_BANS})")]
    Full,
    #[error("malformed ban file: {0}")]
    Malformed(&'static str),
}

#[derive(Debug, PartialEq, Eq)]
pub enum BanOutcome {
    Banned,
    AlreadyBanned,
    /// Banned, and the peer is also a trusted or static peer: the ban wins for admission, and the
    /// caller should disconnect it and drop its dials.
    BannedTrusted,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ManualBans {
    ids: BTreeSet<PeerId>,
}

impl ManualBans {
    pub fn ban(&mut self, id: PeerId, is_trusted: bool) -> Result<BanOutcome, BanError> {
        if self.ids.contains(&id) {
            return Ok(BanOutcome::AlreadyBanned);
        }
        if self.ids.len() >= MAX_BANS {
            return Err(BanError::Full);
        }
        self.ids.insert(id);
        Ok(if is_trusted {
            BanOutcome::BannedTrusted
        } else {
            BanOutcome::Banned
        })
    }

    /// True when an entry was removed. Only the manual restriction goes away; the caller re-checks
    /// normal eligibility (score, capacity) when the peer next appears.
    pub fn unban(&mut self, id: &PeerId) -> bool {
        self.ids.remove(id)
    }

    pub fn is_banned(&self, id: &PeerId) -> bool {
        self.ids.contains(id)
    }

    /// The one admission question for every path (discovery, dial, inbound).
    pub fn admits(&self, id: &PeerId) -> bool {
        !self.is_banned(id)
    }

    pub fn len(&self) -> usize {
        self.ids.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ids.is_empty()
    }

    pub fn encode(&self) -> String {
        let mut s = format!("{HEADER}\n");
        for id in &self.ids {
            s.push_str(&format!("{}\n", id.to_string().trim_start_matches("0x")));
        }
        s
    }

    pub fn decode(text: &str) -> Result<Self, BanError> {
        let mut lines = text.lines();
        if lines.next() != Some(HEADER) {
            return Err(BanError::Malformed("header"));
        }
        let mut ids = BTreeSet::new();
        for l in lines {
            if ids.len() >= MAX_BANS {
                return Err(BanError::Full);
            }
            if l.len() != 128 {
                return Err(BanError::Malformed("identity length"));
            }
            let id: PeerId = format!("0x{l}")
                .parse()
                .map_err(|_| BanError::Malformed("identity hex"))?;
            ids.insert(id);
        }
        Ok(Self { ids })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B512;

    fn id(i: u8) -> PeerId {
        B512::repeat_byte(i)
    }

    #[test]
    fn a_banned_identity_is_refused_on_every_path_and_unban_restores_only_that() {
        let mut b = ManualBans::default();
        assert!(b.admits(&id(1)));
        assert_eq!(b.ban(id(1), false), Ok(BanOutcome::Banned));
        assert_eq!(b.ban(id(1), false), Ok(BanOutcome::AlreadyBanned));
        assert!(!b.admits(&id(1)) && b.admits(&id(2)));
        assert!(b.unban(&id(1)));
        assert!(!b.unban(&id(1)));
        assert!(b.admits(&id(1)));
    }

    #[test]
    fn a_trusted_peer_ban_is_reported_as_such() {
        let mut b = ManualBans::default();
        assert_eq!(b.ban(id(3), true), Ok(BanOutcome::BannedTrusted));
        assert!(!b.admits(&id(3)));
    }

    #[test]
    fn capacity_is_bounded() {
        let mut b = ManualBans::default();
        for i in 0..MAX_BANS {
            let mut x = [0u8; 64];
            x[..8].copy_from_slice(&u64::try_from(i).unwrap().to_be_bytes());
            assert_eq!(b.ban(B512::from(x), false), Ok(BanOutcome::Banned));
        }
        assert_eq!(b.ban(id(9), false), Err(BanError::Full));
        assert_eq!(b.len(), MAX_BANS);
        assert!(b.unban(&B512::from([0u8; 64])));
        assert_eq!(b.ban(id(9), false), Ok(BanOutcome::Banned));
    }

    #[test]
    fn the_file_round_trips_and_malformed_input_is_refused() {
        let mut b = ManualBans::default();
        b.ban(id(1), false).unwrap();
        b.ban(id(2), false).unwrap();
        assert_eq!(ManualBans::decode(&b.encode()), Ok(b.clone()));
        assert_eq!(
            ManualBans::decode("").unwrap_err(),
            BanError::Malformed("header")
        );
        assert_eq!(
            ManualBans::decode("xone-manual-bans v1\nabc\n").unwrap_err(),
            BanError::Malformed("identity length")
        );
        let bad = format!("xone-manual-bans v1\n{}\n", "zz".repeat(64));
        assert_eq!(
            ManualBans::decode(&bad).unwrap_err(),
            BanError::Malformed("identity hex")
        );
        assert!(ManualBans::decode(&format!(
            "xone-manual-bans v1\n{}",
            b.encode().lines().nth(1).unwrap()
        ))
        .is_ok());
    }
}
