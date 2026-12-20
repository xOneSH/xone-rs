//! BEP-708 RLPx v5 auth and ack bodies (plain RLP after ECIES decryption, not the envelope).
//! Never panics; every decoded body goes through the negotiation for each mode.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::ecies_pq::kem::{initiator_outcome, recipient_reply, AckBody, AuthBody, Mode};

const MODES: [Mode; 4] = [Mode::Off, Mode::Compat, Mode::On, Mode::Strict];

fuzz_target!(|data: &[u8]| {
    if let Ok(auth) = AuthBody::decode(data) {
        for m in MODES {
            let _ = recipient_reply(m, &auth);
        }
    }
    if let Ok(ack) = AckBody::decode(data) {
        for m in MODES {
            for sent_v5 in [false, true] {
                let _ = initiator_outcome(m, sent_v5, &ack);
            }
        }
    }
});
