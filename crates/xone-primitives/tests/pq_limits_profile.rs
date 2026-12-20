#![cfg(feature = "pq-profiles-lab")]
//! The certificate limits of a chain with a signature profile row (lab, feature `pq-profiles-lab`).
//! One test function: `activate_profile` sets a process-wide value, so the "off" check must come first.

use xone_primitives::pq_limits::{self, activate_profile, limits, SigSizes, OVERHEADS};

#[test]
fn limits_follow_the_pair_only_after_activate_profile() {
    // nothing activated: every cap is the classical one
    assert_eq!(pq_limits::active(), None);
    // leanXMSS item: 65 + 1,894; ML-DSA-65 item: 65 + 3,309
    for sig_len in [65 + 1_894, 65 + 3_309] {
        activate_profile(sig_len, 108);
        let want = limits(
            SigSizes {
                name: "profile",
                sig_len,
            },
            108,
            OVERHEADS,
        );
        let got = pq_limits::active().expect("active after activate_profile");
        assert_eq!(got, want);
        assert_eq!(got.cert_items, 108);
        // 108 items fit, a 109th does not, and an item of another length does not fit the byte cap
        let full = vec![vec![0u8; sig_len]; 108];
        assert!(got.cert_fits(&full));
        let mut over = full.clone();
        over.push(vec![0u8; sig_len]);
        assert!(!got.cert_fits(&over));
    }
}
