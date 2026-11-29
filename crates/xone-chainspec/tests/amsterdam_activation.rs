//! Amsterdam activation per network, before/at/after. net2040 activates at block 21,600: the
//! archive on $XONE_ARCHIVE_SSH (pin 6fc8e8c2, port 10071) has no `blockAccessListHash` in the header of
//! 21,599 and has one in 21,600 (`0x2be18aa6...5906`) and 21,601 (`0x00dfe04a...ccc8e`). Every other
//! built-in profile is inactive at every height (a placeholder or no fork), so no BAL rule runs there.

use xone_chainspec::{ForkBlock, Network};

#[test]
fn net2040_activates_at_21600_and_no_other_profile_does() {
    let s = Network::Net2040.spec();
    assert_eq!(s.amsterdam, ForkBlock::At(21_600));
    assert!(!s.amsterdam.is_active(21_599));
    assert!(s.amsterdam.is_active(21_600));
    assert!(s.amsterdam.is_active(21_601));
    for n in [
        Network::Mainnet,
        Network::Apothem,
        Network::Devnet,
        Network::Devnet551,
    ] {
        let s = n.spec();
        assert!(!s.amsterdam.is_active(0), "{n:?} at 0");
        assert!(
            !s.amsterdam.is_active(84_333_000),
            "{n:?} at the Apothem Prague block"
        );
        assert!(!s.amsterdam.is_active(u64::MAX), "{n:?} at the end of time");
    }
}

/// Amsterdam needs Prague first: where Amsterdam is on, Prague is on.
#[test]
fn amsterdam_never_precedes_prague() {
    for n in [
        Network::Mainnet,
        Network::Apothem,
        Network::Devnet,
        Network::Devnet551,
        Network::Net2040,
    ] {
        let s = n.spec();
        if let ForkBlock::At(a) = s.amsterdam {
            assert!(
                s.prague.is_active(a),
                "{n:?}: Amsterdam at {a} without Prague"
            );
        }
    }
}
