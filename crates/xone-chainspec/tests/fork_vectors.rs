#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! EIP-2124 fork ids and EIP-7840/7892 blob parameters of the built-in Ethereum networks (#1521).
//!
//! The fork-id rows are copied from go-ethereum `core/forkid/forkid_test.go` (`TestCreation`) at
//! commit `1223cf3a08` (2026-10-23): (head block, head time, fork hash, next fork).
//! Hoodi Amsterdam rows match geth #36247 and Besu #12058 (merged). A wrong value here would
//! split the node from its network at that fork.
//! Attribution (go-ethereum Authors, LGPL-3.0-or-later; values only, no code): /NOTICE.

use xone_chainspec::eip7910::active_blob_schedule;
use xone_chainspec::{BlobSchedule, EthereumNetwork};

const MAINNET: &[(u64, u64, u32, u64)] = &[
    (0, 0, 0xfc64ec04, 1150000),                    // Unsynced
    (1149999, 0, 0xfc64ec04, 1150000),              // Last Frontier block
    (1150000, 0, 0x97c2c34c, 1920000),              // First Homestead block
    (1919999, 0, 0x97c2c34c, 1920000),              // Last Homestead block
    (1920000, 0, 0x91d1f948, 2463000),              // First DAO block
    (2462999, 0, 0x91d1f948, 2463000),              // Last DAO block
    (2463000, 0, 0x7a64da13, 2675000),              // First Tangerine block
    (2674999, 0, 0x7a64da13, 2675000),              // Last Tangerine block
    (2675000, 0, 0x3edd5b10, 4370000),              // First Spurious block
    (4369999, 0, 0x3edd5b10, 4370000),              // Last Spurious block
    (4370000, 0, 0xa00bc324, 7280000),              // First Byzantium block
    (7279999, 0, 0xa00bc324, 7280000),              // Last Byzantium block
    (7280000, 0, 0x668db0af, 9069000), // First and last Constantinople, first Petersburg block
    (9068999, 0, 0x668db0af, 9069000), // Last Petersburg block
    (9069000, 0, 0x879d6e30, 9200000), // First Istanbul and first Muir Glacier block
    (9199999, 0, 0x879d6e30, 9200000), // Last Istanbul and first Muir Glacier block
    (9200000, 0, 0xe029e991, 12244000), // First Muir Glacier block
    (12243999, 0, 0xe029e991, 12244000), // Last Muir Glacier block
    (12244000, 0, 0x0eb440f6, 12965000), // First Berlin block
    (12964999, 0, 0x0eb440f6, 12965000), // Last Berlin block
    (12965000, 0, 0xb715077d, 13773000), // First London block
    (13772999, 0, 0xb715077d, 13773000), // Last London block
    (13773000, 0, 0x20c327fc, 15050000), // First Arrow Glacier block
    (15049999, 0, 0x20c327fc, 15050000), // Last Arrow Glacier block
    (15050000, 0, 0xf0afd0e3, 1681338455), // First Gray Glacier block
    (20000000, 1681338454, 0xf0afd0e3, 1681338455), // Last Gray Glacier block
    (20000000, 1681338455, 0xdce96c2d, 1710338135), // First Shanghai block
    (30000000, 1710338134, 0xdce96c2d, 1710338135), // Last Shanghai block
    (30000000, 1710338135, 0x9f3d2254, 1746612311), // First Cancun block
    (30000000, 1746022486, 0x9f3d2254, 1746612311), // Last Cancun block
    (30000000, 1746612311, 0xc376cf8b, 1764798551), // First Prague block
    (30000000, 1764798550, 0xc376cf8b, 1764798551), // Last Prague block
    (30000000, 1764798551, 0x5167e2a6, 1765290071), // First Osaka block
    (30000000, 1765290070, 0x5167e2a6, 1765290071), // Last Osaka block
    (30000000, 1765290071, 0xcba2a1c0, 1767747671), // First BPO1 block
    (30000000, 1767747670, 0xcba2a1c0, 1767747671), // Last BPO1 block
    (30000000, 1767747671, 0x07c9462e, 0), // First BPO2 block
    (50000000, 2000000000, 0x07c9462e, 0), // Future BPO2 block
];

const SEPOLIA: &[(u64, u64, u32, u64)] = &[
    (0, 0, 0xfe3366e7, 1735371), // Unsynced, last Frontier, Homestead, Tangerine, Spurious, Byzantium, Constantinople, Petersburg, Istanbul, Berlin and first London block
    (1735370, 0, 0xfe3366e7, 1735371), // Last London block
    (1735371, 0, 0xb96cbd13, 1677557088), // First MergeNetsplit block
    (1735372, 1677557087, 0xb96cbd13, 1677557088), // Last MergeNetsplit block
    (1735372, 1677557088, 0xf7f9bc08, 1706655072), // First Shanghai block
    (1735372, 1706655071, 0xf7f9bc08, 1706655072), // Last Shanghai block
    (1735372, 1706655072, 0x88cf81d9, 1741159776), // First Cancun block
    (1735372, 1741159775, 0x88cf81d9, 1741159776), // Last Cancun block
    (1735372, 1741159776, 0xed88b5fd, 1760427360), // First Prague block
    (1735372, 1760427359, 0xed88b5fd, 1760427360), // Last Prague block
    (1735372, 1760427360, 0xe2ae4999, 1761017184), // First Osaka block
    (1735372, 1761017183, 0xe2ae4999, 1761017184), // Last Osaka block
    (1735372, 1761017184, 0x56078a1e, 1761607008), // First BPO1 block
    (1735372, 1761607007, 0x56078a1e, 1761607008), // Last BPO1 block
    (1735372, 1761607008, 0x268956b6, 1791294816), // First BPO2 block
    (1735372, 1791294815, 0x268956b6, 1791294816), // Last BPO2 block
    (1735372, 1791294816, 0x6c1d9423, 0), // First Amsterdam block
    (1735372, 2000000000, 0x6c1d9423, 0), // Future Amsterdam block
];

const HOODI: &[(u64, u64, u32, u64)] = &[
    (0, 0, 0xbef71d30, 1742999832), // Unsynced, last Frontier, Homestead, Tangerine, Spurious, Byzantium, Constantinople, Petersburg, Istanbul, Berlin, London, Paris, Shanghai, Cancun block
    (123, 1742999831, 0xbef71d30, 1742999832), // Last Cancun block
    (123, 1742999832, 0x0929e24e, 1761677592), // First Prague block
    (123, 1761677591, 0x0929e24e, 1761677592), // Last Prague block
    (123, 1761677592, 0xe7e0e7ff, 1762365720), // First Osaka block
    (123, 1762365719, 0xe7e0e7ff, 1762365720), // Last Osaka block
    (123, 1762365720, 0x3893353e, 1762955544), // First BPO1 block
    (123, 1762955543, 0x3893353e, 1762955544), // Last BPO1 block
    (123, 1762955544, 0x23aa1351, 1797361944), // First BPO2 block
    (123, 1797361943, 0x23aa1351, 1797361944), // Last BPO2 block
    (123, 1797361944, 0x3ae0b2e6, 0), // First Amsterdam block
    (123, 2000000000, 0x3ae0b2e6, 0), // Future Amsterdam block
];

fn check_fork_ids(net: EthereumNetwork, rows: &[(u64, u64, u32, u64)]) {
    let spec = net.spec().unwrap();
    for &(head, time, hash, next) in rows {
        let id = spec.fork_schedule.id(spec.genesis_hash, head, time);
        assert_eq!(
            (u32::from_be_bytes(id.hash), id.next),
            (hash, next),
            "{} at block {head}, time {time}",
            net.name()
        );
    }
}

#[test]
fn mainnet_fork_ids_match_geth() {
    check_fork_ids(EthereumNetwork::Mainnet, MAINNET);
}

#[test]
fn sepolia_fork_ids_match_geth() {
    check_fork_ids(EthereumNetwork::Sepolia, SEPOLIA);
}

#[test]
fn hoodi_fork_ids_match_geth() {
    check_fork_ids(EthereumNetwork::Hoodi, HOODI);
}

const fn blob(target: u64, max: u64, base_fee_update_fraction: u64) -> BlobSchedule {
    BlobSchedule {
        target,
        max,
        base_fee_update_fraction,
    }
}

/// EIP-7840 / EIP-7892 values, the same on the three networks (geth `params/config.go`
/// `DefaultCancunBlobConfig` .. `DefaultBPO2BlobConfig`).
const BLOBS: [(&str, BlobSchedule); 4] = [
    ("cancun", blob(3, 6, 3_338_477)),
    ("prague", blob(6, 9, 5_007_716)),
    ("bpo1", blob(10, 15, 8_346_193)),
    ("bpo2", blob(14, 21, 11_684_671)),
];

#[test]
fn blob_parameters_of_each_fork_on_each_network() {
    for net in EthereumNetwork::ALL {
        let spec = net.spec().unwrap();
        let info = spec.eip7910.as_ref().expect("eip7910");
        for (fork, want) in &BLOBS {
            assert_eq!(
                info.blob_schedule.get(*fork),
                Some(want),
                "{} {fork}",
                net.name()
            );
            // the active schedule switches exactly at the fork time
            let at = spec.time_fork(fork).expect("fork time");
            assert_eq!(
                active_blob_schedule(info, at),
                Some(want),
                "{} at {fork}",
                net.name()
            );
            if at > 0 {
                assert_ne!(
                    active_blob_schedule(info, at - 1),
                    Some(want),
                    "{} before {fork}",
                    net.name()
                );
            }
        }
        if net == EthereumNetwork::Hoodi {
            let amsterdam = spec.time_fork("amsterdam").expect("hoodi amsterdam");
            assert_eq!(
                active_blob_schedule(info, amsterdam),
                info.blob_schedule.get("bpo2"),
                "hoodi amsterdam keeps the BPO2 blob schedule"
            );
        }
    }
}
