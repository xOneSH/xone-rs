# Built-in mainnet snap root (`--snap.builtin-root`)

Status: flag, walk wiring and the root constant are in. The flag stays default off.

`--snap.builtin-root` (default off, XDC mainnet only) uses the epoch-switch root built into the
release as the pin when `--snap.pins` has no entry. The existing `--snap.pin-chain` walk carries it
to each pivot: each switch's QC is checked against the list before it, and its list against the 0x88
pool of its gap block. `--snap.pins` with entries overrides the built-in root. With the flag off,
the pin rules are unchanged (`PinsRequired`, `PinChainMainnet`).

## Root constant

`BUILTIN_ROOTS_MAINNET` in `crates/xone-node/src/services/snapsync.rs` holds one root, approved by
the owner on 7 Dec 2026:

| Block | Hash |
|---|---|
| 80,370,001 | `0x5a701a8ba642a9b53475bb19cb9a313829f7afb4287caa76bebaea02f0219f89` |

It is the first V2 block. Its parent is the V2 switch block 80,370,000 (hash `0x83b8e385...f034dc`,
in `V2_SWITCH_TD`). A block whose QC is for the V2 switch block is an epoch switch
(`is_epoch_switch`), and `PinChain::new` accepts it because it is above the switch block and carries
its list as `validators`. `PinChain::new` refuses the switch block itself (`NotEpochSwitch`).
Three public RPCs agreed on the hash and the parent hash on 7 Dec 2026.

The start log names the root, and `<datadir>/xone/snap-pivot.txt` has a `pin built-in mainnet root
80370001 0x5a70... (--snap.builtin-root)` line (or, when the walk runs, `pin <n> <hash> (built-in
mainnet root ... or an earlier walk), walked to the switch ...; epochs walked: <k>`). `<k>` is the
number of epoch switches the walk authenticated from the built-in root (or the operator pin) to the
pivot's switch, across every re-pivot of the run; a pivot whose switch an earlier walk of the run
reached says `reached by an earlier --snap.pin-chain walk of this run; epochs walked: <k>`. The same
line is in the start log.

A unit test (`builtin_roots_are_above_the_v2_switch_block`) refuses any shipped root the walk would
reject, and `pin_chain_accepts_the_real_builtin_root_header` checks that `PinChain::new` accepts the
real header of block 80,370,001 (and refuses block 80,370,000).

## Real-header walk across the penalty switch 97,695,855

At epoch switch 97,695,855, 81 masternodes were penalised and only 34 of the 108 of the list before
are in the new list, so the signatures of the old list cannot vouch for the new one. The walk binds
that list to the 0x88 candidate pool of its gap block 97,694,550 instead.

`crates/xone-sync/tests/mainnet_pin_walk.rs` runs the walk over 1,558 real mainnet headers (gap
block 97,694,550 to the switch 97,696,107) from the switch 97,695,301. It crosses 97,695,810,
97,695,855 and 97,696,107 (three epochs walked), so the new list's own QC at 97,696,107 is checked
too. It refuses a forged list at 97,695,855, a pool that does not seat the list, and a QC cut below
the threshold. The fixtures are in `tests/bootstrap/` (`README.md` there): the headers and the 0x88
storage slots were read on 2026-12-07 from public endpoints, each value identical on two or three of
them.

Limit: the public endpoints do not serve `eth_getProof`, so the fixture pool is the `eth_getStorageAt`
values the endpoints agree on, not a state proof. The proof of a pool against the gap block's state
root is tested separately with constructed proofs; a sync proves it from the peer or `--snap.gap-rpc`.

## Not done

- Default-on for chain 50 (owner). The flag stays default off; a test pins that.
- A walk from the built-in root itself to a current pivot on mainnet (a live run).
