# Mainnet signing ladder

xone refuses `--mine` on XDC mainnet (chain id 50) unless `--mine.mainnet` is set. This page lists the four
rungs of the signing ladder, the evidence each rung records, and the code that exists for it today.
On 2026-12-07 the owner decided to allow real mainnet block production behind `--mine.mainnet` before
rungs 1 to 3 recorded a pass: the flag is an acknowledgement, not a qualification.
The owner decides when the support matrix cell for mainnet signing changes. A rung that passes does not
change it.

Rules:

1. Keep the mainnet refusal without `--mine.mainnet`; the support matrix cell stays `not-qualified` until all four rungs pass.
2. Run each seat for 14 days and record every seal and every miss.
3. Use shadow signing on mainnet first. Never broadcast a shadow block.
4. Real signing on mainnet is future work and needs a fresh owner decision.
5. A public seat needs the owner's approval for that run.

## Rung 1: private seat soak (net2040), 14 days

A borrowed net2040 seat, producer restarted on the build under test, `--ethstats` on.

Record per day and in total:

- seals sealed, eligible turns, missed eligible turns (`xone_missed_eligible_turns_total`), timeouts
  (`xone_timeouts_total`);
- double-sign checks: the safety record watermarks before and after every restart
  (`xone account safety-export`), and `xone_forensics_proofs_total` (must stay 0);
- restarts: at least one `kill -9` per week and one binary upgrade in the middle of an epoch, each with the
  first seal after it;
- the seal time and import time of each block (`xone_built_*`).

Pass: 0 double-signs, missed-turn rate no higher than the median XDPoSChain masternode of the same epochs.

## Rung 2: Apothem seat, 14 days

Same metrics as rung 1, on an Apothem masternode, plus the missed-turn rate of every other masternode in
the same epochs (from the chain: who sealed each turn). Pass: the same as rung 1.

## Rung 3: mainnet shadow signing, 7 days

A mainnet follower with `--mine.shadow`, a keystore (or `--signer.remote`) and its password.

```text
xone --network mainnet --datadir <dir> --mine.shadow --keystore <key.json> --password <pw> --metrics
```

What it does: for each turn the node would have had, it builds the block and signs it and its vote with
the configured key. Nothing is imported, nothing is broadcast, no sign transaction is made, and the real
safety record is not opened: the shadow keeps its own record in `<datadir>/xone/safety-shadow` and its
files in `<datadir>/xone/producer-shadow`. A runtime signer switch is refused in this mode.

Metrics, `xone_mine_shadow_total{event="..."}` with a fixed label set:

| event | meaning |
|---|---|
| `turn` | blocks built and signed |
| `on_time` | ready no later than one mine period after the block's own timestamp |
| `header_valid`, `header_invalid` | the node's header rules on the block and its parent |
| `vote_signed` | votes signed by the shadow machine (not broadcast) |
| `compared` | shadow blocks whose canonical block of the same number arrived |
| `tx_shared`, `tx_canonical` | transactions both hold, and transactions of the canonical block |

Rates to record: on-time = `on_time / turn`; header-valid = `header_valid / turn`; transaction overlap =
`tx_shared / tx_canonical`. Pass: on-time at least 99.5 %, header-valid 100 %, and nothing seen on the
network: no unknown-hash announcement from the node on a peer, or a packet capture of the node's peer
port with no block, vote or sign-transaction message of the shadow key.

A shadow node gets a turn only when its key is a masternode of the epoch. `--mine.shadow` is refused together with `--mine`. A shadow key must never be loaded on a host where that
key also runs `--mine`: one signer per key (the mint-gate rule). Use the key of a masternode that is not
signing anywhere else (otherwise the shadow fence stays closed), and keep the keystore under the key custody rules of
[slashing-protection.md](slashing-protection.md) and [remote-signer.md](remote-signer.md). The shadow
votes are signed with the shadow record, so a shadow run cannot block a later real seal.

Run 24 hours of mainnet shadow again for each release before it can be called signing-qualified.

## Rung 4: guarded mainnet signing

Built as the opt-in flag `--mine.mainnet` (owner decision, 2026-12-07). Without it `--mine` on chain 50 is
refused with `ProducerError::PublicNetwork(50)`, whose message names the flag. With it the producer runs
every check it runs on other networks: the quiet window, a keystore and password or a remote signer, the
safety record, the single-signer fence, and the `--signer.allow-http` refusal. The clock-offset, peer-count
and head-lag preconditions considered for this rung are not built. xone has not been measured as a mainnet
producer.

## Evidence to keep in this directory

For each run: the dates, the build, the metrics above as a table, every restart and every miss with its
cause, and the owner's decision. Do not write secrets, key paths or host addresses here.
