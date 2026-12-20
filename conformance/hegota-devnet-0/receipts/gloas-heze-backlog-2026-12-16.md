# Gloas to Heze with a registration backlog, 16 Dec 2026

No live chain was run for this note. No consensus client was started. No requests hash was
compared. Nothing was sent on a public network.

## Why the earlier epoch-1 chain stopped at slot 32

`pair-eip8483-2026-12-16.md`, section Limits, is the record. No second log of that chain is in
the tree. It says:

- Gloas at epoch 0, Heze at epoch 1, Bogota time 1797423442.
- A registration was included in execution block 5, before Bogota, so that block's requests hash
  was still empty.
- Execution payloads were produced through consensus slot 31 / execution block 22.
- At slot 32, the first Heze slot, the beacon reported itself syncing (`sync_distance` 1,
  "waiting for peers") and the single validator stopped proposing.
- No Heze payload was produced, so no requests hash was compared.

The receipt does not record an execution error or a payload the execution client refused. The
beacon, with discovery off and no peers, reported that it was waiting for peers. As written,
the stop is that local consensus setup.

A chain with Heze at epoch 0 is not this transition. The pairing in the same file used Heze at
epoch 0.

## What was run instead

`cargo test -p xone-executor --test hegota_devnet1_registration a_backlog_above_1024_dequeues_1024_records`

The devnet-1 contracts were installed in a lab state. Each queue tail was set to 1,025. One
empty Bogota block returned 1,024 validator records (150 bytes each) and 1,024 builder records
(108 bytes each). Block `gas_used` was 0. `xone_bal_payload_halvings_total` was not read: no
payload builder ran.

That is an executor cap check. It is not a Gloas-to-Heze transition and not an agreement with a
consensus client.
