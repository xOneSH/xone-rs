# Beacon light client vectors (Hoodi)

Read from a Lighthouse beacon API on 2026-11-23 (`/eth/v1/beacon/light_client/bootstrap/<root>`,
`/eth/v1/beacon/light_client/finality_update`, `/eth/v1/beacon/genesis`,
`/eth/v1/config/fork_schedule`). `bootstrap_root.txt` is the finalized block root that the
bootstrap was requested for; the finality update of slot 4436141 (Fulu) finalizes that block and
is signed by the period-541 committee of the bootstrap. Read by `xone-sync` `beacon_light` tests
(`--features beacon-light`).
