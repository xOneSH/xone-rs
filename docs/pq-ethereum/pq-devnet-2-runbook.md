# pq-devnet-2: day-of runbook (8 Dec 2026)

Start times were not published at the last read. T1, T2 and T3 are the genesis times of the three
networks (gossipsub, waggle, waggle with announce-and-pull). Fill them from the published configs.
All times IST. Run every step from `conformance/pq-devnet-2/`.

| When | Action | Command |
|---|---|---|
| Every 2 h until 7 Dec, every 30 min on 8 Dec | Read heads, images and configs | `./head-watch.sh` (exit 10: something moved; exit 1: an EL-facing path differs, open a code issue) |
| T1 - 3 h | Re-read the spec note and record its last-change time. Re-run the diff. Freeze the manifest. | `./head-watch.sh`; `./el-diff.sh <manifest head> <remote head> --repo <clone>` |
| T1 - 3 h | Static Engine API check at the frozen heads | `./engine-methods.sh <branch> --repo <clone>` for each branch |
| T1 - 1 h | Confirm the preset and the genesis sha256 for `pq-devnet-2`, if the config is published | compare with the published file; never pin a draft value |
| T1 | Genesis (gossipsub). If a node is scheduled, watch the Engine API log and the block explorer. | |
| T1 + 1 h | G5 for `pq-devnet-2` is "not scheduled" (decision of 7 Dec: no request sent). If the owner overrode that and a node is scheduled, record the observed G5 result instead | `docs/pq-ethereum/pq-devnet-2-readiness.md` |
| T2 - 1 h, T3 - 1 h | Re-read the head and image of that network. Confirm its preset. | `./head-watch.sh` |
| T2, T3 | Genesis of waggle, then waggle with announce-and-pull | |
| T3 + 1 h | G5 stays "not scheduled" for any network without a scheduled node; record the observed G5 result for each scheduled one; write the comparison record | readiness page |

Stop the watch loop at the end of 8 Dec if no network has started. Rules: no host names or IPs in records, findings in the past tense,
no claim that xOneRS is on a network that did not schedule it, no external request without the owner's approval.
Extra data stays `xOne.Sh` on the EL and graffiti `xOne.sh` on the CL, so block attribution keeps working.

## Notes watch (`conformance/pq-devnet-2/notes-watch.sh`)

Reads the ethPandaOps notes listing and the raw text of the notes that matter to us: slug `pq-*` or `daisugi-*`,
"onboard" or "schedule" in the title or slug, and every note that last returned HTTP 403. It takes a sha256 of each
text, compares with `notes-state.json` and writes `records/notes-<UTC stamp>.md` with new notes, changed notes and
notes that went from 403 to text. Needs bash, curl, jq and sha256sum.

```
cd conformance/pq-devnet-2 && ./notes-watch.sh
```

Exit 0: no change. Exit 10: something changed (read the record). Exit 2: the listing failed, or three fetches failed
in a row (the run stops and the note state is kept). Exit 3: the last run was less than one hour ago; nothing is fetched.

Rules: plain GET requests only, no login, no cookies, nothing sent anywhere else. At most one run per hour: the run time
is saved in `notes-state.json` before the first fetch, so a failed run also uses up the hour. The first run lists every
checked note as new. A note that returns 403 stays in the state and is read again on every run.

Scheduling is the owner's decision. The script does not schedule itself and no timer, cron entry or routine is set up
for it. Offline tests (fixtures, no network): `conformance/pq-devnet-2/tests/notes-watch.sh`.
