# Measure a Hoodi head follow

Use an approved Linux fleet host with at least 250 GiB free on the data volume and enough RAM for both services. Use a host without signers. Verify the xOneRS release checksum, and pin and record the Lighthouse build. Hoodi requires Lighthouse v8.4.0-rc.1 or a later build whose release notes confirm Hoodi support. See the [network pins](../../docs/ops/ethereum.md#lighthouse-version-by-network).

Run as the service account with a working user systemd manager and cgroup v2. Choose an unused run directory and confirm that the ports below are free. Set `CHECKPOINT` to a trusted Hoodi endpoint that serves the beacon checkpoint and `HOODI_RPC` to an independent Hoodi execution endpoint. Keep the checkpoint, release, and host details in the run record.

```sh
RUN=/data/hoodi-follow-$(date -u +%Y%m%dT%H%M%SZ)
mkdir -m 700 "$RUN" && mkdir "$RUN/el" "$RUN/cl"
(umask 077; openssl rand -hex 32 | tr -d '\n' > "$RUN/jwt.hex")
XONE_BIN=$(command -v xone)
LIGHTHOUSE_BIN=$(command -v lighthouse)
sha256sum "$XONE_BIN" "$LIGHTHOUSE_BIN" > "$RUN/binaries.sha256"
date -u +%FT%TZ > "$RUN/started.utc"

systemd-run --user --unit=hoodi-follow-el -p MemoryMax=16G -p MemorySwapMax=0 \
  "$XONE_BIN" --chain hoodi --datadir "$RUN/el" --syncmode snap \
  --snap.beacon "${CHECKPOINT:?set CHECKPOINT}" --state.disk --gcmode full \
  --port 31303 --http --http.addr 127.0.0.1 --http.port 18545 --http.api eth,net \
  --authrpc.addr 127.0.0.1 --authrpc.port 18551 --authrpc.vhosts localhost \
  --authrpc.jwtsecret "$RUN/jwt.hex"

systemd-run --user --unit=hoodi-follow-cl -p MemoryMax=8G -p MemorySwapMax=0 \
  "$LIGHTHOUSE_BIN" bn --network hoodi --datadir "$RUN/cl" \
  --checkpoint-sync-url "$CHECKPOINT" \
  --execution-endpoint http://127.0.0.1:18551 --execution-jwt "$RUN/jwt.hex" \
  --http --http-address 127.0.0.1 --http-port 15052 \
  --port 19000 --quic-port 19001 --disable-upnp
```

Start the collector from the repository root. Keep the sampling process supervised for the duration of the run. The commands below create the CSV once and append one observation every five minutes. Use GNU `du` and `df`, `curl`, and `jq`. The disk sizes are allocated bytes and RSS is in KiB. A blank field records an unavailable observation. For Gloas the sampler uses the bid hash from Lighthouse and resolves its execution block number with the reference RPC. An unresolved bid leaves the lag blank.

```sh
export CL_URL=http://127.0.0.1:15052 EL_URL=http://127.0.0.1:18545
export EL_DATA="$RUN/el" CL_DATA="$RUN/cl" HOODI_RPC
bash ops/hoodi/sample.sh --header > "$RUN/hoodi.csv"
next=$SECONDS
while :; do
  EL_PID=$(systemctl --user show hoodi-follow-el -p MainPID --value) \
    bash ops/hoodi/sample.sh >> "$RUN/hoodi.csv"
  next=$((next + 300))
  while [ "$next" -le "$SECONDS" ]; do next=$((next + 300)); done
  sleep "$((next - SECONDS))"
done
```

Record time to head from `started.utc`. Begin the 24-hour window once Lighthouse is synced, reports `el_offline: false`, and the EL and CL agree at the same execution height. During the window, separately compare the local and reference EL hashes at three CL execution block heights with `eth_getBlockByNumber`. Preserve the three block numbers and hashes with the CSV.

Require `el_offline: false` in at least 99% of the expected five-minute samples. Require both lag and peak RSS in at least 99% of those samples, p95 head lag at most two blocks, and maximum head lag at most eight blocks. Require peak EL RSS at most 16 GiB, with no restart, OOM or memory limit hit.

Keep the original CSV. Copy its header and the rows for the 24-hour head follow into `hoodi-head.csv`, then run `bash ops/hoodi/summarize.sh "$RUN/hoodi-head.csv" 288`. The summary checks the sample counts, online share, lag and peak RSS. It reports nearest-rank p50 and p95 for observed head lag, along with the maximum. Separately verify the three hashes, process uptime and memory limit from the logs and report final datadir sizes. `bash ops/hoodi/test-sample.sh` checks the sampler and the summary offline with a stub `curl`. Save the measurements under `bench/report/` and the run summary in `docs/ops/hoodi-head.md`.
