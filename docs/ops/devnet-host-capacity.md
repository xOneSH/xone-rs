# Devnet host capacity: test workloads next to validator ELs

A host that runs devnet validator-backed EL nodes and test workloads at the same time can run out of
CPU, memory and swap. On 6 Dec 2026 one such host showed load 38 to 45 on 12 CPUs, 56 of 62 GB RAM in
use, all 8 GB of swap in use and a host-wide OOM kill, with dozens of test-harness containers next to
the ELs. That widens race windows and slows recovery. The ELs must keep their CPU and memory share
while a full test run is in progress.

Three parts, each usable on its own. Separate hosts for tests remain the simplest option.

## 1. Cap test workloads: `ops/devnet/xone-test.slice`

A systemd slice for everything that is a test: `CPUWeight=20`, `IOWeight=20`, `MemoryHigh=50%`,
`MemoryMax=60%`, `MemorySwapMax=1G`. A test that outgrows it is reclaimed or OOM-killed inside the
slice, not on the whole host.

```sh
sudo cp ops/devnet/xone-test.slice /etc/systemd/system/ && sudo systemctl daemon-reload
systemd-run --slice=xone-test.slice --scope -- cargo test --workspace
docker run --cgroup-parent=xone-test.slice ...   # dockerd with the systemd cgroup driver
```

## 2. Protect the ELs: `ops/devnet/xone@.service.d/devnet-capacity.conf`

A drop-in for the `xone@` unit: `CPUWeight=1000`, `IOWeight=1000`, `MemoryLow=8G` and
`OOMScoreAdjust=-500`. Under contention an EL gets 50 times the CPU of the test slice, and the OOM
killer picks a test process first. Lower `MemoryLow` on hosts with less than 16 GB per EL.

```sh
sudo mkdir -p /etc/systemd/system/xone@.service.d
sudo cp ops/devnet/xone@.service.d/devnet-capacity.conf /etc/systemd/system/xone@.service.d/
sudo systemctl daemon-reload && sudo systemctl restart 'xone@*'
```

## 3. Stop tests first: `ops/devnet/test-guard.py`

The host is over when the 1-minute load is above 1.5 x CPUs, `MemAvailable` is below 15% of RAM, or
more than 25% of swap is in use (`--load`, `--mem-free`, `--swap` change the limits).

- `ops/devnet/test-guard.py check && <test run>` refuses to start a run on a host that is over (exit 1,
  one line per reason).
- `ops/devnet/test-guard.py watch` polls every 15 s and, after two bad polls in a row, runs
  `systemctl stop xone-test.slice`, which stops every test in the slice and leaves the ELs running.
  `--stop` takes another command, for example one that stops the harness containers.

## Check

During a full test run, `systemd-cgtop` shows the `xone@` units holding their CPU share, `free -m`
shows swap below the guard limit, and `journalctl -k` shows no host-wide OOM kill.
