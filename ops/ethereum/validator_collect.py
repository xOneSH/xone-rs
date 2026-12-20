#!/usr/bin/env python3
"""Offline collector for the Ethereum validator qualification harness (stdlib only).

Implements two items of the harness outline in docs/plans/ethereum-validator-qualification.md:

  duties    one TSV row per duty for an epoch: slot, duty, outcome
  headlag   every --interval seconds (default 12) compare the beacon head's execution
            payload with the EL head: block-number difference and hash agreement

Beacon API shapes follow the public spec (https://github.com/ethereum/beacon-APIs, files
beacon-node-oapi.yaml, apis/validator/duties/{attester,proposer}.yaml,
apis/beacon/rewards/attestations.yaml, apis/beacon/blocks/block.v2.yaml, types/duty.yaml,
types/rewards.yaml; read 2026-12-07):

  POST /eth/v1/validator/duties/attester/{epoch}   body: [validator index, ...]
       -> {dependent_root, execution_optimistic, data: [{pubkey, validator_index, committee_index,
          committee_length, committees_at_slot, validator_committee_index, slot}]}
  GET  /eth/v1/validator/duties/proposer/{epoch}   (marked deprecated in the spec; still served)
       -> {dependent_root, execution_optimistic, data: [{pubkey, validator_index, slot}]}
  POST /eth/v1/beacon/rewards/attestations/{epoch} body: [index or pubkey, ...]
       -> {execution_optimistic, finalized, data: {ideal_rewards: [...], total_rewards:
          [{validator_index, head, target, source, inclusion_delay?, inactivity}]}}
          (amounts are decimal strings in gwei, Int64 so they may be negative)
  GET  /eth/v2/beacon/blocks/{block_id}            404 when no block exists at that slot
       -> {version, execution_optimistic, finalized, data: {message: {slot, proposer_index,
          body: {execution_payload: {block_hash, block_number, ...}}}, signature}}
       The spec's gloas schema has no execution_payload in the block body; for such a head the
       sampler reports an error row instead of guessing.

Outcome rules (this collector's own, the spec defines no "missed"):
  proposer  "proposed" if a block exists at the slot with the duty's proposer_index;
            "missed" on 404; "other_proposer" if a block exists with another proposer_index.
  attester  "attested" if the validator's total_rewards target amount is > 0; "target_miss" if
            target <= 0 but source > 0 (an attestation was included with a wrong or late target
            vote); otherwise "missed" (neither source nor target rewarded, so no attestation was
            counted). "unknown" when the rewards response has no row for the validator.
  Rewards for epoch E exist only after the beacon node has processed the end of epoch E+1,
  so run `duties` for an epoch that is at least two epochs old.

Slots and block numbers are different counters. The head lag is the difference of the two
block numbers (CL payload minus EL), never a slot minus a block number.

Network access goes only to the URLs given on the command line.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

DUTY_HEADER = ("slot", "duty", "outcome")
LAG_HEADER = ("t", "cl_block_number", "el_block_number", "lag_blocks", "hash_agree", "error")


def http_json(url, body=None, timeout=10):
    """GET (body None) or POST JSON to a Beacon API url; return (status, parsed or None)."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return 404, None
        raise


def rpc_call(url, method, params, timeout=10):
    """JSON-RPC call, same shape as ops/bench/measure_head_lag.py call()."""
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        data = json.loads(r.read().decode())
    if data.get("error"):
        raise RuntimeError(data["error"])
    return data.get("result")


def collect_duties(beacon, epoch, indices):
    """Return duty rows or one error row with an empty slot for an unavailable epoch."""
    base = beacon.rstrip("/")
    idx = [str(i) for i in indices]
    ours = set(idx)
    status, att = http_json(f"{base}/eth/v1/validator/duties/attester/{epoch}", idx)
    if status == 404:
        return [("", "error", "attester_duties_unavailable")]
    status, prop = http_json(f"{base}/eth/v1/validator/duties/proposer/{epoch}")
    if status == 404:
        return [("", "error", "proposer_duties_unavailable")]
    status, rew = http_json(f"{base}/eth/v1/beacon/rewards/attestations/{epoch}", idx)
    if status == 404:
        return [("", "error", "attestation_rewards_unavailable")]
    amounts = {r["validator_index"]: (int(r["source"]), int(r["target"]))
               for r in rew["data"]["total_rewards"]}
    rows = []
    for d in att["data"]:
        a = amounts.get(d["validator_index"])
        if a is None:
            outcome = "unknown"
        elif a[1] > 0:
            outcome = "attested"
        elif a[0] > 0:
            outcome = "target_miss"
        else:
            outcome = "missed"
        rows.append((int(d["slot"]), "attester", outcome))
    for d in prop["data"]:
        if d["validator_index"] not in ours:
            continue
        status, blk = http_json(f"{base}/eth/v2/beacon/blocks/{d['slot']}")
        if status == 404:
            outcome = "missed"
        elif blk["data"]["message"]["proposer_index"] == d["validator_index"]:
            outcome = "proposed"
        else:
            outcome = "other_proposer"
        rows.append((int(d["slot"]), "proposer", outcome))
    return sorted(rows)


def sample_head_lag(beacon, el, clock=time.time):
    """One head-lag row. Raises on transport errors; callers record them."""
    _, blk = http_json(f"{beacon.rstrip('/')}/eth/v2/beacon/blocks/head")
    payload = blk["data"]["message"]["body"]["execution_payload"]
    cl_num = int(payload["block_number"])
    cl_hash = payload["block_hash"]
    h = rpc_call(el, "eth_getBlockByNumber", ["latest", False])
    el_num = int(h["number"], 16)
    return {
        "t": f"{clock():.3f}",
        "cl_block_number": cl_num,
        "el_block_number": el_num,
        "lag_blocks": cl_num - el_num,
        "hash_agree": str(cl_hash.lower() == h["hash"].lower()).lower(),
        "error": "",
    }


def run_head_lag(beacon, el, out, interval=12.0, count=None, clock=time.time, sleep=time.sleep,
                 mono=time.monotonic):
    """Write a header and one row per interval; stop after count samples (None: forever).

    Sample starts are scheduled on the monotonic clock, so request time does not stretch the period."""
    out.write("\t".join(LAG_HEADER) + "\n")
    n = 0
    next_at = mono()
    while count is None or n < count:
        try:
            row = sample_head_lag(beacon, el, clock=clock)
        except Exception as e:  # keep sampling through a restart of either node
            row = {k: "" for k in LAG_HEADER}
            row["t"] = f"{clock():.3f}"
            row["error"] = " ".join(str(e).split())
        out.write("\t".join(str(row[k]) for k in LAG_HEADER) + "\n")
        out.flush()
        n += 1
        if count is None or n < count:
            next_at += interval
            sleep(max(0.0, next_at - mono()))
    return n


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("duties", help="write the duty TSV for one epoch")
    d.add_argument("--beacon", required=True)
    d.add_argument("--epoch", required=True, type=int)
    d.add_argument("--validators", required=True, help="comma separated validator indices")
    h = sub.add_parser("headlag", help="sample CL payload head versus EL head")
    h.add_argument("--beacon", required=True)
    h.add_argument("--el", required=True)
    h.add_argument("--interval", type=float, default=12.0)
    h.add_argument("--count", type=int, default=None)
    a = p.parse_args(argv)
    if a.cmd == "duties":
        rows = collect_duties(a.beacon, a.epoch, [int(x) for x in a.validators.split(",")])
        print("\t".join(DUTY_HEADER))
        for r in rows:
            print("\t".join(str(c) for c in r))
    else:
        run_head_lag(a.beacon, a.el, sys.stdout, a.interval, a.count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
