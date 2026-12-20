#!/usr/bin/env python3
"""Watch a validator-backed devnet EL from a separate process."""

import argparse
import base64
import hmac
import http.client
import json
import subprocess
import time
import urllib.request
from pathlib import Path

INTERVAL = 60
TIMEOUT = 5
# Four observations reserve the last minute for bounded probe and delivery time.
BAD_POLLS = 4
MAX_BODY = 16 * 1024 * 1024
PROBE_ERRORS = (OSError, http.client.HTTPException, ValueError, KeyError, TypeError)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def request(url, body=None, token=None):
    headers = {"Content-Type": "application/json"} if body is not None else {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    data = json.dumps(body).encode() if body is not None else None
    return HTTP.open(urllib.request.Request(url, data, headers), timeout=TIMEOUT)


def read_json(url, body=None, token=None):
    with request(url, body, token) as response:
        payload = response.read(MAX_BODY + 1)
    if len(payload) > MAX_BODY:
        raise ValueError("response too large")
    return json.loads(payload)


def rpc(url, method, params, token=None):
    response = read_json(url, {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, token)
    if response["jsonrpc"] != "2.0" or response["id"] != 1 or "error" in response:
        raise ValueError("invalid RPC response")
    return response["result"]


def jwt(path):
    def encode(value):
        return base64.urlsafe_b64encode(value).rstrip(b"=")

    key = bytes.fromhex(path.read_text().strip().removeprefix("0x"))
    if len(key) != 32:
        raise ValueError("invalid Engine JWT secret length")
    header = encode(b'{"alg":"HS256","typ":"JWT"}')
    claims = encode(json.dumps({"iat": int(time.time())}).encode())
    message = b".".join((header, claims))
    return b".".join((message, encode(hmac.digest(key, message, "sha256")))).decode()


def beacon_head(url):
    block = read_json(url.rstrip("/") + "/eth/v2/beacon/blocks/head")
    if block.get("execution_optimistic") is not False:
        raise ValueError("unverified beacon execution head")
    execution = block["data"]["message"]["body"]["execution_payload"]
    return int(execution["block_number"])


def validator_error(unit):
    result = subprocess.run(
        ["journalctl", f"--unit={unit}", "--since", "-2min", "--output", "cat",
         "--no-pager", "--grep", "No synced beacon nodes", "--lines", "1"],
        capture_output=True,
        timeout=TIMEOUT,
    )
    if result.returncode == 1 and result.stdout.strip() in (b"", b"-- No entries --") and not result.stderr:
        return False  # journalctl --grep found no entries
    result.check_returncode()
    return b"No synced beacon nodes" in result.stdout


def observe(args):
    # Keep failed references visible, including when the local RPC is down.
    failures = {}
    local = None
    try:
        head = rpc(args.rpc, "eth_getBlockByNumber", ["latest", False])
        local = int(head["number"], 16)
        age = int(time.time()) - int(head["timestamp"], 16)
        if age > args.max_head_age:
            failures["head"] = f"local head is {age}s old"
    except PROBE_ERRORS:
        failures["head"] = "local head RPC failed"

    for signal, read_head in (
        ("peer", lambda: int(rpc(args.peer_rpc, "eth_blockNumber", []), 16)),
        ("beacon", lambda: beacon_head(args.beacon)),
    ):
        try:
            reference = read_head()
            if local is not None and reference - local > args.max_lag:
                failures[signal] = f"local execution head is {reference - local} blocks behind {signal}"
        except PROBE_ERRORS:
            failures[signal] = f"{signal} head query failed"

    try:
        capabilities = rpc(args.engine, "engine_exchangeCapabilities", [[]], jwt(args.jwt_file))
        if not isinstance(capabilities, list) or any(not isinstance(item, str) for item in capabilities):
            raise ValueError("invalid Engine capabilities")
    except PROBE_ERRORS:
        failures["engine"] = "authenticated Engine API round trip failed"

    try:
        if validator_error(args.validator_unit):
            failures["validator"] = "validator reported No synced beacon nodes"
    except (OSError, subprocess.SubprocessError):
        failures["validator"] = "validator journal query failed"
    return failures


def watch(args):
    bad_polls = {}
    delivered = set()
    next_poll = time.monotonic()
    while True:
        failures = observe(args)
        bad_polls = {signal: bad_polls.get(signal, 0) + 1 for signal in failures}
        active = {signal for signal, count in bad_polls.items() if count >= BAD_POLLS}
        if active != delivered:
            event = {
                "instance": args.instance,
                "event": "unhealthy" if active else "recovered",
                "failures": {signal: failures[signal] for signal in sorted(active)},
            }
            print(json.dumps(event), flush=True)
            try:
                with request(args.webhook_file.read_text().strip(), event):
                    delivered = active
            except (OSError, http.client.HTTPException, ValueError):
                print("devnet liveness webhook delivery failed; retrying on next poll", flush=True)
        next_poll += INTERVAL
        time.sleep(max(0, next_poll - time.monotonic()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--instance", required=True)
    parser.add_argument("--rpc", required=True, help="local EL HTTP RPC URL")
    parser.add_argument("--peer-rpc", required=True, help="independent peer EL HTTP RPC URL")
    parser.add_argument("--beacon", required=True, help="consensus client's Beacon REST URL")
    parser.add_argument("--engine", required=True, help="EL Engine API URL")
    parser.add_argument("--jwt-file", required=True, type=Path)
    parser.add_argument("--validator-unit", required=True)
    parser.add_argument("--webhook-file", required=True, type=Path)
    parser.add_argument("--max-head-age", type=int, default=120, help="seconds (default: 120)")
    parser.add_argument("--max-lag", type=int, default=4, help="execution blocks (default: 4)")
    args = parser.parse_args()
    if args.rpc == args.peer_rpc:
        parser.error("--peer-rpc must point to an independent EL")
    if args.max_head_age < 1 or args.max_lag < 0:
        parser.error("--max-head-age must be positive and --max-lag nonnegative")
    watch(args)


if __name__ == "__main__":
    main()
