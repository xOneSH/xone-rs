#!/usr/bin/env python3
"""Print XDC mainnet snap pins from operator-selected RPC sources."""
import argparse
from collections import Counter
import json
import re
import sys
from urllib.request import Request, urlopen


def rpc(url, method, params):
    request = Request(
        url,
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"Content-Type": "application/json"},
    )
    with urlopen(request, timeout=15) as response:
        payload = json.load(response)
    if not isinstance(payload, dict) or payload.get("id") != 1 or "error" in payload:
        raise ValueError(f"{method} failed")
    return payload.get("result")


def build_pins(urls, begin, end):
    available = []
    for url in urls:
        try:
            chain_id = rpc(url, "eth_chainId", [])
        except (OSError, ValueError):
            if url == urls[0]:
                raise ValueError("the trusted epoch-height RPC is unavailable") from None
            continue
        if chain_id != "0x32":
            raise ValueError("every source must serve XDC mainnet (chain ID 50)")
        available.append(url)
    if len(available) < 2:
        raise ValueError("at least two mainnet sources must be available")
    heights = rpc(urls[0], "XDPoS_getEpochNumbersBetween", [hex(begin), hex(end)])
    if not isinstance(heights, list) or not heights or any(
        type(height) is not int or not begin <= height <= end for height in heights
    ):
        raise ValueError("expected a nonempty list of epoch-switch heights in the requested range")

    rows = []
    for height in sorted(set(heights)):
        hashes = Counter()
        for url in available:
            try:
                block = rpc(url, "eth_getBlockByNumber", [hex(height), False])
            except (ValueError, OSError):
                continue
            if isinstance(block, dict) and block.get("number") == hex(height):
                digest = block.get("hash")
                if isinstance(digest, str) and re.fullmatch(r"0x[0-9a-fA-F]{64}", digest):
                    hashes[digest.lower()] += 1
        match = hashes.most_common(1)
        if not match or match[0][1] < 2:
            raise ValueError(f"fewer than two sources agree on the hash at block {height}")
        if match[0][1] == 2:
            print(f"xone-snap-pins: only two of three sources agree at block {height}",
                  file=sys.stderr)
        rows.append(f"{height} {match[0][0]}")
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rpc", action="append", required=True,
                        help="mainnet RPC URL, repeated three times. The first source is trusted for epoch-switch heights")
    parser.add_argument("begin", type=int, help="first block (decimal)")
    parser.add_argument("end", type=int, help="last block (decimal)")
    args = parser.parse_args()
    if len(args.rpc) != 3 or len(set(args.rpc)) != 3:
        parser.error("provide three distinct RPC URLs")
    if args.begin < 0 or not 0 <= args.end - args.begin <= 50_000:
        parser.error("provide an ordered, nonnegative range spanning at most 50,000 blocks")
    try:
        rows = build_pins(args.rpc, args.begin, args.end)
    except (OSError, ValueError) as error:
        print(f"xone-snap-pins: {error}", file=sys.stderr)
        return 1
    print("\n".join(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
