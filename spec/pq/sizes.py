#!/usr/bin/env python3
"""Rebuild every storage and wire figure from the pinned sizes.

Change a size here, run this, and post the diff of the tables. A figure that was not rebuilt from
this table must not stay in a claim. Arithmetic only: these are not measurements. The encoded
response at the approved boundary is the measurement that counts.

Two columns, never mixed:
- ADDED: the post-quantum bytes a hybrid signature adds over today's chain. Use for storage growth.
- FULL HYBRID: ECDSA plus the post-quantum part. Use for wire size and response budgets.
"""
ECDSA = 65
PQ = {"leanXMSS (pinned beta)": 1894, "ML-DSA-65": 3309}  # bytes per post-quantum signature
BLOCKS_PER_DAY = 86400 // 2  # 2 s target
RESPONSE = 8 * 1024 * 1024  # 8 MiB sync response, a model input and not a network fact
QUORUM, FULL = 73 + 1, 108 + 1  # votes plus the seal


def rows(per_sig):
    """(bytes at 74, bytes at 109, GB/day at 74, GB/day at 109, TB/year at 109, sets per 8 MiB)."""
    day = lambda n: round(n * per_sig * BLOCKS_PER_DAY / 1e9, 2)
    return (QUORUM * per_sig, FULL * per_sig, day(QUORUM), day(FULL),
            round(FULL * per_sig * BLOCKS_PER_DAY * 365 / 1e12, 2), RESPONSE // (FULL * per_sig))


ADDED = {name: rows(sig) for name, sig in PQ.items()}
HYBRID = {name: rows(sig + ECDSA) for name, sig in PQ.items()}

if __name__ == "__main__":
    x, m = "leanXMSS (pinned beta)", "ML-DSA-65"
    # Self-check 1: added bytes, the figures agreed in review for storage growth.
    assert ADDED[x] == (140156, 206446, 6.05, 8.92, 3.26, 40), ADDED[x]
    assert ADDED[m] == (244866, 360681, 10.58, 15.58, 5.69, 23), ADDED[m]
    # Self-check 2: full hybrid bytes, for wire size and response budgets.
    assert HYBRID[x][1:] == (213531, 6.26, 9.22, 3.37, 39), HYBRID[x]
    assert HYBRID[m][1:] == (367766, 10.79, 15.89, 5.80, 22), HYBRID[m]
    head = "| Scheme | Bytes at 73 votes + seal | Bytes at 108 + seal | GB/day at 74 | GB/day at 109 | TB/year at 109 | Signature sets per 8 MiB |\n|---|---|---|---|---|---|---|"
    for title, table in (("ADDED post-quantum bytes (storage growth over today's chain)", ADDED),
                         ("FULL HYBRID bytes, ECDSA plus post-quantum (wire and response budgets)", HYBRID)):
        print(f"\n{title}\n\n{head}")
        for name, r in table.items():
            print(f"| {name} | " + " | ".join(str(c) for c in r) + " |")
    print(f"\nToday, ECDSA only: {FULL * ECDSA} bytes per block at 108 + seal, "
          f"{round(FULL * ECDSA * BLOCKS_PER_DAY / 1e9, 2)} GB/day.")
