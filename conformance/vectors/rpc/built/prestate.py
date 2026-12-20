# NOTE: net2040 retired 2026-12-01; vectors frozen; to regenerate, restore the archived chaindata into a local geth-XDC archive and point XONE_ARCHIVE_SSH and the port at it.
"""Record geth-XDC answers to calls together with the state each call read, so the sweep can
replay them without the chain's state.

Read-only, through build.py's rate-limited ssh + curl. Per call: the request, the archive's answer,
`debug_traceCall` with `prestateTracer` (every account, code and slot the call reads) and
`debug_getRawHeader` of the block. Net2040 carries no user transactions, so the calls are fixed
templates: validator-contract reads, a transfer, contract creations that read state, call a
precompile, halt or revert, and (with --overrides) the same with state and block overrides.

python3 built/prestate.py net2040 eth_createAccessList|eth_call|eth_estimateGas|debug_traceCall[:callTracer|:prestateTracer|:flatCallTracer|:flatCallTracer-parity|:flatCallTracer-precompiles] [--overrides]
Output: ../<network>/calls-<method>[-overrides].jsonl. Never edit by hand: run this again.
"""
import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import build

V = "0x0000000000000000000000000000000000000088"
BLOCKS = {"net2040": [901, 10801, 21601, 150300, 500400, 747001, 800000, 838000],
          # Apothem: the first rows, then one block after each fork row and a recent one
          "apothem": [901, 30000000, 61290001, 71550001, 71551801, 83600001, 84333001, 84733001, 85000000]}


def word(a):
    return a[2:].lower().rjust(64, "0")


def templates(found, cand):
    c = word(cand)
    t = [
        {"to": V, "data": "0x06a49fce"},  # getCandidates()
        {"to": V, "data": "0x58e7525f" + c},  # getCandidateCap(cand)
        {"to": V, "data": "0x2d15cc04" + c},  # getVoters(cand)
        {"to": V, "data": "0xd51b9e93" + c},  # isCandidate(cand)
        {"to": V, "data": "0xb642facd" + c},  # getCandidateOwner(cand)
        {"from": found, "to": "0x000000000000000000000000000000000000dead", "value": "0x1"},
        {"to": V, "data": "0x06a49fce", "gas": "0x5974"},  # out of gas
        # create: BALANCE(0x88) EXTCODESIZE(0x89) SLOAD(0)
        {"data": "0x6088315060893b5060005450" + "00"},
        # create: STATICCALL 0x88 getCandidates()
        {"data": "0x6306a49fce60005260006000600460" + "1c6088" + "5afa5000"},
        # create: STATICCALL sha256 precompile
        {"data": "0x600060006000600060025afa5000"},
        {"data": "0xfe"},  # invalid opcode: INVALID
        {"data": "0x6001" + "01"},  # stack underflow (1 <=> 2)
        {"data": "0x60006000fd"},  # revert
    ]
    return t


def override_templates(found, cand):
    code = "0x6001546000526020" + "6000f3"  # return SLOAD(1)
    slot1 = "0x" + "00" * 31 + "01"
    rich = hex(10 ** 30)
    return [
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": code, "state": {slot1: "0x" + "00" * 31 + "07"}}}, None),
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": code, "stateDiff": {slot1: "0x" + "00" * 31 + "09"}}}, None),
        ({"to": V, "data": "0x06a49fce"}, {V: {"stateDiff": {"0x" + "00" * 32: "0x" + "00" * 31 + "01"}}}, None),
        ({"to": V, "data": "0x06a49fce"}, {V: {"state": {}}}, None),
        ({"from": "0x00000000000000000000000000000000000000cc", "to": "0x000000000000000000000000000000000000dead", "value": "0x1"}, {"0x00000000000000000000000000000000000000cc": {"balance": rich}}, None),
        ({"from": "0x00000000000000000000000000000000000000cc", "to": "0x000000000000000000000000000000000000dead", "value": "0x1"}, None, None),
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x4360005260206000f3"}}, {"number": "0x1234"}),  # NUMBER
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x4260005260206000f3"}}, {"time": "0x5f5e1000"}),  # TIMESTAMP
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x4160005260206000f3"}}, {"feeRecipient": "0x00000000000000000000000000000000000000ee"}),  # COINBASE
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x4160005260206000f3"}}, {"coinbase": "0x00000000000000000000000000000000000000ee"}),  # COINBASE: an unknown field, ignored
        ({"to": "0x00000000000000000000000000000000000000ab"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x4560005260206000f3"}}, {"gasLimit": "0x989680"}),  # GASLIMIT
        ({"to": "0x00000000000000000000000000000000000000ab", "data": "0x"}, {"0x00000000000000000000000000000000000000ab": {"code": "0x60006000fd"}}, None),  # revert
        ({"to": cand}, {cand: {"nonce": "0x7", "code": "0x3031" + "60005260206000f3"}}, None),  # SELFBALANCE-ish: ADDRESS BALANCE
        ({"to": V, "data": "0x06a49fce"}, {V: {"state": {}, "stateDiff": {}}}, None),  # refused: both
    ]


def candidate(port, block):
    r = build.run(port, [("eth_call", [{"to": V, "data": "0x06a49fce"}, hex(block)])])[0]
    out = r.get("result", "0x")[2:]
    return "0x" + out[64 * 2 + 24:64 * 3] if len(out) >= 64 * 3 else V


def main(net, method, overrides, only=None):
    port = build.NETS[net]["port"]
    found = build.FOUND[net]
    # `debug_traceCall[:tracer]`: the tracer goes in the config (struct logger when absent), with
    # the overrides when asked for
    base, _, tracer = method.partition(":")
    lines = []
    for b in (only or BLOCKS[net]):
        cand = candidate(port, b)
        if overrides:
            calls = []
            for obj, so, bo in override_templates(found, cand):
                p = [obj, hex(b)]
                if so is not None or bo is not None:
                    p.append(so)
                if bo is not None and base in ("eth_call",):
                    p.append(bo)
                calls.append(p)
        else:
            tpl = templates(found, cand)
            if base == "debug_traceCall":
                # Struct logs show the gas of every step. Under net2040's Amsterdam rows (from
                # 21600) the execution gas is capped at 2^24 and the rest is a reservoir, which
                # the GAS opcode and the CALL costs show differently; the logger's
                # gasCost of a step that runs out of gas is the attempted cost, also open. So the
                # calls give 10,000,000 gas and the out-of-gas template is left out.
                tpl = [dict({"gas": "0x989680"}, **o) for o in tpl if o.get("gas") != "0x5974"]
            calls = [[obj, hex(b)] for obj in tpl]
        header = build.run(port, [("debug_getRawHeader", [hex(b)])])[0]["result"]
        for p in calls:
            so, bo = (p[2] if len(p) > 2 else None), (p[3] if len(p) > 3 else None)
            if base == "debug_traceCall":
                # [call, block, config]: the override slots of `p` move into the config
                cfg = {"tracer": tracer} if tracer else {}
                if tracer == "flatCallTracer-parity":
                    cfg = {"tracer": "flatCallTracer", "tracerConfig": {"convertParityErrors": True}}
                elif tracer == "flatCallTracer-precompiles":
                    cfg = {"tracer": "flatCallTracer", "tracerConfig": {"includePrecompiles": True}}
                if so:
                    cfg["stateOverrides"] = so
                if bo:
                    cfg["blockOverrides"] = bo
                p = [p[0], p[1]] + ([cfg] if cfg else [])
            pre_cfg = {"tracer": "prestateTracer", **({"stateOverrides": so} if so else {}), **({"blockOverrides": bo} if bo else {})}
            ans, pre = build.run(port, [(base, p), ("debug_traceCall", [p[0], hex(b), pre_cfg])])
            ans["id"] = 1
            lines.append({"network": net, "block": b, "class": "state", "header": header,
                          "request": {"jsonrpc": "2.0", "id": 1, "method": base, "params": p},
                          "response": ans, "prestate": pre.get("result", {})})
    name = "calls-%s%s.jsonl" % (method.replace(":", "-"), "-overrides" if overrides else "")
    with open(os.path.join(build.OUT, net, name), "w") as f:
        for l in lines:
            f.write(json.dumps(l, sort_keys=True, separators=(",", ":")) + "\n")
    print(name, len(lines))


if __name__ == "__main__":
    # `--blocks 901,71551801`: record only these blocks (struct logs of Apothem are large)
    only = None
    if "--blocks" in sys.argv:
        only = [int(x) for x in sys.argv[sys.argv.index("--blocks") + 1].split(",")]
    main(sys.argv[1], sys.argv[2], "--overrides" in sys.argv, only)
