"""labs/pq/ecrecover_census.py on a fixture dump: a direct ecrecover caller, a proxy and an unrelated contract."""
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("census", ROOT / "labs/pq/ecrecover_census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)

# GAS-less minimal ecrecover call: PUSH1 0x20 PUSH1 0 PUSH1 0 PUSH1 0 PUSH1 1 PUSH1 0 STATICCALL STOP
CALLER = "0x6020600060006000600160005afa00"
# EIP-1167 minimal proxy (implementation address is placeholder 0x11 x20)
PROXY = "0x363d3d373d3d3d363d73" + "11" * 20 + "5af43d82803e903d91602b57fd5bf3"
# PUSH2 with data 5a fa, then STOP: the data bytes 0x5a 0xfa must not be read as opcodes
OTHER = "0x61" + "5afa" + "00"
EOA_LIKE = "0x"
# Same call shape as CALLER but to address 2 (sha256): no push of 1, so not an ecrecover caller
STATIC_TO_2 = "0x6020600060006000600260005afa00"
# CALL form (solc before 0.5): retSize retOffset argsSize argsOffset value=0 addr=1 GAS CALL STOP
CALL_FORM = "0x602060006080600060006001" "5a" "f1" "00"
# PUSH32 <EIP-1967 implementation slot> SLOAD STOP
SLOT_1967 = "0x7f" "360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc" "5400"
# PUSH1 1, ten JUMPDESTs, STATICCALL: the push is 11 opcodes before the call, outside the lookback
FAR_PUSH = "0x6001" + "5b" * 10 + "fa00"
EMPTY = "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"  # keccak256 of no code


def line(addr, bal, code, h):
    return json.dumps({"address": addr, "balance": bal, "nonce": 1, "codeHash": h, "code": code})


class Census(unittest.TestCase):
    def test_report(self):
        lines = [
            json.dumps({"root": "0x00", "number": 1, "hash": "0x01"}),
            line("0xaa", "500", CALLER, "0x01"),
            line("0xbb", "70", PROXY, "0x02"),
            line("0xcc", "9", OTHER, "0x03"),
            line("0xdd", "3", EOA_LIKE, "0x04"),
        ]
        r = census.census(lines)
        self.assertEqual((r["accounts"], r["contracts"]), (4, 3))
        self.assertEqual((r["ecrecover_callers"], r["proxies"]), (1, 1))
        self.assertEqual(r["native_balance_ecrecover_callers"], "500")
        self.assertEqual([e["address"] for e in r["entries"]], ["0xaa", "0xbb"])

    def test_exposure_classes(self):
        deleg = "0xef0100" + "22" * 20
        row = lambda addr, bal, nonce, code: json.dumps(
            {"address": addr, "balance": bal, "nonce": nonce, "codeHash": "0x01" if code != "0x" else EMPTY, "code": code}
        )
        r = census.census(
            [
                row("0xa1", "10", 3, "0x"),  # a: signed
                row("0xa2", "5", 0, deleg),  # a: 7702 delegation
                row("0xb1", "7", "0x0", "0x"),  # b: never signed, holds balance
                row("0xb2", "2", 0, "0x"),  # b
                row("0xc1", "100", 1, CALLER),  # c: contract
                row("0xc2", "1", 0, "0xef0100"),  # c: wrong length, not a delegation
                row("0xe0", "0", 0, "0x"),  # empty
                json.dumps({"address": "0xu", "balance": "4", "codeHash": EMPTY}),  # no nonce in dump
            ],
            top=1,
        )["exposure"]
        self.assertEqual([r[k]["count"] for k in "abc"], [2, 2, 2])
        self.assertEqual([r[k]["native_balance"] for k in "abc"], ["15", "9", "101"])
        self.assertEqual((r["empty"], r["unclassified"]), (1, 1))
        self.assertEqual([e["address"] for e in r["a"]["top"]], ["0xa1"])
        self.assertIn("not observed", r["wording"])
        self.assertNotIn("safe", r["wording"].replace("not 'safe'", ""))

    def test_call_target_must_be_address_1(self):
        flag = lambda code: census.classify(bytes.fromhex(code[2:]))
        self.assertFalse(flag(STATIC_TO_2)["ecrecover_call"])
        self.assertTrue(flag(CALL_FORM)["ecrecover_call"])
        self.assertFalse(flag(FAR_PUSH)["ecrecover_call"])
        self.assertEqual(flag(SLOT_1967), {"ecrecover_call": False, "aa_ecrecover_candidate": False, "proxy_1167": False, "proxy_1967": True})

    def test_code_missing_is_counted_not_hidden(self):
        lines = [
            json.dumps({"address": "0xaa", "balance": "5", "codeHash": "0xab"}),  # --nocode or missing record
            json.dumps({"address": "0xee", "balance": "1", "codeHash": EMPTY}),  # an EOA
        ]
        r = census.census(lines)
        self.assertEqual((r["accounts"], r["contracts"], r["code_missing"]), (2, 0, 1))
        self.assertEqual([e["address"] for e in r["missing_code_entries"]], ["0xaa"])

    def test_cli_exits_non_zero_on_code_missing(self):
        with tempfile.TemporaryDirectory() as d:
            dump = Path(d) / "dump.jsonl"
            dump.write_text(json.dumps({"address": "0xaa", "balance": "5", "codeHash": "0xab"}) + "\n")
            out = Path(d) / "report.json"
            p = subprocess.run(
                [sys.executable, "-I", str(ROOT / "labs/pq/ecrecover_census.py"), str(dump), "--out", str(out)],
                capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 3, p.stderr)
            self.assertIn("codeHash but no code", p.stderr)
            self.assertEqual(json.loads(out.read_text())["code_missing"], 1)

    def test_key_is_kept_without_a_preimage(self):
        r = census.census([json.dumps({"key": "0x" + "ab" * 32, "balance": "1", "codeHash": "0x01", "code": CALLER})])
        self.assertEqual((r["entries"][0]["address"], r["entries"][0]["key"]), (None, "0x" + "ab" * 32))

    def test_bad_line_names_its_line_number(self):
        lines = [line("0xaa", "1", CALLER, "0x01"), "", '{"balance": "1", "codeHash": "0x02", "code": "0xzz"}']
        with self.assertRaisesRegex(ValueError, r"^line 3: "):
            census.census(lines)

    def test_push_data_is_not_an_opcode(self):
        # PUSH1 1 then PUSH2 <5a fa>: no CALL opcode outside push data
        self.assertFalse(census.classify(bytes.fromhex("600161" "5afa" "00"))["ecrecover_call"])

    # 0x88 storage: one candidate whose owner (class a) and one other voter (class b) hold entries
    CAND, OWNER, VOTER = 0xC0, 0xA0, 0xB0
    addr = staticmethod(lambda n: "0x" + n.to_bytes(20, "big").hex())
    slot = staticmethod(lambda n: "0x" + n.to_bytes(32, "big").hex())

    def storage_0x88(self, hashed=False):
        m, arr = census._map, census._arr
        h = (lambda k: int.from_bytes(census.keccak256(k.to_bytes(32, "big")), "big")) if hashed else (lambda k: k)
        base = m(self.CAND, census.VALIDATORS_STATE) + 2
        vslot = m(self.CAND, census.VOTERS)
        st = {
            census.CANDIDATES: 1,
            arr(census.CANDIDATES, 0): self.CAND,
            m(self.CAND, census.VALIDATORS_STATE): self.OWNER,
            m(self.CAND, census.VALIDATORS_STATE) + 1: 999,  # candidate cap: must never be added
            vslot: 3,
            arr(vslot, 0): self.OWNER,
            arr(vslot, 1): self.VOTER,
            arr(vslot, 2): self.OWNER,  # listed twice: read once
            m(self.OWNER, base): 600,
            m(self.VOTER, base): 300,
        }
        return {self.slot(h(k)): self.slot(v) for k, v in st.items()}

    def dump_0x88(self, hashed=False, key_only_voter=False):
        acct = lambda a, bal, nonce, **kw: json.dumps({"address": a, "balance": bal, "nonce": nonce, "codeHash": EMPTY, **kw})
        voter = {"key": "0x" + census.keccak256(self.VOTER.to_bytes(20, "big")).hex()} if key_only_voter else {"address": self.addr(self.VOTER)}
        return [
            json.dumps({"root": "0x00"}),
            json.dumps({"address": self.addr(0x88), "balance": "1000", "nonce": 1, "codeHash": "0x01", "code": OTHER,
                        "storage": self.storage_0x88(hashed)}),
            acct(self.addr(self.OWNER), "5", 7),
            json.dumps({**voter, "balance": "50", "nonce": 0, "codeHash": EMPTY}),
        ]

    def test_0x88_value_goes_to_the_class_of_each_voter(self):
        r = census.census(self.dump_0x88())["exposure"]
        self.assertEqual([r[k]["native_balance"] for k in "abc"], ["5", "50", "1000"])  # old meaning: unchanged
        h = r["held_in_0x88"]
        self.assertTrue(h["read"])
        self.assertEqual((h["per_class"]["a"], h["per_class"]["b"], h["per_class"]["c"]), ("600", "300", "0"))
        self.assertEqual((h["candidates"], h["voter_entries"]), (1, 2))  # owner once, not twice; cap 999 not added
        self.assertEqual(h["voter_entries_total"], "900")
        self.assertEqual((h["native_balance_0x88"], h["difference"]), ("1000", "100"))
        self.assertIn("not read", h["withdrawsState"])

    def test_0x88_with_hashed_slots_and_a_voter_without_a_preimage(self):
        h = census.census(self.dump_0x88(hashed=True, key_only_voter=True))["exposure"]["held_in_0x88"]
        self.assertEqual((h["per_class"]["a"], h["per_class"]["b"]), ("600", "300"))

    def test_0x88_absent_or_not_read_is_reported(self):
        h = census.census([line("0xaa", "1", CALLER, "0x01")])["exposure"]["held_in_0x88"]
        self.assertFalse(h["read"])
        # a voter with no account line in the dump is unknown, not 'empty'
        h = census.census(self.dump_0x88()[:3])["exposure"]["held_in_0x88"]
        self.assertEqual((h["per_class"]["not_in_dump"], h["per_class"]["a"], h["per_class"]["empty"]), ("300", "600", "0"))

    def test_0x88_mixed_slot_encodings_are_refused(self):
        d = self.dump_0x88()
        a = json.loads(d[1])
        a["storage"].pop(self.slot(census._map(self.VOTER, census._map(self.CAND, census.VALIDATORS_STATE) + 2)))
        a["storage"][self.slot(int.from_bytes(census.keccak256((census._map(self.VOTER, census._map(self.CAND, census.VALIDATORS_STATE) + 2)).to_bytes(32, "big")), "big"))] = self.slot(300)
        d[1] = json.dumps(a)
        with self.assertRaisesRegex(ValueError, "mix raw"):
            census.census(d)

    def test_0x88_second_pass_from_an_iterator_needs_reopen(self):
        d = self.dump_0x88()
        self.assertFalse(census.census(iter(d))["exposure"]["held_in_0x88"]["read"])
        h = census.census(iter(d), reopen=lambda: iter(d))["exposure"]["held_in_0x88"]
        self.assertEqual(h["voter_entries_total"], "900")

    def test_keccak_layout_is_pinned(self):
        self.assertEqual(census.keccak256(b"").hex(), EMPTY[2:])
        # keccak256(pad32(8)): the first element of the candidates array
        self.assertEqual(hex(census._arr(census.CANDIDATES, 0)), "0xf3f7a9fe364faab93b216da50a3214154f22a0a2b415b23a84c8169e8b636ee3")

    # BN254. Pairing verifier shape: retSize retOff argsSize argsOff, PUSH 8, gas = GAS - 2000, STATICCALL
    PAIRING = "0x6020600061018060006008" "6107d0" "5a" "03" "fa" "00"
    ECADD = "0x602060006080600060006006" "5a" "fa" "00"
    ECMUL = "0x6020600060606000600760" "00" "5afa00"  # PUSH 7 is the address, then PUSH1 0 and GAS
    # 8 is an offset: PUSH1 8, MSTORE-ish noise, then a call to address 1. Loose rule matches, direct rule does not.
    EIGHT_AS_OFFSET = "0x6008" "6000" "52" "6000600060006000" "6001" "5a" "fa" "00"

    def test_bn254_flags_per_precompile(self):
        f = lambda code: census.bn254_calls(bytes.fromhex(code[2:]))
        got = f(self.PAIRING)
        self.assertTrue(got["bn254_pairing_call"] and got["bn254_pairing_direct"])
        self.assertFalse(got["bn254_ecadd_call"] or got["bn254_ecmul_call"])
        self.assertTrue(f(self.ECADD)["bn254_ecadd_direct"])
        self.assertTrue(f(self.ECMUL)["bn254_ecmul_call"])
        self.assertFalse(any(f(CALLER).values()))  # an ecrecover caller is not a BN254 caller
        self.assertFalse(any(f(STATIC_TO_2).values()))

    def test_bn254_direct_is_stricter_than_loose(self):
        got = census.bn254_calls(bytes.fromhex(self.EIGHT_AS_OFFSET[2:]))
        self.assertTrue(got["bn254_pairing_call"])
        self.assertFalse(got["bn254_pairing_direct"])

    def test_bn254_push_data_and_distance(self):
        f = lambda hexcode: census.bn254_calls(bytes.fromhex(hexcode))
        # 0x08 only as push data inside PUSH2 <08 5a>, then a call with no pushed address 6, 7 or 8
        self.assertFalse(any(f("61" "085a" "fa00").values()))
        # the push is 11 opcodes before the call: outside the lookback
        self.assertFalse(f("6008" + "5b" * 10 + "fa00")["bn254_pairing_call"])
        # no call opcode at all
        self.assertFalse(any(f("6008" "5a" "00").values()))

    def test_bn254_report_counts_and_value(self):
        impl = "00" * 19 + "aa"
        proxy = "0x" + census.EIP1167.hex() + impl + "5af43d82803e903d91602b57fd5bf3"
        lines = [
            json.dumps({"root": "0x00"}),
            line("0xaa", "500", self.PAIRING, "0x01"),
            line("0xbb", "70", self.ECADD, "0x02"),
            line("0xcc", "0", self.PAIRING, "0x01"),  # same code, no value
            line("0xdd", "40", proxy, "0x04"),  # proxy of 0xaa, a pairing caller
            line("0xee", "9", OTHER, "0x03"),
            line("0xff", "30", self.EIGHT_AS_OFFSET, "0x05"),
        ]
        r = census.census(lines)
        b = r["bn254"]
        p = b["precompiles"]
        self.assertEqual((p["0x08"]["callers"], p["0x08"]["direct_callers"]), (3, 2))
        self.assertEqual((p["0x08"]["native_balance"], p["0x08"]["native_balance_direct"]), ("530", "500"))
        self.assertEqual((p["0x06"]["callers"], p["0x06"]["native_balance"]), (1, "70"))
        self.assertEqual(p["0x07"]["callers"], 0)
        self.assertEqual(b["any_caller"], 4)
        self.assertEqual(b["pairing_callers_holding_value"], 2)
        self.assertEqual(b["proxies_1167_of_pairing_callers"], {"count": 1, "native_balance": "40"})
        self.assertIn("not read", b["token_value"])
        by = {e["address"]: e for e in r["entries"]}
        self.assertTrue(by["0xdd"]["bn254_pairing_via_1167"])
        self.assertNotIn("0xee", by)
        # the ecrecover numbers do not move
        self.assertEqual(r["ecrecover_callers"], 1)  # only EIGHT_AS_OFFSET ends in a call to address 1

    def test_bn254_proxy_join_with_key_only_implementation(self):
        impl = 0xAA
        key = "0x" + census.keccak256(impl.to_bytes(20, "big")).hex()
        proxy = "0x" + census.EIP1167.hex() + impl.to_bytes(20, "big").hex() + "5af43d82803e903d91602b57fd5bf3"
        lines = [
            json.dumps({"key": key, "balance": "5", "codeHash": "0x01", "code": self.PAIRING}),
            line("0xbb", "70", proxy, "0x02"),
            line("0xcc", "1", PROXY, "0x03"),  # proxy of 0x1111..: not in the dump
        ]
        r = census.census(lines)
        self.assertEqual(r["bn254"]["proxies_1167_of_pairing_callers"], {"count": 1, "native_balance": "70"})
        self.assertEqual(r["bn254"]["pairing_callers_holding_value"], 1)

    def test_bn254_1967_proxy_is_counted_not_resolved(self):
        r = census.census([line("0xaa", "5", SLOT_1967, "0x01")])
        self.assertEqual(r["bn254"]["proxies_1967"], 1)
        self.assertEqual(r["bn254"]["any_caller"], 0)
        self.assertIn("not resolved", r["bn254"]["proxies_1967_note"])

    def test_bn254_empty_dump_and_cli_report(self):
        self.assertEqual(census.census([])["bn254"]["any_caller"], 0)
        with tempfile.TemporaryDirectory() as d:
            dump = Path(d) / "dump.jsonl"
            dump.write_text(line("0xaa", "500", self.PAIRING, "0x01") + "\n")
            out = Path(d) / "report.json"
            p = subprocess.run(
                [sys.executable, "-I", str(ROOT / "labs/pq/ecrecover_census.py"), str(dump), "--out", str(out)],
                capture_output=True, text=True,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            rep = json.loads(out.read_text())
            self.assertEqual(rep["bn254"]["precompiles"]["0x08"]["callers"], 1)
            self.assertTrue(rep["entries"][0]["bn254_pairing_direct"])


if __name__ == "__main__":
    unittest.main()
