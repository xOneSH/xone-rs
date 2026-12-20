# Seed corpora for the PQ fuzz targets: deterministic, no keys. The sizes are the
# committed ones (labs/pq/testdata ML-DSA vectors, crypto_hybrid.rs pq_sizes). Both targets mutate
# a built-in valid input with (u16 offset, xor byte) triples, so seeds are edits at the length
# edges, not raw vectors. Usage: python3 -I fuzz/pq_seeds.py fuzz/corpus
import os, struct, sys
out = sys.argv[1]
def put(t, name, b):
    os.makedirs(os.path.join(out, t), exist_ok=True)
    open(os.path.join(out, t, name), "wb").write(b)
def tr(at, x=1): return struct.pack("<HB", at, x)   # pq_mldsa_diff: little-endian offset
def trb(at, x=1): return struct.pack(">HB", at, x)  # pq_hybrid_decode: big-endian offset
# ML-DSA 44/65/87: (pk, sig); message is 12 bytes
for sel, (pk, sig) in enumerate([(1312, 2420), (1952, 3309), (2592, 4627)]):
    n = pk + sig + 12
    put("pq_mldsa_diff", "s%d_valid" % sel, bytes([sel]))
    put("pq_mldsa_diff", "s%d_append" % sel, bytes([sel]) + b"x")
    for name, at in [("pk0", 0), ("pklast", pk - 1), ("sig0", pk), ("siglast", pk + sig - 1),
                     ("msg0", pk + sig), ("msglast", n - 1)]:
        put("pq_mldsa_diff", "s%d_%s" % (sel, name), bytes([sel]) + tr(at))
# hybrid: classical(65) then pq, no framing; data[0] low bits pick the id, bit 7 = raw decode
for sel, (i, sig) in enumerate([(0x0002, 3309), (0x0003, 4627), (0x0004, 7856), (0x0006, 2404)]):
    enc = b"\x11" * 65 + b"\x22" * sig
    put("pq_hybrid_decode", "id%04x_valid" % i, bytes([sel]))
    put("pq_hybrid_decode", "id%04x_raw" % i, bytes([0x80 | sel]) + enc)
    put("pq_hybrid_decode", "id%04x_short" % i, bytes([0x80 | sel]) + enc[:-1])
    put("pq_hybrid_decode", "id%04x_long" % i, bytes([0x80 | sel]) + enc + b"\0")
    for name, at in [("clast", 64), ("pq0", 65), ("pqlast", 65 + sig - 1)]:
        put("pq_hybrid_decode", "id%04x_%s" % (i, name), bytes([sel]) + trb(at, 0xff))
# pq_precompile_verify: data[0] = set, data[1..3] = LE length selector (cut/pad), then (LE offset, xor)
# triples. Empty rest = the pristine valid input.
for sel, (pk, sig) in enumerate([(1312, 2420), (1952, 3309), (2592, 4627)]):
    put("pq_precompile_verify", "s%d_valid" % sel, bytes([sel]))
    for name, ln in [("empty", 0), ("pkshort", pk - 1), ("sigshort", pk + sig - 1),
                     ("nomsg", pk + sig), ("pad", pk + sig + 40)]:
        put("pq_precompile_verify", "s%d_%s" % (sel, name), bytes([sel]) + struct.pack("<H", ln))
    put("pq_precompile_verify", "s%d_flip" % sel, bytes([sel]) + struct.pack("<H", pk + sig + 12) + tr(pk + 5, 0x80))
# pq_slhdsa_diff: data[0]&1 = context, then triples; 32-byte pk, 7856-byte sig, 12-byte message
for c in (0, 1):
    put("pq_slhdsa_diff", "c%d_valid" % c, bytes([c]))
    put("pq_slhdsa_diff", "c%d_append" % c, bytes([c]) + b"x")
    for name, at in [("pk0", 0), ("pklast", 31), ("sig0", 32), ("siglast", 32 + 7856 - 1), ("msg0", 32 + 7856)]:
        put("pq_slhdsa_diff", "c%d_%s" % (c, name), bytes([c]) + tr(at))
# pq_bep736_verify: data[0]&1 = row (0 ML-DSA-44 0x101, 1 SLH-DSA-SHA2-128s 0x102), data[1..3] = LE u16
# selector (bit 0 set: cut/pad to sel>>1 bytes), then (LE offset, xor) triples; layout pk ++ msg ++ sig
for sel, (pk, sig) in enumerate([(1312, 2420), (32, 7856)]):
    n = pk + 32 + sig
    put("pq_bep736_verify", "r%d_valid" % sel, bytes([sel]))
    for name, ln in [("empty", 0), ("pkshort", pk - 1), ("nomsg", pk), ("msgshort", pk + 31),
                     ("sigshort", n - 1), ("pad", n + 1)]:
        put("pq_bep736_verify", "r%d_%s" % (sel, name), bytes([sel]) + struct.pack("<H", (ln << 1) | 1))
    for name, at in [("pk0", 0), ("pklast", pk - 1), ("msg0", pk), ("msglast", pk + 31),
                     ("sig0", pk + 32), ("siglast", n - 1)]:
        put("pq_bep736_verify", "r%d_%s" % (sel, name), bytes([sel]) + b"\0\0" + tr(at))
# pq_falcon_precompile: raw bytes at the exact lengths (and one off), all-zero and all-0xff
for name, n in [("pk", 896), ("h2p", 32 + 666), ("core", 666 + 896 + 896), ("core_short", 666 + 896 + 895)]:
    put("pq_falcon_precompile", name + "_zero", b"\0" * n)
    put("pq_falcon_precompile", name + "_ff", b"\xff" * n)
put("pq_falcon_precompile", "s2_run", (b"\x80\x01" * 100) + b"\0" * 426)
# pq_qc_decode: raw RLP of a V2 QuorumCert [[hash, round, number], [sig...], gap] or TimeoutCert
# [round, [sig...], gap] (xone_primitives::v2). Signatures are byte strings: empty set, one classical
# (65), one hybrid (65 + 3309, ML-DSA-65), and one over the byte cap (108 hybrid signatures + 1 byte).
def rlp_bytes(b):
    if len(b) == 1 and b[0] < 0x80: return b
    return rlp_len(len(b), 0x80) + b
def rlp_list(items):
    body = b"".join(items)
    return rlp_len(len(body), 0xc0) + body
def rlp_len(n, base):
    if n < 56: return bytes([base + n])
    nb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(nb)]) + nb
def rlp_u(v): return rlp_bytes(v.to_bytes((v.bit_length() + 7) // 8, "big") if v else b"")
hybrid = 65 + 3309
sig_sets = [("nosig", []), ("classical", [b"\x11" * 65]), ("hybrid", [b"\x22" * hybrid]),
            ("overcap", [b"\x33" * (108 * hybrid + 1)])]
info = rlp_list([rlp_bytes(b"\xab" * 32), rlp_u(7), rlp_u(900)])
for name, sigs in sig_sets:
    s = rlp_list([rlp_bytes(x) for x in sigs])
    qc = rlp_list([info, s, rlp_u(450)])
    tc = rlp_list([rlp_u(8), s, rlp_u(450)])
    put("pq_qc_decode", "qc_" + name, qc)
    put("pq_qc_decode", "tc_" + name, tc)
    if name == "hybrid":
        put("pq_qc_decode", "qc_hybrid_short", qc[:-1])
        put("pq_qc_decode", "qc_hybrid_trailing", qc + b"\0")
# pq_keystore_file: the input is the file. Synthetic JSON shaped like a PQ keystore, all-constant
# fields and no real key or secret (the target says never to seed it with a real file). The scrypt
# cost stays at or below n=4096, r=8, p=1 so the decrypt path runs; one seed asks for more.
import json
def ks(**over):
    f = {"version": "xone-pq-2", "algorithm": 2, "algorithm_name": "ML-DSA-65",
         "public_key": "33" * 1952,
         "crypto": {"cipher": "aes-256-ctr", "ciphertext": "00" * 32,
                    "cipherparams": {"iv": "00" * 16}, "kdf": "scrypt",
                    "kdfparams": {"dklen": 64, "n": 4096, "r": 8, "p": 1, "salt": "00" * 32},
                    "mac": "00" * 32},
         "id": "00000000-0000-4000-8000-000000000000"}
    for path, v in over.items():
        node, keys = f, path.split(".")
        for k in keys[:-1]:
            node = node[k]
        if v is None:
            node.pop(keys[-1], None)
        else:
            node[keys[-1]] = v
    return json.dumps(f, sort_keys=True, separators=(",", ":")).encode()
put("pq_keystore_file", "v2_shape", ks())
put("pq_keystore_file", "v1_shape", ks(**{"version": "xone-pq-1", "crypto.cipher": "aes-128-ctr",
                                          "crypto.kdfparams.dklen": 32}))
put("pq_keystore_file", "v2_cipher_v1", ks(**{"crypto.cipher": "aes-128-ctr"}))
put("pq_keystore_file", "bad_version", ks(version="xone-pq-9"))
put("pq_keystore_file", "bad_kdf", ks(**{"crypto.kdf": "pbkdf2"}))
put("pq_keystore_file", "n_not_pow2", ks(**{"crypto.kdfparams.n": 3000}))
put("pq_keystore_file", "n_costly", ks(**{"crypto.kdfparams.n": 1 << 20}))
put("pq_keystore_file", "bad_hex_iv", ks(**{"crypto.cipherparams.iv": "zz"}))
put("pq_keystore_file", "short_mac", ks(**{"crypto.mac": "00"}))
put("pq_keystore_file", "empty_pk", ks(public_key=""))
put("pq_keystore_file", "unknown_alg", ks(algorithm=65535))
put("pq_keystore_file", "no_crypto", ks(crypto=None))
put("pq_keystore_file", "empty_object", b"{}")
put("pq_keystore_file", "not_json", b"xone")
put("pq_keystore_file", "truncated", ks()[:64])
# pq_tx_decode: data[0] bit 7 set decodes the rest as is; otherwise the low six bits pick an
# account scheme, bit 6 picks register mode (full key), and the rest is (u16 BE offset, xor byte)
# triples over a valid encoding (offsets wrap at its length).
for sel in range(4):
    for reg in (0, 0x40):
        b = bytes([sel | reg])
        put("pq_tx_decode", "s%d_%s_valid" % (sel, "reg" if reg else "hyb"), b)
        put("pq_tx_decode", "s%d_%s_type" % (sel, "reg" if reg else "hyb"), b + trb(0))
        put("pq_tx_decode", "s%d_%s_len" % (sel, "reg" if reg else "hyb"), b + trb(1))
        put("pq_tx_decode", "s%d_%s_last" % (sel, "reg" if reg else "hyb"), b + trb(0xffff))
        put("pq_tx_decode", "s%d_%s_trailing" % (sel, "reg" if reg else "hyb"), b + b"\0\0")
put("pq_tx_decode", "raw_empty", b"\x80")
put("pq_tx_decode", "raw_type_only", b"\x80\x50")
put("pq_tx_decode", "raw_empty_list", b"\x80\x50\xc0")
# The seeds of the profile differential target come from fuzz/pq_profile_seeds.py beside this file. The public
# tree leaves that lab target out, with its seeds and that script, and lists the script in
# ci/public-snapshot-exclude.txt: skip then, and only then. Absent and not listed is a broken tree.
here = os.path.dirname(os.path.abspath(__file__))
prof = os.path.join(here, "pq_profile_seeds.py")
if os.path.exists(prof):
    import runpy
    runpy.run_path(prof, run_name="__main__")
else:
    with open(os.path.join(here, "..", "ci", "public-snapshot-exclude.txt")) as fh:
        listed = any(l.split("#")[0].strip() == "fuzz/pq_profile_seeds.py" for l in fh)
    if not listed:
        sys.exit("pq_seeds: fuzz/pq_profile_seeds.py is missing and is not listed in ci/public-snapshot-exclude.txt")
    print("pq_seeds: SKIPPED the profile differential seeds: fuzz/pq_profile_seeds.py is left out of this tree "
          "(listed in ci/public-snapshot-exclude.txt)", file=sys.stderr)
