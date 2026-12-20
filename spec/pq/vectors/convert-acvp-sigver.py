#!/usr/bin/env python3
"""Convert NIST ACVP ML-DSA sigVer (FIPS 204) files to the xone PQ vector format.

Stdlib only. Run on untrusted input with: python3 -I convert-acvp-sigver.py PROMPT EXPECTED COMMIT OUT
Keeps parameter sets ML-DSA-44 and ML-DSA-65 and every group. Sampling: in each group all
accept cases and the first MAX_REJECT reject cases (in upstream order).
"""
import hashlib, json, sys

KEEP = {"ML-DSA-44", "ML-DSA-65"}
MAX_REJECT = 7  # per group: all accepts kept, first 7 rejects kept (size budget)


def sha256(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def main(prompt_path, expected_path, commit, out_path):
    prompt = json.load(open(prompt_path))
    expected = json.load(open(expected_path))
    assert prompt["algorithm"] == "ML-DSA" and prompt["mode"] == "sigVer" and prompt["revision"] == "FIPS204"
    want = {(g["tgId"], t["tcId"]): t["testPassed"] for g in expected["testGroups"] for t in g["tests"]}
    vectors = []
    for g in prompt["testGroups"]:
        if g["parameterSet"] not in KEEP:
            continue
        if g["signatureInterface"] == "external":
            cls = "acvp-pure" if g["preHash"] == "pure" else "acvp-prehash"
        else:
            cls = "acvp-external-mu" if g["externalMu"] else "acvp-internal"
        rejects = 0
        for t in g["tests"]:
            ok = want[(g["tgId"], int(t["tcId"]))]
            if not ok:
                rejects += 1
                if rejects > MAX_REJECT:
                    continue
            v = {
                "id": f"{g['parameterSet'].lower()}-{cls}-tg{g['tgId']}-tc{t['tcId']}",
                "alg": g["parameterSet"],
                "class": cls,
                "negative_class": None,
                "pk": t["pk"].lower(),
                "sig": t["signature"].lower(),
            }
            if cls in ("acvp-pure", "acvp-prehash"):
                v["msg"] = t["message"].lower()
                v["ctx"] = t["context"].lower()
            if cls == "acvp-prehash":
                v["hash_alg"] = t["hashAlg"]
            if cls == "acvp-internal":
                v["msg"] = t["message"].lower()
            if cls == "acvp-external-mu":
                v["mu"] = t["mu"].lower()
            v["expect"] = "accept" if want[(g["tgId"], int(t["tcId"]))] else "reject"
            v["upstream"] = {"vsId": prompt["vsId"], "tgId": g["tgId"], "tcId": int(t["tcId"])}
            vectors.append(v)
    doc = {
        "format": "xone-pq-vectors/1",
        "suite": "ml-dsa-sigver-acvp",
        "status": "DRAFT",
        "source": {
            "repo": "https://github.com/usnistgov/ACVP-Server",
            "commit": commit,
            "dir": "gen-val/json-files/ML-DSA-sigVer-FIPS204",
            "files": [
                {"name": "prompt.json", "sha256": sha256(prompt_path)},
                {"name": "expectedResults.json", "sha256": sha256(expected_path)},
            ],
            "selection": "parameter sets ML-DSA-44 and ML-DSA-65; all groups; per group all accept cases and the first 7 reject cases in upstream order; ML-DSA-87 dropped",
        },
        "vectors": vectors,
    }
    with open(out_path, "w") as f:
        json.dump(doc, f, separators=(",", ":"))
        f.write("\n")
    print(len(vectors), "vectors")


if __name__ == "__main__":
    main(*sys.argv[1:5])
