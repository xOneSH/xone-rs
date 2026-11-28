#!/usr/bin/env python3
"""Wycheproof mldsa_{44,65,87}_verify_test.json -> the TSV the lab test reads (#2979).
Usage: wycheproof-tsv.py <dir with the three JSON files> [--subset] > out.tsv
Without --subset every empty-context case is written; run the lab test on it with
PQ_LAB_WYCHEPROOF_TSV=out.tsv cargo test -p pq-lab mldsa_wycheproof.
--subset writes the committed mldsa_wycheproof.tsv: per set, the first valid and first invalid case
of each flag, plus the EIP-8355 cases (44 tcId 1 and 8)."""
import json, sys
d, subset = sys.argv[1], '--subset' in sys.argv
print('# Wycheproof testvectors_v1 mldsa_{44,65,87}_verify_test.json (C2SP/wycheproof), empty-context cases.')
print('# Columns: set, tcId, pk, msg, sig, result. Made by wycheproof-tsv.py' + (' --subset.' if subset else '.'))
for n in (44, 65, 87):
    seen = set()
    for g in json.load(open(f'{d}/mldsa_{n}_verify_test.json'))['testGroups']:
        for t in g['tests']:
            if t.get('ctx'):
                continue  # the precompile has no context field
            keys = {(f, t['result']) for f in t.get('flags', ['none'])}
            if subset and not (n == 44 and t['tcId'] in (1, 8)) and keys <= seen:
                continue
            seen |= keys
            print(f"{n}\t{t['tcId']}\t{g['publicKey']}\t{t['msg']}\t{t['sig']}\t{t['result']}")
