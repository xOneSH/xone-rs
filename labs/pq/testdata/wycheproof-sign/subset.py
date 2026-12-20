#!/usr/bin/env python3
"""Wycheproof mldsa_{44,65,87}_sign_{seed,noseed}_test.json -> mldsa_sign.tsv for the lab test.
Usage: subset.py <dir with the six JSON files> [--all] > mldsa_sign.tsv   (default: the small subset)
Columns: set, mode, tcId, flags, key (32-byte seed, or the expanded private key), pk, msg, ctx, rnd, sig, result.
Subset per file: first plain, ManySteps, BoundaryCondition (seed files only), Randomized, InvalidContext and key-error case;
cases that give only mu (flag Internal) are skipped: the lab test signs from a message."""
import json, sys
d, full = sys.argv[1], '--all' in sys.argv
print('# Wycheproof testvectors_v1 mldsa_{44,65,87}_sign_{seed,noseed}_test.json (C2SP/wycheproof, d17cc89f).')
print('# Columns: set, mode, tcId, flags, key, pk, msg, ctx, rnd, sig, result. Made by subset.py' + ('' if full else ' (subset).'))
for n in (44, 65, 87):
    for mode in ('seed', 'noseed'):
        seen = set()
        for g in json.load(open(f'{d}/mldsa_{n}_sign_{mode}_test.json'))['testGroups']:
            key = g.get('privateSeed' if mode == 'seed' else 'privateKey') or ''
            for t in g['tests']:
                f = t.get('flags', [])
                if 'Internal' in f:
                    continue
                k = tuple(sorted(x for x in f if x != 'ValidSignature')) or ('plain',)
                if not full and (k in seen or (mode == 'noseed' and k[0] in ('ManySteps', 'BoundaryCondition'))):
                    continue
                seen.add(k)
                print('\t'.join([str(n), mode, str(t['tcId']), ','.join(f), key, g.get('publicKey') or '', t['msg'], t.get('ctx', ''),
                                 t.get('rnd', ''), t.get('sig', ''), t['result']]))
