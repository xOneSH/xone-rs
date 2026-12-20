#!/usr/bin/env python3
"""Wycheproof mlkem_768_{keygen_seed,encaps,semi_expanded_decaps,}_test.json -> mlkem_768.tsv for the lab test.
Usage: subset.py <dir with the four JSON files> [--all] > out.tsv
Default: per file, the first case of each (result, flags, comment with digits removed) class; every
semi_expanded_decaps case. --all writes every case; run the lab test on it with
PQ_LAB_WYCHEPROOF_MLKEM_TSV=out.tsv cargo test -p pq-lab --test mlkem_vectors."""
import json, re, sys
d, everything = sys.argv[1], '--all' in sys.argv
print('# Wycheproof testvectors_v1 mlkem_768_*_test.json (C2SP/wycheproof, d17cc89f), ML-KEM-768. Made by subset.py' + (' --all.' if everything else '.'))
print('# Columns: kind, tcId, result, flags, comment, seed, m, ek, dk, c, K. A column a file does not carry is empty.')
for kind, name in (('keygen', 'keygen_seed'), ('encaps', 'encaps'), ('decaps', 'semi_expanded_decaps'), ('seed', '')):
    seen = set()
    for g in json.load(open(f"{d}/mlkem_768{'_' + name if name else ''}_test.json"))['testGroups']:
        for t in g['tests']:
            cls = (t['result'], tuple(t.get('flags', [])), re.sub(r'\d+', '#', t.get('comment', '')))
            if not everything and kind != 'decaps' and cls in seen:
                continue
            seen.add(cls)
            f = lambda k: t.get(k, '')
            print('\t'.join(str(x) for x in (kind, t['tcId'], t['result'], ','.join(t.get('flags', [])), t.get('comment', ''),
                  f('seed'), f('m'), f('ek'), f('dk'), f('c'), f('K'))))
