#!/usr/bin/env python3
"""Bor precompile vectors -> the small TSVs the lab test reads.
Usage: subset.py <dir with mldsa65Verify.json and slhdsaSha2128sVerify.json> [--all] [--out DIR]
Writes mldsa65.tsv and slhdsa-sha2-128s.tsv next to this script (--all: every row except the ACVP-derived ones, for
the full local run: PQ_LAB_BOR_MLDSA_TSV=... PQ_LAB_BOR_SLH_TSV=... cargo test -p pq-lab --test bor_vectors). Columns: name, expected (0/1), input hex
(input = pk || sig || msg). Rows derived from NIST ACVP are left out (see README.md)."""
import json, os, re, sys
src, out = sys.argv[1], os.path.dirname(os.path.abspath(__file__))
full = '--all' in sys.argv
if '--out' in sys.argv:
    out = sys.argv[sys.argv.index('--out') + 1]

def rows(f):
    for t in json.load(open(os.path.join(src, f))):
        if t['Name'].startswith('acvp-'):
            continue
        yield t['Name'], t['Expected'][-1], t['Input']

def write(fn, header, res):
    with open(os.path.join(out, fn), 'w') as o:
        o.write(header + '\n')
        for r in res:
            o.write('\t'.join(r) + '\n')

def kind(name):
    return re.sub(r'[-_]\d+(-ctx)?$', r'\1', name)

def pick(f, per_kind):
    n, res = {}, []
    for name, exp, inp in rows(f):
        k = (kind(name), exp)
        if full:
            n[k] = 0
            res.append((name, exp, inp))
            continue
        if len(inp) > 40000:
            continue
        if n.get(k, 0) < per_kind.get(kind(name), per_kind.get('*', 1)) or name.startswith('apple-se'):
            n[k] = n.get(k, 0) + 1
            res.append((name, exp, inp))
    return res

m = pick('mldsa65Verify.json', {'wycheproof-verify': 3, 'wycheproof-verify-ctx': 2, 'wycheproof-sign-seed': 2, 'wycheproof-sign-noseed': 2})
write('mldsa65.tsv', '# Bor mldsa65Verify.json subset (pk||sig||msg, 0x0113). Columns: name, expected, input.', m)
s = pick('slhdsaSha2128sVerify.json', {'*': 1})
write('slhdsa-sha2-128s.tsv', '# Bor slhdsaSha2128sVerify.json subset (pk||sig||msg). Columns: name, expected, input.', s)
