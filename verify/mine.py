"""Mines the sites where xOneRS code silently relies on an invariant: unwrap/expect/panic/unreachable,
asserts, `as` casts, slice indexing, unchecked `+= -= *=`, and 'must/always/never/invariant' comments.
Test code (`#[cfg(test)]`/`#[cfg(kani)]` to the end of a file, `tests/`, `benches/`) is left out.
Usage: python3 verify/mine.py [crates bin ...]  -> a per-crate count table on stdout and the sites in
$XONE_MINE_OUT (default /tmp/xone-invariant-sites.json). docs/assurance/INVENTORY.md ranks what it found."""
import os,re,sys,json,collections
roots=sys.argv[1:] or ['crates','bin']
pats={
 'unwrap':re.compile(r'\.unwrap\(\)'),
 'expect':re.compile(r'\.expect\('),
 'panic':re.compile(r'\bpanic!\('),
 'unreachable':re.compile(r'\bunreachable!\('),
 'todo':re.compile(r'\b(todo|unimplemented)!\('),
 'debug_assert':re.compile(r'\bdebug_assert(_eq|_ne)?!\('),
 'assert':re.compile(r'(?<!debug_)\bassert(_eq|_ne)?!\('),
 'as_cast':re.compile(r'\bas (u8|u16|u32|u64|usize|i8|i16|i32|i64|u128|i128)\b'),
 'index':re.compile(r'\w\[[^\]\[]*\.\.[^\]]*\]|\w\[\s*\d+\s*\]|\w\[[a-z_]+\]'),
 'arith_unchecked':re.compile(r'\b\w+\s*(\+|-|\*)=\s*\w'),
 'comment_rule':re.compile(r'//.*\b(must|always|never|invariant|Invariant|INVARIANT)\b'),
}
out=[]
for dp,dn,fn in (w for r in roots for w in os.walk(r)):
  if '/tests' in dp or '/target' in dp or '/benches' in dp: continue
  for f in fn:
    if not f.endswith('.rs'): continue
    p=os.path.join(dp,f); lines=open(p,errors='ignore').read().split('\n')
    test=False
    for i,l in enumerate(lines):
      s=l.strip()
      if re.match(r'#\[cfg\((test|kani|all\(test.*|any\(test.*)\)\]',s): test=True
      if test: continue
      for k,r in pats.items():
        if r.search(l): out.append((k,p,i+1,s[:200]))
json.dump(out,open(os.environ.get('XONE_MINE_OUT','/tmp/xone-invariant-sites.json'),'w'))
bycrate=collections.defaultdict(collections.Counter)
for k,p,_,_ in out:
  parts=p.split('/'); c=parts[1] if len(parts)>1 else p
  bycrate[c][k]+=1
ks=list(pats)
print('crate',*ks,sep='\t')
for c,v in sorted(bycrate.items()): print(c,*[v[k] for k in ks],sep='\t')
print('TOTAL',*[sum(v[k] for v in bycrate.values()) for k in ks],sep='\t')
