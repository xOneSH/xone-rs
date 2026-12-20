----------------------------- MODULE ForkChoice -----------------------------
(* XDC fork choice with the committed-block floor.
   decide:      crates/xone-sync/src/chain/fork_choice.rs (Side / Extend / Reorg)
   settle:      crates/xone-sync/src/chain/insert.rs (calls decide once per executed block)
   floor check: reorg::check_floor and the store backstop in MdbxStore::unwind_inner
                (crates/xone-sync/src/mdbx/mod.rs: an unwind below `committed` is refused)
   commit:      the V2 3-chain rule moves `committed` to a canonical block two below the head
                (crates/xone-consensus/src/v2/commit.rs); modelled as "any canonical block at
                least two below the head, never lower than before".
   One insert (execute, decide, write) is one atomic step: it runs under the import lock. *)
EXTENDS Naturals, FiniteSets

CONSTANTS MaxBlocks, V2   \* V2: every block is above the V2 switch block

VARIABLES parent,     \* parent[b] for every stored block b (0 is genesis)
          num,        \* num[b]
          head,       \* the head block
          committed,  \* the committed block (0 until the first commit)
          refused     \* ghost: number of refused reorgs

vars == <<parent, num, head, committed, refused>>

Blocks == DOMAIN num

RECURSIVE Ancestors(_)
Ancestors(b) == IF b = 0 THEN {0} ELSE {b} \cup Ancestors(parent[b])

IsCanonical(b) == b \in Ancestors(head)

CommonAncestor(a, b) ==
  CHOOSE c \in Ancestors(a) \cap Ancestors(b) :
    \A d \in Ancestors(a) \cap Ancestors(b) : num[d] <= num[c]

Init == /\ parent = [b \in {0} |-> 0] /\ num = [b \in {0} |-> 0]
        /\ head = 0 /\ committed = 0 /\ refused = 0

Add(f, k, v) == [x \in DOMAIN f \cup {k} |-> IF x = k THEN v ELSE f[x]]

\* decide(Facts { v2, parent_is_head, number, head_number })
Decide(p, n) ==
  IF V2 /\ p # head /\ n <= num[head] THEN "Side"
  ELSE IF p = head THEN "Extend" ELSE "Reorg"

\* A block arrives on stored parent p, is executed and settled.
Insert(p) ==
  LET b == Cardinality(Blocks)
      n == num[p] + 1
      c == Decide(p, n)
  IN /\ b <= MaxBlocks
     /\ parent' = Add(parent, b, p)
     /\ num' = Add(num, b, n)
     /\ CASE c = "Side"   -> head' = head /\ UNCHANGED refused
          [] c = "Extend" -> head' = b /\ UNCHANGED refused
          [] c = "Reorg"  ->
               LET anc == CommonAncestor(p, head)
               IN IF num[anc] < num[committed]
                  THEN head' = head /\ refused' = refused + 1
                  ELSE head' = b /\ UNCHANGED refused
     /\ UNCHANGED committed

\* The V2 commit rule: a canonical block at least two below the head, above the last one.
Commit(c) ==
  /\ V2
  /\ IsCanonical(c)
  /\ num[c] + 2 <= num[head]
  /\ num[c] > num[committed]
  /\ committed' = c
  /\ UNCHANGED <<parent, num, head, refused>>

Done == Cardinality(Blocks) > MaxBlocks /\ UNCHANGED vars

Next == (\E p \in Blocks : Insert(p)) \/ (\E c \in Blocks : Commit(c)) \/ Done

Spec == Init /\ [][Next]_vars

\* The committed block is always on the canonical chain.
CommittedIsCanonical == IsCanonical(committed)

\* The head is never below the committed block.
HeadAboveCommitted == num[head] >= num[committed]

\* V2: the head height never goes down (equal-height siblings and lower blocks are side blocks).
V2HeadNeverLowers == [][V2 => num'[head'] >= num[head]]_vars

\* V2: no stored block that keeps the committed block is higher than the head.
V2HeadIsHighestAllowed ==
  V2 => \A b \in Blocks : (committed \in Ancestors(b)) => num[b] <= num[head]
=============================================================================
