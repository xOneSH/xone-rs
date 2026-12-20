--------------------------- MODULE PqRegistry ---------------------------
(* The PQ role-key registry, the epoch rule and the hybrid vote count: the rules decided in
   docs/pq/proposals/validators-qc-tc.md sections 3.1 and 3.3 and 7.1. Lab model: it describes a design, not code.
   No PQ library is used: a signature is abstract. A vote has a classical part (ck: 1 valid, 0 invalid) and a PQ
   part (pk: the id of the key it was made with, 0 when absent). It is valid when pk equals the key the registry
   gives the validator for the epoch of the round.

   Registry.  Per (validator, role) up to MaxEpoch records with valid_from_epoch and valid_to_epoch (0 = open). A
              record is valid in epoch e when from <= e and (to = 0 or e < to). When two are valid the later from
              wins. Register, rotate and revoke are submitted in epoch e and take effect in epoch e + 1 (Eff): at
              an epoch boundary only. At most one change per (validator, role) per epoch. A role with a first
              registration cannot be registered again, and a revoked role stays revoked (revAt).
   Epochs.    The clock is the round. EpochOf(round) = (round - 1) div RoundsPerEpoch + 1. A round ends when some
              node has a QC for it (Advance); a slow node may still compute its counted set for an older round
              after later registry changes. That is the point of SameCountedSet.
   Readiness. When the clock enters epoch HEpoch (or the epoch it was deferred to) with fewer registered vote keys
              than MinReady, every node defers the hybrid rule by one epoch (hyb + 1). One global value: the model
              does not give nodes a different view of it.
   Counting.  Before hyb a vote counts when its classical part is valid. From hyb it counts only when the classical
              AND the PQ part are valid against the key set of the round's epoch. A QC is Quorum counted votes.

   Not modelled: the classical-only fallback of section 3.3 for a validator that never registered (here an
   unregistered validator does not count from hyb, the stricter reading of the AND rule), proof of possession,
   the 0x88 resign path, the pq-only phase, the cut-over epoch, vote delivery (every vote of a round reaches every
   node: a node computes only when all validators have cast or abstained), the real vote and QC encoding, and
   timeouts. Faulty validators send arbitrary votes. *)
EXTENDS Naturals, FiniteSets

CONSTANTS Validators,      \* validators
          Faulty,          \* subset sending arbitrary votes
          Nodes,           \* honest nodes that compute the counted set
          Roles,           \* registry roles
          VoteRole,        \* the role whose key a vote is checked against
          MaxEpoch,        \* epochs 1..MaxEpoch
          RoundsPerEpoch,
          HEpoch,          \* first epoch of the hybrid rule when ready
          MinReady,        \* readiness minimum: registered vote keys at the start of HEpoch
          Quorum,          \* counted votes that form a QC
          MaxChanges       \* bound on registry changes in a run (state space only)

ASSUME /\ Faulty \subseteq Validators /\ VoteRole \in Roles
       /\ Quorum <= MinReady /\ MinReady <= Cardinality(Validators)
       /\ Quorum <= Cardinality(Validators \ Faulty)
       /\ HEpoch \in 2..MaxEpoch   \* the registry starts empty: epoch 1 cannot be hybrid

Honest == Validators \ Faulty
MaxRound == MaxEpoch * RoundsPerEpoch
Rounds == 1..MaxRound
EpochOf(r) == (r - 1) \div RoundsPerEpoch + 1
MaxKid == MaxEpoch
Kids == 1..MaxKid
Pending == [st |-> "pending", ck |-> 0, pk |-> 0]   \* not yet cast
NoVote == [st |-> "none", ck |-> 0, pk |-> 0]       \* abstained
Sent(c, p) == [st |-> "vote", ck |-> c, pk |-> p]
NotYet == [done |-> FALSE, set |-> {}]   \* counted set not computed
Done(S) == [done |-> TRUE, set |-> S]

VARIABLES round, hyb, reg, nextKid, lastChg, regAt, revAt, votes, ctd, changes
vars == <<round, hyb, reg, nextKid, lastChg, regAt, revAt, votes, ctd, changes>>

Epoch == EpochOf(round)
Eff == Epoch + 1                \* a change takes effect at the next epoch boundary
RotateAt == Eff                 \* a rotation: the new key starts and the old one ends here
RecNone == [from |-> 0, to |-> 0]

ValidAt(rec, e) == rec.from # 0 /\ rec.from <= e /\ (rec.to = 0 \/ e < rec.to)
ActiveKey(v, ro, e) ==
  LET ks == {k \in Kids : ValidAt(reg[v][ro][k], e)}
  IN IF ks = {} THEN 0
     ELSE CHOOSE k \in ks : \A j \in ks : reg[v][ro][j].from < reg[v][ro][k].from
                                          \/ (reg[v][ro][j].from = reg[v][ro][k].from /\ j <= k)
Registered(e) == {v \in Validators : ActiveKey(v, VoteRole, e) # 0}
Hybrid(e) == e >= hyb

ClassicalValid(vt) == vt.ck = 1
PqValid(vt, v, e) == vt.pk # 0 /\ vt.pk = ActiveKey(v, VoteRole, e)
Counts(vt, v, e) ==
  IF ~Hybrid(e) THEN ClassicalValid(vt)
  ELSE ClassicalValid(vt) /\ PqValid(vt, v, e)

Cast1(v, r) == votes[v][r] # Pending
Closed(r) == \A v \in Validators : Cast1(v, r)
CountedSet(r) == {v \in Validators : votes[v][r].st = "vote"
                                     /\ Counts(votes[v][r], v, EpochOf(r))}
QC(n, r) == ctd[n][r].done /\ Cardinality(ctd[n][r].set) >= Quorum
QCFormed(r) == \E n \in Nodes : QC(n, r)

Init == /\ round = 1 /\ hyb = HEpoch /\ changes = 0
        /\ reg = [v \in Validators |-> [ro \in Roles |-> [k \in Kids |-> RecNone]]]
        /\ nextKid = [v \in Validators |-> [ro \in Roles |-> 0]]
        /\ lastChg = [v \in Validators |-> [ro \in Roles |-> 0]]
        /\ regAt = [v \in Validators |-> [ro \in Roles |-> 0]]
        /\ revAt = [v \in Validators |-> [ro \in Roles |-> 0]]
        /\ votes = [v \in Validators |-> [r \in Rounds |-> Pending]]
        /\ ctd = [n \in Nodes |-> [r \in Rounds |-> NotYet]]

CanChange(v, ro) == /\ Epoch < MaxEpoch /\ changes < MaxChanges
                    /\ lastChg[v][ro] # Epoch      \* one change per (validator, role) per epoch
                    /\ revAt[v][ro] = 0            \* a revoked role stays revoked
                    /\ nextKid[v][ro] < MaxKid

Register(v, ro) ==
  /\ CanChange(v, ro) /\ \A k \in Kids : reg[v][ro][k] = RecNone   \* first registration only
  /\ LET k == nextKid[v][ro] + 1 IN
       reg' = [reg EXCEPT ![v][ro][k] = [from |-> Eff, to |-> 0]]
  /\ nextKid' = [nextKid EXCEPT ![v][ro] = @ + 1]
  /\ lastChg' = [lastChg EXCEPT ![v][ro] = Epoch] /\ regAt' = [regAt EXCEPT ![v][ro] = Eff]
  /\ changes' = changes + 1
  /\ UNCHANGED <<round, hyb, revAt, votes, ctd>>

Rotate(v, ro) ==
  /\ CanChange(v, ro) /\ ActiveKey(v, ro, Eff) # 0
  /\ LET cur == ActiveKey(v, ro, Eff)
         k == nextKid[v][ro] + 1
     IN reg' = [reg EXCEPT ![v][ro][cur].to = RotateAt,
                           ![v][ro][k] = [from |-> RotateAt, to |-> 0]]
  /\ nextKid' = [nextKid EXCEPT ![v][ro] = @ + 1]
  /\ lastChg' = [lastChg EXCEPT ![v][ro] = Epoch]
  /\ changes' = changes + 1
  /\ UNCHANGED <<round, hyb, regAt, revAt, votes, ctd>>

Revoke(v, ro) ==
  /\ CanChange(v, ro) /\ ActiveKey(v, ro, Eff) # 0
  /\ reg' = [reg EXCEPT ![v][ro] = [k \in Kids |->
               IF reg[v][ro][k].from # 0 /\ reg[v][ro][k].to = 0
               THEN [from |-> reg[v][ro][k].from, to |-> Eff] ELSE reg[v][ro][k]]]
  /\ lastChg' = [lastChg EXCEPT ![v][ro] = Epoch] /\ revAt' = [revAt EXCEPT ![v][ro] = Eff]
  /\ changes' = changes + 1
  /\ UNCHANGED <<round, hyb, nextKid, regAt, votes, ctd>>

\* A validator casts its vote for the current round. An honest one signs both parts with its key of the epoch.
Cast(v, r) ==
  /\ r = round /\ votes[v][r] = Pending
  /\ \/ v \in Honest /\ votes' = [votes EXCEPT ![v][r] = Sent(1, ActiveKey(v, VoteRole, Epoch))]
     \/ v \in Faulty /\ \E c \in 0..1, p \in 0..MaxKid : votes' = [votes EXCEPT ![v][r] = Sent(c, p)]
     \/ v \in Faulty /\ votes' = [votes EXCEPT ![v][r] = NoVote]
  /\ UNCHANGED <<round, hyb, reg, nextKid, lastChg, regAt, revAt, ctd, changes>>

\* A node reads the registry now and fixes its counted set for round r (r may be in an older epoch).
Compute(n, r) ==
  /\ r <= round /\ ctd[n][r] = NotYet /\ Closed(r)
  /\ ctd' = [ctd EXCEPT ![n][r] = Done(CountedSet(r))]
  /\ UNCHANGED <<round, hyb, reg, nextKid, lastChg, regAt, revAt, votes, changes>>

\* The next round starts once a QC formed for this one. Entering HEpoch with too few registered defers it.
Advance ==
  /\ round < MaxRound /\ QCFormed(round)
  /\ round' = round + 1
  /\ LET e2 == EpochOf(round + 1) IN
       hyb' = IF e2 > Epoch /\ e2 = hyb /\ Cardinality(Registered(e2)) < MinReady THEN hyb + 1 ELSE hyb
  /\ UNCHANGED <<reg, nextKid, lastChg, regAt, revAt, votes, ctd, changes>>

Next == \/ \E v \in Validators, ro \in Roles : Register(v, ro) \/ Rotate(v, ro) \/ Revoke(v, ro)
        \/ \E v \in Validators, r \in Rounds : Cast(v, r)
        \/ \E n \in Nodes, r \in Rounds : Compute(n, r)
        \/ Advance

(* Fairness and progress, stated: every validator (faulty included) eventually casts or abstains in the current
   round, every node eventually computes for every round with all votes in, and a round with a QC ends. The
   registry changes have no fairness: the environment may stop at any time. *)
Spec == Init /\ [][Next]_vars
        /\ \A v \in Validators : WF_vars(\E r \in Rounds : Cast(v, r))
        /\ \A n \in Nodes : WF_vars(\E r \in Rounds : Compute(n, r))
        /\ WF_vars(Advance)

TypeOK ==
  /\ round \in Rounds /\ hyb \in HEpoch..(MaxEpoch + 1) /\ changes \in 0..MaxChanges
  /\ \A v \in Validators, ro \in Roles :
       /\ nextKid[v][ro] \in 0..MaxKid /\ lastChg[v][ro] \in 0..MaxEpoch
       /\ regAt[v][ro] \in 0..MaxEpoch /\ revAt[v][ro] \in 0..MaxEpoch
       /\ \A k \in Kids : reg[v][ro][k].from \in 0..MaxEpoch /\ reg[v][ro][k].to \in 0..MaxEpoch
  /\ \A v \in Validators, r \in Rounds : votes[v][r] \in {NoVote, Pending} \cup {Sent(c, p) : c \in 0..1, p \in 0..MaxKid}
  /\ \A n \in Nodes, r \in Rounds : ctd[n][r] = NotYet \/ (ctd[n][r].done /\ ctd[n][r].set \subseteq Validators)

\* At most one pending change per (validator, role): a record that starts after the current epoch (register or
\* rotate) and a revocation that takes effect after it count one each.
AtMostOnePending ==
  \A v \in Validators, ro \in Roles :
    Cardinality({k \in Kids : reg[v][ro][k].from > Epoch}) + (IF revAt[v][ro] > Epoch THEN 1 ELSE 0) <= 1

SameCountedSet ==
  \A n, m \in Nodes, r \in Rounds : (ctd[n][r].done /\ ctd[m][r].done) => ctd[n][r].set = ctd[m][r].set

\* From the hybrid epoch on, a counted validator was registered (regAt) and not revoked (revAt) in the round's epoch.
NoRevokedOrUnregisteredInQC ==
  \A n \in Nodes, r \in Rounds : ctd[n][r].done =>
    \A v \in ctd[n][r].set : Hybrid(EpochOf(r)) =>
      /\ regAt[v][VoteRole] # 0 /\ regAt[v][VoteRole] <= EpochOf(r)
      /\ (revAt[v][VoteRole] = 0 \/ EpochOf(r) < revAt[v][VoteRole])

\* Liveness: a round whose epoch is ready (not hybrid, or enough honest registered) gets a QC. Under the
\* fairness of Spec only.
Enough(r) == ~Hybrid(EpochOf(r)) \/ Cardinality(Registered(EpochOf(r)) \cap Honest) >= MinReady
LiveQC == \A r \in Rounds : (round = r /\ Enough(r)) ~> QCFormed(r)
=============================================================================
