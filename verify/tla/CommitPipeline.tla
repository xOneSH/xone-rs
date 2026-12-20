--------------------------- MODULE CommitPipeline ---------------------------
(* The one-block-in-flight commit pipeline: crates/xone-sync/src/chain/pipeline.rs and the
   callers in crates/xone-sync/src/chain/mod.rs.
   Import:  Chain::handoff_commit (flush_pipeline, then tx.send(Job::Commit{store: Arc clone}),
            then `*inflight = Some(inf)`), under the import lock (Chain::insert, lock_import).
   Worker:  `worker`: commit under the gate and the store write lock, publish the head, drop its
            store Arc, then ack.
   Flush:   Pipeline::flush: take `inflight`, wait for its ack.
   Reader:  Chain::with_state_open: read `inflight_block()`, then the read lock; use head + diff
            only when the head is the in-flight block's parent, else the committed path.
   Owner:   Chain::store_mut (`&mut self`: no import, reader or pruner runs): take the pipeline,
            flush, drop it (Job::Stop), then Arc::get_mut must succeed or it panics.
   Blocks are 1..N on one chain; block b's parent is b - 1; state(b) = b. *)
EXTENDS Naturals, Sequences

CONSTANTS N

VARIABLES head,      \* published head (store)
          chan,      \* the sync_channel(1): <<>> or <<b>>
          inflight,  \* Pipeline.inflight: 0 or the block in flight
          acks,      \* blocks whose ack is sent and not yet received
          wclone,    \* the worker holds a store Arc clone (a received Commit job)
          wjob,      \* the block the worker is committing, 0 when idle
          ipc,       \* import thread: "idle" | "sent" (sent, inflight not yet set)
          next,      \* next block to import
          rpc, rblk, rpar,  \* reader: pc, the block and parent it read from inflight
          rresult,   \* reader: the state it computed, 0 when none
          owner,     \* "none" | "flushed" | "panic" | "ok"
          sendClone  \* a sent job holds a store Arc clone

vars == <<head, chan, inflight, acks, wclone, wjob, ipc, next, rpc, rblk, rpar, rresult, owner, sendClone>>

Init == /\ head = 0 /\ chan = <<>> /\ inflight = 0 /\ acks = {} /\ wclone = FALSE /\ wjob = 0
        /\ ipc = "idle" /\ next = 1 /\ rpc = "idle" /\ rblk = 0 /\ rpar = 0 /\ rresult = 0
        /\ owner = "none" /\ sendClone = FALSE

OwnerOff == owner \in {"none", "ok"}

\* handoff_commit, part 1: flush_pipeline() (no block in flight or its ack received), then send.
ImportSend ==
  /\ OwnerOff /\ ipc = "idle" /\ next <= N
  /\ inflight = 0
  /\ chan = <<>>
  /\ chan' = <<next>> /\ sendClone' = TRUE
  /\ ipc' = "sent"
  /\ UNCHANGED <<head, inflight, acks, wclone, wjob, next, rpc, rblk, rpar, rresult, owner>>

\* handoff_commit, part 2: `*lock(&p.inflight) = Some(inf)`.
ImportSetInflight ==
  /\ ipc = "sent"
  /\ inflight' = next /\ next' = next + 1 /\ ipc' = "idle"
  /\ UNCHANGED <<head, chan, acks, wclone, wjob, rpc, rblk, rpar, rresult, owner, sendClone>>

\* Pipeline::flush by the import thread (insert ends with flush_pipeline): take inflight, wait ack.
Flush ==
  /\ OwnerOff /\ ipc = "idle" /\ inflight # 0 /\ inflight \in acks
  /\ acks' = acks \ {inflight} /\ inflight' = 0
  /\ UNCHANGED <<head, chan, wclone, wjob, ipc, next, rpc, rblk, rpar, rresult, owner, sendClone>>

WorkerRecv ==
  /\ chan # <<>> /\ wjob = 0
  /\ wjob' = Head(chan) /\ chan' = <<>> /\ wclone' = TRUE /\ sendClone' = FALSE
  /\ UNCHANGED <<head, inflight, acks, ipc, next, rpc, rblk, rpar, rresult, owner>>

\* commit_block under the gate and the write lock: the head is published.
WorkerCommit ==
  /\ wjob # 0 /\ head = wjob - 1
  /\ head' = wjob
  /\ UNCHANGED <<chan, inflight, acks, wclone, wjob, ipc, next, rpc, rblk, rpar, rresult, owner, sendClone>>

\* drop(store), then ack.send(r)
WorkerAck ==
  /\ wjob # 0 /\ head = wjob
  /\ wclone' = FALSE /\ acks' = acks \cup {wjob} /\ wjob' = 0
  /\ UNCHANGED <<head, chan, inflight, ipc, next, rpc, rblk, rpar, rresult, owner, sendClone>>

\* with_state_open(hash): inflight_block() under the inflight lock.
ReadInflight ==
  /\ OwnerOff /\ rpc = "idle" /\ inflight # 0
  /\ rblk' = inflight /\ rpar' = inflight - 1 /\ rpc' = "got" /\ rresult' = 0
  /\ UNCHANGED <<head, chan, inflight, acks, wclone, wjob, ipc, next, owner, sendClone>>

\* then the read lock: head + diff when the head is the parent, else the committed state of the block.
ReadState ==
  /\ rpc = "got"
  /\ rresult' = IF head = rpar THEN head + 1 ELSE IF head >= rblk THEN rblk ELSE 0
  /\ rpc' = "idle"
  /\ UNCHANGED <<head, chan, inflight, acks, wclone, wjob, ipc, next, rblk, rpar, owner, sendClone>>

\* store_mut(&mut self): exclusive of import, readers and pruner; take the pipeline and flush.
OwnerFlush ==
  /\ owner = "none" /\ ipc = "idle" /\ rpc = "idle"
  /\ (inflight = 0 \/ inflight \in acks)
  /\ acks' = acks \ {inflight} /\ inflight' = 0
  /\ owner' = "flushed"
  /\ UNCHANGED <<head, chan, wclone, wjob, ipc, next, rpc, rblk, rpar, rresult, sendClone>>

\* drop(p), then Arc::get_mut(&mut self.store): it panics when a clone is alive.
OwnerGetMut ==
  /\ owner = "flushed"
  /\ owner' = IF wclone \/ sendClone THEN "panic" ELSE "ok"
  /\ UNCHANGED <<head, chan, inflight, acks, wclone, wjob, ipc, next, rpc, rblk, rpar, rresult, sendClone>>

Done == next > N /\ inflight = 0 /\ wjob = 0 /\ chan = <<>> /\ owner # "flushed" /\ UNCHANGED vars

Next == ImportSend \/ ImportSetInflight \/ Flush \/ WorkerRecv \/ WorkerCommit \/ WorkerAck
        \/ ReadInflight \/ ReadState \/ OwnerFlush \/ OwnerGetMut \/ Done

Spec == Init /\ [][Next]_vars

\* store_mut never panics: no store clone outlives the flush.
StoreMutNeverPanics == owner # "panic"

\* At most one block between hand-off and publication.
OneBlockInFlight ==
  /\ Len(chan) + (IF wjob # 0 THEN 1 ELSE 0) <= 1
  /\ (wjob # 0 /\ inflight # 0) => wjob = inflight
  /\ (chan # <<>> /\ inflight # 0) => Head(chan) = inflight

\* The head is published in order: it is never ahead of a block whose commit has not run.
HeadInOrder == head <= next

\* A reader that computed a state for block b computed state(b) (state(b) = b).
ReaderSeesTheBlockState == rresult # 0 => rresult = rblk
=============================================================================
