------------------------------- MODULE ParleyChannel -------------------------------
(* SPDX-License-Identifier: Apache-2.0 *)
(***************************************************************************)
(* Parley: a trustless real-time game state-channel protocol (the core).     *)
(*                                                                         *)
(* This module is the normative design of the protocol's trust core. It      *)
(* models one match between a game SERVER and its PLAYERS as a state         *)
(* machine over the messages the parties sign for each other, together       *)
(* with the misbehaviour the protocol must survive and the rules the         *)
(* offline JUDGE applies at close. The C core (src/) implements exactly      *)
(* these actions (one public call == one action below), and every C          *)
(* behaviour found by the deterministic simulation (sim/) is replayed        *)
(* against this module by TLC (spec/TraceValidate.tla).                      *)
(*                                                                         *)
(* Parties                                                                 *)
(*   Server  : runs the deterministic tick simulation, signs live receipts   *)
(*             (SnapshotPacket) and rolling commitments (Checkpoint).         *)
(*   Players : sign their inputs (InputWindowPacket) and ack checkpoints.    *)
(*             ByzPlayers may misbehave ("Byzantine Player Actions").         *)
(*   Judge   : offline verifier that decides the settled log from signed      *)
(*             evidence once the match ends ("Judge Verification").          *)
(*   ByzServer = TRUE lets the server perform the Byzantine server actions.   *)
(*                                                                         *)
(* Channels (the transport belongs to the host; only its delivery class is   *)
(* modelled)                                                               *)
(*   Channel 0, reliable & ordered  : Checkpoint, CheckpointAck.              *)
(*   Channel 2, unreliable datagrams: InputWindowPacket, SnapshotPacket.      *)
(*   Inbox, a per-player total-order board anyone can read: CheckpointStall     *)
(*   (server), StallChallenge / InboxAck / InputWindowPacket for force         *)
(*   inclusion (player).                                                   *)
(*   Witness (optional): an independent party players mirror their signed inputs  *)
(*   to, so the Judge can punish a player that drops inputs it really sent.      *)
(* In-flight traffic is abstracted by ONE set, `net`, plus the inbox          *)
(* variables. `net` is a set because duplicate datagrams are indistinguishable  *)
(* to a receiver; a message leaves `net` when it is consumed or dropped.       *)
(*                                                                         *)
(* Phases                                                                  *)
(*   Genesis & warmup: SessionOpen/Join and key exchange happen before tick   *)
(*   1 and are not modelled (Init is the post-join state); ticks 1..Warmup    *)
(*   never count towards a forfeit.                                         *)
(*   Live loop (tick t): every player sends the window [t-R+1, t]; the server *)
(*   picks, per player, a window covering t that agrees with every earlier     *)
(*   committed tick and records that command (else MISSING); it signs a       *)
(*   receipt and, every K ticks and at the end, a Checkpoint committing the   *)
(*   chunk; players verify the checkpoint against their own sent inputs and   *)
(*   ack it. A player whose input is MISSING for D consecutive ticks forfeits. *)
(*   Close: when the match ends (MaxTicks, a forfeit, or the host's game       *)
(*   outcome) the Judge settles the final log: cooperatively if everyone       *)
(*   acked the final checkpoint, unilaterally from the server's evidence       *)
(*   otherwise, or voids the match with the server slashed on a fraud proof.   *)
(*                                                                         *)
(* Key quantities                                                         *)
(*   K  checkpoint interval (ticks per chunk)       U  max un-acked chunks     *)
(*   D  forfeit timeout (consecutive MISSING ticks)                           *)
(*   TAllow(kl) = max(Warmup, K*(kl+U)): how far the server may tick past     *)
(*   the last chunk a player acked (kl) before that player is "stalled". A    *)
(*   stalled player contributes MISSING and must be handed the pending        *)
(*   checkpoint through the inbox (CheckpointStall) rather than Channel 0,    *)
(*   so a server that blocks Channel 0 cannot make it forfeit: the player     *)
(*   fetches the checkpoint from the inbox and acks there, or challenges.     *)
(*   R  redundancy: each window repeats the last R ticks (packet loss)        *)
(*                                                                         *)
(* Abstractions                                                           *)
(*   Signatures are perfect (Dolev-Yao): a signed record exists only if its   *)
(*   signer produced it; Byzantine parties only create records signed by      *)
(*   themselves and only attack honest players. Hashes are model values:      *)
(*   TrueHash(t) is the real state hash of tick t, ALT_HASH an equivocating   *)
(*   one, NO_HASH an absent one. The inbox is instantly consistent. Game      *)
(*   inputs are data-independent (CmdForTick). Byzantine actions are bounded   *)
(*   by MaxByzOps / MaxByzPlayerOps so that TLC's search is finite.           *)
(*                                                                         *)
(* Corrections forced by exhaustive TLC:                                   *)
(*   1. Commitments span 1..Checkpoint.tick (mid-chunk final close).        *)
(*   2. PlayerFetchInbox mirrors an already-signed Ack(k'>=k) to the inbox   *)
(*      (defeats the Channel-0 ack-drop stall).                             *)
(*   3. CkptContradiction (J2b): a published CheckpointStall is binding.    *)
(*   4. excused_ticks are fixed per stall interval; only on-time ticks      *)
(*      (t > server_tick) count as witnessed (J8).                         *)
(*   5. TailWindows submits only the server's ingestion ring used_windows.  *)
(*   6. Force inclusion (InboxInputs): every window is also posted to the   *)
(*      inbox and taken in by a server that honours it; a censoring server  *)
(*      leaves the post pending and a tick left MISSING despite a posted,   *)
(*      consistent window slashes it (J10).                                 *)
(***************************************************************************)
EXTENDS Naturals, Integers, Sequences, FiniteSets, TLC

CONSTANTS
  Players,        \* the players of the match, e.g. {p1, p2} (a player IS its slot)
  CmdA, CmdB,     \* two distinct command model values (one tick's input payload)
  K,              \* checkpoint interval: ticks per committed chunk (>= 1)
  U,              \* max_unacked_chunks: a player whose last acked chunk is kl is stalled once
                  \* the server ticks past TAllow(kl) = max(Warmup, K*(kl+U)) (>= 1)
  D,              \* forfeit_timeout_ticks: consecutive MISSING ticks that forfeit (>= 1)
  Warmup,         \* ticks that never count towards a forfeit (multiple of K, <= MaxTicks)
  MaxTicks,       \* total ticks of the match (multiple of K); reaching it ends the match
  R,              \* redundancy: each InputWindowPacket repeats the last R ticks (1..K)
  ProtestMin,     \* MISSING-but-sent ticks within one chunk that make the ack carry PROTEST
  StallPub,       \* how a stalled player gets its checkpoint: "NONE" = only Channel 0,
                  \* "INBOX" = the server publishes a CheckpointStall to the inbox,
                  \* "WITNESS" = "INBOX" and the witness may slash a player that drops inputs
                  \* it had witnessed (ExcessWitnessDrops)
  ByzServer,      \* TRUE: the server may perform the Byzantine server actions
  ByzPlayers,     \* the players allowed to perform the Byzantine player actions
  Lossy,          \* TRUE: NetDrop may drop InputWindowPackets in flight
  WitnessOn,      \* TRUE: witness mirroring: players also hand each signed window to an
                  \* independent WITNESS, which records the ticks it saw on time; the Judge may
                  \* then slash a player whose witnessed inputs settle as MISSING (see M, WT)
  InboxInputs,    \* TRUE: force inclusion: every window a player sends is also posted to the
                  \* ordered inbox; an honest server polls the inbox before processing a tick,
                  \* and a tick that settles MISSING although a consistent window covering it
                  \* was posted before that tick was processed slashes the server (J10)
  M,              \* witness slashing threshold: M witnessed ticks that settle as MISSING
  WT,             \* ... within any WT consecutive ticks slash the player at the Judge
  MaxByzOps,      \* bound on Byzantine server actions per behaviour (keeps BFS finite)
  MaxByzPlayerOps, \* bound on Byzantine player actions per behaviour
  SnapEvery,      \* signed receipt cadence: a SnapshotPacket every SnapEvery ticks (1..K)
  BadReplay       \* "none", or the one honest player whose local replay of the game
                  \* disagrees with every state_hash: it acks without vouching (NO_HASH)

(***************************************************************************)
(* Basic arithmetic & protocol helpers                                     *)
(***************************************************************************)
MAX2(a, b) == IF a >= b THEN a ELSE b
MIN2(a, b) == IF a <= b THEN a ELSE b

\* Commands, ticks and chunks. Ticks are 1-based; chunk k covers ChunkTicks(k) = K*(k-1)+1 .. K*k.
Cmds          == {CmdA, CmdB}
Ticks         == 1..MaxTicks
MaxChunks     == MaxTicks \div K
HonestPlayers == Players \ ByzPlayers
ChunkTicks(k) == (((k - 1) * K + 1) .. (k * K)) \cap Ticks
ChunkOf(t)    == ((t - 1) \div K) + 1
\* TAllow(kl): the last tick the server may process before a player whose last acked chunk
\* is kl counts as stalled; beyond it the player's inputs become MISSING and the server must
\* have published the pending checkpoint (chunk kl+1) to the player's inbox.
TAllow(kl)    == MAX2(Warmup, K * (kl + U))

\* Deterministic alternating command by tick parity (data-independent protocol;
\* adjacent ticks differ so off-by-one window indexing bugs are still caught
\* while avoiding 2^(N*MaxTicks) redundant data permutations).
CmdForTick(t) == IF (t % 2) = 1 THEN CmdA ELSE CmdB

ASSUME /\ CmdA # CmdB
       /\ K >= 1 /\ U >= 1 /\ D >= 1 /\ R >= 1 /\ R <= K
       /\ Warmup \in 0..MaxTicks /\ Warmup % K = 0 /\ MaxTicks % K = 0
       /\ SnapEvery \in 1..K
       /\ StallPub \in {"NONE", "INBOX", "WITNESS"}
  /\ BadReplay \in Players \cup {"none"}
       /\ ByzServer \in BOOLEAN
       /\ ByzPlayers \subseteq Players
       /\ Lossy \in BOOLEAN
       /\ WitnessOn \in BOOLEAN
  /\ InboxInputs \in BOOLEAN
  /\ InboxInputs => StallPub # "NONE"   \* force inclusion rides on the inbox
       /\ M >= 1 /\ WT >= 1 /\ MaxByzOps >= 0 /\ MaxByzPlayerOps >= 0

(* Value domains & message constructors (Dolev-Yao algebraic signatures)    *)
(*                                                                         *)
(* These records stand for the SIGNED wire messages (canonical bytes in the  *)
(* C codec). Their fields are exactly what the signature covers, so a record  *)
(* can only come into existence through an action of its signer.             *)
(*                                                                         *)
(* A processed tick's input is one of the player's commands; an unprocessed  *)
(* tick is NONE and a processed tick without an input is MISSING.            *)
(***************************************************************************)
LogEntry == {"NONE", "MISSING"} \cup Cmds

\* State hashes are model values: TrueHash(t) is the hash the honest server signs for
\* tick t; ALT_HASH marks an equivocating checkpoint (ByzServerEquivocate); NO_HASH is the
\* absence of a hash in an ack (a replaying client refuses to vouch for a wrong hash).
NO_HASH  == -1
ALT_HASH == -2
TrueHash(t) == t

\* InputWindowPacket signed by p: the commands of ticks base .. base+Len(cmds)-1.
Window(p, b, w) ==
  [kind |-> "WIN", signer |-> p, base |-> b, cmds |-> w]

WindowTicks(w) == w.base .. (w.base + Len(w.cmds) - 1)
WindowCmd(w, t) == w.cmds[t - w.base + 1]

\* SnapshotPacket (live receipt) signed by the server for player p: tick t, the set of
\* p's ticks <= t that were PRESENT, and the state hash.
Snap(p, t, S, h) ==
  [kind |-> "SNAP", to |-> p, tick |-> t, present |-> S, hash |-> h]

\* Checkpoint(k): the server's commitment to chunk k. present is the PER-CHUNK bitmap the
\* wire carries (bit i <-> tick K*(k-1)+1+i, ticks <= t_end); commits[p] binds every tick of
\* p in 1..t_end (earlier chunks through the chain, see Commit); hash is the state hash at
\* t_end; final marks the checkpoint that ends the match.
Ckpt(k, t_end, P, C, h, fin) ==
  [kind |-> "CKPT", chunk |-> k, tick |-> t_end, present |-> P, commits |-> C,
   hash |-> h, final |-> fin]

NoCkpt == [kind |-> "NONE"]

\* A checkpoint addressed to p travelling on Channel 0.
CkptMsg(p, c) ==
  [kind |-> "CKPT_MSG", to |-> p, ckpt |-> c]

\* CheckpointAck signed by p for chunk k: it echoes the commitment it verified (commit),
\* protests if the chunk dropped inputs p did send (protest), and vouches for the state
\* hash (hash = the checkpoint's hash when p replayed it locally, else NO_HASH).
Ack(p, k, t_end, c, pr, h) ==
  [kind |-> "ACK", signer |-> p, chunk |-> k, tick |-> t_end,
   commit |-> c, protest |-> pr, hash |-> h]

NoAck == [kind |-> "NONE"]

\* OPEN: the match is live or awaiting the Judge. SETTLED_*: the log is final, by path.
\* VOID_*: the match is void (stakes refunded); VOID_SERVER_FAULT also slashes the operator.
JudgeStates ==
  {"OPEN", "SETTLED_OPTIMISTIC", "SETTLED_ZK_COOP", "SETTLED_UNILATERAL",
   "VOID_SERVER_FAULT", "VOID_DISPUTED", "VOID_TIMEOUT"}

\* For each player, how the inbox orders the two things that can be on it: NONE (neither
\* yet), STALL_FIRST (a CheckpointStall was published before any challenge), CHALLENGE_FIRST
\* (the player challenged before any stall was published; sticky, see ForfeitVerdict).
InboxOrders == {"NONE", "STALL_FIRST", "CHALLENGE_FIRST"}
NoChal == [kind |-> "NONE"]
ChalRec(k, tick) == [kind |-> "CHAL", k |-> k, tick |-> tick]
InboxChals == {NoChal} \union [kind : {"CHAL"}, k : 0..MaxChunks, tick : 0..MaxTicks]

\* Datagrams (Channel 2); everything else is reliable (Channel 0) or on the inbox.
IsUnreliable(m) == m.kind \in {"WIN", "SNAP"}

(***************************************************************************)
(* State variables                                                         *)
(***************************************************************************)
VARIABLES
  \* Owned by the server:
  \*   server_tick     ticks processed so far                match_over, end_tick  the match ended at end_tick
  \*   forfeited[p]    p forfeited (D MISSING ticks, equivocation or witness slash)
  \*   consec_missing[p]  consecutive MISSING ticks of p so far (saturates at D)
  \*   canon_log[p][t] the server's canonical input of p at tick t
  \*   k_last[p]       last chunk p acked                  stalled[p]  p is past TAllow(k_last[p])
  \*   server_windows[p]  windows of p delivered to the server, not yet fully consumed
  \*   used_windows[p]    windows the server actually ingested a tick from (tail evidence)
  \*   server_receipted[p] ticks the server receipted PRESENT to p (signed snapshots)
  \*   issued_ckpts    checkpoints the server signed (real and equivocating)
  \*   best_ack[p]     the newest ack the server absorbed from p (the sealed chunk)
  \*   server_gone     the server crashed / stalled forever
  \*   withheld[p]     the server withheld a checkpoint from p (Byzantine)
  \* Owned by each player p:
  \*   sent[p][t], send_tick[p]  inputs p signed and the last tick it sent
  \*   k_acked[p]      last chunk p verified and acked     connected[p]  p is still connected
  \*   receipted[p]    ticks p saw PRESENT in signed snapshots
  \*   ckpts_recv[p]   checkpoints p holds: verified AND rejected ones (evidence)
  \*   protested[p]    p ever acked with PROTEST          equiv_proven[p]  the server holds two conflicting windows of p
  \*   issued_acks[p]  acks p signed
  \* The inbox (host-owned, total order per player; see ServerPublishStall / PlayerRecvSnap / PlayerFetchInbox):
  \*   inbox_stall[p]  the unresolved CheckpointStall published for p (NoCkpt if none)
  \*   inbox_order[p]  NONE / STALL_FIRST / CHALLENGE_FIRST, as the inbox recorded it
  \*   inbox_chal[p]   the challenge on record: NONE, or the claimed k and the server-signed
  \*                  snapshot tick it attached (a challenge without valid evidence is no
  \*                  evidence: CHALLENGE_FIRST only slashes when ChallengeValid holds)
  \*   inbox_ack[p]    the latest ack p posted to the inbox (NoAck if none)
  \*   inbox_inputs[p] the windows p posted to the inbox IN TIME (force inclusion): posted
  \*                  before the tick they were sent for was processed. A late post is no
  \*                  evidence for anything and is not kept.
  \*   inbox_mute[p]    TRUE once a Byzantine server has censored p: p's inbox posts are left
  \*                  pending (never taken in), which is what J10 punishes
  \* The witness: witness_ticks[p] ticks of p the witness saw on time; excused_ticks[p]
  \*   ticks p was frozen under a properly published stall (not the player's fault).
  \* The network: net  the set of in-flight messages (WIN, SNAP, CKPT_MSG, ACK).
  \* The Judge: judge_state, settled[p][t], settled_forfeit[p], tail_judged[p] (the windows the
  \*   Judge accepted as p's tail), judged_k_last[p] (the kl the verdict was based on),
  \*   server_slashed, and the budgets byz_ops / byz_p_ops.
  server_tick, match_over, end_tick, forfeited, consec_missing,
  canon_log, k_last, stalled, server_windows, used_windows,
  server_receipted, issued_ckpts, best_ack, server_gone,
  sent, send_tick, k_acked, connected, receipted, ckpts_recv, protested,
  issued_acks, equiv_proven,
  net, inbox_stall, inbox_order, inbox_chal, inbox_ack, inbox_inputs, witness_ticks, excused_ticks,
  judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
  server_slashed, withheld, snap_hold, inbox_mute, byz_ops, byz_p_ops
vars == <<
  server_tick, match_over, end_tick, forfeited, consec_missing,
  canon_log, k_last, stalled, server_windows, used_windows,
  server_receipted, issued_ckpts, best_ack, server_gone,
  sent, send_tick, k_acked, connected, receipted, ckpts_recv, protested,
  issued_acks, equiv_proven,
  net, inbox_stall, inbox_order, inbox_chal, inbox_ack, inbox_inputs, witness_ticks, excused_ticks,
  judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
  server_slashed, withheld, snap_hold, inbox_mute, byz_ops, byz_p_ops
>>

(***************************************************************************)
(* Helper predicates over state                                            *)
(***************************************************************************)
EmptyLog == [p \in Players |-> [t \in Ticks |-> "NONE"]]

\* Cumulative commitment over ticks 1..t_end. A real hash chain is PATH-DEPENDENT:
\* C(k) = H(C(k-1) || chunk_k) binds chunk j's entries as they were WHEN chunk j was
\* committed, so a later Byzantine edit of canon_log in an already-committed chunk does not
\* change the chain. Model that structurally: entries of earlier chunks come from the
\* previously issued (real) checkpoint record, entries of this chunk from the current log.
PrevRealCkpt(p, k) == CHOOSE c \in issued_ckpts : c.chunk = k - 1 /\ c.hash # ALT_HASH
Commit(p, k, t_end, log_p) ==
  [p |-> p, k |-> k, tick |-> t_end,
   entries |-> [t \in 1..t_end |->
                 IF t \in ChunkTicks(k) THEN log_p[t]
                 ELSE PrevRealCkpt(p, k).commits[p].entries[t]]]
\* The client's EXPECTED chain from its own sent log (per chunk: PRESENT ticks carry its
\* commands); equal to the server's record for an honest history.
ExpectedCommit(p, k, t_end, present) ==
  [p |-> p, k |-> k, tick |-> t_end,
   entries |-> [t \in 1..t_end |-> IF t \in present THEN sent[p][t] ELSE "MISSING"]]


MakeWindowSeq(sent_p, t, c) ==
  LET b == MAX2(1, t - R + 1)
      len == t - b + 1
  IN [i \in 1..len |-> IF b + i - 1 = t THEN c ELSE sent_p[b + i - 1]]

HasStallInInbox(p, kd) ==
  inbox_stall[p].kind = "CKPT" /\ inbox_stall[p].chunk = kd

HasInboxAck(p, k) ==
  inbox_ack[p].kind = "ACK" /\ inbox_ack[p].chunk >= k

\* A posted window agrees with the log it is cited against: on every tick of its span that the
\* log shows as played, it carries exactly that command (a conflicting window is no evidence)
PostedWindowConsistent(w, p, log) ==
  \A t2 \in WindowTicks(w) :
    (log[p][t2] \notin {"NONE", "MISSING"}) => WindowCmd(w, t2) = log[p][t2]

HasPendingStallAck(p) ==
  /\ inbox_stall[p].kind = "CKPT"
  /\ ~HasInboxAck(p, inbox_stall[p].chunk)
  /\ \/ (inbox_stall[p].chunk = k_acked[p] + 1 /\ inbox_stall[p] \notin ckpts_recv[p])
     \/ (\E a \in issued_acks[p] : a.chunk >= inbox_stall[p].chunk)

\* A challenge on record is evidence only if it attached a server-signed snapshot past TAllow
\* of the chunk it claims (the server was past T_allow(k) without delivering k+1) and that
\* chunk is the one the stall is about, or a later one (a server that "lost" the player's
\* latest ack judges the stall at a smaller kl and must not dodge the challenge). A bare or
\* stale challenge slashes nobody: for an honest server every snapshot a player can hold
\* while no stall is on record is at most TAllow of the chunk the player had acked, so a
\* Byzantine player can only "validate" a challenge for a chunk SMALLER than that, never >= kl.
ChallengeValid(p, kl) ==
  /\ inbox_chal[p].kind = "CHAL"
  /\ inbox_chal[p].k >= kl
  /\ inbox_chal[p].tick > TAllow(inbox_chal[p].k)

\* Witness threshold check (J7/J8): ticks frozen inside a properly published
\* stall interval (Stall before Challenge, before InboxAck) are excused
ExcessWitnessDrops(p, log) ==
  WitnessOn /\
  \E a \in Ticks :
    Cardinality({t \in (a .. MIN2(MaxTicks, a + WT - 1)) :
      /\ t \in witness_ticks[p]
      /\ log[p][t] = "MISSING"
      /\ t \notin excused_ticks[p]}) >= M

\* Witness censorship (J7): a player whose witnessed, on-time, unexcused inputs settle as
\* MISSING past the threshold is the server's fault whether or not that player was ever
\* forfeited: censoring D-1 ticks, letting one through and repeating must not escape the
\* slash just because it never reaches a forfeit. A player with an equivocation on record
\* is excluded: its conflicting windows are legitimately rejected as MISSING.
WitnessCensorship(log) ==
  \E p \in Players : /\ ~equiv_proven[p]
                       /\ ExcessWitnessDrops(p, log)

\* Tail windows submitted by server: windows covering at least one PRESENT tick in (K*kl, end]
\* and agreeing with every PRESENT tick of log[p]
TailWindows(p, kl, log) ==
  {w \in used_windows[p] :
     /\ (\E t \in WindowTicks(w) : t > K * kl /\ log[p][t] \notin {"NONE", "MISSING"})
     /\ (\A t \in WindowTicks(w) :
          (t > K * kl /\ log[p][t] \notin {"NONE", "MISSING"}) => WindowCmd(w, t) = log[p][t])}

\* Check whether two windows for p disagree on any shared tick
WindowsConflict(w1, w2) ==
  \E t \in WindowTicks(w1) \cap WindowTicks(w2) : WindowCmd(w1, t) # WindowCmd(w2, t)

(***************************************************************************)
(* Initial state                                                           *)
(***************************************************************************)
\* The post-join state: everyone connected, nothing signed yet, Judge OPEN. SessionOpen/
\* SessionJoin (the key exchange and the parameter barrier) precede tick 1 and are not modelled.
Init ==
  /\ server_tick      = 0
  /\ match_over       = FALSE
  /\ end_tick         = 0
  /\ forfeited        = [p \in Players |-> FALSE]
  /\ consec_missing   = [p \in Players |-> 0]
  /\ canon_log        = EmptyLog
  /\ k_last           = [p \in Players |-> 0]
  /\ stalled          = [p \in Players |-> FALSE]
  /\ server_windows   = [p \in Players |-> {}]
  /\ used_windows     = [p \in Players |-> {}]
  /\ server_receipted = [p \in Players |-> {}]
  /\ issued_ckpts     = {}
  /\ best_ack         = [p \in Players |-> NoAck]
  /\ server_gone      = FALSE
  /\ sent             = EmptyLog
  /\ send_tick        = [p \in Players |-> 0]
  /\ k_acked          = [p \in Players |-> 0]
  /\ connected        = [p \in Players |-> TRUE]
  /\ receipted        = [p \in Players |-> {}]
  /\ ckpts_recv       = [p \in Players |-> {}]
  /\ protested        = [p \in Players |-> FALSE]
  /\ issued_acks      = [p \in Players |-> {}]
  /\ equiv_proven     = [p \in Players |-> FALSE]
  /\ net              = {}
  /\ inbox_stall      = [p \in Players |-> NoCkpt]
  /\ inbox_order      = [p \in Players |-> "NONE"]
  /\ inbox_chal       = [p \in Players |-> NoChal]
  /\ inbox_ack        = [p \in Players |-> NoAck]
  /\ inbox_inputs     = [p \in Players |-> {}]
  /\ snap_hold        = [p \in Players |-> FALSE]
  /\ inbox_mute       = [p \in Players |-> FALSE]
  /\ witness_ticks    = [p \in Players |-> {}]
  /\ excused_ticks    = [p \in Players |-> {}]
  /\ judge_state      = "OPEN"
  /\ settled          = EmptyLog
  /\ settled_forfeit  = [p \in Players |-> FALSE]
  /\ tail_judged      = [p \in Players |-> {}]
  /\ judged_k_last    = [p \in Players |-> 0]
  /\ server_slashed   = FALSE
  /\ withheld         = [p \in Players |-> FALSE]
  /\ byz_ops          = 0
  /\ byz_p_ops        = 0

(***************************************************************************)
(* Type invariant                                                          *)
(***************************************************************************)
\* Domains of the scalar / set-valued variables. The record-typed variables (canon_log
\* entries, windows, checkpoints, acks) are constrained structurally by the actions
\* that produce them; TLC checks TypeOK on every state of the exhaustive configs.
TypeOK ==
  /\ server_tick \in 0..MaxTicks
  /\ match_over \in BOOLEAN
  /\ end_tick \in 0..MaxTicks
  /\ forfeited \in [Players -> BOOLEAN]
  /\ consec_missing \in [Players -> 0..D]
  /\ canon_log \in [Players -> [Ticks -> LogEntry]]
  /\ k_last \in [Players -> 0..MaxChunks]
  /\ stalled \in [Players -> BOOLEAN]
  /\ server_receipted \in [Players -> SUBSET Ticks]
  /\ server_gone \in BOOLEAN
  /\ sent \in [Players -> [Ticks -> (Cmds \cup {"NONE"})]]
  /\ send_tick \in [Players -> 0..MaxTicks]
  /\ k_acked \in [Players -> 0..MaxChunks]
  /\ connected \in [Players -> BOOLEAN]
  /\ receipted \in [Players -> SUBSET Ticks]
  /\ protested \in [Players -> BOOLEAN]
  /\ equiv_proven \in [Players -> BOOLEAN]
  /\ inbox_order \in [Players -> InboxOrders]
  /\ inbox_chal  \in [Players -> InboxChals]
  /\ \A p \in Players : \A w \in inbox_inputs[p] : /\ w.kind = "WIN" /\ w.signer = p /\ w.base + Len(w.cmds) - 1 <= MaxTicks
  /\ snap_hold \in [Players -> BOOLEAN]
  /\ inbox_mute \in [Players -> BOOLEAN]
  /\ witness_ticks \in [Players -> SUBSET Ticks]
  /\ excused_ticks \in [Players -> SUBSET Ticks]
  /\ judge_state \in JudgeStates
  /\ settled \in [Players -> [Ticks -> LogEntry]]
  /\ settled_forfeit \in [Players -> BOOLEAN]
  /\ judged_k_last \in [Players -> 0..MaxChunks]
  /\ server_slashed \in BOOLEAN
  /\ withheld \in [Players -> BOOLEAN]
  /\ byz_ops \in 0..MaxByzOps
  /\ byz_p_ops \in 0..MaxByzPlayerOps

(***************************************************************************)
(* Honest Player Actions                                                   *)
(*                                                                         *)
(* An honest player p runs the client: it paces its inputs to the server    *)
(* clock (at most one tick ahead), verifies everything it receives against   *)
(* what it signed, keeps rejected records as evidence, and answers stalls    *)
(* through the inbox.                                                      *)
(***************************************************************************)

\* PlayerSendInput: sign and send the window for tick t = send_tick+1, repeating the last R
\* ticks (so a lost datagram is healed by the next one). Pacing: t >= server_tick (never
\* send for a tick already processed) and t <= server_tick+1 (at most one tick ahead). With
\* InboxInputs the window is ALSO posted to the ordered inbox (force inclusion).
\* With WitnessOn the window ALSO reaches the server directly (the witness path is reliable
\* and fast) and its ticks beyond server_tick count as witnessed on time.
PlayerSendInput(p) ==
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ LET t == send_tick[p] + 1
         c == CmdForTick(t)
         w == Window(p, MAX2(1, t - R + 1), MakeWindowSeq(sent[p], t, c))
     IN /\ t <= MaxTicks
        /\ t >= server_tick
        /\ t <= server_tick + 1
        /\ send_tick' = [send_tick EXCEPT ![p] = t]
        /\ sent' = [sent EXCEPT ![p][t] = c]
        /\ IF WitnessOn \/ (InboxInputs /\ ~inbox_mute[p])
           THEN \* A server that honours the inbox takes a posted window in before processing
                \* any further tick (its obligation, fairly met: D ticks are much longer than an
                \* inbox round trip), so posting and ingesting coincide here. Dual-path witness
                \* forwarding is likewise reliable and fast. Only ticks not yet processed
                \* (t > server_tick) count as witnessed-on-time; late ticks are the sender's fault.
                /\ witness_ticks' = [witness_ticks EXCEPT ![p] =
                     @ \cup {tt \in WindowTicks(w) : tt > server_tick /\ WitnessOn}]
                /\ server_windows' = [server_windows EXCEPT ![p] = @ \cup {w}]
                /\ equiv_proven' = [equiv_proven EXCEPT ![p] =
                     @ \/ (\E w2 \in (server_windows[p] \cup used_windows[p]) : WindowsConflict(w, w2))]
                /\ net' = IF WitnessOn THEN net ELSE net \cup {w}
           ELSE /\ witness_ticks' = witness_ticks
                /\ server_windows' = server_windows
                /\ equiv_proven' = equiv_proven
                /\ net' = net \cup {w}
        \* Force inclusion: the same window is also on the ordered inbox. Pacing posts the window
        \* for tick t at server_tick t-1 or t; only a post made before tick t is processed
        \* (server_tick < t) can be evidence that the server dropped t (J10), so only that one is
        \* kept. A censoring server (inbox_mute) is the one that leaves it pending.
        /\ IF /\ InboxInputs
              /\ server_tick < t
           THEN inbox_inputs' = [inbox_inputs EXCEPT ![p] = @ \cup {w}]
           ELSE inbox_inputs' = inbox_inputs
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, k_acked, connected,
      receipted, ckpts_recv, protested, issued_acks, inbox_stall, inbox_order, inbox_chal, inbox_ack,
      excused_ticks, judge_state, settled, settled_forfeit, tail_judged, judged_k_last, server_slashed,
      withheld, byz_ops, byz_p_ops, snap_hold, inbox_mute
     >>

\* PlayerRecvSnap: receive a signed receipt. Its present set is added to the player's own
\* receipt evidence (a later settlement that drops a receipted tick is a contradiction), and
\* newer snapshots supersede older ones still in flight. Challenge: when the server is past
\* TAllow for the chunk the player is waiting on, the player has not even seen that
\* checkpoint, and no stall is on record, the player posts a StallChallenge FIRST; the Judge
\* later slashes a server that publishes the stall only after this challenge.
PlayerRecvSnap(p) ==
  /\ judge_state = "OPEN"
  /\ connected[p]
  /\ \E s \in net :
       /\ s.kind = "SNAP"
       /\ s.to = p
       \* Discard older in-flight snapshots superseded by s (UDP seq ordering)
       /\ net' = net \ {m \in net : m.kind = "SNAP" /\ m.to = p /\ m.tick <= s.tick}
       /\ receipted' = [receipted EXCEPT ![p] = @ \cup s.present]
       \* the challenge carries the snapshot that justifies it: the claimed chunk and s itself
       /\ IF /\ StallPub # "NONE"
             /\ s.tick > TAllow(k_acked[p])
             /\ ~(\E c \in ckpts_recv[p] : c.chunk = k_acked[p] + 1)
             /\ inbox_order[p] = "NONE"
          THEN /\ inbox_order' = [inbox_order EXCEPT ![p] = "CHALLENGE_FIRST"]
               /\ inbox_chal'  = [inbox_chal EXCEPT ![p] = ChalRec(k_acked[p], s.tick)]
          ELSE /\ inbox_order' = inbox_order
               /\ inbox_chal'  = inbox_chal
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, ckpts_recv, protested, issued_acks, equiv_proven, inbox_stall,
      inbox_ack, witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged,
      judged_k_last, server_slashed, withheld, byz_ops, byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

\* CkptValidForPlayer: what a client checks before acking checkpoint c.
\*  - forgeryFree: every tick c marks PRESENT was really sent by p, and the commitment
\*    equals the chain p computes from its own sent inputs (ExpectedCommit) over every
\*    PRESENT tick of c and of the checkpoints p accepted before (PriorPresent): the
\*    commitment is cumulative, so the expected entries span all earlier chunks too.
\*  - receiptsConsistent: c must not mark MISSING a tick of this chunk that the server
\*    itself receipted PRESENT to p.
\* Per-chunk presence is used because the wire carries a per-chunk bitmap (a rejected
\* checkpoint never advances k_acked, so nothing is ever verified on top of a rejected one).
PriorPresent(p) == UNION {c.present[p] : c \in ckpts_recv[p]}

CkptValidForPlayer(p, c) ==
  LET covered == 1..c.tick
      expectedEntries ==
        [t \in covered |->
           IF t \in (c.present[p] \cup PriorPresent(p)) THEN sent[p][t] ELSE "MISSING"]
      forgeryFree ==
        /\ \A t \in c.present[p] \cap covered : sent[p][t] # "NONE"
        /\ c.commits[p] = ExpectedCommit(p, c.chunk, c.tick, c.present[p] \cup PriorPresent(p))
      receiptsConsistent ==
        (receipted[p] \cap ChunkTicks(c.chunk) \cap covered) \subseteq c.present[p]
  IN forgeryFree /\ receiptsConsistent

\* The ack p signs for a valid checkpoint c. PROTEST when the chunk dropped at least
\* ProtestMin ticks that p did send, and on every later ack once p has protested: a player
\* that saw its inputs censored in an early chunk does not vouch for the final state by
\* acking the last chunk cleanly (the match may still settle, but never optimistically).
\* ackHash: a full client that replays the game vouches for the state hash only if c's hash
\* is the true one; an equivocating checkpoint is acked with NO_HASH.
MakePlayerAck(p, c) ==
  LET chunkSpan == ChunkTicks(c.chunk) \cap (1..c.tick)
      missingSent ==
        {t \in chunkSpan : t \notin c.present[p] /\ sent[p][t] # "NONE"}
      protest == protested[p] \/ Cardinality(missingSent) >= ProtestMin
      \* A full client that replays the game vouches for the state hash only when c's hash
      \* is the true one; an equivocating checkpoint is acked with NO_HASH.
      \* a full client vouches for the state hash only when the checkpoint's hash is the true
      \* one AND its own replay agrees; an honest client whose game state diverged (BadReplay)
      \* withholds, and the close downgrades from OPTIMISTIC to ZK_COOP (the bad-replay scenario)
      ackHash == IF (c.hash = TrueHash(c.tick)) /\ (p # BadReplay) THEN c.hash ELSE NO_HASH
  IN Ack(p, c.chunk, c.tick, c.commits[p], protest, ackHash)

\* PlayerRecvCkpt: receive the NEXT checkpoint (chunk k_acked+1) on Channel 0. Valid ->
\* ack it (the ack travels back on Channel 0). Invalid (forgery or receipt contradiction)
\* -> no ack; c is kept as evidence, and the next chunk can never be accepted on top of it,
\* so the match ends in a unilateral close where the Judge sees c.
PlayerRecvCkpt(p) ==
  /\ judge_state = "OPEN"
  /\ connected[p]
  /\ \E m \in net :
       /\ m.kind = "CKPT_MSG"
       /\ m.to = p
       /\ m.ckpt.chunk = k_acked[p] + 1
       /\ LET c == m.ckpt
          IN /\ ckpts_recv' = [ckpts_recv EXCEPT ![p] = @ \cup {c}]
             /\ IF CkptValidForPlayer(p, c)
                THEN LET a == MakePlayerAck(p, c)
                     IN /\ k_acked' = [k_acked EXCEPT ![p] = c.chunk]
                        /\ protested' = [protested EXCEPT ![p] = @ \/ a.protest]
                        /\ issued_acks' = [issued_acks EXCEPT ![p] = @ \cup {a}]
                        /\ net' = (net \ {m}) \cup {a}
                ELSE \* Forgery or receipt contradiction detected live: refuse ack, keep c as evidence
                     /\ k_acked' = k_acked
                     /\ protested' = protested
                     /\ issued_acks' = issued_acks
                     /\ net' = net \ {m}
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, connected, receipted, equiv_proven, inbox_stall, inbox_order, inbox_chal, inbox_ack,
      witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
      server_slashed, withheld, byz_ops, byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

\* PlayerFetchInbox: respond to the CheckpointStall published for p.
\*  - if p already holds an ack for a chunk >= the stalled one, mirror it to the inbox
\*    (defeats a server that drops the Channel-0 ack to keep p stalled);
\*  - else verify the embedded checkpoint and post a fresh InboxAck (or reject it, keeping
\*    it as evidence, if it is forged or contradicts p's receipts).
\* Enabled only while the stall is pending for p (HasPendingStallAck).
PlayerFetchInbox(p) ==
  /\ judge_state = "OPEN"
  /\ connected[p]
  /\ StallPub # "NONE"
  /\ HasPendingStallAck(p)
  /\ IF \E a \in issued_acks[p] : a.chunk >= inbox_stall[p].chunk
     THEN LET a == CHOOSE x \in issued_acks[p] :
                     x.chunk >= inbox_stall[p].chunk
                     /\ \A y \in issued_acks[p] : y.chunk >= inbox_stall[p].chunk => x.chunk >= y.chunk
          IN /\ inbox_ack' = [inbox_ack EXCEPT ![p] = a]
             /\ ckpts_recv' = ckpts_recv
             /\ k_acked' = k_acked
             /\ protested' = protested
             /\ issued_acks' = issued_acks
     ELSE LET c == inbox_stall[p]
          IN /\ ckpts_recv' = [ckpts_recv EXCEPT ![p] = @ \cup {c}]
             /\ IF CkptValidForPlayer(p, c)
                THEN LET a == MakePlayerAck(p, c)
                     IN /\ k_acked' = [k_acked EXCEPT ![p] = c.chunk]
                        /\ protested' = [protested EXCEPT ![p] = @ \/ a.protest]
                        /\ issued_acks' = [issued_acks EXCEPT ![p] = @ \cup {a}]
                        /\ inbox_ack' = [inbox_ack EXCEPT ![p] = a]
                ELSE /\ k_acked' = k_acked
                     /\ protested' = protested
                     /\ issued_acks' = issued_acks
                     /\ inbox_ack' = inbox_ack
    \* The in-transit Channel-0 copy of the embedded checkpoint (if any) stays in net: the
  \* transport is the host's; PlayerRecvCkpt ignores it later because its chunk is <= k_acked.
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, connected, receipted, equiv_proven, net, inbox_stall, inbox_order, inbox_chal,
      witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
      server_slashed, withheld, byz_ops, byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

(***************************************************************************)
(* Network Actions                                                         *)
(*                                                                         *)
(* The transport is the host's; the spec only models what it can do to a   *)
(* message: deliver it, or (for datagrams, when Lossy) drop it. Reliable    *)
(* traffic and inbox posts are never dropped.                               *)
(***************************************************************************)

\* Deliver a player InputWindowPacket from net to the server. The server keeps every
\* delivered window (several may cover a tick) and checks each against the ones it already
\* holds: two windows of the same player disagreeing on a tick are an equivocation proof.
NetDeliverWin ==
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ \E m \in net :
       /\ m.kind = "WIN"
       /\ net' = net \ {m}
       /\ server_windows' = [server_windows EXCEPT ![m.signer] = @ \cup {m}]
       /\ equiv_proven' = [equiv_proven EXCEPT ![m.signer] =
            @ \/ (\E w2 \in (server_windows[m.signer] \cup used_windows[m.signer]) : WindowsConflict(m, w2))]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, inbox_stall, inbox_order, inbox_chal,
      inbox_ack, witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged,
      judged_k_last, server_slashed, withheld, byz_ops, byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

\* Drop an unreliable WIN packet when Lossy = TRUE
\* (unreceived SNAPs are already freely skipped/superseded without needing a separate drop state)
NetDrop ==
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ Lossy
  /\ \E m \in net :
       /\ m.kind = "WIN"
       /\ net' = net \ {m}
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state,
      settled, settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops,
      byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

(***************************************************************************)
(* Server Actions                                                          *)
(*                                                                         *)
(* The server executes ticks (ServerAdvanceTick), absorbs acks              *)
(* (ServerRecvAck) and, before a player freezes, publishes the pending      *)
(* checkpoint to that player's inbox (ServerPublishStall).                  *)
(***************************************************************************)

\* ServerPublishStall: once the server reaches TAllow(k_last[p]) it publishes, for the
\* player p, the checkpoint p is still waiting on (chunk k_last[p]+1) into p's inbox slot.
\* This is what lets a stalled player recover when Channel 0 is blocked: it fetches the
\* checkpoint from the inbox and acks there (PlayerFetchInbox). The inbox records whether
\* the stall or a challenge came first (inbox_order), which decides the forfeit verdict.
ServerPublishStall(p) ==
  \* State-space reduction (sound): a Byzantine server never publishes a stall to a Byzantine
  \* player. Stalls are per player, so nothing a Byzantine player does with one can affect an
  \* honest player's outcome; without this reduction BothByz grows beyond 100M distinct
  \* states without converging (52.7M distinct / 35 min with it). The honest server publishes
  \* to everyone.
  /\ (~ByzServer \/ p \in HonestPlayers)
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ StallPub # "NONE"
  /\ server_tick >= TAllow(k_last[p])
  /\ LET kd == k_last[p] + 1
     IN /\ \E c \in issued_ckpts : c.chunk = kd /\ c.hash # ALT_HASH
        /\ ~HasStallInInbox(p, kd)
        /\ LET c == CHOOSE ck \in issued_ckpts : ck.chunk = kd /\ ck.hash # ALT_HASH
           IN /\ inbox_stall' = [inbox_stall EXCEPT ![p] = c]
              /\ inbox_order' =
                   IF inbox_order[p] = "NONE"
                   THEN [inbox_order EXCEPT ![p] = "STALL_FIRST"]
                   ELSE inbox_order
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net,
      inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled, settled_forfeit,
      tail_judged, judged_k_last, server_slashed, withheld, byz_ops, byz_p_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

\* ServerRecvAck: absorb the newest ack of some player, from Channel 0 or from the inbox.
\* Advancing k_last[p] to the acked chunk: un-stalls p, prunes p's windows that only cover
\* acked ticks, remembers the ack as the sealed chunk (best_ack), drops p's stale acks from
\* net, and clears a published stall the ack resolves (STALL_FIRST resets to NONE; a
\* CHALLENGE_FIRST fault on record is never forgotten).
ServerRecvAck ==
  /\ judge_state = "OPEN"
  /\ ~server_gone
  /\ LET netAcks   == {m \in net : m.kind = "ACK"}
         inboxAcks == {inbox_ack[p] : p \in {q \in Players : inbox_ack[q].kind = "ACK"}}
         allAcks   == netAcks \cup inboxAcks
     IN \E a \in allAcks :
          /\ a.chunk > k_last[a.signer]
          /\ LET p == a.signer
                 newKL == a.chunk
                 cur == best_ack[p]
             IN /\ k_last' = [k_last EXCEPT ![p] = newKL]
                /\ stalled' = [stalled EXCEPT ![p] = FALSE]
                /\ server_windows' = [server_windows EXCEPT ![p] =
                     {w \in @ : \E t \in WindowTicks(w) : t > K * newKL}]
                /\ used_windows' = [used_windows EXCEPT ![p] =
                     {w \in @ : \E t \in WindowTicks(w) : t > K * newKL}]
                /\ best_ack' =
                     IF cur.kind = "NONE" \/ newKL > cur.chunk
                     THEN [best_ack EXCEPT ![p] = a]
                     ELSE best_ack
                /\ net' = {m \in net : ~(m.kind = "ACK" /\ m.signer = p /\ m.chunk <= newKL)}
                \* Clear resolved stall from inbox (preserve CHALLENGE_FIRST fault if it occurred)
                /\ IF inbox_stall[p].kind = "CKPT" /\ inbox_stall[p].chunk <= newKL
                   THEN /\ inbox_stall' = [inbox_stall EXCEPT ![p] = NoCkpt]
                        /\ inbox_order' =
                             IF inbox_order[p] = "STALL_FIRST"
                             THEN [inbox_order EXCEPT ![p] = "NONE"]
                             ELSE inbox_order
                   ELSE /\ inbox_stall' = inbox_stall
                        /\ inbox_order' = inbox_order
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, server_receipted,
      issued_ckpts, server_gone, sent, send_tick, k_acked, connected, receipted, ckpts_recv, protested,
      issued_acks, equiv_proven, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops, byz_p_ops,
      inbox_chal, inbox_inputs, snap_hold, inbox_mute
     >>

\* The windows of p that can supply tick t: they cover t and agree with every earlier tick
\* of p that was already committed to the log (a window that disagrees is stale or an
\* equivocation and must not rewrite history).
ConsistentWindows(p, t) ==
  {w \in server_windows[p] :
     /\ t \in WindowTicks(w)
     /\ \A t0 \in WindowTicks(w) :
          (t0 < t /\ canon_log[p][t0] \notin {"NONE", "MISSING"}) =>
            WindowCmd(w, t0) = canon_log[p][t0]}

\* ServerAdvanceTick: process tick t = server_tick + 1. In order:
\*  1. preconditions: honest players have sent tick t; an honest server has published every
\*     due stall and polled the inbox (acks, and with InboxInputs every posted window);
\*     connected honest players one MISSING tick away from a forfeit have answered their
\*     stall (inbox synchrony);
\*  2. per player, choose a consistent window covering t and record its command, or MISSING
\*     (always MISSING for a stalled player);
\*  3. count consecutive MISSING ticks; D of them (or an equivocation / witness proof)
\*     forfeit the player; a non-zero game outcome from the host ends the match;
\*  4. sign the receipt (SnapshotPacket) for every player and, on a chunk boundary or at
\*     the end, the Checkpoint committing the chunk (final if the match is over);
\*  5. expire windows whose ticks have all passed, retransmit the newest un-acked checkpoint,
\*     and update the inbox bookkeeping (excused ticks).
ServerAdvanceTick ==
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ server_tick < MaxTicks
  /\ LET t == server_tick + 1
     IN
        \* Connected honest players have sent tick t's input by the time it is processed
        \* (the packet may still be delayed in net, dropped by NetDrop, or censored).
        /\ \A p \in HonestPlayers : connected[p] => send_tick[p] >= t
        \* Honest server preconditions:
        \*  (1) publish Stall before entering ACK_STALLED
        \*  (2) poll InboxAck before advancing tick (lifts stall immediately on inbox ack)
        /\ (~ByzServer /\ StallPub # "NONE") =>
             \A p \in Players :
               /\ (t > TAllow(k_last[p]) => HasStallInInbox(p, k_last[p] + 1))
               /\ ~(inbox_ack[p].kind = "ACK" /\ inbox_ack[p].chunk > k_last[p])
        \* Inbox synchrony assumption (D ticks are much longer than an inbox round trip):
        \* a connected honest player one MISSING tick away from a forfeit has already answered
        \* any published stall before that tick is processed.
        /\ StallPub # "NONE" =>
             \A p \in HonestPlayers :
               (connected[p] /\ t > Warmup /\ consec_missing[p] = D - 1) =>
                 ~HasPendingStallAck(p)
        \* Force inclusion needs no precondition here: a server that honours the inbox took
        \* every posted window in at posting time (PlayerSendInput); one that censors (inbox_mute)
        \* leaves it pending and is slashed for the MISSING tick (J10).
        \*  4. sign the receipt (SnapshotPacket) for every player and, on a chunk boundary
        \*     or at the end, the Checkpoint committing the chunk.
        /\ LET
             \* a player is frozen once the clock passes TAllow of its last acked chunk
             isStalled == [p \in Players |-> t > TAllow(k_last[p])]
             \* the window supplying t (any consistent one; they agree on t)
             chosenWin == [p \in Players |->
               IF ~isStalled[p] /\ ConsistentWindows(p, t) # {}
               THEN CHOOSE x \in ConsistentWindows(p, t) : TRUE
               ELSE NoAck]
             newEntry == [p \in Players |->
               IF chosenWin[p].kind # "NONE" THEN WindowCmd(chosenWin[p], t)
               ELSE "MISSING"]
             newLog == [p \in Players |-> [canon_log[p] EXCEPT ![t] = newEntry[p]]]
             \* the forfeit counter saturates at D; warmup ticks never count
             newConsec == [p \in Players |->
               IF t <= Warmup THEN 0
               ELSE IF newEntry[p] = "MISSING" THEN MIN2(D, consec_missing[p] + 1)
               ELSE 0]
             \* a player forfeits on D MISSING ticks, a proven equivocation, or a witness slash
             newForf == [p \in Players |->
               forfeited[p] \/ equiv_proven[p] \/ (newConsec[p] >= D)]
             \* the match ends at MaxTicks, on any forfeit, or when the host's game ends (oc # 0)
             overWith(oc) == (t = MaxTicks) \/ (\E p \in Players : newForf[p]) \/ (oc # 0)
             \* a checkpoint is issued every K ticks and at the end (final)
             emitCkptWith(oc) == (t % K = 0) \/ overWith(oc)
             k == ChunkOf(t)
             \* receipt: every tick of p so far that is PRESENT
             presMap == [p \in Players |-> {tt \in 1..t : newLog[p][tt] \notin {"NONE", "MISSING"}}]
             chunkPresent == [p \in Players |-> {tt \in ChunkTicks(k) \cap (1..t) : newLog[p][tt] \notin {"NONE", "MISSING"}}]
             ckptRecWith(oc) == Ckpt(
               k, t,
               chunkPresent,
               [p \in Players |-> Commit(p, k, t, newLog[p])],
               TrueHash(t),
               overWith(oc))
             ckptMsgsWith(oc) == IF emitCkptWith(oc) THEN {CkptMsg(p, ckptRecWith(oc)) : p \in Players} ELSE {}
             \* Live SnapshotPacket receipts: every player at the signed cadence (SnapEvery),
             \* plus every tick a player is frozen so it observes `stalled` and can challenge.
             \* snapshots go to every player due one, except those the server holds back
             snapMsgs == {Snap(p, t, presMap[p], TrueHash(t)) :
                            p \in {q \in Players :
                              ((t % SnapEvery = 0) \/ isStalled[q]) /\ ~snap_hold[q]}}
             \* Expire undelivered non-equivocating WINs whose ticks have all already passed (<= t),
             \* and replace any superseded undelivered SNAP for players receiving a newer SNAP
             snapRecipients == {m.to : m \in snapMsgs}
             \* Reliable delivery of the checkpoint: every RetxPeriod ticks the server
             \* re-sends the newest issued checkpoint for k_last[p]+1 if it is older than t. A
             \* packet still in flight is absorbed by the set; one already delivered re-enters net.
             RetxPeriod == IF K >= 2 THEN K \div 2 ELSE 1
             \* A server that has withheld a checkpoint from p does not retransmit to p either.
             \* A retransmission of a record p already holds (accepted, or rejected and kept as
             \* evidence: c \in ckpts_recv[p]) is received and discarded; its only effect is on
             \* `net`, so it is left out of the model (otherwise the dup receives interleave with
             \* every other step and the exhaustive state space grows tenfold for no coverage).
             retxCkpts(p) == IF withheld[p] THEN {} ELSE {c \in issued_ckpts :
                                 /\ c.chunk = k_last[p] + 1
                                 /\ c.hash # ALT_HASH
                                 /\ c.tick < t
                                 /\ c \notin ckpts_recv[p]}
             retxMsgs ==
               IF t % RetxPeriod # 0 THEN {}
               ELSE UNION {({[kind |-> "CKPT_MSG", to |-> p, ckpt |-> ck] : ck \in retxCkpts(p)}) :
                             p \in Players}
             prunedNet ==
               {m \in net :
                  /\ ~(m.kind = "WIN"
                       /\ m.cmds[1] = CmdForTick(m.base)
                       /\ (m.base + Len(m.cmds) - 1) <= t)
                  /\ ~(m.kind = "SNAP" /\ m.to \in snapRecipients)}
           \* outcome is the host's game result (0 == RUNNING, non-zero ends the match).
           IN /\ \E outcome \in {-1, 0, 1} :
               ( /\ server_tick'      = t
               /\ canon_log'        = newLog
               /\ stalled'          = isStalled
               /\ server_windows'   = [p \in Players |->
                    {w \in server_windows[p] : (w.base + Len(w.cmds) - 1) > t}]
               /\ used_windows'     = [p \in Players |->
                    IF chosenWin[p].kind # "NONE"
                    THEN used_windows[p] \cup {chosenWin[p]}
                    ELSE used_windows[p]]
               /\ consec_missing'   = newConsec
               /\ forfeited'        = newForf
               /\ match_over'       = overWith(outcome)
               /\ end_tick'         = (IF overWith(outcome) THEN t ELSE 0)
               /\ server_receipted' = [p \in Players |-> server_receipted[p] \cup presMap[p]]
               /\ issued_ckpts'     = (IF emitCkptWith(outcome) THEN issued_ckpts \cup {ckptRecWith(outcome)} ELSE issued_ckpts)
               /\ net'              = (prunedNet \cup ckptMsgsWith(outcome) \cup snapMsgs \cup retxMsgs)
               \* a tick p spends frozen under a properly published, unanswered, unchallenged
               \* stall is excused from the witness slash (J8): the stall, not p, caused it.
               \* A challenge on record blocks the excuse only if it is valid for this stall: a
               \* bare (fake) challenge neither slashes nor un-excuses.
               /\ excused_ticks'    = [p \in Players |->
                    IF /\ isStalled[p]
                    /\ StallPub # "NONE"
                    /\ HasStallInInbox(p, k_last[p] + 1)
                    /\ (inbox_order[p] = "STALL_FIRST"
                         \/ (inbox_order[p] = "CHALLENGE_FIRST" /\ ~ChallengeValid(p, k_last[p])))
                    /\ ~HasInboxAck(p, k_last[p] + 1)
                    THEN excused_ticks[p] \cup {t}
                    ELSE excused_ticks[p]])
  /\ UNCHANGED <<
      k_last, best_ack, server_gone, sent, send_tick, k_acked, connected, receipted, ckpts_recv,
      protested, issued_acks, equiv_proven, inbox_stall, inbox_order, inbox_chal, inbox_ack,
      witness_ticks, judge_state, settled, settled_forfeit, tail_judged, judged_k_last, server_slashed,
      withheld, byz_ops, byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

(***************************************************************************)
(* Byzantine Server Actions (gated by ByzServer)                           *)
(*                                                                         *)
(* A Byzantine server can do anything to its own records and to the        *)
(* traffic, but cannot forge a player's signature. Each action below is    *)
(* one attack, paired with the mechanism that must hold against it:        *)
(*                                                                         *)
(*   Forge        write a command p never sent into a chunk not yet        *)
(*                committed -> caught live by CkptValidForPlayer (p keeps   *)
(*                the forged checkpoint as evidence and never acks on top   *)
(*                of it); at the Judge every candidate log contradicts that *)
(*                checkpoint (J2b).                                          *)
(*   RetroDrop    mark a tick p did send MISSING after receipting it        *)
(*                PRESENT -> a signed receipt contradicting the log (J3)     *)
(*                and a committed checkpoint disagreeing with it (J2b).      *)
(*   Equivocate   send a second, different checkpoint for the same chunk     *)
(*                -> two honest holders of different records (J2); a client  *)
(*                acks an equivocating hash only with NO_HASH.                *)
(*   WithholdCkpt drop the un-acked checkpoint in transit to p and stop      *)
(*                retransmitting to p (retxCkpts) -> p freezes, but the stall *)
(*                machinery makes it DISPUTED or SLASH, never a            *)
(*                clean forfeit (NoMaliciousStallForfeit).                    *)
(*   LiveCensor   drop a delivered window of p before its unprocessed ticks  *)
(*                are consumed -> same as WithholdCkpt from p's point of     *)
(*                view; with WitnessOn the witnessed ticks count against p   *)
(*                only if p really dropped them.                              *)
(*   StallForever crash -> JudgeTimeoutVoid: everyone refunds.                *)
(*                                                                         *)
(* Faults target honest players only: a fault against a fellow Byzantine    *)
(* player is not an attack on the protocol.                                 *)
(***************************************************************************)

\* Forge: write a command c p never sent into canon_log for a tick of a chunk that has not
\* been committed yet (so the forged command gets committed as if p had sent it).
ByzServerForge(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ server_tick > 0
  /\ \E t \in 1..server_tick, c \in Cmds :
       /\ ~(\E ck \in issued_ckpts : ck.chunk = ChunkOf(t))
       /\ c # sent[p][t]
       /\ canon_log[p][t] # c
       /\ canon_log' = [canon_log EXCEPT ![p][t] = c]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, k_last, stalled, server_windows,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net, inbox_stall,
      inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_p_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

\* RetroDrop: after receipting tick t of p as PRESENT (p may have seen the receipt), mark
\* it MISSING in the canonical log, as if p's input had never arrived.
ByzServerRetroDrop(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ \E t \in server_receipted[p] :
       /\ canon_log[p][t] = sent[p][t]
       /\ canon_log[p][t] \notin {"NONE", "MISSING"}
       /\ canon_log' = [canon_log EXCEPT ![p][t] = "MISSING"]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, k_last, stalled, server_windows,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net, inbox_stall,
      inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_p_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

\* Equivocate: send honest player p a second checkpoint for a chunk already issued, equal
\* to the real one except for its state hash (ALT_HASH). Two honest holders comparing
\* records see exactly that difference (J2); a client acks an equivocating hash only with
\* NO_HASH. A Byzantine server may also equivocate on the final checkpoint after the match.
ByzServerEquivocate(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~server_gone
  /\ \E c \in issued_ckpts :
       /\ (~match_over \/ c.final)
       /\ LET alt == [c EXCEPT !.hash = ALT_HASH]
              msg == CkptMsg(p, alt)
          IN /\ alt \notin issued_ckpts
             /\ issued_ckpts' = issued_ckpts \cup {alt}
             /\ net' = net \cup {msg}
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, best_ack, server_gone, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, inbox_stall, inbox_order,
      inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled, settled_forfeit,
      tail_judged, judged_k_last, server_slashed, withheld, byz_p_ops, inbox_inputs, snap_hold,
      inbox_mute
     >>

\* WithholdCkpt: remove the un-acked, non-final checkpoint of chunk k_acked+1 in transit to
\* honest player p, and stop retransmitting to p from now on. p cannot progress on Channel 0
\* and freezes unless the inbox path rescues it.
ByzServerWithholdCkpt(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ \E m \in net :
       /\ m.kind = "CKPT_MSG"
       /\ m.to = p
       /\ ~m.ckpt.final
       /\ m.ckpt.chunk > k_acked[p]
       /\ net' = net \ {m}
       /\ withheld' = [withheld EXCEPT ![p] = TRUE]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state,
      settled, settled_forfeit, tail_judged, judged_k_last, server_slashed, byz_p_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

\* LiveCensor: drop a window of p the server already received, while it still has an
\* unprocessed tick, so that tick will be MISSING for p, and from then on leave p's inbox
\* posts pending (force inclusion is what the censor must defeat, and J10 catches it). (When WitnessOn is off and Lossy
\* is on, NetDrop already covers dropping any subset of p's windows before delivery.)
ByzServerLiveCensor(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ inbox_mute' = [inbox_mute EXCEPT ![p] = TRUE]   \* the inbox copies stay pending too
  /\ (WitnessOn \/ ~Lossy)
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ \E w \in server_windows[p] :
       /\ \E t \in WindowTicks(w) : t > server_tick
       /\ server_windows' = [server_windows EXCEPT ![p] = @ \ {w}]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net, inbox_stall,
      inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_p_ops, inbox_inputs,
      snap_hold
     >>

\* WithholdSnap: stop sending snapshots to p (the receipts that let p see its inputs arrive
\* and observe its consec_missing). Against force inclusion this blinds nobody: p posts every
\* window to the inbox regardless, and the Judge needs no receipt to see a censored tick.
ByzServerWithholdSnap(p) ==
  /\ ByzServer
  /\ p \in HonestPlayers
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ ~server_gone
  /\ ~snap_hold[p]
  /\ snap_hold' = [snap_hold EXCEPT ![p] = TRUE]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, inbox_inputs, witness_ticks, excused_ticks,
      judge_state, settled, settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld,
      byz_p_ops, inbox_mute
     >>

\* StallForever: the server crashes or stops responding for good; only JudgeTimeoutVoid is
\* possible afterwards. Sampled at tick 1 or K to avoid duplicating every state with a
\* server-gone twin (a state-space bound; the timing of a crash is immaterial to safety).
ByzServerStallForever ==
  /\ ByzServer
  /\ byz_ops < MaxByzOps
  /\ byz_ops' = byz_ops + 1
  /\ judge_state = "OPEN"
  /\ ~server_gone
  /\ ~match_over
  /\ server_tick \in {1, K}
  /\ server_gone' = TRUE
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, sent, send_tick, k_acked,
      connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net, inbox_stall,
      inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_p_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

(***************************************************************************)
(* Byzantine Player Actions (gated by p \in ByzPlayers)                    *)
(*                                                                         *)
(* A Byzantine (sore-loser) player wants its own inputs to count while      *)
(* dodging the consequences of its silence: it may withhold an ack, sign     *)
(* two different inputs for one tick, go offline, or (with the witness on)   *)
(* keep sending past its TAllow without acking. Each must cost it, never an  *)
(* honest party: its forfeit stands (ForfeitVerdict "OK"), its equivocation  *)
(* is proven from the pair of windows, the close against it is bounded and   *)
(* suffix-monotone, and an honest server is never slashed.                   *)
(***************************************************************************)

\* WithholdAck: receive the checkpoint but never ack it, so the server must eventually
\* freeze this player and close unilaterally (the sore-loser close). The record still
\* lands in the player's evidence (ckpts_recv), exactly as a real receive would.
ByzPlayerWithholdAck(p) ==
  /\ p \in ByzPlayers
  /\ byz_p_ops < MaxByzPlayerOps
  /\ byz_p_ops' = byz_p_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ \E m \in net :
       /\ m.kind = "CKPT_MSG"
       /\ m.to = p
       /\ net' = net \ {m}
       /\ ckpts_recv' = [ckpts_recv EXCEPT ![p] = @ \cup {m.ckpt}]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, protested, issued_acks, equiv_proven, inbox_stall,
      inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops, inbox_inputs,
      snap_hold, inbox_mute
     >>

\* Equivocate: sign a second window carrying a different command for a tick already sent.
\* Once the server holds both windows, equiv_proven[p] makes every later forfeit of p stand.
ByzPlayerEquivocate(p) ==
  /\ p \in ByzPlayers
  /\ byz_p_ops < MaxByzPlayerOps
  /\ byz_p_ops' = byz_p_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ ~equiv_proven[p]
  /\ \E t \in Ticks, c \in Cmds :
       /\ sent[p][t] # "NONE"
       /\ c # sent[p][t]
       /\ LET w == Window(p, t, << c >>)
          IN /\ w \notin net
             /\ w \notin server_windows[p]
             /\ net' = net \cup {w}
             /\ IF /\ InboxInputs
                    /\ server_tick < t   \* in time (see PlayerSendInput)
                THEN /\ inbox_inputs' = [inbox_inputs EXCEPT ![p] = @ \cup {w}]
                     \* a server that honours the inbox takes the post in now (as for an honest
                     \* window), which is also where the equivocation is detected
                     /\ IF ~inbox_mute[p]
                        THEN /\ server_windows' = [server_windows EXCEPT ![p] = @ \cup {w}]
                             /\ equiv_proven' = [equiv_proven EXCEPT ![p] =
                                  @ \/ (\E w2 \in (server_windows[p] \cup used_windows[p]) : WindowsConflict(w, w2))]
                        ELSE /\ server_windows' = server_windows
                             /\ equiv_proven' = equiv_proven
                ELSE /\ inbox_inputs' = inbox_inputs
                     /\ server_windows' = server_windows
                     /\ equiv_proven' = equiv_proven
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state,
      settled, settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops,
      snap_hold, inbox_mute
     >>

\* Disconnect: the player goes offline (no more inputs, receives nothing). Its inputs go
\* MISSING and it forfeits after D ticks; a reconnect is not modelled.
ByzPlayerDisconnect(p) ==
  /\ p \in ByzPlayers
  /\ byz_p_ops < MaxByzPlayerOps
  /\ byz_p_ops' = byz_p_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ connected' = [connected EXCEPT ![p] = FALSE]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, judge_state,
      settled, settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops,
      inbox_inputs, snap_hold, inbox_mute
     >>

\* FrameWitness (WitnessOn only): keep sending witnessed inputs past TAllow while
\* withholding acks, trying to get the server frozen-MISSING ticks that were witnessed and
\* so slash it (ExcessWitnessDrops). The server is innocent iff those ticks are excused by a
\* properly published stall (excused_ticks).
ByzPlayerFrameWitness(p) ==
  /\ p \in ByzPlayers
  /\ byz_p_ops < MaxByzPlayerOps
  /\ byz_p_ops' = byz_p_ops + 1
  /\ WitnessOn
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ server_tick >= TAllow(k_last[p])
  /\ LET t == send_tick[p] + 1
         c == CmdForTick(t)
         w == Window(p, MAX2(1, t - R + 1), MakeWindowSeq(sent[p], t, c))
     IN /\ t <= MaxTicks
        /\ t <= server_tick + 1
        /\ t > TAllow(k_last[p])
        /\ send_tick' = [send_tick EXCEPT ![p] = t]
        /\ sent' = [sent EXCEPT ![p][t] = c]
        /\ witness_ticks' = [witness_ticks EXCEPT ![p] = @ \cup {tt \in WindowTicks(w) : tt > server_tick}]
        /\ server_windows' = [server_windows EXCEPT ![p] = @ \cup {w}]
        /\ equiv_proven' = [equiv_proven EXCEPT ![p] =
             @ \/ (\E w2 \in (server_windows[p] \cup used_windows[p]) : WindowsConflict(w, w2))]
        \* like any other window, it is posted to the inbox (in time only when server_tick < t)
        /\ IF /\ InboxInputs
              /\ server_tick < t
           THEN inbox_inputs' = [inbox_inputs EXCEPT ![p] = @ \cup {w}]
           ELSE inbox_inputs' = inbox_inputs
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      used_windows, server_receipted, issued_ckpts, best_ack, server_gone, k_acked, connected,
      receipted, ckpts_recv, protested, issued_acks, net, inbox_stall, inbox_order, inbox_chal,
      inbox_ack, excused_ticks, judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
      server_slashed, withheld, byz_ops, snap_hold, inbox_mute
     >>

(***************************************************************************)
(* Judge Verification & Settlement (Rules J1 - J9)                         *)
(*                                                                         *)
(* Once the match is over (or the server is gone) the offline Judge fixes    *)
(* the outcome from SIGNED evidence only. The server submits a claimed log   *)
(* (CandidateLogs), each player's sealed ack (best_ack) and the ingestion    *)
(* windows (used_windows); the players' evidence is what they hold --        *)
(* checkpoints and receipts -- and what the inbox shows (published stall,    *)
(* inbox ack, posted inputs, challenge record).                            *)
(*                                                                         *)
(*   J1  the claimed log is empty beyond end_tick                          *)
(*   J2  two honest players hold different checkpoints for one chunk:      *)
(*       server equivocation -> VOID_SERVER_FAULT                          *)
(*   J2b a held or published checkpoint disagrees with the claimed log    *)
(*       (its cumulative commitment no longer matches): a retro-active      *)
(*       edit of a committed chunk -> VOID_SERVER_FAULT                    *)
(*   J3  a signed receipt marks PRESENT a tick the log drops -> same        *)
(*   J4  the sealed chunk of every ack must match the claimed log (the     *)
(*       acked commitment chains over it), else the log is not acceptable  *)
(*   J5  unilateral tail: no PRESENT tick beyond TAllow(kl); every PRESENT *)
(*       tick after the sealed one is covered by a player-signed window    *)
(*       carrying that command; covering windows agree with each other     *)
(*   J6  inside a tail window, a PRESENT tick is never followed by         *)
(*       MISSING before the cap (no cherry-picking of received ticks)      *)
(*       J4-J6 failing is NOT a verdict: the submission is just not        *)
(*       enabled; the server may try another candidate log.               *)
(*   J7  forfeit verdict per player: SLASH if the server froze p while a   *)
(*       receipt showed p PRESENT within the last D ticks (premature), or  *)
(*       with no stall published, or published only after p's challenge;  *)
(*       DISPUTED if p had acked through the inbox (match void, nobody    *)
(*       slashed); otherwise OK; censored inputs are J10's business        *)
(*   J8  witness: M witnessed ticks MISSING within WT ticks slash p,      *)
(*       except ticks excused by a properly published stall                *)
(*   J9  settlement path: OPTIMISTIC if every honest player acked the     *)
(*       final chunk without protest and vouching for one state hash;      *)
(*       ZK_COOP if all acked the final chunk but without that;           *)
(*       UNILATERAL otherwise (the tail rules above protect the absent)   *)
(***************************************************************************)

\* J2: Equivocation evidence held by honest players
EquivocationDetected ==
  \E p, q \in HonestPlayers : \E c1 \in ckpts_recv[p], c2 \in ckpts_recv[q] :
    c1.chunk = c2.chunk /\ c1 # c2

\* J2b: Checkpoint contradiction. A settled log must agree tick for tick with every
\* server-signed commitment an honest player holds (or that was published inside its
\* CheckpointStall). This is where a retro-active drop of an already-committed chunk is
\* caught even when the player never noticed live: the commitment is cumulative and still
\* binds the original entries while the claimed log no longer matches them. Checkpoints for
\* ticks beyond the claimed end bind nothing that settles and are ignored.
CkptContradicts(p, c, claimed_log, claimed_end) ==
  c.tick <= claimed_end /\ \E t \in 1..c.tick : c.commits[p].entries[t] # claimed_log[p][t]
CkptContradiction(claimed_log, claimed_end) ==
  \/ \E p \in HonestPlayers : \E c \in ckpts_recv[p] : CkptContradicts(p, c, claimed_log, claimed_end)
  \/ \E p \in HonestPlayers :
       inbox_stall[p].kind = "CKPT"
       /\ CkptContradicts(p, inbox_stall[p], claimed_log, claimed_end)

\* J3: Receipt contradiction. A signed snapshot told an honest player that tick t of its
\* input was PRESENT; a claimed log that now says MISSING contradicts the server's own
\* signature.
ReceiptContradiction(claimed_log) ==
  \E p \in HonestPlayers : \E t \in receipted[p] :
    claimed_log[p][t] = "MISSING"

\* J4: Sealed chunks. For a player whose submitted ack covers chunk k, the ack must be one
\* the player really signed (it is in issued_acks) and the claimed log must agree with the
\* commitment the ack echoes over all of 1..ack.tick: the server cannot alter anything the
\* player already acked.
SealedChunksValid(claimed_log, ack_sub) ==
  \A p \in Players :
    ack_sub[p].kind # "NONE" =>
      /\ ack_sub[p] \in issued_acks[p]
      /\ \A t \in 1..ack_sub[p].tick :
           claimed_log[p][t] = ack_sub[p].commit.entries[t]

\* J5: Tail coverage and the strict upper bound. For a player whose last acked chunk is kl:
\*  - the submitted tail windows must come from the server's ingestion ring (used_windows);
\*  - no tick beyond TAllow(kl) may be PRESENT (the server may not keep executing a player
\*    it stopped hearing from);
\*  - every PRESENT tick after the sealed one, up to min(end, TAllow), must be covered by a
\*    player-signed window carrying exactly that command (no invented tail);
\*  - covering windows must agree on overlapping ticks.
TailValid(claimed_log, claimed_end, kl_map, ack_sub, tail_sub) ==
  \A p \in Players :
    LET kl     == kl_map[p]
        sealed == IF ack_sub[p].kind = "NONE" THEN 0 ELSE ack_sub[p].tick
        cap    == MIN2(claimed_end, TAllow(kl))
    IN /\ \A w \in tail_sub[p] : w \in used_windows[p]
       \* No PRESENT ticks beyond TAllow(kl)
       /\ \A t \in Ticks :
            (t > TAllow(kl) /\ t <= claimed_end) => claimed_log[p][t] = "MISSING"
       \* Every PRESENT tick in (sealed, cap] is covered by a valid player-signed window
       /\ \A t \in (sealed + 1) .. cap :
            claimed_log[p][t] \notin {"NONE", "MISSING"} =>
              \E w \in tail_sub[p] :
                t \in WindowTicks(w) /\ WindowCmd(w, t) = claimed_log[p][t]
       \* Covering windows agree on overlapping ticks
       /\ \A w1, w2 \in tail_sub[p] : ~WindowsConflict(w1, w2)

\* J6: Suffix monotonicity. Inside one submitted window, a PRESENT tick must never be
\* followed by MISSING before the cap: a server that received a window carrying ticks
\* t1 < t2 may not claim t1 and drop t2 (cherry-picking). A clean cut at TAllow is fine.
SuffixMonotonic(claimed_log, claimed_end, kl_map, ack_sub, tail_sub) ==
  \A p \in Players :
    LET kl     == kl_map[p]
        sealed == IF ack_sub[p].kind = "NONE" THEN 0 ELSE ack_sub[p].tick
        cap    == MIN2(claimed_end, TAllow(kl))
    IN \A w \in tail_sub[p] : \A t1, t2 \in WindowTicks(w) :
         (sealed < t1 /\ t1 < t2 /\ t2 <= cap
          /\ claimed_log[p][t1] \notin {"NONE", "MISSING"}) =>
            claimed_log[p][t2] # "MISSING"

\* Premature forfeit: a signed receipt marks one of the last D ticks before the end PRESENT
\* for p, so p was NOT silent for D ticks and the forfeit is the server's fault.
PrematureForfeit(p, claimed_end) ==
  \E t \in receipted[p] : t > claimed_end - D /\ t <= claimed_end

\* J7 & J8: Per-player forfeit verdict for a player the server claims forfeited.
\*  OK       the forfeit stands (p equivocated, or went silent with the stall in order)
\*  SLASH    the server's fault: p was not actually silent (premature), no stall was
\*           published for the chunk p waited on, or only after p had challenged
\*  DISPUTED p answered through the inbox (an InboxAck the server never absorbed): void, no slash
\* In a stall the verdict hinges on the inbox record for the chunk kd = kl+1: stall
\* published? before any challenge? inbox ack? Witnessed-but-MISSING ticks are judged
\* separately (WitnessCensorship, for every player, forfeited or not).
ForfeitVerdict(p, claimed_log, claimed_end, kl_map) ==
  IF ~forfeited[p] THEN "OK"
  ELSE IF equiv_proven[p] THEN "OK"
  ELSE IF PrematureForfeit(p, claimed_end) THEN "SLASH"
  ELSE LET kl == kl_map[p]
           inStall == claimed_end > TAllow(kl)
       IN IF ~inStall
          THEN "OK"   \* a censored player's inputs are in the inbox: J10, not the forfeit verdict
          ELSE \* Forfeit inside ACK_STALLED
               IF StallPub = "NONE"
               THEN IF protested[p] THEN "DISPUTED"
                    ELSE "OK"
               ELSE \* StallPub \in {"INBOX", "WITNESS"}
                    LET kd == kl + 1
                    IN IF ~HasStallInInbox(p, kd) THEN "SLASH"
                       ELSE IF inbox_order[p] = "CHALLENGE_FIRST" /\ ChallengeValid(p, kl) THEN "SLASH"
                       ELSE IF HasInboxAck(p, kd) THEN "DISPUTED"
                       ELSE "OK"

\* J10: force inclusion. The window p posted in time for tick t (the last tick it covers: the
\* earlier ones were already processed when it was posted) settles MISSING although it is
\* within the tail the server may settle (t <= TAllow(kl)), outside a properly published stall
\* interval (a frozen player's ticks are MISSING by rule and excused, J8), and the posted
\* window agrees with the settled log on every tick it shows as played (a conflicting window is
\* no evidence; a player with an equivocation on record is excluded): the server had the input
\* in time and dropped it.
ForceInclusionViolated(p, log, kl) ==
  /\ ~equiv_proven[p]
  /\ \E w \in inbox_inputs[p] :
       LET t == w.base + Len(w.cmds) - 1
       IN /\ t <= TAllow(kl)
          /\ t \notin excused_ticks[p]
          /\ log[p][t] = "MISSING"
          /\ PostedWindowConsistent(w, p, log)

\* Candidate logs a server may submit: an honest server submits its canon_log; a Byzantine
\* server may shop for any single-tick edit of it (a tick turned MISSING, or carrying another
\* command). J4/J5/J6 reject the edits that cheat, and a submitted edit still has to agree
\* with every commitment and receipt the players hold.
CandidateLogs(claimed_end) ==
  IF ~ByzServer THEN {canon_log}
  ELSE {canon_log}
       \cup { [canon_log EXCEPT ![p][t] = "MISSING"] :
              p \in Players, t \in 1..claimed_end }
       \cup { [canon_log EXCEPT ![p][t] = c] :
              p \in Players, t \in 1..claimed_end, c \in Cmds }

\* JudgeSettle: enabled once the match is over while the server is still around, after every
\* connected honest player has processed the checkpoints and stalls delivered to it. A fraud
\* proof voids the match with the server slashed; otherwise the tail rules must hold for the
\* submitted log; then the forfeit verdicts, the witness rule and force inclusion decide (any
\* SLASH -> VOID_SERVER_FAULT, else any DISPUTED -> VOID_DISPUTED) and only if all stand does
\* the log settle, by the J9 path. The Judge is total: a server whose every candidate log
\* fails J1 or the tail rules has produced nothing it can account for, which is the server's
\* fault (VOID_SERVER_FAULT, slashed) rather than a match that never resolves.
\* judged_k_last records the kl each verdict was based on.
JudgeSettle ==
  /\ judge_state = "OPEN"
  /\ match_over
  /\ ~server_gone
  \* Ensure connected honest players have processed delivered checkpoints/inbox before settlement
  /\ \A p \in HonestPlayers :
       connected[p] =>
         /\ ~(\E m \in net : m.kind = "CKPT_MSG" /\ m.to = p /\ m.ckpt.chunk = k_acked[p] + 1)
         /\ ~(StallPub # "NONE" /\ HasPendingStallAck(p))
  /\ LET claimed_end == end_tick
         finalChunk  == ChunkOf(claimed_end)
         ack_sub     == best_ack
         kl_map      == [p \in Players |-> IF ack_sub[p].kind = "NONE" THEN 0 ELSE ack_sub[p].chunk]
         candidates  == CandidateLogs(claimed_end)
         \* J1 and either a fraud proof or the tail rules, for a log the server may submit
         Acceptable(log) ==
           /\ \A p \in Players, t \in Ticks : t > claimed_end => log[p][t] = "NONE"
           /\ EquivocationDetected \/ CkptContradiction(log, claimed_end) \/ ReceiptContradiction(log)
              \/ /\ SealedChunksValid(log, ack_sub)
                 /\ TailValid(log, claimed_end, kl_map, ack_sub, [p \in Players |-> TailWindows(p, kl_map[p], log)])
                 /\ SuffixMonotonic(log, claimed_end, kl_map, ack_sub, [p \in Players |-> TailWindows(p, kl_map[p], log)])
     IN IF \E claimed_log \in candidates : Acceptable(claimed_log)
        THEN \E claimed_log \in candidates :
             Acceptable(claimed_log)
             /\ LET tail_sub == [p \in Players |-> TailWindows(p, kl_map[p], claimed_log)]
               IN IF EquivocationDetected \/ CkptContradiction(claimed_log, claimed_end) \/ ReceiptContradiction(claimed_log)
                  THEN \* J2 / J3 fraud proof -> slash & void
                       /\ judge_state'     = "VOID_SERVER_FAULT"
                       /\ server_slashed'  = TRUE
                       /\ settled'         = EmptyLog
                       /\ settled_forfeit' = [p \in Players |-> FALSE]
                       /\ tail_judged'     = [p \in Players |-> {}]
                       /\ judged_k_last'   = kl_map
                  ELSE \* J4, J5, J6 hold
                  /\ LET verdicts == [p \in Players |-> ForfeitVerdict(p, claimed_log, claimed_end, kl_map)]
                     IN IF (\E p \in Players : verdicts[p] = "SLASH") \/ WitnessCensorship(claimed_log)
                           \/ (\E p \in Players : ForceInclusionViolated(p, claimed_log, kl_map[p]))
                     THEN /\ judge_state'     = "VOID_SERVER_FAULT"
                          /\ server_slashed'  = TRUE
                          /\ settled'         = EmptyLog
                          /\ settled_forfeit' = [p \in Players |-> FALSE]
                          /\ tail_judged'     = [p \in Players |-> {}]
                          /\ judged_k_last'   = kl_map
                     ELSE IF \E p \in Players : verdicts[p] = "DISPUTED"
                     THEN /\ judge_state'     = "VOID_DISPUTED"
                          /\ server_slashed'  = FALSE
                          /\ settled'         = EmptyLog
                          /\ settled_forfeit' = [p \in Players |-> FALSE]
                          /\ tail_judged'     = [p \in Players |-> {}]
                          /\ judged_k_last'   = kl_map
                     ELSE \* J9: Valid settlement path
                          LET allFinal == \A p \in Players :
                                ack_sub[p].kind # "NONE" /\ ack_sub[p].chunk = finalChunk /\ ack_sub[p].tick = claimed_end
                              allOptimistic ==
                                /\ allFinal
                                /\ \A p \in HonestPlayers :
                                     ~ack_sub[p].protest /\ ack_sub[p].hash # NO_HASH
                                /\ \A p, q \in HonestPlayers :
                                     ack_sub[p].hash = ack_sub[q].hash
                          IN /\ judge_state' =
                                  IF allOptimistic THEN "SETTLED_OPTIMISTIC"
                                  ELSE IF allFinal THEN "SETTLED_ZK_COOP"
                                  ELSE "SETTLED_UNILATERAL"
                             /\ server_slashed'  = FALSE
                             /\ settled'         = claimed_log
                             /\ settled_forfeit' = forfeited
                             /\ tail_judged'     = tail_sub
                             /\ judged_k_last'   = kl_map
        ELSE \* no candidate the server may submit is acceptable: nothing it can account for
             /\ judge_state'     = "VOID_SERVER_FAULT"
             /\ server_slashed'  = TRUE
             /\ settled'         = EmptyLog
             /\ settled_forfeit' = [p \in Players |-> FALSE]
             /\ tail_judged'     = [p \in Players |-> {}]
             /\ judged_k_last'   = kl_map
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, withheld, byz_ops,
      byz_p_ops, inbox_inputs, snap_hold, inbox_mute
     >>

\* JudgeTimeoutVoid: the server is gone, so any player can void the match; stakes are
\* refunded and nobody is slashed (the operator penalty is a liveness one).
JudgeTimeoutVoid ==
  /\ judge_state = "OPEN"
  /\ server_gone
  /\ judge_state' = "VOID_TIMEOUT"
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, receipted, ckpts_recv, protested, issued_acks, equiv_proven, net,
      inbox_stall, inbox_order, inbox_chal, inbox_ack, witness_ticks, excused_ticks, settled,
      settled_forfeit, tail_judged, judged_k_last, server_slashed, withheld, byz_ops, byz_p_ops,
      inbox_inputs, snap_hold, inbox_mute
     >>

\* Terminal stuttering once the Judge has resolved the match (prevents spurious TLC deadlock
\* reports); nothing else is enabled afterwards.
Terminated ==
  /\ judge_state # "OPEN"
  /\ UNCHANGED vars

(***************************************************************************)
(* Next-state relation & Fairness                                          *)
(***************************************************************************)
PlayerAction(p) ==
  \/ PlayerSendInput(p)
  \/ PlayerRecvSnap(p)
  \/ PlayerRecvCkpt(p)
  \/ PlayerFetchInbox(p)

ByzServerAction ==
  \/ (\E p \in Players :
        \/ ByzServerForge(p)
        \/ ByzServerRetroDrop(p)
        \/ ByzServerEquivocate(p)
        \/ ByzServerWithholdCkpt(p)
        \/ ByzServerLiveCensor(p)
        \/ ByzServerWithholdSnap(p))
  \/ ByzServerStallForever

\* FakeChallenge: a Byzantine player posts a StallChallenge with no right to do so. The moment
\* to do it is the receipt of a snapshot (the smallest acked chunk, the newest tick: any later
\* posting is weaker), so the action is the receipt itself plus the challenge, attaching that
\* snapshot and claiming the chunk the player has acked, the plausible lie. The inbox takes the
\* order (CHALLENGE_FIRST) but the Judge only slashes on a challenge whose evidence fits the
\* stall being judged (ChallengeValid): for an honest server every snapshot past TAllow(k_acked)
\* comes after the stall, so a snapshot received while no stall is on record is never past
\* TAllow of any chunk >= the server's k_last. (Claiming a smaller chunk is the only other lie
\* that could pass the tick test, and it fails k >= kl; claiming a larger one fails it too.)
\* Bounded by MaxByzPlayerOps like the other player faults.
\* Reduction: only against an honest server (~ByzServer). The record it writes is indexed by
\* the Byzantine player alone and read only by that player's forfeit verdict, whose possible
\* outcomes are a slash of the server (a void: nothing settles for anyone) or nothing; under a
\* Byzantine server a slash breaks no honest-player invariant, so the action cannot distinguish
\* behaviours there, and without the reduction BothByz grows past 70M distinct states.
ByzPlayerFakeChallenge(p) ==
  /\ ~ByzServer
  /\ p \in ByzPlayers
  /\ byz_p_ops < MaxByzPlayerOps
  /\ byz_p_ops' = byz_p_ops + 1
  /\ judge_state = "OPEN"
  /\ ~match_over
  /\ connected[p]
  /\ StallPub # "NONE"
  /\ inbox_order[p] = "NONE"
  /\ \E s \in net :
       /\ s.kind = "SNAP"
       /\ s.to = p
       /\ net' = net \ {m \in net : m.kind = "SNAP" /\ m.to = p /\ m.tick <= s.tick}
       /\ receipted' = [receipted EXCEPT ![p] = @ \cup s.present]
       /\ inbox_order' = [inbox_order EXCEPT ![p] = "CHALLENGE_FIRST"]
       /\ inbox_chal'  = [inbox_chal EXCEPT ![p] = ChalRec(k_acked[p], s.tick)]
  /\ UNCHANGED <<
      server_tick, match_over, end_tick, forfeited, consec_missing, canon_log, k_last, stalled,
      server_windows, used_windows, server_receipted, issued_ckpts, best_ack, server_gone, sent,
      send_tick, k_acked, connected, ckpts_recv, protested, issued_acks, equiv_proven, inbox_stall,
      inbox_ack, witness_ticks, excused_ticks, judge_state, settled, settled_forfeit, tail_judged,
      judged_k_last, server_slashed, withheld, byz_ops, inbox_inputs, snap_hold, inbox_mute
     >>

ByzPlayerAction(p) ==
  \/ ByzPlayerWithholdAck(p)
  \/ ByzPlayerEquivocate(p)
  \/ ByzPlayerDisconnect(p)
  \/ ByzPlayerFrameWitness(p)
  \/ ByzPlayerFakeChallenge(p)

\* The next-state relation: every honest action, every Byzantine action (gated by its
\* constants and budgets), the Judge, and terminal stuttering. Player and network actions
\* are disabled once the server is gone (nothing can be delivered any more).
Next ==
  \/ ServerAdvanceTick
  \/ ServerRecvAck
  \/ (\E p \in Players : ServerPublishStall(p))
  \/ (~server_gone /\ NetDeliverWin)
  \/ (~server_gone /\ NetDrop)
  \/ (~server_gone /\ \E p \in Players : PlayerAction(p))
  \/ ByzServerAction
  \/ (~server_gone /\ \E p \in Players : ByzPlayerAction(p))
  \/ JudgeSettle
  \/ JudgeTimeoutVoid
  \/ Terminated

\* Weak fairness of the honest actions and of settlement: used only for the liveness
\* check (HonestLiveness, in Honest.cfg). Safety is checked without it.
Fairness ==
  /\ WF_vars(ServerAdvanceTick)
  /\ WF_vars(ServerRecvAck)
  /\ WF_vars(NetDeliverWin)
  /\ WF_vars(JudgeSettle)
  /\ \A p \in Players : WF_vars(ServerPublishStall(p))
  /\ \A p \in HonestPlayers :
       /\ WF_vars(PlayerSendInput(p))
       /\ WF_vars(PlayerRecvSnap(p))
       /\ WF_vars(PlayerRecvCkpt(p))
       /\ WF_vars(PlayerFetchInbox(p))

Spec == Init /\ [][Next]_vars /\ Fairness

(***************************************************************************)
(* Safety Invariants & Liveness Property (checked verbatim by TLC)         *)
(*                                                                         *)
(* What the protocol must guarantee an honest player, in terms of the      *)
(* outcome: the settled log is what was actually played, nothing an honest *)
(* player did is dropped or invented, and every server fault that touches  *)
(* an honest player is punished with a slash (operator stake) rather than   *)
(* silently settling. Each invariant is checked in every state of every     *)
(* exhaustive config (Honest, ByzServerNone, ByzPlayers, ByzServer, BothByz).*)
(***************************************************************************)
\* A settled outcome (as opposed to OPEN or a void).
Settled ==
  judge_state \in {"SETTLED_OPTIMISTIC", "SETTLED_ZK_COOP", "SETTLED_UNILATERAL"}
Resolved == judge_state # "OPEN"   \* any verdict, including the voids

\* 1. No forged command ever settles for an honest player: whatever settles as PRESENT
\* for p is exactly what p signed.
NoForgedInputSettled ==
  \A p \in HonestPlayers, t \in Ticks :
    settled[p][t] \notin {"NONE", "MISSING"} => settled[p][t] = sent[p][t]

\* 2. No tick the server receipted as PRESENT to an honest player can settle as MISSING
\* unless the server is slashed (a retro-active drop is either reverted or punished).
NoRetroactiveDropSettled ==
  \A p \in HonestPlayers, t \in Ticks :
    (Settled /\ settled[p][t] = "MISSING" /\ t \in receipted[p])
      => server_slashed

\* 3. Server equivocation seen by two honest players never settles unpunished.
NoUnpunishedEquivocation ==
  \A p, q \in HonestPlayers, k \in 1..MaxChunks :
    (Settled /\ \E c1 \in ckpts_recv[p], c2 \in ckpts_recv[q] :
       c1.chunk = k /\ c2.chunk = k /\ c1 # c2)
      => server_slashed

\* 4. In a unilateral close nothing of a player settles beyond TAllow of its last acked
\* chunk: a sore loser who stopped acking is owed at most the tail the server can prove.
BoundedUnilateralTail ==
  judge_state = "SETTLED_UNILATERAL" =>
    \A p \in Players, t \in Ticks :
      settled[p][t] \notin {"NONE", "MISSING"} => t <= TAllow(judged_k_last[p])

\* 5. Inside every tail window the Judge accepted, a PRESENT tick is never followed by a
\* MISSING one before the cap (no cherry-picking of a received window).
SuffixMonotonicityEnforced ==
  judge_state = "SETTLED_UNILATERAL" =>
    \A p \in Players : \A w \in tail_judged[p] : \A t1, t2 \in WindowTicks(w) :
      (K * judged_k_last[p] < t1 /\ t1 < t2
       /\ t2 <= MIN2(end_tick, TAllow(judged_k_last[p]))
       /\ settled[p][t1] \notin {"NONE", "MISSING"}
       /\ settled[p][t2] = "MISSING") => FALSE

\* 6. Under INBOX/WITNESS stall publication, a server that withheld a checkpoint can
\* never make a connected honest player settle as forfeited: the inbox lets the player
\* recover, or the forfeit is disputed / the server is slashed.
NoMaliciousStallForfeit ==
  StallPub # "NONE" =>
    \A p \in HonestPlayers :
      (Settled /\ settled_forfeit[p] /\ withheld[p] /\ connected[p]) => FALSE

\* 7. An honest server is never slashed, whatever the players do (equivocation, ack
\* withholding, witness framing).
NoFalseServerSlash ==
  ~ByzServer => ~server_slashed

\* 8. Witnessed censorship never settles: a settled outcome never leaves a player's
\* witnessed, unexcused inputs MISSING past the threshold (that is the server's fault, forfeit
\* or not, and voids the match with a slash; a slashed or disputed match settles nothing).
\* Stated over the log that settles, not the server's internal canon_log: a Byzantine server
\* may submit a repaired candidate, and only what settles counts.
NoUnpunishedWitnessCensorship ==
  Settled =>
    \A p \in Players :
      ~equiv_proven[p] => ~ExcessWitnessDrops(p, settled)

\* 9. Force inclusion holds: whatever settles shows every tick an honest player posted a
\* covering window for before that tick was processed (within the server's tail, outside a
\* properly published stall) as played, never MISSING. A slashed or disputed match settles
\* nothing.
NoCensoredInputSettled ==
  Settled =>
    \A p \in HonestPlayers :
      \A w \in inbox_inputs[p] :
        LET t == w.base + Len(w.cmds) - 1
        IN (t <= TAllow(judged_k_last[p]) /\ t \notin excused_ticks[p]) => settled[p][t] # "MISSING"

\* 10. Liveness (checked in Honest.cfg only): with everyone honest and fair, every match
\* eventually resolves.
HonestLiveness == <> Resolved

\* Player symmetry set for TLC's symmetry reduction (SYMMETRY SymPlayers); unused by default.
SymPlayers == Permutations(Players)

====================================================================================