# spec/ — the TLA+ design of Parley

This folder is the **normative design** of the Parley trust core. There is no separate
design document: the spec's comments carry the explanation, and the C core in `../src/`
implements exactly these actions (one public call ≡ one action). Every behaviour the C
core produces under the deterministic simulation is replayed against this spec by TLC
(`../sim/`, `make trace-replay`), and the spec itself is model-checked exhaustively.

## Start here

**[`ParleyChannel.tla`](ParleyChannel.tla)** — read it top to bottom; the header is the
overview (parties, channels, phases, key quantities, abstractions) and every section
explains what its actions are for and what must hold against them:

1. *Header* — the system in one screen.
2. *Constants* — the protocol parameters and the fault model switches.
3. *Value domains & message constructors* — the signed records (window, snapshot,
   checkpoint, ack) and what each field commits to.
4. *State variables* — who owns what (server, player, inbox, witness, network, Judge).
5. *Honest Player Actions*, *Network Actions*, *Server Actions* — the live loop:
   inputs → tick execution → receipts → checkpoints → acks, and the inbox stall
   machinery that keeps a blocked player from forfeiting.
6. *Byzantine Server / Player Actions* — each attack with the mechanism that must catch it.
7. *Judge Verification & Settlement* — rules J1–J9 and the settlement paths.
8. *Safety Invariants & Liveness* — what an honest player is guaranteed, in terms of the
   outcome.

## Model checking

| Config | Models | Command |
|---|---|---|
| `Honest.cfg` | everyone honest, lossless; safety **and** liveness | `make tla-fast` |
| `ByzServerNone.cfg` | Byzantine server, lossy, no stall publication | `make tla-fast` |
| `ByzPlayers.cfg` | honest server vs. a Byzantine player (equivocation, ack withholding, disconnect, witness framing, bare stall challenges), which must never get the server slashed (~14M distinct states) | `make tla-byz-players` |
| `ByzServer.cfg` | Byzantine server with inbox stall publication (forge, retro-drop, equivocate, withhold, censor, snapshot withholding, crash) against force-included players | `make tla` |
| `ByzServerWitness.cfg` | Byzantine server against witnessed players (every input mirrored to the witness): witnessed censorship must slash, forfeit or not | `make tla` |
| `BothByz.cfg` | Byzantine server and player together (the heaviest, ~35 min) | `make tla` |
| `Scale6Sim.cfg` | a larger model sampled by random simulation | `make tla-sim` |

All six exhaustive configs check the same invariants in every reachable state
(`NoForgedInputSettled`, `NoRetroactiveDropSettled`, `NoUnpunishedEquivocation`,
`BoundedUnilateralTail`, `SuffixMonotonicityEnforced`, `NoMaliciousStallForfeit`,
`NoFalseServerSlash`, `NoUnpunishedWitnessCensorship`). Each `.cfg` has a comment header describing its model.

## The C↔spec bridge

[`TraceValidate.tla`](TraceValidate.tla) is the replay template: `scripts/trace_to_tla.py`
turns a simulation trace into a module whose `Step` requires a legal `Next` transition
landing exactly on the next recorded state, so TLC proves that every C behaviour the
simulation finds is a spec behaviour with all invariants holding
(`make trace-replay`, `make trace-replay-byz`). The simulation host also models time
(per-packet delay, loss, blackout bursts) and every Byzantine party; `make goldens`
asserts a Judge verdict for each of 22 scripted scenarios and replays them, and
`make swarm` replays a sample of thousands of randomized runs (fault hooks, seeds and
network profiles drawn at random), which is how the remaining host/abstraction gaps
were found — every one of them a place where the harness or the C diverged from the spec
(never the spec itself); each has a regression test or a golden that replays it.

## Tier 2 without the heartbeat: force inclusion

Every window a player sends is also posted to the ordered inbox (`InboxInputs`); a server that
honours the inbox takes it in before processing any further tick, and a tick that settles
MISSING although a consistent window covering it was posted before that tick was processed,
outside a properly published stall, slashes the server (J10, invariant
`NoCensoredInputSettled`). This replaces the earlier unconditional heartbeat, which could be
posted by anyone (the spec kept it honest-only, hiding a free "void any losing match" button)
and depended on the server's own snapshots to trigger. Now a censored or snapshot-blinded
player's inputs still count, and a player that goes silent forfeits cleanly: there is no
empty liveness claim to hide behind. The Byzantine server's `LiveCensor` leaves the inbox
posts pending (`inbox_mute`) and `WithholdSnap` stops a player's receipts; neither helps it.

## A total Judge

`JudgeSettle` always yields a verdict. A server may submit its own log or any single-tick edit of
it (`CandidateLogs`); if a fraud proof holds the match is voided with the server slashed, otherwise
the tail rules J4–J6 must hold for the submission, and then the forfeit verdicts, the witness
rule and force inclusion decide. When *no* candidate is acceptable the server has produced
nothing it can account for, which is its fault: `VOID_SERVER_FAULT`, slashed — never a match that
cannot resolve (TLC found exactly that deadlock in the scaled simulation before this disjunct
existed). An honest server's own log always passes, so `NoFalseServerSlash` still holds.

## Reading the model

Signatures are perfect (a record exists only if its signer produced it), `net` is a set
of in-flight messages, the inbox is instantly consistent, hashes are model values, and
Byzantine actions are bounded so the search is finite. Where a reduction is purely a
state-space bound (e.g. a Byzantine server never publishes a stall to a Byzantine player)
the spec says so next to the action, with the argument for why it is sound.
