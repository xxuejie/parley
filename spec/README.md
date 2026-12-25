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
| `ByzPlayers.cfg` | honest server vs. a Byzantine player (equivocation, ack withholding, disconnect, witness framing, bare stall challenges), which must never get the server slashed | `make tla-fast` |
| `ByzServer.cfg` | Byzantine server with inbox stall publication (forge, retro-drop, equivocate, withhold, censor, crash) | `make tla` |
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
asserts a Judge verdict for each of 21 scripted scenarios and replays them, and
`make swarm` replays a sample of thousands of randomized runs (fault hooks, seeds and
network profiles drawn at random), which is how the remaining host/abstraction gaps
were found — every one of them a place where the harness or the C diverged from the spec
(never the spec itself); each has a regression test or a golden that replays it.

## Reading the model

Signatures are perfect (a record exists only if its signer produced it), `net` is a set
of in-flight messages, the inbox is instantly consistent, hashes are model values, and
Byzantine actions are bounded so the search is finite. Where a reduction is purely a
state-space bound (e.g. a Byzantine server never publishes a stall to a Byzantine player)
the spec says so next to the action, with the argument for why it is sound.
