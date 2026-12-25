# parley

A **trustless real-time game networking & state-channel library**: a pure **Sans-I/O C99
state machine** that makes player inputs unforgeable, server receipts binding, and
settlement verifiable by an offline Judge — with zero blocking round-trips on the 60 Hz
hot path and zero signatures inside the zkVM.

[![CI](https://github.com/xxuejie/parley/actions/workflows/ci.yml/badge.svg)](https://github.com/xxuejie/parley/actions/workflows/ci.yml)

Design: **`spec/ParleyChannel.tla` is the design document** — the TLA+ module and its comments (start at `spec/README.md`).

## Layout

```
include/parley.h          public C99 ABI (opaque parley_channel_t, action-shaped API)
src/parley_base.h         strict C99 base + PARLEY_INVARIANT / PARLEY_TRACE gates
src/parley_crypto.*       the only TU that touches secp256k1 / Keccak-256 (XKCP)
src/parley_codec.*        canonical (hashed/signed) wire encodings
src/parley_channel*       state-channel state machine (one participant per instance)
src/parley_judge.c        the offline Judge: J1–J9 over signed evidence (spec JudgeSettle / JudgeTimeoutVoid)
include/parley_judge.h    its public ABI (parley_judge_t, evidence case, verdict)
src/parley_invariants.*   C mirrors of the TLA+ invariants (empty in production)
spec/                     the design: spec/README.md, then ParleyChannel.tla (the TLA+ module and its
                          comments) + TLC configs (Honest, ByzServerNone, ByzPlayers,
                          ByzServer, BothByz, Scale6Sim); TraceValidate.tla replays C DST traces
sim/                      parley_sim.c (DST), parley_trace.c (abstraction function),
                          parley_inbox.c (host's ordered inbox board), parley_case.c (Judge case builder),
                          CBMC/fuzz harnesses
extern/                   pinned crypto, never modified, both git submodules: secp256k1/
                          (libsecp256k1 v0.8.0) and xkcp/ (the Keccak Team's Keccak Code Package)
vendor-config/xkcp/       XKCP feature selection (config.h) for the two TUs we compile
wasm32/                   freestanding headers, link smoke and runtime self-test for the wasm32 build
                          (make wasm, make wasm-run)
tests/ scripts/           unit tests, test vectors, strip gate; tests/goldens.txt (asserted-verdict
                          scenarios, make goldens) and scripts/swarm.py (make swarm); trace replay tooling
                          tests/eva_driver.c + eva_stubs.c: the Frama-C EVA run (make eva)
tests/judge_vectors/     Judge conformance vectors: evidence bundles + the verdict TLC accepted
tools/                    parley_judge_cli.c: the offline Judge as a tool (reads a bundle, prints the verdict)
```

## Build & verify

```sh
make submodules   # git submodule update --init --recursive (fresh clones; the build says so if missing)
make lib          # production static library: -O2 -DNDEBUG, instrumentation stripped
make test         # unit, match and Judge tests + crypto vectors, ASan/UBSan, instrumentation ENABLED
make test-msan    # the same tests + a DST run under MemorySanitizer (everything rebuilt from source)
make check-strip  # proves production object code is byte-identical with/without the gates
make tla-fast     # TLC exhaustive, Honest + ByzServerNone + ByzPlayers (~45 min; ByzPlayers ~14M states)
make tla-byz-players  # ByzPlayers alone (the honest-server-never-slashed guard)
make tla          # TLC exhaustive, all 6 configs (~60 min; BothByz alone ~35 min; big disk for metadir)
make tla-sim      # scaled multi-fault simulation
make sim          # build the DST harness (parley_sim)
make trace-replay      # C DST traces replayed against the spec by TLC (6 honest seeds)
make trace-replay-byz  # every Byzantine fault hook (forced and random) and the witness, replayed (28 runs)
make goldens       # 22 netlab scenarios (loss, delay, blackout bursts, every fault) with an asserted Judge
                   # verdict, each trace replayed by TLC; the list is tests/goldens.txt
make swarm         # the DST swarm: thousands of random seeds x network/fault configurations under
                   # ASan/UBSan, every run must end in a Judge step, a sample replayed by TLC (~15 min for 2000)
make judge-cli    # build tools/parley_judge_cli: the offline Judge over an evidence-bundle file
make judge-vectors    # the standalone Judge reproduces tests/judge_vectors/*.case.expected (TLC-verified verdicts;
                       # a rejected Byzantine candidate and the accepted one are both vectors)
make judge-vectors-gen  # regenerate those bundles + verdicts from the DST (their seeds replay in trace-replay-byz)
make cbmc         # 84 bounded-model-checking harnesses on the codecs: hostile inputs, short-input leaves output,
                   # ack round-trip (seconds each, parallel)
make cbmc-heavy   # the checkpoint and input-window round-trip harnesses (~10 and ~19 min; ~34 GB RAM,
                   # local only: too big for a standard CI runner)
make fuzz         # libFuzzer + ASan/UBSan on every decoder (60 s default)
make wasm         # wasm32-freestanding library: build/wasm32/libparley.a + link smoke (~10 s)
make wasm-run     # runs the module in Node's WebAssembly engine: Keccak-256 KATs, secp256k1 sign/verify,
                   # a 2-player match loopback to the first checkpoint ack (wasm32/selftest.c)
make eva          # Frama-C EVA over the whole core (report, ~7 min; needs the opam switch)
```

Every gate above runs in GitHub Actions on every pull request and push (`.github/workflows/ci.yml`);
the exhaustive 6-config TLC suite, the EVA report and the 10k swarm run on `main`, nightly and on demand.

Requirements: `clang` or `gcc`, `make`; for TLA+: Java 21 and TLC 2.19 (`tla2tools.jar` from the
TLA+ releases — `make TLC="java -jar /path/to/tla2tools.jar" ...` or put a `tlc` wrapper on
`PATH`); for `make wasm-run`: `node` (any version with `WebAssembly`); for `make eva`: Frama-C.

## The two compile-time gates

`PARLEY_INVARIANT(cond)` and `PARLEY_TRACE(ch, action)` expand to real checks / trace
emission when `PARLEY_CHECK_INVARIANTS` / `PARLEY_TRACE_TLA` are defined, and to
**unevaluated** `sizeof` expressions otherwise — zero code and zero branches in
production, still type-checked. `make check-strip` compiles a macro-using fixture and a
plain fixture in production mode and requires identical `.text` at `-O0` and `-O2` on
both compilers.

## License

Apache License 2.0 (see `LICENSE`); every source file carries an SPDX header. The two git
submodules keep their own licenses: libsecp256k1 (MIT) and XKCP (CC0 / public domain).
