# SPDX-License-Identifier: Apache-2.0
SHELL      := /bin/bash      # the recipes use bash (here-strings, process substitution)
TLC       ?= tlc
# wasm32 archive: llvm-ar (unversioned on most distros, versioned alongside clang on Ubuntu)
LLVM_AR    ?= $(shell command -v llvm-ar 2>/dev/null || echo llvm-ar-$$(clang -dumpversion 2>/dev/null | cut -d. -f1))
# CBMC harnesses run in parallel; the checkpoint round-trip alone peaks at ~34 GB RSS
CBMC_JOBS  ?= $(shell nproc)
TLA_SPEC  = spec/ParleyChannel.tla
TLA_FLAGS = -workers auto -difftrace

CC            = clang         # override on the command line (CC=gcc works too; CI tests both)
CFLAGS_STRICT := -std=c99 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow \
                 -Wstrict-prototypes -Wmissing-prototypes -Wvla -Wdouble-promotion -Wcast-qual
CFLAGS_PROD   := -O2 -DNDEBUG $(CFLAGS_STRICT)
SAN           := -fsanitize=address,undefined -fno-sanitize-recover=all
CFLAGS_TEST   := -O1 -g $(SAN) -DPARLEY_CHECK_INVARIANTS -DPARLEY_TRACE_TLA $(CFLAGS_STRICT)
BUILD         := build

# extern/secp256k1 and extern/xkcp are git submodules pinned to the commits recorded in the
# index. Anything that compiles the crypto needs the checkouts; this guard turns a missing one
# into one clear line instead of a header error.
SUBMODULES_OK := $(BUILD)/.submodules
$(SUBMODULES_OK): | $(BUILD)
	@test -f extern/secp256k1/include/secp256k1.h || { \
		echo "extern/secp256k1 is not checked out: run 'git submodule update --init --recursive' (or clone with --recursive)"; exit 1; }
	@test -f $(XKCP)/lib/high/Keccak/KeccakSponge.h || { \
		echo "extern/xkcp is not checked out: run 'git submodule update --init --recursive' (or clone with --recursive)"; exit 1; }
	@touch $@

# ---------------------------------------------------------------- C core ----
# Production library: both instrumentation gates undefined, -DNDEBUG.
# Test / DST builds: -DPARLEY_CHECK_INVARIANTS -DPARLEY_TRACE_TLA + sanitizers.
# Vendored crypto (extern/) is built with its own upstream-recommended flags (CFLAGS_VENDOR):
# it is not TigerStyle code and we never modify it; we assure it via tests + sanitizers + ACSL stubs.

SRC       := src/parley_crypto.c src/parley_codec.c src/parley_channel.c src/parley_channel_actions.c src/parley_judge.c \
             src/parley_invariants.c
VENDOR_SRC := extern/secp256k1/src/secp256k1.c extern/secp256k1/src/precomputed_ecmult.c \
              extern/secp256k1/src/precomputed_ecmult_gen.c \
              extern/xkcp/lib/high/Keccak/KeccakSponge.c \
              extern/xkcp/lib/low/KeccakP-1600/plain-64bits/KeccakP-1600-opt64.c

CFLAGS_VENDOR := -std=c99 -O2 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -Wno-pedantic
CFLAGS_SECP   := $(CFLAGS_VENDOR) -DSECP256K1_ENABLE_MODULE_RECOVERY -DENABLE_MODULE_RECOVERY \
                 -Iextern/secp256k1/include -Iextern/secp256k1/src
# XKCP: the sponge over Keccak-f[1600]; opt64 on 64-bit targets, inplace32BI on wasm32.
XKCP           := extern/xkcp
XKCP_INC       := -Ivendor-config/xkcp -I$(XKCP)/lib/high/Keccak \
                 -I$(XKCP)/lib/low/KeccakP-1600/plain-64bits -I$(XKCP)/lib/low/KeccakP-1600/plain-64bits/SnP \
                 -I$(XKCP)/lib/low/KeccakP-1600 -I$(XKCP)/lib/low/KeccakP-1600/common \
                 -I$(XKCP)/lib/low/common -I$(XKCP)/lib/common
CFLAGS_XKCP    := $(CFLAGS_VENDOR) $(XKCP_INC)

BUILD     := build
PROD      := $(BUILD)/prod
TEST      := $(BUILD)/test
# object lists: defined BEFORE every rule that names them (make expands prerequisites at
# parse time, so a later := would silently leave a rule with no object prerequisites)
LIB_OBJS := $(patsubst src/%.c,$(PROD)/%.o,$(SRC))
VENDOR_OBJS := $(patsubst extern/%.c,$(PROD)/extern/%.o,$(VENDOR_SRC))
TEST_LIB_OBJS := $(patsubst src/%.c,$(TEST)/%.o,$(SRC))
VENDOR_TEST_OBJS := $(VENDOR_OBJS)

.PHONY: all lib test test-msan sim trace-replay trace-replay-byz check-strip cbmc cbmc_regression fuzz eva wasm submodules \
        judge-cli judge-vectors judge-vectors-gen goldens swarm wasm-run cbmc-heavy \
        clean clean-tla tla-fast tla tla-honest tla-byz-players tla-byz-server-none tla-byz-server tla-byz-server-witness tla-both-byz tla-sim

all: test check-strip

submodules:
	@git submodule update --init --recursive
	@touch $(SUBMODULES_OK)

$(TEST)/test_judge: tests/test_judge.c $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS) sim/parley_inbox.c sim/parley_case.c sim/parley_trace.c | $(TEST)
	$(CC) $(CFLAGS_TEST) -Iinclude -Isrc -Isim -Iextern/secp256k1/include $(XKCP_INC) -o $@ tests/test_judge.c sim/parley_inbox.c sim/parley_case.c sim/parley_trace.c $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS)

test: $(TEST)/test_base $(TEST)/test_crypto $(TEST)/test_channel $(TEST)/test_match $(TEST)/test_judge
	@for t in $^; do echo "== $$t"; $$t || exit 1; done

# ---- MemorySanitizer: the same tests, match runs and a DST replay seed, built with
# -fsanitize=memory (origin tracking). Everything is compiled from source, the vendored
# crypto included, so no uninstrumented code hides an uninitialized read.
MSAN        := -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-omit-frame-pointer
MSANB       := $(BUILD)/msan
CFLAGS_MSAN := -O1 -g $(MSAN) -DPARLEY_CHECK_INVARIANTS -DPARLEY_TRACE_TLA $(CFLAGS_STRICT)
CFLAGS_MSAN_VENDOR := -O1 -g $(MSAN) $(filter-out -O2,$(CFLAGS_VENDOR))

$(MSANB):
	mkdir -p $(MSANB)
$(MSANB)/%.o: src/%.c $(wildcard src/*.h) include/parley.h $(SUBMODULES_OK) | $(MSANB)
	$(CC) $(CFLAGS_MSAN) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -c -o $@ $<
MSAN_VENDOR_OBJS := $(patsubst extern/secp256k1/src/%.c,$(MSANB)/vendor/secp256k1/%.o,$(filter extern/secp256k1/src/%,$(VENDOR_SRC))) \
                       $(patsubst extern/xkcp/lib/%.c,$(MSANB)/vendor/xkcp/%.o,$(filter extern/xkcp/lib/%,$(VENDOR_SRC)))
$(MSANB)/vendor/secp256k1/%.o: extern/secp256k1/src/%.c $(SUBMODULES_OK) | $(MSANB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_MSAN_VENDOR) -DSECP256K1_ENABLE_MODULE_RECOVERY -DENABLE_MODULE_RECOVERY -Iextern/secp256k1/include -Iextern/secp256k1/src -c -o $@ $<
$(MSANB)/vendor/xkcp/%.o: extern/xkcp/lib/%.c $(SUBMODULES_OK) | $(MSANB)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_MSAN_VENDOR) $(XKCP_INC) -c -o $@ $<
MSAN_OBJS := $(patsubst src/%.c,$(MSANB)/%.o,$(SRC)) $(MSAN_VENDOR_OBJS)

$(MSANB)/test_%: tests/test_%.c $(MSAN_OBJS) | $(MSANB)
	$(CC) $(CFLAGS_MSAN) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -o $@ $< $(MSAN_OBJS)
$(MSANB)/test_judge: tests/test_judge.c sim/parley_inbox.c sim/parley_case.c sim/parley_trace.c $(MSAN_OBJS) | $(MSANB)
	$(CC) $(CFLAGS_MSAN) -Iinclude -Isrc -Isim -Iextern/secp256k1/include $(XKCP_INC) -o $@ tests/test_judge.c sim/parley_inbox.c sim/parley_case.c sim/parley_trace.c $(MSAN_OBJS)
$(MSANB)/parley_sim: $(SIM_SRCS) $(MSAN_OBJS) | $(MSANB)
	$(CC) $(CFLAGS_MSAN) -Iinclude -Isrc -Isim -Iextern/secp256k1/include $(XKCP_INC) -o $@ $(SIM_SRCS) $(MSAN_OBJS)

test-msan: $(MSANB)/test_base $(MSANB)/test_crypto $(MSANB)/test_channel $(MSANB)/test_match $(MSANB)/test_judge $(MSANB)/parley_sim
	@for t in $(MSANB)/test_base $(MSANB)/test_crypto $(MSANB)/test_channel $(MSANB)/test_match $(MSANB)/test_judge; do echo "== $$t"; $$t || exit 1; done
	@echo "== $(MSANB)/parley_sim"; mkdir -p $(BUILD)/traces; $(MSANB)/parley_sim --seed 1 --ticks 12 --loss 0.3 --out $(BUILD)/traces/msan.jsonl && echo "parley_sim: OK"
	@echo "test-msan: OK"


# ---- wasm32 (browser / WASI embedders): freestanding objects, archive, link smoke ----
# No libc: wasm32/include/ holds the freestanding headers the core and the vendored crypto
# include; the embedder provides the libc functions (memcpy/memset/memmove are lowered to
# memory.copy/fill) and compiler-rt's __multi3 (128-bit multiply, used by libsecp256k1 on
# 32-bit targets). The smoke module references every public entry point so all internal
# symbols must resolve, and the check proves that only those host-provided functions remain
# as imports after section GC.
WASM_CC       := clang --target=wasm32-freestanding
WASM_FLAGS    := -O2 -DNDEBUG -ffunction-sections -fdata-sections $(CFLAGS_STRICT) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -Iwasm32/include
WASM_DIR      := $(BUILD)/wasm32
WASM_OBJS     := $(patsubst src/%.c,$(WASM_DIR)/%.o,$(SRC)) \
                 $(patsubst extern/secp256k1/src/%.c,$(WASM_DIR)/secp/%.o,$(filter extern/secp256k1/src/%,$(VENDOR_SRC))) \
                 $(patsubst extern/xkcp/%.c,$(WASM_DIR)/xkcp/%.o,$(filter extern/xkcp/%,$(VENDOR_SRC)))
WASM_IMPORTS  := __multi3 abort fprintf memcmp strlen   # compiler-rt's 128-bit multiply + the embedder's libc

$(WASM_DIR)/%.o: src/%.c $(wildcard src/*.h) include/parley.h $(SUBMODULES_OK) | $(WASM_DIR)
	$(WASM_CC) $(WASM_FLAGS) -c -o $@ $<
$(WASM_DIR)/secp/%.o: extern/secp256k1/src/%.c $(SUBMODULES_OK) | $(WASM_DIR)
	@mkdir -p $(dir $@)
	$(WASM_CC) -O2 -DNDEBUG -ffunction-sections -fdata-sections $(CFLAGS_SECP) -DSECP256K1_NO_ASM -Iwasm32/include -c -o $@ $<
# wasm32: the 32-bit in-place Keccak-f[1600] instead of the 64-bit one
$(WASM_DIR)/xkcp/lib/low/KeccakP-1600/plain-64bits/%.o: extern/xkcp/lib/low/KeccakP-1600/plain-32bits-inplace/%.c $(SUBMODULES_OK) | $(WASM_DIR)
	@mkdir -p $(dir $@)
	$(WASM_CC) -O2 -DNDEBUG -ffunction-sections -fdata-sections $(CFLAGS_VENDOR) -Ivendor-config/xkcp \
	  -I$(XKCP)/lib/low/KeccakP-1600/plain-32bits-inplace -I$(XKCP)/lib/low/KeccakP-1600 -I$(XKCP)/lib/low/common -I$(XKCP)/lib/common -Iwasm32/include -c -o $@ $<
$(WASM_DIR)/xkcp/%.o: extern/xkcp/%.c $(SUBMODULES_OK) | $(WASM_DIR)
	@mkdir -p $(dir $@)
	$(WASM_CC) -O2 -DNDEBUG -ffunction-sections -fdata-sections $(CFLAGS_XKCP) -Iwasm32/include -c -o $@ $<
$(WASM_DIR):
	mkdir -p $(WASM_DIR)

$(WASM_DIR)/libparley.a: $(WASM_OBJS)
	$(LLVM_AR) rcs $@ $^

$(WASM_DIR)/smoke.wasm: wasm32/smoke.c wasm32/selftest.c $(WASM_DIR)/libparley.a | $(WASM_DIR)
	$(WASM_CC) $(WASM_FLAGS) -c -o $(WASM_DIR)/smoke.o wasm32/smoke.c
	$(WASM_CC) $(WASM_FLAGS) -c -o $(WASM_DIR)/selftest.o wasm32/selftest.c
	$(WASM_CC) -nostdlib -Wl,--no-entry -Wl,--export=parley_wasm32_smoke -Wl,--export=parley_wasm32_selftest -Wl,--export-memory -Wl,--gc-sections -Wl,--allow-undefined -o $@ $(WASM_DIR)/smoke.o $(WASM_DIR)/selftest.o $(WASM_DIR)/libparley.a
	@llvm-nm -u $@ | awk '{print $$2}' | sort -u > $(WASM_DIR)/imports.txt
	@extra=$$(comm -23 $(WASM_DIR)/imports.txt <(printf '%s\n' $(WASM_IMPORTS) | sort -u)); \
	 if [ -n "$$extra" ]; then echo "wasm32: unexpected imports: $$extra"; exit 1; fi
	@echo "wasm32: $(WASM_DIR)/libparley.a ($(words $(WASM_OBJS)) objects), smoke module imports: $$(tr '\n' ' ' < $(WASM_DIR)/imports.txt)"

wasm: $(WASM_DIR)/smoke.wasm

# ---- wasm32 runtime: the smoke module executed by a real WebAssembly engine (Node) ----
# wasm32/run_smoke.mjs provides the five imports (libc shims + compiler-rt's __multi3 in
# BigInt) and asserts both exports return 0: the link smoke and the runtime self-test
# (Keccak-256 KATs, secp256k1 sign/verify, a lossless 2-player match loopback).
NODE ?= node
wasm-run: $(WASM_DIR)/smoke.wasm
	$(NODE) wasm32/run_smoke.mjs $<

# ---- Frama-C EVA (report, not a gate: see tests/eva_driver.c) ----
# Dedicated opam switch: opam exec --switch=$(CURDIR) -- frama-c. Crypto is stubbed with unknown
# bytes/verification outcomes (tests/eva_stubs.c) so both the accept and reject paths run.
# -eva-min-loop-unroll 64 keeps the codec encoders exact (Eva widens their writer state
# otherwise) but multiplies the runtime of the adversarial driver; the report uses the default.
EVA       ?= opam exec --switch=$(CURDIR) -- frama-c
EVA_TUS   := tests/eva_driver.c tests/eva_stubs.c src/parley_codec.c src/parley_channel.c \
             src/parley_channel_actions.c src/parley_judge.c sim/parley_inbox.c sim/parley_case.c
EVA_FLAGS := -eva -eva-split-return auto -eva-slevel 100 \
             -cpp-extra-args="-std=c99 -Iinclude -Isrc -Isim -include __fc_builtin.h"
eva:
	@mkdir -p $(BUILD)/eva; rm -f $(BUILD)/eva/report.log
	@(time timeout 1800 $(EVA) $(EVA_FLAGS) $(EVA_TUS)) > $(BUILD)/eva/report.log 2>&1 || true
	@grep -E 'statements reached|alarms generated|errors +[0-9]+ warnings' $(BUILD)/eva/report.log
	@echo "full report: $(BUILD)/eva/report.log (alarms are over-approximations; see tests/eva_driver.c)"


# ---- production static library (zero instrumentation) ----

$(PROD)/%.o: src/%.c $(SUBMODULES_OK) | $(PROD)
	$(CC) $(CFLAGS_PROD) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -c -o $@ $<

$(PROD)/extern/secp256k1/src/%.o: extern/secp256k1/src/%.c $(SUBMODULES_OK) | $(PROD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_SECP) -c -o $@ $<

$(PROD)/extern/xkcp/%.o: extern/xkcp/%.c $(SUBMODULES_OK) | $(PROD)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_XKCP) -c -o $@ $<

$(PROD):
	mkdir -p $(PROD)

$(BUILD)/libparley.a: $(LIB_OBJS) $(VENDOR_OBJS)
	ar rcs $@ $^

lib: $(BUILD)/libparley.a

# ---- tests (instrumented, sanitizers) ----
$(TEST):
	mkdir -p $(TEST)


# vendor objects are shared by tests and the production lib (built with vendor flags)

$(TEST)/%.o: src/%.c $(wildcard src/*.h) include/parley.h $(SUBMODULES_OK) | $(TEST)
	$(CC) $(CFLAGS_TEST) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -c -o $@ $<

$(TEST)/%: tests/%.c $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS) | $(TEST)
	$(CC) $(CFLAGS_TEST) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -o $@ $< $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS)

# DST + trace replay bridge (spec/TraceValidate.tla, see spec/README.md): sim drives the public API, trace_to_tla.py
# generates a replay module, TLC checks every step is a legal ParleyChannel transition.
SIM_SRCS := sim/parley_sim.c sim/parley_trace.c sim/parley_inbox.c sim/parley_case.c
$(BUILD)/parley_sim: $(SIM_SRCS) sim/parley_trace.h sim/parley_inbox.h sim/parley_case.h $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS) | $(BUILD)
	$(CC) $(CFLAGS_TEST) -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) -o $@ $(SIM_SRCS) $(TEST_LIB_OBJS) $(VENDOR_TEST_OBJS)

sim: $(BUILD)/parley_sim

TRACES := $(BUILD)/traces
# Each run: sim -> JSONL -> TLA+ replay module -> TLC. TLC must report no error (every C
# step is a legal spec transition and all invariants hold on every replayed state).
# Loss is given in percent so file names stay valid TLA+ identifiers.
TRACES := $(BUILD)/traces
REPLAYS := 1:8:0.0 7:8:0.15 3:12:0.25 42:8:0.40 9:12:0.50 11:12:0.10
trace-replay: $(BUILD)/parley_sim spec/TraceValidate.tla scripts/trace_to_tla.py
	@mkdir -p $(TRACES); fail=0; \
	for r in $(REPLAYS); do \
	  seed=$${r%%:*}; rest=$${r#*:}; ticks=$${rest%%:*}; loss=$${rest#*:}; \
	  pct=$$(echo "$$loss" | sed 's/0\.//'); name=s$${seed}_t$${ticks}_l$${pct}; \
	  printf "== %-16s " $$name; \
	  $(BUILD)/parley_sim --seed $$seed --ticks $$ticks --loss $$loss --out $(TRACES)/$$name.jsonl 2>/dev/null || { echo "SIM FAILED"; fail=1; continue; }; \
	  python3 scripts/trace_to_tla.py $(TRACES)/$$name.jsonl $(TRACES)/$$name.tla $(TRACES)/$$name.cfg >/dev/null || { echo "CONVERT FAILED"; fail=1; continue; }; \
	  if $(TLC) -workers auto -difftrace -metadir .tlc-metadir/replay-$$name -config $(TRACES)/$$name.cfg $(TRACES)/$$name.tla > $(TRACES)/$$name.log 2>&1 && grep -q 'No error has been found' $(TRACES)/$$name.log; then \
	    echo "replay OK ($$(grep -oE '[0-9]+ states generated' $(TRACES)/$$name.log) )"; \
	  else echo "REPLAY FAILED (see $(TRACES)/$$name.log)"; grep -E 'Error|violated|stuck|Deadlock' $(TRACES)/$$name.log | head -n 4; fail=1; fi; \
	done; exit $$fail

# Byzantine coverage: every fault hook of the spec (server: forge, retro_drop, equivocate,
# (under a Byzantine server a Byzantine player never freezes: see player_hook),
# withhold_ckpt, live_censor, stall_forever; player: withhold_ack, equivocate, disconnect,
# frame_witness, fake_challenge)
# forced on its first opportunity, alone and in combination. Format:
#   name:seed:ticks:loss:byz_server:byz_players:p_hook:server_hook:max_server_ops:max_player_ops:witness:hook_every
#   [:server_p[:burst[:bad_replay]]]  (server_p: probability that a forced server hook fires per
#   opportunity, default 1; burst: --burst P; bad_replay: --bad-replay SLOT)
BYZ_REPLAYS = \
  forge:105:12:0.0:1:p2:byz_player_equivocate:byz_server_forge:2:2:0:0 \
  retro_drop:106:12:0.2:1:p2:byz_player_equivocate:byz_server_retro_drop:3:2:0:0 \
  equivocate:107:12:0.0:1:p2:byz_player_withhold_ack:byz_server_equivocate:3:2:0:0 \
  equiv_disc:109:12:0.05:1:none:none:byz_server_equivocate:3:2:0:0 \
  withhold_ckpt:101:12:0.0:1:none:none:byz_server_withhold_ckpt:2:2:0:0 \
  withhold_ack:111:12:0.0:0:p2:byz_player_withhold_ack:random:0:2:0:0 \
  live_censor:103:12:0.0:1:none:none:byz_server_live_censor:2:2:0:0 \
  censor_equiv:112:12:0.0:1:p2:byz_player_equivocate:byz_server_live_censor:3:2:0:0 \
  stall_forever:8:8:0.0:1:none:none:byz_server_stall_forever:3:2:0:0 \
  forge_stall:110:12:0.3:1:p2:byz_player_equivocate:byz_server_forge:3:2:0:0 \
  random5:5:12:0.0:1:none:random:random:2:0:0:0 \
  random6:6:12:0.1:1:none:random:random:2:0:0:0 \
  random13:13:12:0.05:1:none:random:random:3:0:0:0 \
  random34:34:12:0.0:1:none:random:random:3:0:0:0 \
  random99:99:12:0.0:1:none:random:random:1:0:0:0 \
  players3:3:12:0.25:0:p2:random:random:0:2:0:0 \
  players11:11:12:0.1:0:p1,p2:random:random:0:2:0:0 \
  witness_honest:1:12:0.3:0:none:random:random:0:0:1:0 \
  witness_lossy:7:12:0.5:0:none:random:random:0:0:1:0 \
  frame_witness:12:12:0.25:0:p2:byz_player_withhold_ack:random:0:3:1:0 \
  frame_all:23:12:0.1:0:p2:byz_player_withhold_ack:random:0:4:1:1 \
  censor_witness:5:12:0.0:1:none:random:byz_server_live_censor:4:0:1:1 \
  censor_witness2:14:12:0.0:1:none:random:byz_server_live_censor:4:0:1:1 \
  censor_no_forfeit:59:12:0.0:1:none:random:byz_server_live_censor:8:0:1:1:0.55 \
  fake_challenge:7:12:0.0:0:p2:byz_player_fake_challenge:random:0:4:0:0 \
  unacceptable_log:15:8:0.2:1:none:random:random:6:0:1:0 \
  zk_coop:1:12:0.0:0:none:random:random:0:0:0:0:::0 \
  lossy_healed:7:12:0.5:0:none:random:random:0:0:0:0
# the Judge conformance vectors (tests/judge_vectors) are generated from these scenarios; their
# .expected files are the verdicts TLC verified here
JUDGE_VECTORS := \
  optimistic:1:12:0.0:0:none:random:random:0:0:1:0 \
  zk_coop:1:12:0.0:0:none:random:random:0:0:0:0:::0 \
  lossy_healed:7:12:0.5:0:none:random:random:0:0:0:0 \
  unilateral_frame:12:12:0.25:0:p2:byz_player_withhold_ack:random:0:3:1:0 \
  unilateral_withhold:111:12:0.0:0:p2:byz_player_withhold_ack:random:0:2:0:0 \
  fault_forge:105:12:0.0:1:p2:byz_player_equivocate:byz_server_forge:2:2:0:0 \
  fault_retro_drop:106:12:0.2:1:p2:byz_player_equivocate:byz_server_retro_drop:3:2:0:0 \
  fault_censor_witness:5:12:0.0:1:none:random:byz_server_live_censor:4:0:1:1 \
  fault_censor_no_forfeit:59:12:0.0:1:none:random:byz_server_live_censor:8:0:1:1:0.55 \
  fault_fake_challenge:7:12:0.0:0:p2:byz_player_fake_challenge:random:0:4:0:0 \
  fault_no_acceptable_log:15:8:0.2:1:none:random:random:6:0:1:0 \
  timeout_void:8:8:0.0:1:none:none:byz_server_stall_forever:3:2:0:0
trace-replay-byz: $(BUILD)/parley_sim spec/TraceValidate.tla scripts/trace_to_tla.py
	@mkdir -p $(TRACES); fail=0; \
	for r in $(BYZ_REPLAYS); do \
	  IFS=: read -r name seed ticks loss bs bp ph sh ms mp wit hev sp br brp <<<"$$r"; \
	  args="--seed $$seed --ticks $$ticks --loss $$loss --byz-server $$bs --max-server-ops $$ms --max-player-ops $$mp --witness $$wit --hook-every $$hev"; \
	  [ -z "$$sp" ] || args="$$args --server-p $$sp"; \
	  [ -z "$$br" ] || args="$$args --burst $$br"; \
	  [ -z "$$brp" ] || args="$$args --bad-replay $$brp"; \
	  [ "$$bp" = none ] || args="$$args --byz-players $$bp"; \
	  [ "$$ph" = random ] || args="$$args --p-hook $$ph"; \
	  [ "$$sh" = random ] || args="$$args --hook $$sh"; \
	  printf "== %-16s " $$name; \
	  $(BUILD)/parley_sim $$args --out $(TRACES)/byz_$$name.jsonl 2>/dev/null || { echo "SIM FAILED"; fail=1; continue; }; \
	  python3 scripts/trace_to_tla.py $(TRACES)/byz_$$name.jsonl $(TRACES)/byz_$$name.tla $(TRACES)/byz_$$name.cfg >/dev/null || { echo "CONVERT FAILED"; fail=1; continue; }; \
	  if $(TLC) -workers auto -difftrace -metadir .tlc-metadir/replay-byz-$$name -config $(TRACES)/byz_$$name.cfg $(TRACES)/byz_$$name.tla > $(TRACES)/byz_$$name.log 2>&1 && grep -q 'No error has been found' $(TRACES)/byz_$$name.log; then \
	    echo "replay OK ($$(grep -oE '[0-9]+ states generated' $(TRACES)/byz_$$name.log), faults: $$(python3 scripts/faults.py $(TRACES)/byz_$$name.jsonl))"; \
	  else echo "REPLAY FAILED (see $(TRACES)/byz_$$name.log)"; grep -E 'Error|violated|stuck|Deadlock' $(TRACES)/byz_$$name.log | head -n 4; fail=1; fi; \
	done; exit $$fail

# CI gate: production object code must contain no instrumentation and be
# byte-identical to a hand-written fixture that has none (checked at -O0/-O2, clang+gcc).
$(BUILD)/fixture_gates.o: tests/fixture_gates.c src/parley_base.h | $(BUILD)
	$(CC) $(CFLAGS_PROD) -Isrc -c -o $@ $<

$(BUILD)/fixture_plain.o: tests/fixture_plain.c | $(BUILD)
	$(CC) $(CFLAGS_PROD) -c -o $@ $<

# ---- offline Judge CLI + conformance vectors ------------------------------------------
# tools/parley_judge_cli re-evaluates an evidence bundle (a "case" file) with the library's
# parley_judge_settle / parley_judge_timeout_void and prints the verdict. tests/judge_vectors
# holds bundles the DST wrote (--case-out) together with the verdict TLC accepted for the very
# step in the replayed trace (.expected): the standalone Judge must reproduce them byte for byte.
$(BUILD)/parley_judge_cli: tools/parley_judge_cli.c $(LIB_OBJS) $(VENDOR_OBJS) | $(BUILD)
	$(CC) $(CFLAGS_PROD) -Iinclude -Isrc -o $@ $< $(LIB_OBJS) $(VENDOR_OBJS)

judge-cli: $(BUILD)/parley_judge_cli

# regenerate the committed vectors from the DST (every scenario is in BYZ_REPLAYS, so
# `make trace-replay-byz` is what verifies their .expected files)
judge-vectors-gen: $(BUILD)/parley_sim
	@mkdir -p tests/judge_vectors; for r in $(JUDGE_VECTORS); do \
	  IFS=: read -r name seed ticks loss bs bp ph sh ms mp wit hev sp br brp <<<"$$r"; \
	  args="--seed $$seed --ticks $$ticks --loss $$loss --byz-server $$bs --max-server-ops $$ms --max-player-ops $$mp --witness $$wit --hook-every $$hev"; \
	  [ -z "$$sp" ] || args="$$args --server-p $$sp"; \
	  [ -z "$$br" ] || args="$$args --burst $$br"; \
	  [ -z "$$brp" ] || args="$$args --bad-replay $$brp"; \
	  [ "$$bp" = none ] || args="$$args --byz-players $$bp"; \
	  [ "$$ph" = random ] || args="$$args --p-hook $$ph"; \
	  [ "$$sh" = random ] || args="$$args --hook $$sh"; \
	  printf "== %-24s " $$name; \
	  $(BUILD)/parley_sim $$args --out $(BUILD)/traces/jv_$$name.jsonl --case-out tests/judge_vectors/$$name.case 2>/dev/null || { echo "SIM FAILED"; false; }; \
	  echo "$$(python3 scripts/faults.py $(BUILD)/traces/jv_$$name.jsonl) -> $$(head -n 1 tests/judge_vectors/$$name.case.expected)"; \
	done

# ---- DST swarm: thousands of seeds x random network/fault configurations under ASan/UBSan,
# a sample of them replayed by TLC (scripts/swarm.py). Not a default gate (runtime).
SWARM_RUNS        ?= 2000
SWARM_JOBS        ?= $(shell echo $$(( $$(nproc) - 2 > 0 ? $$(nproc) - 2 : 1 )))
SWARM_REPLAY_EVERY ?= 50
swarm: $(BUILD)/parley_sim
	python3 scripts/swarm.py --runs $(SWARM_RUNS) --replay-every $(SWARM_REPLAY_EVERY) --jobs $(SWARM_JOBS) --workdir $(BUILD)/swarm

# ---- netlab goldens (adversarial scenarios with an asserted Judge verdict): tests/goldens.txt,
# one scenario per line, each run with --expect on the verdict and replayed by TLC.
goldens: $(BUILD)/parley_sim spec/TraceValidate.tla scripts/trace_to_tla.py tests/goldens.txt
	@mkdir -p $(TRACES); : > $(TRACES)/goldens.failed; \
	grep -v '^[[:space:]]*#' tests/goldens.txt | while IFS=' ' read -r name expect args; do \
	  [ -n "$$name" ] || continue; printf "== %-28s " "$$name"; \
	  if ! $(BUILD)/parley_sim $$args --out $(TRACES)/golden_$$name.jsonl --expect "$$expect" 2>$(TRACES)/golden_$$name.err; then \
	    echo "VERDICT MISMATCH: $$(grep -E 'expected|ERROR|runtime error' $(TRACES)/golden_$$name.err | head -n 1)"; echo "$$name" >> $(TRACES)/goldens.failed; continue; fi; \
	  python3 scripts/trace_to_tla.py $(TRACES)/golden_$$name.jsonl $(TRACES)/golden_$$name.tla $(TRACES)/golden_$$name.cfg >/dev/null || { echo "CONVERT FAILED"; echo "$$name" >> $(TRACES)/goldens.failed; continue; }; \
	  if $(TLC) -workers auto -difftrace -metadir .tlc-metadir/golden-$$name -config $(TRACES)/golden_$$name.cfg $(TRACES)/golden_$$name.tla > $(TRACES)/golden_$$name.log 2>&1 < /dev/null && grep -q 'No error has been found' $(TRACES)/golden_$$name.log; then \
	    echo "$$expect (replay OK)"; \
	  else echo "REPLAY FAILED (see $(TRACES)/golden_$$name.log)"; grep -E 'Error|violated|stuck|Deadlock' $(TRACES)/golden_$$name.log | head -n 3; echo "$$name" >> $(TRACES)/goldens.failed; fi; \
	done; echo "$$(grep -vc '^[[:space:]]*#' tests/goldens.txt) goldens, $$(if [ -s $(TRACES)/goldens.failed ]; then echo "FAILURES: $$(tr '\n' ' ' < $(TRACES)/goldens.failed)"; exit 1; else echo all green; fi)"

judge-vectors: $(BUILD)/parley_judge_cli
	@fail=0; for c in tests/judge_vectors/*.case tests/judge_vectors/*.case.settled; do \
	  [ -f "$$c" ] || continue; printf "== %-40s " "$$c"; \
	  if $(BUILD)/parley_judge_cli "$$c" 2>$(BUILD)/jv.err | diff -u "$$c.expected" - > $(BUILD)/jv.diff; then echo "OK ($$(head -n 1 $$c.expected))"; \
	  else echo "MISMATCH (see $(BUILD)/jv.diff; $$(cat $(BUILD)/jv.err))"; fail=1; fi; \
	done; exit $$fail

check-strip: src/parley_base.h tests/fixture_gates.c tests/fixture_plain.c scripts/check_strip.sh
	@scripts/check_strip.sh $(CC) $(CFLAGS_PROD)
	@if command -v gcc >/dev/null 2>&1 && [ "$(CC)" != "gcc" ]; then \
	  scripts/check_strip.sh gcc $(CFLAGS_PROD); fi
	@echo "check-strip: production library has no instrumentation symbols"
	@$(MAKE) -s lib >/dev/null && ! nm $(BUILD)/libparley.a 2>/dev/null | grep -E 'parley_invariant_failed_|parley_trace_emit_' && echo "check-strip: libparley.a clean"

$(BUILD):
	mkdir -p $(BUILD)

# ---- CBMC: every decoder is memory-safe for every hostile input (exact-size heap object)
# at every boundary length); round-trip identity; untouched-on-failure. See the header of
# sim/cbmc_harnesses.c for why lengths are concrete and objects exact-size.
# the two round-trip harnesses that model the full encoders unwind the big loops: the
# checkpoint one peaks at ~34 GB RSS, the input-window one at ~13 GB (~10 and ~19 min alone)
CBMC_HEAVY := harness_roundtrip_checkpoint harness_roundtrip_input_window
CBMC_FIXED := harness_decode_short_leaves_output harness_roundtrip_ack
CBMC_HOSTILE := $(shell grep -oE '^H_[a-z]+\([0-9]+\)|H_[a-z]+\([0-9]+\)' sim/cbmc_harnesses.c | grep -oE 'H_[a-z]+\([0-9]+\)' | sed -E 's/H_([a-z]+)\(([0-9]+)\)/h_\1_\2/' | sort -u)
# decoder loops: players <= 16+1, memzero over the largest struct; the harness fill loop gets LEN+1 (derived per harness)
CBMC_FLAGS = --pointer-check --bounds-check --unwind 20 --unwindset bytes_eq.0:1100,hostile.0:142,harness_decode_short_leaves_output.0:70,harness_decode_short_leaves_output.1:70,parley_memzero.0:1024,parley_decode_session_open.0:20,parley_decode_checkpoint.0:20,parley_decode_checkpoint.1:20,parley_decode_stall.0:20,parley_encode_session_open_body.0:20,parley_encode_checkpoint_body.0:20,parley_encode_checkpoint_body.1:20

$(BUILD)/codec.goto: src/parley_codec.c src/parley_codec.h $(wildcard src/parley_base.h include/parley.h) | $(BUILD)
	goto-cc -std=c99 -O1 -Iinclude -Isrc -Iextern/secp256k1/include -o $@ $<

$(BUILD)/cbmc_harnesses.goto: sim/cbmc_harnesses.c src/parley_codec.h | $(BUILD)
	goto-cc -std=c99 -O1 -Iinclude -Isrc -Iextern/secp256k1/include -o $@ $<

$(BUILD)/cbmc_model.goto: $(BUILD)/codec.goto $(BUILD)/cbmc_harnesses.goto
	goto-cc -o $@ $^

# one harness per line on stdin; prints FAILED + first failure line on error
$(BUILD)/cbmc_one.sh: | $(BUILD)
	printf '#!/bin/sh\nh=$$1; extra=""; case $$h in h_*_[0-9]*) len=$${h##*_}; extra="--unwindset hostile.0:$$((len+1))";; esac;\nout=$$(cbmc $(BUILD)/cbmc_model.goto --function $$h $(CBMC_FLAGS) $$extra 2>&1);\nif echo "$$out" | grep -q "VERIFICATION SUCCESSFUL"; then echo "ok $$h"; else echo "FAILED $$h"; echo "$$out" | grep -E "FAILURE" | head -n 3; fi\n' > $@
	chmod +x $@

# cbmc: the 84 light harnesses (decoders under hostile inputs, short-input leaves output,
# ack round-trip); seconds each. cbmc-heavy: the two big round-trips, needs ~34 GB RAM.
cbmc: $(BUILD)/cbmc_model.goto $(BUILD)/cbmc_one.sh
	@printf '%s\n' $(CBMC_FIXED) $(CBMC_HOSTILE) | xargs -P $(CBMC_JOBS) -n 1 $(BUILD)/cbmc_one.sh > $(BUILD)/cbmc.log 2>&1; \
	grep -E '^FAILED' -A3 $(BUILD)/cbmc.log; \
	echo "cbmc: $$(grep -c '^ok' $(BUILD)/cbmc.log) ok, $$(grep -c '^FAILED' $(BUILD)/cbmc.log) failed"; \
	! grep -q '^FAILED' $(BUILD)/cbmc.log

cbmc-heavy: $(BUILD)/cbmc_model.goto $(BUILD)/cbmc_one.sh
	@printf '%s\n' $(CBMC_HEAVY) | xargs -P $(CBMC_JOBS) -n 1 $(BUILD)/cbmc_one.sh > $(BUILD)/cbmc-heavy.log 2>&1; \
	grep -E '^FAILED' -A3 $(BUILD)/cbmc-heavy.log; \
	echo "cbmc-heavy: $$(grep -c '^ok' $(BUILD)/cbmc-heavy.log) ok, $$(grep -c '^FAILED' $(BUILD)/cbmc-heavy.log) failed"; \
	! grep -q '^FAILED' $(BUILD)/cbmc-heavy.log

$(BUILD)/cbmc_buggy_model.goto: sim/regression/codec_oob_read.c $(BUILD)/cbmc_harnesses.goto | $(BUILD)
	goto-cc -std=c99 -O1 -Iinclude -Isrc -Iextern/secp256k1/include -o $(BUILD)/regression_oob.goto $<
	goto-cc -o $@ $(BUILD)/cbmc_harnesses.goto $(BUILD)/regression_oob.goto

# regression: the pre-fix parley_decode_session_open (params read past a short body) MUST fail
cbmc_regression: $(BUILD)/cbmc_buggy_model.goto
	@fail=0; for h in h_open_161 h_open_200 h_open_203; do \
	  if cbmc $(BUILD)/cbmc_buggy_model.goto --function $$h $(CBMC_FLAGS) --unwindset hostile.0:$$(( $${h##*_} + 1 )) 2>&1 | grep -q 'VERIFICATION FAILED'; then echo "regression caught: $$h"; else echo "NOT CAUGHT: $$h"; fail=1; fi; \
	done; exit $$fail

# ---- libFuzzer + ASan/UBSan on every decoder ----
FUZZ_TIME ?= 60
$(BUILD)/fuzz_decode: sim/fuzz_decode.c src/parley_codec.c src/parley_crypto.c $(VENDOR_OBJS) | $(BUILD)
	$(CC) -std=c99 -pedantic -Wall -Wextra -Werror -Wconversion -Wshadow -Wstrict-prototypes -Wvla \
	  -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -O1 -g -Iinclude -Isrc -Iextern/secp256k1/include $(XKCP_INC) \
	  -o $@ $^

fuzz: $(BUILD)/fuzz_decode
	@mkdir -p $(BUILD)/fuzz-corpus && printf '\x05\x00\x00\x00\x00' > $(BUILD)/fuzz-corpus/ckpt
	build/fuzz_decode -max_total_time=$(FUZZ_TIME) -artifact_prefix=$(BUILD)/ $(BUILD)/fuzz-corpus 2>&1 | tail -n 2

clean: clean-tla
	rm -rf $(BUILD)

# ---------------------------------------------------------------- TLA+ ------
# Quick CI subset: Honest (safety + liveness), ByzServerNone, ByzPlayers
tla-fast: tla-honest tla-byz-server-none tla-byz-players

# Full exhaustive BFS suite across all 5 configs
tla: tla-honest tla-byz-server-none tla-byz-players tla-byz-server tla-byz-server-witness tla-both-byz

tla-honest:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/honest -config spec/Honest.cfg $(TLA_SPEC)

tla-byz-server-none:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/byz-server-none -config spec/ByzServerNone.cfg $(TLA_SPEC)

tla-byz-players:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/byz-players -config spec/ByzPlayers.cfg $(TLA_SPEC)

tla-byz-server:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/byz-server -config spec/ByzServer.cfg $(TLA_SPEC)

# Byzantine server against witnessed players (StallPub = WITNESS): the witness rule, including
# NoUnpunishedWitnessCensorship for a player that was never forfeited.
tla-byz-server-witness:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/byz-server-witness -config spec/ByzServerWitness.cfg $(TLA_SPEC)

tla-both-byz:
	$(TLC) $(TLA_FLAGS) -metadir .tlc-metadir/both-byz -config spec/BothByz.cfg $(TLA_SPEC)

# Multi-fault scaled simulation (MaxTicks=6, K=2, U=2, D=3, 6 Byz server + 6 Byz player ops)
tla-sim:
	$(TLC) -workers auto -simulate num=50000 -depth 120 -metadir .tlc-metadir/sim -config spec/Scale6Sim.cfg $(TLA_SPEC)

clean-tla:
	rm -rf .tlc-metadir/* states spec/states
