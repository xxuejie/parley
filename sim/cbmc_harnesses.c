/* SPDX-License-Identifier: Apache-2.0 */
/*
 * cbmc_harnesses.c — bounded model checking harnesses for the codecs.  `make cbmc`.
 *
 * Two kinds of harness:
 *
 *  1. HOSTILE-INPUT (exact-size heap object, CONCRETE boundary lengths):
 *     A hostile peer controls a buffer of exactly `len` bytes. We model the input as a
 *     malloc of that exact size so CBMC's --pointer-check flags any read past `len` —
 *     a fixed MAXPKT stack array would HIDE such over-reads (they stay inside the array
 *     object), which is exactly how CBMC initially missed a real bug the fuzzer caught.
 *     A *symbolic* len makes every index symbolic and is intractable for SAT/SMT (>15 min
 *     for one decoder), so each decoder gets one tiny harness per BOUNDARY length: every
 *     cumulative field offset ±1, the signature boundary (±65), and min/max players.
 *     Each runs in well under 10 s. Verified: the pre-fix parley_decode_session_open is
 *     caught at len ∈ {161, 200, 203, ...} ("memcpy source region readable: FAILURE").
 *
 *  2. ROUND-TRIP / CONTRACT (symbolic struct fields, fixed buffers): encode→decode
 *     identity, truncation and unknown-flag rejection, output untouched on failure.
 *
 * Loops are bounded explicitly and the bounds are PROVED sufficient (unwinding assertions
 * must be SUCCESS); the Makefile derives the per-harness fill-loop bound from the length
 * in the harness name. Harnesses must be linked with the codec's goto model (goto-cc),
 * otherwise the decoders are unconstrained stubs. parley_crypto symbols are stubbed: CBMC
 * proves the codecs' memory safety and contracts, not Keccak-256 (XKCP, covered by vectors).
 */
#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "parley_codec.h"

#define MAXPKT (PARLEY_MTU + 16u)

/* CBMC: compile sim/cbmc_harnesses.c WITH src/parley_codec.c (or `make cbmc`), otherwise the
 * decoders are unconstrained stubs. The parley_crypto symbols are stubbed: CBMC proves the
 * codecs' memory safety and contracts, not Keccak-256 (which is XKCP, covered by vectors). */
void parley_keccak256(void) {}
void parley_keccak256_init(void) {}
void parley_keccak256_update(void) {}
void parley_keccak256_final(void) {}
void parley_memzero(void *p, size_t n) { memset(p, 0, n); }

static int bytes_eq(const uint8_t *a, const uint8_t *b, size_t n) {
  for (size_t i = 0u; i < n; i++) if (a[i] != b[i]) return 0;
  return 1;
}

/* Exact-size hostile input of LEN bytes with nondeterministic contents. */
static uint8_t *hostile(size_t len) {
  uint8_t *p = (uint8_t *)malloc(len);
  __CPROVER_assume(p != NULL);
  for (size_t i = 0u; i < len; i++) p[i] = nondet_uint8();
  return p;
}

/* ====================================================================== ==
 *  1. HOSTILE-INPUT HARNESS FAMILIES — instantiate at boundary lengths below.
 *     Naming: H_<name>(LEN) defines h_<name>_<LEN>; the Makefile discovers them.
 * ========================================================================== */
#define H_frame(LEN) \
  int h_frame_##LEN(void) { uint8_t *in = hostile(LEN); uint8_t t; const uint8_t *m; size_t n; \
    if (parley_decode_frame(in, LEN, &t, &m, &n) == 0) { assert(t >= PARLEY_MSG_SESSION_OPEN && t <= PARLEY_MSG_CHALLENGE); assert(n + 1u == LEN); assert(m == in + 1u); } return 0; }

#define H_ack(LEN) \
  int h_ack_##LEN(void) { uint8_t *in = hostile(LEN); parley_ack_msg_t a; uint8_t sig[65]; \
    if (parley_decode_ack(in, LEN, &a, sig) == 0) assert((a.flags & ~(uint8_t)3u) == 0u); return 0; }

#define H_inwin(LEN) \
  int h_inwin_##LEN(void) { uint8_t *in = hostile(LEN); const uint8_t sid[32] = {0u}; parley_input_window_t w; uint8_t sig[65]; \
    if (parley_decode_input_window(in, LEN, sid, &w, sig) == 0) assert(w.count >= 1u && w.payload_len <= PARLEY_MAX_WINDOW_BYTES); return 0; }

#define H_snap(LEN) \
  int h_snap_##LEN(void) { uint8_t *in = hostile(LEN); const uint8_t sid[32] = {0u}; parley_snapshot_t s; uint8_t sig[65]; \
    if (parley_decode_snapshot(in, LEN, sid, &s, sig) == 0) assert(s.stalled <= 1u && s.payload_len <= 1024u); return 0; }

#define H_ckpt(LEN) \
  int h_ckpt_##LEN(void) { uint8_t *in = hostile(LEN); parley_checkpoint_t c; uint8_t sig[65]; \
    if (parley_decode_checkpoint(in, LEN, &c, sig) == 0) assert(c.num_players >= 1u && c.num_players <= 16u && c.is_final <= 1u); return 0; }

#define H_stall(LEN) \
  int h_stall_##LEN(void) { uint8_t *in = hostile(LEN); parley_stall_msg_t st; uint8_t s1[65], s2[65]; \
    if (parley_decode_stall(in, LEN, &st, s1, s2) == 0) assert(st.ckpt.chunk == st.k_due); return 0; }

#define H_open(LEN) \
  int h_open_##LEN(void) { uint8_t *in = hostile(LEN); parley_genesis_t g; \
    if (parley_decode_session_open(in, LEN, &g) == 0) assert(g.num_players >= 1u && g.num_players <= 16u); return 0; }

#define H_join(LEN) \
  int h_join_##LEN(void) { uint8_t *in = hostile(LEN); uint8_t slot, sid[32], od[32], sig[65]; \
    (void)parley_decode_session_join(in, LEN, &slot, sid, od, sig); return 0; }

#define H_hb(LEN) \
  int h_hb_##LEN(void) { uint8_t *in = hostile(LEN); uint8_t slot, sid[32], sig[65]; uint32_t tick; \
    (void)parley_decode_heartbeat(in, LEN, &slot, sid, &tick, sig); return 0; }

#define H_chal(LEN) \
  int h_chal_##LEN(void) { uint8_t *in = hostile(LEN); uint8_t slot, sid[32], sig[65]; uint32_t ka, st; \
    uint8_t snap[PARLEY_CHALLENGE_SNAP_SIZE]; (void)parley_decode_challenge(in, LEN, &slot, sid, &ka, &st, snap, sig); return 0; }

#define H_req(LEN) \
  int h_req_##LEN(void) { uint8_t *in = hostile(LEN); uint8_t slot; uint32_t k; \
    (void)parley_decode_ckpt_request(in, LEN, &slot, &k); return 0; }

/* ---- boundary lengths ------------------------------------------------------
 * frame:      0 1 2 3 1216
 * ack:        0 170 171 172                      (exact 171)
 * inwin:      0 79 80 81 1102 1103 1104          (min 14+1+65, max 14+1024+65)
 * snap:       0 127 128 129 1151 1152 1153       (min 63+0+65, max 63+1024+65)
 * ckpt:       0 141 142 181 182 183 221 222 781 782 783 200   (fixed 142, +40/player, 1..16 players; 200 = non-multiple)
 * stall:      0 287 288 289 327 328 329 887 888 889            (41 + ckpt + 65)
 * open:       0 64 65 96 100 139 140 160 161 200 203 204 290 291 292 343 344 345 1088 1089 1090  (N=1: 291, N=2: 344, N=16: 1089)
 * join:       0 129 130 131                      (exact 130)
 * heartbeat:  0 101 102 103                      (exact 102)
 * challenge:  0 108 109 110                     (exact 109)
 * request:    0 12 13 14                         (exact 13)
 * --------------------------------------------------------------------------- */
H_frame(0) H_frame(1) H_frame(2) H_frame(3) H_frame(1216)
H_ack(0) H_ack(170) H_ack(171) H_ack(172)
H_inwin(0) H_inwin(79) H_inwin(80) H_inwin(81) H_inwin(1102) H_inwin(1103) H_inwin(1104)
H_snap(0) H_snap(127) H_snap(128) H_snap(129) H_snap(1151) H_snap(1152) H_snap(1153)
H_ckpt(0) H_ckpt(141) H_ckpt(142) H_ckpt(181) H_ckpt(182) H_ckpt(183) H_ckpt(221) H_ckpt(222) H_ckpt(781) H_ckpt(782) H_ckpt(783) H_ckpt(200)
H_stall(0) H_stall(287) H_stall(288) H_stall(289) H_stall(327) H_stall(328) H_stall(329) H_stall(887) H_stall(888) H_stall(889)
H_open(0) H_open(64) H_open(65) H_open(96) H_open(100) H_open(139) H_open(140) H_open(160) H_open(161) H_open(200) H_open(203) H_open(204) H_open(290) H_open(291) H_open(292) H_open(343) H_open(344) H_open(345) H_open(1088) H_open(1089) H_open(1090)
H_join(0) H_join(129) H_join(130) H_join(131)
H_hb(0) H_hb(101) H_hb(102) H_hb(103)
H_chal(0) H_chal(108) H_chal(109) H_chal(110)
H_req(0) H_req(12) H_req(13) H_req(14)

/* ====================================================================== ==
 *  2. CONTRACT HARNESSES (symbolic fields, fixed buffers)
 * ========================================================================== */

/* untouched-on-failure: every output byte must keep its sentinel on a short input */
void harness_decode_short_leaves_output(void) {
  uint8_t *in = hostile(141u); /* shorter than the smallest checkpoint */
  parley_checkpoint_t c;
  uint8_t sig[65];
  uint8_t *cb = (uint8_t *)&c;
  for (size_t i = 0u; i < 64u; i++) cb[i] = 0xA5u;
  if (parley_decode_checkpoint(in, 141u, &c, &sig[0]) != 0) {
    for (size_t i = 0u; i < 64u; i++) assert(cb[i] == 0xA5u);
  }
}

void harness_roundtrip_input_window(void) {
  parley_input_window_t w, d;
  uint8_t sig[65], dsig[65], pkt[14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE];
  uint8_t sid[32];
  __CPROVER_assume(w.count >= 1u && w.count <= 64u);
  __CPROVER_assume(w.payload_len >= w.count); /* a well-formed window carries >= 1 byte per tick */
  __CPROVER_assume(w.payload_len <= PARLEY_MAX_WINDOW_BYTES);
  __CPROVER_assume(w.slot < PARLEY_MAX_PLAYERS);
  memcpy(sid, w.session_id, 32u); /* the decoder is told the session to expect */
  const size_t n = parley_encode_input_window(&w, sig, pkt, sizeof(pkt));
  if (n != 0u) {
    assert(n == parley_input_window_wire_size(w.payload_len));
    assert(parley_decode_input_window(pkt, n, sid, &d, &dsig[0]) == 0);
    assert(d.slot == w.slot && d.base_tick == w.base_tick && d.count == w.count && d.payload_len == w.payload_len);
    assert(bytes_eq(d.payload, w.payload, w.payload_len));
    assert(bytes_eq(dsig, sig, 65u));
  }
}

void harness_roundtrip_checkpoint(void) {
  parley_checkpoint_t c, d;
  uint8_t sig[65], dsig[65], pkt[2048];
  __CPROVER_assume(c.num_players >= 1u && c.num_players <= 2u);
  __CPROVER_assume(c.is_final <= 1u);
  const size_t n = parley_encode_checkpoint(&c, sig, pkt, sizeof(pkt));
  assert(n == parley_checkpoint_size(c.num_players));
  assert(parley_decode_checkpoint(pkt, n, &d, &dsig[0]) == 0);
  assert(d.chunk == c.chunk && d.tick == c.tick && d.num_players == c.num_players && d.outcome == c.outcome && d.is_final == c.is_final);
  for (uint8_t p = 0u; p < c.num_players; p++) assert(d.bitmap[p] == c.bitmap[p]);
  for (uint8_t p = 0u; p < c.num_players; p++) assert(bytes_eq(d.commit[p], c.commit[p], 32u));
  assert(bytes_eq(dsig, sig, 65u));
  /* a truncated copy must never decode */
  assert(parley_decode_checkpoint(pkt, n - 1u, &d, &dsig[0]) != 0);
}

void harness_roundtrip_ack(void) {
  parley_ack_msg_t a, d;
  uint8_t sig[65], dsig[65], pkt[PARLEY_ACK_SIZE];
  __CPROVER_assume((a.flags & ~(uint8_t)(PARLEY_ACK_FLAG_PROTEST | PARLEY_ACK_FLAG_HAS_STATE_HASH)) == 0u);
  assert(parley_encode_ack(&a, sig, pkt, sizeof(pkt)) == PARLEY_ACK_SIZE);
  assert(parley_decode_ack(pkt, PARLEY_ACK_SIZE, &d, &dsig[0]) == 0);
  assert(d.slot == a.slot && d.chunk == a.chunk && d.tick == a.tick && d.flags == a.flags);
  assert(bytes_eq(d.commit, a.commit, 32u) && bytes_eq(d.state_hash, a.state_hash, 32u));
  /* unknown flag bits are rejected: in the (unframed) ack body, flags follows sid(32) slot(1) chunk(4) tick(4) commit(32) = offset 73 */
  pkt[73u] |= 0x80u;
  assert(parley_decode_ack(pkt, PARLEY_ACK_SIZE, &d, &dsig[0]) != 0);
}
