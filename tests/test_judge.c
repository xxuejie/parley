/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_judge.c — the offline Judge (parley_judge.c) against complete matches driven through
 * the public API, with the host's inbox board (sim/parley_inbox.c) and the case builder
 * (sim/parley_case.c) exactly as the DST uses them.
 *
 *   1. honest lossless match                  -> SETTLED_OPTIMISTIC, settled == canon_log
 *   2. a tampered claimed log                 -> rejected by J4 (sealed chunk) / J1
 *   3. a PRESENT tick beyond T_allow          -> rejected by J5
 *   4. a forged checkpoint in evidence        -> J2b: VOID_SERVER_FAULT, server slashed
 *   5. premature forfeit (receipt in window)  -> SLASH; equiv_proven -> OK
 *   6. forfeit inside a stall                 -> no stall: SLASH; stall: OK; inbox ack: DISPUTED;
 *                                                challenge-first: SLASH
 *   7. a censored input posted to the inbox   -> SLASH (J10), unless excused by a proper stall
 *   8. JudgeTimeoutVoid                       -> VOID_TIMEOUT, then terminal
 *   9. unauthenticated evidence               -> PARLEY_ERR_ARG, with the offending item named
 */
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "parley.h"
#include "parley_channel.h"
#include "parley_codec.h"
#include "parley_crypto.h"
#include "parley_judge.h"
#include "parley_inbox.h"
#include "parley_case.h"
#include "parley_trace.h"

static void inv_handler(void *ctx, const char *expr, const char *file, int line) {
  (void)ctx;
  fprintf(stderr, "INVARIANT VIOLATED: %s (%s:%d)\n", expr, file, line);
  abort();
}

/* ----------------------------------------------------------- fixture ---- */
#define MAXT 8u
#define K 2u
#define N 2u
typedef struct {
  union { long double ld; uint8_t b[1 << 17]; } mem;
  parley_channel_t *ch;
} inst_t;

typedef struct {
  parley_config_t cfg;
  parley_genesis_t g;
  uint8_t ssec[32], csec[N][32];
  uint8_t witness[N][SIM_BITMAP_BYTES], excused[N][SIM_BITMAP_BYTES]; /* the DST's witness bitmaps */
  inst_t srv, cli[N];
  struct { uint8_t to; uint8_t cls; uint16_t len; uint8_t pkt[1500]; uint8_t from; } q[512];
  size_t qlen;
  sim_inbox_t *inbox;
  parley_judge_t *judge;
  uint8_t *settled;
  sim_case_t *cs;
} world_t;

/* the game's state hash at `tick`: what the server signs into checkpoints/snapshots and
 * what every replaying client returns (HAS_STATE_HASH requires equality) */
static int test_state_hash(void *ctx, uint32_t tick, uint8_t out32[PARLEY_DIGEST_SIZE]) {
  (void)ctx;
  for (uint32_t i = 0u; i < 32u; i++) out32[i] = (uint8_t)(tick + i);
  return 1;
}

static world_t *world_init_dw(uint32_t forfeit_timeout, int witness);

static parley_config_t base_cfg(parley_role_t role, uint8_t slot) {
  parley_config_t c;
  memset(&c, 0, sizeof(c));
  c.tick_rate = 60u; c.warmup_ticks = 0u; c.max_ticks = MAXT; c.checkpoint_interval = K;
  c.max_unacked_chunks = 1u; c.forfeit_timeout_ticks = 2u; c.stall_challenge_ticks = 2u;
  c.redundancy = 2u; c.cmd_bytes = 8u; c.max_cmd_bytes = 8u; c.max_window_bytes = 16u;
  c.protest_min = 1u; c.num_players = N; c.my_slot = slot; c.relay_inputs = 1u; c.witness_on = 0u;
  c.inbox_inputs = 1u; /* force inclusion */
  c.snapshot_every_ticks = 1u;
  c.role = role; c.settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC; c.stall_publication = PARLEY_STALL_INBOX;
  return c;
}

/* a world is ~1.2 MB (three channel arenas + the router queue): always on the heap */
static world_t *world_init(void) { return world_init_dw(2u, 0); }
static world_t *world_init_d(uint32_t forfeit_timeout) { return world_init_dw(forfeit_timeout, 0); }

static world_t *world_init_dw(uint32_t forfeit_timeout, int witness) {
  world_t *w = (world_t *)calloc(1u, sizeof(world_t));
  assert(w != NULL);
  w->cfg = base_cfg(PARLEY_ROLE_SERVER, 0u);
  w->cfg.forfeit_timeout_ticks = forfeit_timeout;
  w->cfg.witness_on = (uint8_t)witness;
  w->cfg.stall_publication = witness ? PARLEY_STALL_WITNESS : PARLEY_STALL_INBOX;
  w->csec[0][31] = 7u; w->csec[1][31] = 11u; w->ssec[31] = 3u;
  for (uint8_t i = 0u; i < N; i++) assert(parley_pubkey_from_secret(w->g.players[i].session_pubkey, w->csec[i]) == 0);
  memcpy(w->g.session_id, "JUDGE-1", 7u); memcpy(w->g.core_id, "CORE", 4u); memcpy(w->g.config_hash, "CFG", 3u);
  int st;
  w->srv.ch = parley_channel_init(w->srv.mem.b, sizeof(w->srv.mem.b), &w->cfg, &w->g, w->ssec, NULL, NULL, &st);
  assert(w->srv.ch && st == PARLEY_OK);
  for (uint8_t i = 0u; i < N; i++) {
    parley_config_t cc;
    assert(parley_config_from_genesis(&w->g, PARLEY_ROLE_CLIENT, i, &cc) == PARLEY_OK);
    w->cli[i].ch = parley_channel_init(w->cli[i].mem.b, sizeof(w->cli[i].mem.b), &cc, &w->g, w->csec[i], test_state_hash, NULL, &st);
    assert(w->cli[i].ch && st == PARLEY_OK);
  }
  w->inbox = (sim_inbox_t *)calloc(1u, sizeof(sim_inbox_t));
  assert(w->inbox != NULL);
  sim_inbox_init(w->inbox);
  void *jm = calloc(1u, parley_judge_mem_size(&w->g));
  assert(jm != NULL);
  w->judge = parley_judge_init(jm, parley_judge_mem_size(&w->g), &w->g, 2u, 4u, &st);
  assert(w->judge && st == PARLEY_OK);
  w->settled = (uint8_t *)calloc((size_t)N * MAXT, w->srv.ch->canon_log.stride);
  assert(w->settled != NULL);
  w->cs = (sim_case_t *)calloc(1u, sizeof(sim_case_t));
  assert(w->cs != NULL);
  return w;
}

static void world_free(world_t *w) {
  if (w == NULL) return;
  free(w->inbox);
  free(w->judge);
  free(w->settled);
  free(w->cs);
  free(w);
}

static void drain_tx(world_t *w) {
  uint8_t pkt[1500];
  parley_channel_t *insts[1 + N]; uint8_t from[1 + N];
  insts[0] = w->srv.ch; from[0] = PARLEY_SERVER_SLOT;
  for (uint8_t i = 0u; i < N; i++) { insts[1u + i] = w->cli[i].ch; from[1u + i] = i; }
  for (int round = 0; round < 3; round++) {
    for (size_t k = 0u; k < 1u + N; k++) {
      uint8_t to; parley_delivery_t d; size_t len;
      while (parley_channel_poll_tx(insts[k], &to, &d, pkt, sizeof(pkt), &len)) {
        if (to == PARLEY_BROADCAST_SLOT) {
          if (from[k] == PARLEY_SERVER_SLOT) {
            for (uint8_t i = 0u; i < N; i++) { assert(w->qlen < 512u); w->q[w->qlen].to = i; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].from = from[k]; w->qlen++; }
          } else {
            assert(w->qlen < 512u); w->q[w->qlen].to = PARLEY_SERVER_SLOT; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].from = from[k]; w->qlen++;
          }
        } else {
          assert(w->qlen < 512u); w->q[w->qlen].to = to; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].from = from[k]; w->qlen++;
        }
      }
    }
  }
}

static void deliver(world_t *w) {
  size_t i = 0u;
  while (i < w->qlen) {
    const uint8_t to = w->q[i].to, cls = w->q[i].cls, from = w->q[i].from;
    parley_channel_t *d = (to == PARLEY_SERVER_SLOT) ? w->srv.ch : w->cli[to].ch;
    assert(parley_channel_recv(d, from, (parley_delivery_t)cls, w->q[i].pkt, w->q[i].len) == PARLEY_OK);
    sim_inbox_observe(w->inbox, w->srv.ch, to, from, (parley_delivery_t)cls, w->q[i].pkt, w->q[i].len);
    memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u));
    w->qlen--;
  }
}

static void tick_round(world_t *w, uint32_t t) {
  uint8_t cmd[8];
  for (uint8_t i = 0u; i < N; i++) {
    for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
    assert(parley_channel_push_input(w->cli[i].ch, cmd, 8u) == PARLEY_OK);
  }
  drain_tx(w); deliver(w);
  uint8_t sh[PARLEY_DIGEST_SIZE];
  (void)test_state_hash(NULL, t, sh); /* the game's state hash at t: what the server signs and every client replays */
  assert(parley_channel_advance_tick(w->srv.ch, sh, 0) == PARLEY_OK);
  drain_tx(w); deliver(w);
}

static void honest_match(world_t *w) {
  drain_tx(w); deliver(w); /* joins */
  for (uint32_t t = 1u; t <= MAXT; t++) tick_round(w, t);
  drain_tx(w); deliver(w); /* final acks */
  parley_channel_view_t v;
  parley_channel_inspect(w->srv.ch, &v);
  assert(v.match_over == 1u && v.end_tick == MAXT && v.players[0].k_last == MAXT / K && v.players[1].k_last == MAXT / K);
}

/* a case from the world: honest submission unless overridden */
static void build_case(world_t *w, const uint8_t *claimed_log, uint32_t claimed_end) {
  const parley_channel_t *clis[N] = {w->cli[0].ch, w->cli[1].ch};
  static uint8_t byz[N] = {0u, 0u}, connected[N] = {1u, 1u}; /* nobody is Byzantine */
  sim_case_inputs_t in;
  memset(&in, 0, sizeof(in));
  in.srv = w->srv.ch; in.cli = clis; in.byz_players = byz; in.connected = connected;
  in.inbox = w->inbox; in.claimed_log = claimed_log; in.claimed_end = claimed_end;
  in.witness = SIM_CONST_BITMAPS(w->witness); in.excused = SIM_CONST_BITMAPS(w->excused);
  sim_case_build(w->cs, &in);
}

static int g_trim_evidence; /* test knob: clients kept neither checkpoints nor receipts (J4 instead of J2b/J3) */
static int settle(world_t *w, const uint8_t *claimed_log, uint32_t claimed_end, parley_judge_result_t *r) {
  build_case(w, claimed_log, claimed_end);
  if (g_trim_evidence) for (uint8_t p = 0u; p < N; p++) { w->cs->pl[p].n_ckpts = 0u; w->cs->pl[p].n_snaps = 0u; }
  memset(r, 0, sizeof(*r));
  r->settled_log = w->settled;
  r->log_stride = w->srv.ch->canon_log.stride;
  return parley_judge_settle(w->judge, &w->cs->c, r);
}

static int settle_silent(world_t *w, parley_judge_result_t *r);

/* ------------------------------------------------------------ tests ---- */
static void test_honest_optimistic(void) {
  world_t *w = world_init();
  honest_match(w);
  parley_judge_result_t r;
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK);
  assert(r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_OPTIMISTIC);
  assert(!r.server_slashed && !r.settled_forfeit[0] && !r.settled_forfeit[1]);
  assert(r.judged_k_last[0] == MAXT / K && r.judged_k_last[1] == MAXT / K);
  assert(r.tail_len[0] == 0u && r.tail_len[1] == 0u);
  /* settled == canon_log, every tick PRESENT with the client's command */
  for (uint8_t p = 0u; p < N; p++) for (uint32_t t = 1u; t <= MAXT; t++) {
    const uint8_t *e = r.settled_log + ((size_t)p * MAXT + (t - 1u)) * r.log_stride;
    assert(e[0] == PARLEY_LOG_PRESENT && e[1] == 8u);
    for (uint8_t j = 0u; j < 8u; j++) assert(e[4u + j] == (uint8_t)(p * 100u + t * 10u + j));
  }
  assert(parley_judge_state(w->judge) == PARLEY_JUDGE_SETTLED_OPTIMISTIC);
  /* terminal: no further verdict */
  assert(settle(w, NULL, 0u, &r) == PARLEY_ERR_PRECONDITION);
  world_free(w);
  /* thin clients (no HAS_STATE_HASH on the final acks): cooperative close needs the zk proof */
  world_t *w2 = world_init();
  int st;
  parley_config_t cc;
  for (uint8_t i = 0u; i < N; i++) { /* thin clients: no local replay */
    assert(parley_config_from_genesis(&w2->g, PARLEY_ROLE_CLIENT, i, &cc) == PARLEY_OK);
    w2->cli[i].ch = parley_channel_init(w2->cli[i].mem.b, sizeof(w2->cli[i].mem.b), &cc, &w2->g, w2->csec[i], NULL, NULL, &st);
    assert(w2->cli[i].ch && st == PARLEY_OK);
  }
  honest_match(w2);
  assert(settle(w2, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE && r.state == PARLEY_JUDGE_SETTLED_ZK_COOP);
  world_free(w2);
}

static void test_tampered_log_rejected(void) {
  world_t *w = world_init();
  honest_match(w);
  parley_judge_result_t r;
  uint8_t *cand = (uint8_t *)malloc((size_t)N * MAXT * w->srv.ch->canon_log.stride);
  assert(cand != NULL);
  const size_t stride = w->srv.ch->canon_log.stride;
  /* J1: a tick beyond claimed_end not NONE */
  assert(settle(w, NULL, MAXT - 1u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_J1);
  /* a retro-active drop of tick 3: the checkpoints p0 holds still bind the original entry -> J2b slash */
  memcpy(cand, w->srv.ch->canon_log.data, (size_t)N * MAXT * stride);
  cand[((0u * MAXT) + 2u) * stride] = PARLEY_LOG_MISSING;
  assert(settle(w, cand, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  world_free(w);
  /* a client that kept no checkpoint still holds signed receipts: the dropped tick is a
   * receipt contradiction (J3) */
  w = world_init();
  honest_match(w);
  build_case(w, cand, 0u);
  for (uint8_t p = 0u; p < N; p++) w->cs->pl[p].n_ckpts = 0u;
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE && r.state == PARLEY_JUDGE_VOID_SERVER_FAULT);
  /* with neither checkpoints nor receipts, the sealed chunk itself still catches it: the
   * acked commitment no longer chains over the claimed log -> J4 */
  world_free(w);
  w = world_init();
  honest_match(w);
  g_trim_evidence = 1;
  assert(settle(w, cand, MAXT, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_J4);
  /* J4: tick 3 of p0 PRESENT with another command */
  memcpy(cand, w->srv.ch->canon_log.data, (size_t)N * MAXT * stride);
  cand[((0u * MAXT) + 2u) * stride + PARLEY_LOG_HDR] ^= 1u;
  assert(settle(w, cand, 0u, &r) == PARLEY_OK);
  assert(r.reject == PARLEY_JUDGE_REJ_J4);
  /* J2b: the same, judged with the evidence a client actually holds */
  memcpy(cand, w->srv.ch->canon_log.data, (size_t)N * MAXT * stride);
  cand[((0u * MAXT) + 2u) * stride + PARLEY_LOG_HDR] ^= 1u;
  g_trim_evidence = 0;
  build_case(w, cand, 0u);
  assert(w->cs->pl[0].n_ckpts == MAXT / K);
  w->cs->pl[0].n_ckpts = 2u; /* p0 holds checkpoints 1..2: they bind the original tick 3 */
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE && r.state == PARLEY_JUDGE_VOID_SERVER_FAULT);
  world_free(w);
  w = world_init();
  honest_match(w);
  /* J5: p1 without its acks -> kl = 0 -> T_allow = 2: ticks 3.. PRESENT beyond the bound */
  parley_ack_t keep[PARLEY_ACK_RING];
  memcpy(keep, w->cli[1].ch->issued_acks, sizeof(keep));
  uint8_t keep_len = w->cli[1].ch->issued_acks_len;
  w->cli[1].ch->issued_acks_len = 0u;
  w->srv.ch->best_ack[1].valid = 0u;
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_J5);
  memcpy(w->cli[1].ch->issued_acks, keep, sizeof(keep));
  w->cli[1].ch->issued_acks_len = keep_len;
  w->srv.ch->best_ack[1].valid = 1u;
  /* the judge is still OPEN after rejections: the honest log settles */
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE && r.state == PARLEY_JUDGE_SETTLED_OPTIMISTIC);
  free(cand);
  world_free(w);
}

/* a Byzantine server: the checkpoint a client holds commits a forged command */
static void test_forged_checkpoint_slashes(void) {
  world_t *w = world_init();
  honest_match(w);
  /* re-sign checkpoint 1 for client 0 with player 0's commit replaced */
  const parley_ring_t *r = &w->cli[0].ch->ckpts_recv;
  assert(r->len >= 1u);
  uint8_t *framed = parley_ring_at(r, (uint16_t)((r->head) % r->cap)); /* oldest = chunk 1 */
  uint8_t type, sig[PARLEY_SIG_SIZE];
  const uint8_t *msg;
  size_t n;
  assert(parley_decode_frame(framed, r->stride, &type, &msg, &n) == 0 && type == PARLEY_MSG_CHECKPOINT);
  parley_checkpoint_t c;
  assert(parley_decode_checkpoint(msg, n, &c, sig) == 0 && c.chunk == 1u);
  c.commit[0][0] ^= 0xFFu;
  uint8_t body[256], msg2[256 + PARLEY_SIG_SIZE], dg[32];
  const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
  assert(bn != 0u);
  parley_keccak256_ctx_t cx; parley_hash32_t h;
  parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  parley_keccak256_update(&cx, "CKPT", 4u); parley_keccak256_update(&cx, body, bn); parley_keccak256_final(&cx, &h);
  memcpy(dg, h.b, 32u);
  assert(parley_sign(sig, w->ssec, dg) == 0);
  const size_t mn = parley_encode_checkpoint(&c, sig, msg2, sizeof(msg2));
  framed[0] = (uint8_t)PARLEY_MSG_CHECKPOINT;
  memcpy(framed + 1u, msg2, mn);
  /* the honest log contradicts the forged commitment: J2b */
  parley_judge_result_t res;
  assert(settle(w, NULL, 0u, &res) == PARLEY_OK);
  assert(res.reject == PARLEY_JUDGE_REJ_NONE);
  assert(res.state == PARLEY_JUDGE_VOID_SERVER_FAULT && res.server_slashed);
  assert(!res.settled_forfeit[0] && !res.settled_forfeit[1] && res.tail_len[0] == 0u);
  assert(res.judged_k_last[0] == MAXT / K);
  for (uint32_t t = 1u; t <= MAXT; t++) assert(res.settled_log[(t - 1u) * res.log_stride] == PARLEY_LOG_NONE); /* void: EmptyLog */
  world_free(w);
}

static void test_premature_forfeit(void) {
  world_t *w = world_init();
  honest_match(w);
  /* the server claims p0 forfeited: a signed receipt marks tick 7 (inside the last D ticks) PRESENT */
  w->srv.ch->forfeited[0] = 1u;
  parley_judge_result_t r;
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK);
  assert(r.reject == PARLEY_JUDGE_REJ_NONE && r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  /* ... unless the player equivocated (the server holds a conflicting pair) */
  world_t *w2 = world_init();
  honest_match(w2);
  w2->srv.ch->forfeited[0] = 1u;
  /* equiv_proven: two windows of p0 disagreeing on a tick (crafted + signed with p0's key) */
  parley_input_window_t iw;
  memset(&iw, 0, sizeof(iw));
  memcpy(iw.session_id, w2->g.session_id, 32u);
  iw.slot = 0u; iw.base_tick = 1u; iw.count = 1u; iw.payload_len = 8u;
  memset(iw.payload, 0x5Au, 8u);
  uint8_t b[64], m[256], s[PARLEY_SIG_SIZE], dg[32];
  const size_t bn = parley_encode_input_window_body(&iw, b, sizeof(b));
  parley_keccak256_ctx_t cx; parley_hash32_t h;
  parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  parley_keccak256_update(&cx, "INWIN", 5u); parley_keccak256_update(&cx, b, bn); parley_keccak256_final(&cx, &h);
  memcpy(dg, h.b, 32u);
  assert(parley_sign(s, w2->csec[0], dg) == 0);
  const size_t mn = parley_encode_input_window(&iw, s, m, sizeof(m));
  static uint8_t w1[1u + 256], w2b[1u + 256];
  w1[0] = (uint8_t)PARLEY_MSG_INPUT_WINDOW; memcpy(w1 + 1u, m, mn);
  iw.payload[0] ^= 1u;
  const size_t bn2 = parley_encode_input_window_body(&iw, b, sizeof(b));
  parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  parley_keccak256_update(&cx, "INWIN", 5u); parley_keccak256_update(&cx, b, bn2); parley_keccak256_final(&cx, &h);
  memcpy(dg, h.b, 32u);
  assert(parley_sign(s, w2->csec[0], dg) == 0);
  const size_t mn2 = parley_encode_input_window(&iw, s, m, sizeof(m));
  w2b[0] = (uint8_t)PARLEY_MSG_INPUT_WINDOW; memcpy(w2b + 1u, m, mn2);
  build_case(w2, NULL, 0u);
  w2->cs->pl[0].equiv_w1 = w1; w2->cs->pl[0].equiv_len1 = 1u + mn;
  w2->cs->pl[0].equiv_w2 = w2b; w2->cs->pl[0].equiv_len2 = 1u + mn2;
  parley_judge_result_t r2;
  memset(&r2, 0, sizeof(r2)); r2.settled_log = w2->settled; r2.log_stride = w2->srv.ch->canon_log.stride;
  assert(parley_judge_settle(w2->judge, &w2->cs->c, &r2) == PARLEY_OK);
  assert(r2.reject == PARLEY_JUDGE_REJ_NONE && r2.state == PARLEY_JUDGE_SETTLED_OPTIMISTIC && r2.settled_forfeit[0]);
  world_free(w);
  world_free(w2);
}

/* signature over the domain-separated digest of a canonical body */
static void sign_body(parley_sign_kind_t kind, const uint8_t *body, size_t bn, const uint8_t secret[32], uint8_t sig[PARLEY_SIG_SIZE]) {
  uint8_t dg[32];
  parley_keccak256_ctx_t cx; parley_hash32_t h;
  const char *ks = parley_sign_kind_str(kind);
  parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  parley_keccak256_update(&cx, ks, strlen(ks)); parley_keccak256_update(&cx, body, bn); parley_keccak256_final(&cx, &h);
  memcpy(dg, h.b, 32u);
  assert(parley_sign(sig, secret, dg) == 0);
}

/* signed wire packet: [type][body][sig] */
static size_t signed_pkt(uint8_t type, parley_sign_kind_t kind, const uint8_t *body, size_t bn,
                         const uint8_t secret[32], uint8_t *out, size_t cap) {
  uint8_t sig[PARLEY_SIG_SIZE];
  sign_body(kind, body, bn, secret, sig);
  assert(1u + bn + PARLEY_SIG_SIZE <= cap);
  out[0] = type;
  memcpy(out + 1u, body, bn);
  memcpy(out + 1u + bn, sig, PARLEY_SIG_SIZE);
  return 1u + bn + PARLEY_SIG_SIZE;
}

/* A unilateral close of p0, driven through the public API: p0 sends inputs and acks
 * checkpoints up to chunk `kl`, then goes silent (no inputs, later checkpoints never reach
 * it). D is chosen so the silence forfeits p0 exactly at MAXT. The server publishes the
 * stall before freezing p0 (the core's precondition), and the host's inbox board records
 * everything exactly as in the DST. */
typedef struct {
  uint8_t *cand;      /* the server's honest submission == canon_log */
  size_t stride;
  uint32_t kl, t_allow;
  uint8_t stall[1u + 2048u];
  size_t stall_len;   /* the real CheckpointStall the server published (copied from the board) */
  uint8_t inbox_ack[1u + PARLEY_ACK_SIZE];
  size_t inbox_ack_len; /* p0's InboxAck for chunk kl + 1 (fetch_inbox), never delivered to the server */
  uint8_t challenge[1u + PARLEY_CHALLENGE_SIZE];
  size_t challenge_len;
} silent_t;

static int g_drop_ckpts_to_p0; /* router filter */
static uint32_t g_drop_ckpts_after_chunk;

static void deliver_silent(world_t *w) {
  size_t i = 0u;
  while (i < w->qlen) {
    const uint8_t to = w->q[i].to, cls = w->q[i].cls, from = w->q[i].from;
    int drop = 0;
    if (g_drop_ckpts_to_p0 && (to == 0u) && (w->q[i].pkt[0] == PARLEY_MSG_CHECKPOINT)) {
      uint8_t type, sig[PARLEY_SIG_SIZE]; const uint8_t *msg; size_t n; parley_checkpoint_t c;
      if ((parley_decode_frame(w->q[i].pkt, w->q[i].len, &type, &msg, &n) == 0) && (parley_decode_checkpoint(msg, n, &c, sig) == 0) &&
          (c.chunk > g_drop_ckpts_after_chunk)) drop = 1;
    }
    if (drop) {
      memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u));
      w->qlen--;
      continue;
    }
    parley_channel_t *d = (to == PARLEY_SERVER_SLOT) ? w->srv.ch : w->cli[to].ch;
    assert(parley_channel_recv(d, from, (parley_delivery_t)cls, w->q[i].pkt, w->q[i].len) == PARLEY_OK);
    sim_inbox_observe(w->inbox, w->srv.ch, to, from, (parley_delivery_t)cls, w->q[i].pkt, w->q[i].len);
    memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u));
    w->qlen--;
  }
}

/* the caller's world must come from world_init_d(MAXT - K * kl) */
static void silent_p0(world_t *w, silent_t *sv, uint32_t kl, int stale_challenge) {
  sv->kl = kl;
  sv->t_allow = K * (kl + 1u); /* U = 1 */
  sv->stride = w->srv.ch->canon_log.stride;
  sv->cand = (uint8_t *)malloc((size_t)N * MAXT * sv->stride);
  assert(sv->cand != NULL);
  g_drop_ckpts_to_p0 = 1;
  g_drop_ckpts_after_chunk = kl;
  drain_tx(w); deliver_silent(w); /* joins */
  for (uint32_t t = 1u; t <= MAXT; t++) {
    uint8_t cmd[8];
    for (uint8_t i = 0u; i < N; i++) {
      if ((i == 0u) && (t > K * kl)) continue; /* p0 is silent from tick K*kl + 1 */
      for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
      assert(parley_channel_push_input(w->cli[i].ch, cmd, 8u) == PARLEY_OK);
    }
    drain_tx(w); deliver_silent(w);
    if (t > sv->t_allow) {
      /* the host publishes p0's stall before the freeze (the core's precondition); p0 receives
       * it. Already published -> PRECONDITION, nothing to do. */
      const int prc = parley_channel_publish_stall(w->srv.ch, 0u);
      assert((prc == PARLEY_OK) || (prc == PARLEY_ERR_PRECONDITION));
      drain_tx(w); deliver_silent(w);
    }
    uint8_t sh[PARLEY_DIGEST_SIZE];
    (void)test_state_hash(NULL, t, sh);
    assert(parley_channel_advance_tick(w->srv.ch, sh, 0) == PARLEY_OK);
    drain_tx(w); deliver_silent(w);
  }
  g_drop_ckpts_to_p0 = 0;
  drain_tx(w); deliver_silent(w);
  parley_channel_view_t v;
  parley_channel_inspect(w->srv.ch, &v);
  assert(v.match_over == 1u && v.end_tick == MAXT && v.players[0].forfeited == 1u && v.players[0].k_last == kl && v.players[1].k_last == MAXT / K);
  /* the board: when p0 froze (T_allow < MAXT) its stall is published and unresolved; keep a
   * copy for the sub-cases. With T_allow == MAXT p0 never froze and no stall exists. */
  assert(w->inbox->has_stall[0] == (sv->t_allow < MAXT));
  assert(w->inbox->order[0] == ((sv->t_allow < MAXT) ? PARLEY_INBOX_STALL_FIRST : PARLEY_INBOX_NONE));
  assert(w->inbox->stall_len[0] <= sizeof(sv->stall));
  memcpy(sv->stall, w->inbox->stall[0], w->inbox->stall_len[0]);
  sv->stall_len = w->inbox->stall_len[0];
  memcpy(sv->cand, w->srv.ch->canon_log.data, (size_t)N * MAXT * sv->stride);
  /* p0 answers the stall through the inbox (PlayerFetchInbox: verifies the embedded checkpoint
   * and posts a fresh InboxAck for chunk kl + 1); the ack never reaches the server here */
  assert(parley_channel_fetch_inbox(w->cli[0].ch) == ((sv->t_allow < MAXT) ? PARLEY_OK : PARLEY_ERR_PRECONDITION));
  sv->inbox_ack_len = 0u;
  if (sv->t_allow < MAXT) {
    parley_channel_view_t cv;
    parley_channel_inspect(w->cli[0].ch, &cv);
    assert(cv.k_acked == kl + 1u);
    const parley_ack_t *ar = &w->cli[0].ch->issued_acks[w->cli[0].ch->issued_acks_len - 1u];
    assert(ar->chunk == kl + 1u);
    parley_ack_msg_t m;
    memset(&m, 0, sizeof(m));
    memcpy(m.session_id, w->g.session_id, 32u); m.slot = 0u; m.chunk = ar->chunk; m.tick = ar->tick;
    memcpy(m.commit, ar->commit, 32u); m.flags = ar->flags; memcpy(m.state_hash, ar->state_hash, 32u);
    sv->inbox_ack[0] = (uint8_t)PARLEY_MSG_ACK;
    assert(parley_encode_ack(&m, ar->sig, sv->inbox_ack + 1u, PARLEY_ACK_SIZE) == PARLEY_ACK_SIZE);
    sv->inbox_ack_len = 1u + PARLEY_ACK_SIZE;
    /* the case presents p0 as the server sees it (sealed = chunk kl): drop the InboxAck */
    w->cli[0].ch->issued_acks_len = (uint8_t)kl;
  }
  /* the challenge carries its evidence: a server-signed snapshot for p0. stale_challenge == 2
   * builds the sore loser's version instead, a stale snapshot at exactly T_allow(kl): a bare claim. */
  {
    parley_snapshot_t sn;
    memset(&sn, 0, sizeof(sn));
    memcpy(sn.session_id, w->g.session_id, PARLEY_SESSION_ID_SIZE);
    sn.slot = 0u;
    sn.tick = (stale_challenge == 2) ? sv->t_allow : MAXT;
    sn.ack_tick = sn.tick;
    uint8_t sbody[PARLEY_SESSION_ID_SIZE + 50u];
    const size_t sbn = parley_encode_snapshot_body(&sn, sbody, sizeof(sbody));
    uint8_t ssig[PARLEY_SIG_SIZE];
    sign_body(PARLEY_SIGN_SNAP, sbody, sbn, w->ssec, ssig);
    uint8_t snapmsg[PARLEY_CHALLENGE_SNAP_SIZE];
    assert(parley_encode_snapshot(&sn, ssig, snapmsg, sizeof(snapmsg)) == PARLEY_CHALLENGE_SNAP_SIZE);
    uint8_t cb[1u + PARLEY_SESSION_ID_SIZE + 8u + PARLEY_CHALLENGE_SNAP_SIZE];
    const size_t cbn = parley_encode_challenge_body(0u, w->g.session_id, kl, sn.tick, snapmsg, cb, sizeof(cb));
    sv->challenge_len = signed_pkt(PARLEY_MSG_CHALLENGE, PARLEY_SIGN_CHALLENGE, cb, cbn, w->csec[0], sv->challenge, sizeof(sv->challenge));
  }
}

/* the Judge is terminal after a verdict: a fresh instance per scenario variant */
static void judge_fresh(world_t *w) {
  int st;
  parley_judge_t *j = parley_judge_init(w->judge, parley_judge_mem_size(&w->g), &w->g, 2u, 4u, &st);
  assert(j == w->judge && st == PARLEY_OK && parley_judge_state(j) == PARLEY_JUDGE_OPEN);
}

static int settle_silent(world_t *w, parley_judge_result_t *r) {
  memset(r, 0, sizeof(*r));
  r->settled_log = w->settled;
  r->log_stride = w->srv.ch->canon_log.stride;
  const int rc = parley_judge_settle(w->judge, &w->cs->c, r);
  return rc;
}

static void build_silent(world_t *w, silent_t *sv) {
  judge_fresh(w);
  build_case(w, sv->cand, 0u);
  /* p0 holds chunks 1..kl from the wire plus chunk kl + 1 from the stall it fetched */
  assert(w->cs->pl[0].n_acks == sv->kl && w->cs->pl[0].n_ckpts == sv->kl + ((sv->t_allow < MAXT) ? 1u : 0u) && w->cs->pl[0].ack_sub_idx == sv->kl - 1u);
}

static void test_forfeit_in_stall(void) {
  parley_judge_result_t r;
  /* kl = 2, T_allow = 6 < 8: p0's forfeit at MAXT happens inside ACK_STALLED */
  world_t *w = world_init_d(MAXT - K * 2u);
  silent_t sv;
  silent_p0(w, &sv, 2u, 0);
  assert(sv.t_allow == 6u);
  /* the published stall (before anything else, no inbox ack) resolves the obligation: the
   * forfeit stands -> unilateral close on the server's log */
  build_silent(w, &sv);
  assert(w->cs->pl[0].inbox.stall != NULL && w->cs->pl[0].inbox.stall_len == sv.stall_len && w->cs->pl[0].inbox.order == PARLEY_INBOX_STALL_FIRST);
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_UNILATERAL && !r.server_slashed && r.settled_forfeit[0] && !r.settled_forfeit[1]);
  assert(r.judged_k_last[0] == 2u && r.judged_k_last[1] == MAXT / K);
  for (uint32_t t = 2u * K + 1u; t <= MAXT; t++) assert(r.settled_log[((0u * MAXT) + (t - 1u)) * r.log_stride] == PARLEY_LOG_MISSING);
  /* the same close with the stall missing from the board: SLASH (unpublished stall) */
  judge_fresh(w);
  w->cs->pl[0].inbox.stall = NULL; w->cs->pl[0].inbox.stall_len = 0u;
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed && r.judged_k_last[0] == 2u);
  world_free(w); free(sv.cand);
  /* p0 answered through the inbox (an InboxAck the server never absorbed): DISPUTED */
  w = world_init_d(MAXT - K * 2u);
  silent_p0(w, &sv, 2u, 0);
  build_silent(w, &sv);
  w->cs->pl[0].inbox.ack = sv.inbox_ack; w->cs->pl[0].inbox.ack_len = sv.inbox_ack_len;
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_DISPUTED && !r.server_slashed);
  for (uint32_t t = 1u; t <= MAXT; t++) assert(r.settled_log[(t - 1u) * r.log_stride] == PARLEY_LOG_NONE); /* void */
  world_free(w); free(sv.cand);
  /* p0 had challenged before any stall was published (sticky): SLASH even with the stall */
  w = world_init_d(MAXT - K * 2u);
  silent_p0(w, &sv, 2u, 0);
  build_silent(w, &sv);
  w->cs->pl[0].inbox.order = PARLEY_INBOX_CHALLENGE_FIRST;
  w->cs->pl[0].inbox.challenge = sv.challenge; w->cs->pl[0].inbox.challenge_len = sv.challenge_len;
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  world_free(w); free(sv.cand);
  /* a challenge whose snapshot is not past T_allow(kl) is a bare claim: the forfeit stands */
  w = world_init_d(MAXT - K * 2u);
  silent_p0(w, &sv, 2u, 2);
  build_silent(w, &sv);
  w->cs->pl[0].inbox.order = PARLEY_INBOX_CHALLENGE_FIRST;
  w->cs->pl[0].inbox.challenge = sv.challenge; w->cs->pl[0].inbox.challenge_len = sv.challenge_len;
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_UNILATERAL && !r.server_slashed && r.settled_forfeit[0]);
  world_free(w); free(sv.cand);
  /* challenge-first without the signed challenge is not evidence: ARG */
  w = world_init_d(MAXT - K * 2u);
  silent_p0(w, &sv, 2u, 0);
  build_silent(w, &sv);
  w->cs->pl[0].inbox.order = PARLEY_INBOX_CHALLENGE_FIRST; /* challenge == NULL */
  assert(settle_silent(w, &r) == PARLEY_ERR_ARG);
  uint8_t ep, ei;
  assert(parley_judge_rejected_evidence(w->judge, &ep, &ei) == PARLEY_JUDGE_EV_INBOX && ep == 0u);
  world_free(w); free(sv.cand);
}

static void censored_match_no_forfeit(world_t *w);

/* J10 force inclusion. A censoring server drops p0's datagrams AND never takes p0's posted
 * windows in (they stay on the board): ticks 2 and 5 settle MISSING while p0 was connected,
 * not frozen, and had posted covering windows before those ticks were processed -> SLASH, forfeit
 * or not. A player that merely goes silent (nothing posted for the silent ticks) still forfeits
 * cleanly: there is no "I'm alive" claim that voids a forfeit any more. */
static void test_force_inclusion_slashes(void) {
  parley_judge_result_t r;
  world_t *w = world_init_d(MAXT - K * 2u);
  {
    world_t *wh = w;
    /* honest match with p0's windows censored: the posts are observed by the board, then dropped */
    drain_tx(wh); deliver(wh);
    for (uint32_t t = 1u; t <= MAXT; t++) {
      uint8_t cmd[8];
      for (uint8_t i = 0u; i < N; i++) {
        for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
        assert(parley_channel_push_input(wh->cli[i].ch, cmd, 8u) == PARLEY_OK);
      }
      drain_tx(wh);
      if ((t == 2u) || (t == 5u)) { /* the server sees neither copy of p0's window for tick t */
        for (size_t i = 0u; i < wh->qlen;) {
          if ((wh->q[i].to == PARLEY_SERVER_SLOT) && (wh->q[i].from == 0u) && (wh->q[i].pkt[0] == PARLEY_MSG_INPUT_WINDOW)) {
            if (wh->q[i].cls == PARLEY_DELIVERY_INBOX) sim_inbox_observe(wh->inbox, wh->srv.ch, wh->q[i].to, 0u, PARLEY_DELIVERY_INBOX, wh->q[i].pkt, wh->q[i].len); /* on the board */
            memmove(&wh->q[i], &wh->q[i + 1u], sizeof(wh->q[0]) * (wh->qlen - i - 1u)); wh->qlen--;
          } else i++;
        }
      }
      deliver(wh);
      uint8_t sh[PARLEY_DIGEST_SIZE];
      (void)test_state_hash(NULL, t, sh);
      assert(parley_channel_advance_tick(wh->srv.ch, sh, 0) == PARLEY_OK);
      drain_tx(wh); deliver(wh);
    }
    drain_tx(wh); deliver(wh);
    assert(wh->inbox->n_posted[0] == MAXT);
    parley_channel_view_t v; parley_channel_inspect(wh->srv.ch, &v);
    assert(v.match_over == 1u && !v.players[0].forfeited);
    assert(parley_log_state(wh->srv.ch, &wh->srv.ch->canon_log, 0u, 2u) == PARLEY_LOG_MISSING);
  }
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  world_free(w);
  /* the same match with the posts suppressed before the board sees them (no J10 evidence) and no
   * witness: nothing proves the censorship, the match settles: the board is what makes J10 */
  world_t *w1 = world_init_d(MAXT - K * 2u);
  censored_match_no_forfeit(w1);
  assert(settle(w1, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state != PARLEY_JUDGE_VOID_SERVER_FAULT && !r.server_slashed);
  world_free(w1);
  /* a player frozen under a properly published stall that keeps sending: its posted windows
   * cover the frozen ticks, which are MISSING and excused: no slash, the forfeit stands */
  world_t *w2 = world_init_dw(2u, 0); /* D = 2: two frozen ticks forfeit */
  {
    world_t *wf = w2;
    g_drop_ckpts_to_p0 = 1; g_drop_ckpts_after_chunk = 2u; /* p0 stops acking at chunk 2 */
    drain_tx(wf); deliver_silent(wf);
    for (uint32_t t = 1u; t <= MAXT; t++) {
      uint8_t cmd[8];
      for (uint8_t i = 0u; i < N; i++) {
        for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
        assert(parley_channel_push_input(wf->cli[i].ch, cmd, 8u) == PARLEY_OK); /* p0 keeps sending (and posting) */
      }
      drain_tx(wf); deliver_silent(wf);
      if (t > K * 2u) {
        const int prc = parley_channel_publish_stall(wf->srv.ch, 0u);
        assert((prc == PARLEY_OK) || (prc == PARLEY_ERR_PRECONDITION));
        drain_tx(wf); deliver_silent(wf);
      }
      uint8_t sh[PARLEY_DIGEST_SIZE];
      (void)test_state_hash(NULL, t, sh);
      assert(parley_channel_advance_tick(wf->srv.ch, sh, 0) == PARLEY_OK);
      drain_tx(wf); deliver_silent(wf);
    }
    parley_channel_view_t v; parley_channel_inspect(wf->srv.ch, &v);
    if (0) fprintf(stderr, "DBG frozen sender: forfeited=%u stalled=%u k_last=%u consec=%u end=%u over=%u stall=%u order=%u excused-bits=%u\n", v.players[0].forfeited, v.players[0].stalled, v.players[0].k_last, v.players[0].consec_missing, v.end_tick, v.match_over, wf->inbox->has_stall[0], wf->inbox->order[0], wf->excused[0][0]);
    assert(v.players[0].forfeited && v.players[0].stalled);
    assert(wf->inbox->has_stall[0] && (wf->inbox->order[0] == PARLEY_INBOX_STALL_FIRST));
    for (uint32_t t = K * 2u + 1u; t <= MAXT; t++) parley_bitmap_set(wf->excused[0], t); /* as the DST derives it */
    assert(wf->inbox->n_posted[0] == MAXT);
  }
  g_drop_ckpts_to_p0 = 0;
  build_case(w2, NULL, 0u);
  {
    parley_judge_result_t r2;
    memset(&r2, 0, sizeof(r2)); r2.settled_log = w2->settled; r2.log_stride = w2->srv.ch->canon_log.stride;
    assert(parley_judge_settle(w2->judge, &w2->cs->c, &r2) == PARLEY_OK && r2.reject == PARLEY_JUDGE_REJ_NONE);
    assert(r2.state == PARLEY_JUDGE_SETTLED_UNILATERAL && !r2.server_slashed && r2.settled_forfeit[0]);
  }
  world_free(w2);
}

/* Tier-3 witness (J8): ticks the witness saw p send that settle MISSING are the server's
 * fault unless they were spent frozen under a properly published stall (excused). */
static void test_witness_slash(void) {
  parley_judge_result_t r;
  world_t *w = world_init_dw(MAXT - K * 2u, 1);
  silent_t sv;
  silent_p0(w, &sv, 2u, 0); /* p0 silent from tick 5, frozen and forfeited at MAXT under a stall */
  build_silent(w, &sv);
  /* the witness saw p0's ticks 5..8 on time; the DST excuses the frozen ticks 7..8 only */
  parley_bitmap_set(w->witness[0], 5u); parley_bitmap_set(w->witness[0], 6u);
  parley_bitmap_set(w->witness[0], 7u); parley_bitmap_set(w->witness[0], 8u);
  /* nothing excused: two witnessed MISSING ticks in a row -> the server dropped them -> SLASH */
  assert(settle_silent(w, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  /* the frozen ticks excused by the published stall (7, 8): ticks 5..6 were never witnessed
   * as sent... but here they were, and they are MISSING: still a slash */
  world_t *w2 = world_init_dw(MAXT - K * 2u, 1);
  silent_t s2; silent_p0(w2, &s2, 2u, 0);
  build_silent(w2, &s2);
  parley_bitmap_set(w2->witness[0], 5u); parley_bitmap_set(w2->witness[0], 6u);
  parley_bitmap_set(w2->witness[0], 7u); parley_bitmap_set(w2->witness[0], 8u);
  parley_bitmap_set(w2->excused[0], 7u); parley_bitmap_set(w2->excused[0], 8u);
  assert(settle_silent(w2, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  /* only the frozen, excused ticks witnessed (p0 really stopped sending at 7): no slash */
  world_t *w3 = world_init_dw(MAXT - K * 2u, 1);
  silent_t s3; silent_p0(w3, &s3, 2u, 0);
  build_silent(w3, &s3);
  parley_bitmap_set(w3->witness[0], 7u); parley_bitmap_set(w3->witness[0], 8u);
  parley_bitmap_set(w3->excused[0], 7u); parley_bitmap_set(w3->excused[0], 8u);
  assert(settle_silent(w3, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_UNILATERAL && !r.server_slashed && r.settled_forfeit[0]);
  /* one witnessed unexcused MISSING tick is below the threshold M = 2 */
  world_t *w4 = world_init_dw(MAXT - K * 2u, 1);
  silent_t s4; silent_p0(w4, &s4, 2u, 0);
  build_silent(w4, &s4);
  parley_bitmap_set(w4->witness[0], 6u);
  parley_bitmap_set(w4->excused[0], 7u); parley_bitmap_set(w4->excused[0], 8u);
  assert(settle_silent(w4, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_UNILATERAL && !r.server_slashed);
  world_free(w); free(sv.cand); world_free(w2); free(s2.cand); world_free(w3); free(s3.cand); world_free(w4); free(s4.cand);
}

/* WitnessCensorship (Gap 1): witnessed, unexcused inputs censored past the threshold slash the
 * server even when the player was never forfeited: drop p0's window for tick 2 and the one for
 * tick 5 (only the window sent FOR a tick is in time for it, so each drop is exactly one MISSING
 * tick: no two consecutive, D = 2 never fires), with the witness having seen both on time. */
static void tick_round_drop_p0_windows(world_t *w, uint32_t t, int drop) {
  uint8_t cmd[8];
  for (uint8_t i = 0u; i < N; i++) {
    for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
    const int prc = parley_channel_push_input(w->cli[i].ch, cmd, 8u);
    if (prc != PARLEY_OK) { fprintf(stderr, "push_input p%u t=%u rc=%d\n", i, t, prc); assert(0); }
  }
  drain_tx(w);
  if (drop) { /* the server never sees p0's window for tick t */
    for (size_t i = 0u; i < w->qlen;) {
      if ((w->q[i].to == PARLEY_SERVER_SLOT) && (w->q[i].from == 0u) && (w->q[i].pkt[0] == PARLEY_MSG_INPUT_WINDOW)) {
        memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u)); w->qlen--;
      } else i++;
    }
  }
  deliver(w);
  uint8_t sh[PARLEY_DIGEST_SIZE];
  (void)test_state_hash(NULL, t, sh);
  assert(parley_channel_advance_tick(w->srv.ch, sh, 0) == PARLEY_OK);
  drain_tx(w); deliver(w);
}

static void censored_match_no_forfeit(world_t *w) {
  drain_tx(w); deliver(w); /* joins */
  for (uint32_t t = 1u; t <= MAXT; t++) tick_round_drop_p0_windows(w, t, (t == 2u) || (t == 5u));
  drain_tx(w); deliver(w);
  parley_channel_view_t v;
  parley_channel_inspect(w->srv.ch, &v);
  assert(v.match_over == 1u && !v.players[0].forfeited && !v.players[1].forfeited);
  assert(parley_log_state(w->srv.ch, &w->srv.ch->canon_log, 0u, 2u) == PARLEY_LOG_MISSING);
  assert(parley_log_state(w->srv.ch, &w->srv.ch->canon_log, 0u, 3u) == PARLEY_LOG_PRESENT);
  assert(parley_log_state(w->srv.ch, &w->srv.ch->canon_log, 0u, 5u) == PARLEY_LOG_MISSING);
  assert(parley_log_state(w->srv.ch, &w->srv.ch->canon_log, 0u, 6u) == PARLEY_LOG_PRESENT);
}

static void test_witness_censorship_without_forfeit(void) {
  parley_judge_result_t r;
  world_t *w = world_init_dw(2u, 1);
  censored_match_no_forfeit(w);
  parley_bitmap_set(w->witness[0], 2u); parley_bitmap_set(w->witness[0], 5u); /* both on time, none excused */
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed);
  /* one witnessed censored tick is below M = 2: settles, no slash */
  world_t *w1 = world_init_dw(2u, 1);
  censored_match_no_forfeit(w1);
  parley_bitmap_set(w1->witness[0], 5u);
  assert(settle(w1, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state != PARLEY_JUDGE_VOID_SERVER_FAULT && !r.server_slashed);
  /* the censor has an equivocation on record for p0: conflicting windows are legitimately
   * MISSING, so the witness count does not apply */
  world_t *w2 = world_init_dw(2u, 1);
  censored_match_no_forfeit(w2);
  parley_bitmap_set(w2->witness[0], 2u); parley_bitmap_set(w2->witness[0], 5u);
  {
    parley_input_window_t iw;
    memset(&iw, 0, sizeof(iw));
    memcpy(iw.session_id, w2->g.session_id, 32u);
    iw.slot = 0u; iw.base_tick = 1u; iw.count = 1u; iw.payload_len = 8u;
    memset(iw.payload, 0x5Au, 8u);
    uint8_t b[64], m[256], s[PARLEY_SIG_SIZE], dg[32];
    parley_keccak256_ctx_t cx; parley_hash32_t h;
    const size_t bn = parley_encode_input_window_body(&iw, b, sizeof(b));
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "INWIN", 5u); parley_keccak256_update(&cx, b, bn); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(s, w2->csec[0], dg) == 0);
    const size_t mn = parley_encode_input_window(&iw, s, m, sizeof(m));
    static uint8_t w1b[1u + 256], w2b[1u + 256];
    w1b[0] = (uint8_t)PARLEY_MSG_INPUT_WINDOW; memcpy(w1b + 1u, m, mn);
    iw.payload[0] ^= 1u;
    const size_t bn2 = parley_encode_input_window_body(&iw, b, sizeof(b));
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "INWIN", 5u); parley_keccak256_update(&cx, b, bn2); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(s, w2->csec[0], dg) == 0);
    const size_t mn2 = parley_encode_input_window(&iw, s, m, sizeof(m));
    w2b[0] = (uint8_t)PARLEY_MSG_INPUT_WINDOW; memcpy(w2b + 1u, m, mn2);
    build_case(w2, NULL, 0u); /* settle() would rebuild the case and drop the pair: settle directly */
    w2->cs->pl[0].equiv_w1 = w1b; w2->cs->pl[0].equiv_len1 = 1u + mn;
    w2->cs->pl[0].equiv_w2 = w2b; w2->cs->pl[0].equiv_len2 = 1u + mn2;
    memset(&r, 0, sizeof(r)); r.settled_log = w2->settled; r.log_stride = w2->srv.ch->canon_log.stride;
    assert(parley_judge_settle(w2->judge, &w2->cs->c, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
    assert(r.state != PARLEY_JUDGE_VOID_SERVER_FAULT && !r.server_slashed);
  }
  world_free(w); world_free(w1); world_free(w2);
}

/* PROTEST is sticky (spec MakePlayerAck): p0's inputs were dropped in chunk 1 and chunk 3 but the
 * final chunk is clean, and the final ack still carries PROTEST, so the close is ZK_COOP, never
 * OPTIMISTIC: a player that saw its inputs vanish does not vouch for the final state. */
static void test_protest_sticky(void) {
  parley_judge_result_t r;
  world_t *w = world_init_dw(2u, 0);
  censored_match_no_forfeit(w);
  const parley_channel_t *c0 = w->cli[0].ch;
  assert(c0->protested == 1u);
  assert((c0->issued_acks[c0->issued_acks_len - 1u].flags & PARLEY_ACK_FLAG_PROTEST) != 0u); /* the final ack protests */
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.state == PARLEY_JUDGE_SETTLED_ZK_COOP && !r.server_slashed);
  world_free(w);
}

/* The Judge is total (spec JudgeSettle, second disjunct): when none of the logs the server may
 * submit is acceptable -- here the server's own log fails J4 (a sealed chunk it re-wrote) and
 * so does every single-tick edit -- the server has produced nothing it can account for:
 * VOID_SERVER_FAULT with the server slashed, never a match that cannot resolve. */
static void test_no_acceptable_log(void) {
  parley_judge_result_t r;
  world_t *w = world_init_d(MAXT - K * 2u);
  honest_match(w);
  g_trim_evidence = 1; /* no checkpoints/receipts in evidence: the tampering is caught by J4, not J2b */
  /* re-write two ticks of the sealed chunk 1 in the claimed log: no single-tick edit repairs it */
  uint8_t *cand = (uint8_t *)malloc((size_t)N * MAXT * w->srv.ch->canon_log.stride);
  assert(cand != NULL);
  memcpy(cand, w->srv.ch->canon_log.data, (size_t)N * MAXT * w->srv.ch->canon_log.stride);
  uint8_t *e1 = cand + (size_t)1u * MAXT * w->srv.ch->canon_log.stride;
  uint8_t *e2 = e1 + 2u * w->srv.ch->canon_log.stride;
  assert((e1[0] == PARLEY_LOG_PRESENT) && (e2[0] == PARLEY_LOG_PRESENT));
  e1[PARLEY_LOG_HDR] ^= 1u;
  e2[PARLEY_LOG_HDR] ^= 1u;
  assert(settle(w, cand, MAXT, &r) == PARLEY_OK && r.reject == PARLEY_JUDGE_REJ_J4);
  /* the host has tried every candidate: the fallback */
  memset(&r, 0, sizeof(r)); r.settled_log = w->settled; r.log_stride = w->srv.ch->canon_log.stride;
  assert(parley_judge_no_acceptable_log(w->judge, &r) == PARLEY_OK);
  assert(r.state == PARLEY_JUDGE_VOID_SERVER_FAULT && r.server_slashed && r.reject == PARLEY_JUDGE_REJ_NONE);
  assert(r.judged_k_last[0] == MAXT / K && r.settled_log[0] == PARLEY_LOG_NONE);
  assert(parley_judge_no_acceptable_log(w->judge, &r) == PARLEY_ERR_PRECONDITION); /* terminal */
  assert(parley_judge_settle(w->judge, &w->cs->c, &r) == PARLEY_ERR_PRECONDITION);
  free(cand);
  world_free(w);
  g_trim_evidence = 0;
}

static void test_timeout_void(void) {
  world_t *w = world_init();
  parley_judge_result_t r;
  memset(&r, 0, sizeof(r)); r.settled_log = w->settled; r.log_stride = w->srv.ch->canon_log.stride;
  assert(parley_judge_timeout_void(w->judge, &r) == PARLEY_OK);
  assert(r.state == PARLEY_JUDGE_VOID_TIMEOUT && !r.server_slashed && r.judged_k_last[0] == 0u);
  for (uint32_t t = 1u; t <= MAXT; t++) assert(r.settled_log[(t - 1u) * r.log_stride] == PARLEY_LOG_NONE);
  assert(parley_judge_timeout_void(w->judge, &r) == PARLEY_ERR_PRECONDITION);
  assert(settle(w, NULL, 0u, &r) == PARLEY_ERR_PRECONDITION);
  world_free(w);
}

static void test_bad_evidence_named(void) {
  world_t *w = world_init();
  honest_match(w);
  build_case(w, NULL, 0u);
  w->cs->ack_wire[1][2][10] ^= 1u; /* corrupt p1's third ack */
  parley_judge_result_t r;
  memset(&r, 0, sizeof(r)); r.settled_log = w->settled; r.log_stride = w->srv.ch->canon_log.stride;
  assert(parley_judge_settle(w->judge, &w->cs->c, &r) == PARLEY_ERR_ARG);
  uint8_t p, it;
  assert(parley_judge_rejected_evidence(w->judge, &p, &it) == PARLEY_JUDGE_EV_ACKS && p == 1u && it == 2u);
  assert(parley_judge_state(w->judge) == PARLEY_JUDGE_OPEN);
  /* the judge still rules once the evidence is sound */
  assert(settle(w, NULL, 0u, &r) == PARLEY_OK && r.state == PARLEY_JUDGE_SETTLED_OPTIMISTIC);
  /* a NULL case / NULL result is an argument error, not a crash */
  assert(parley_judge_settle(w->judge, NULL, &r) == PARLEY_ERR_ARG);
  assert(parley_judge_settle(w->judge, &w->cs->c, NULL) == PARLEY_ERR_ARG);
  assert(strcmp(parley_judge_state_str(PARLEY_JUDGE_VOID_DISPUTED), "VOID_DISPUTED") == 0);
  world_free(w);
}

int main(void) {
  parley_trace_set_sink(NULL, NULL); /* no trace here */
  parley_invariant_set_handler(inv_handler, NULL);
  test_honest_optimistic();
  printf("  honest match -> SETTLED_OPTIMISTIC, settled == canon_log: OK\n");
  test_tampered_log_rejected();
  printf("  tampered claimed log rejected by J1 / J4 / J5: OK\n");
  test_forged_checkpoint_slashes();
  printf("  forged checkpoint in evidence -> J2b slash: OK\n");
  test_premature_forfeit();
  printf("  premature forfeit -> SLASH; equiv_proven -> stands: OK\n");
  test_forfeit_in_stall();
  printf("  forfeit in stall: no stall SLASH / stall OK / inbox ack DISPUTED / challenge-first SLASH: OK\n");
  test_force_inclusion_slashes();
  printf("  censored posted input -> SLASH (J10); silent player -> forfeit stands; frozen under a stall -> excused: OK\n");
  test_witness_slash();
  test_witness_censorship_without_forfeit();
  test_protest_sticky();
  printf("  PROTEST is sticky: censored early chunks close ZK_COOP, not OPTIMISTIC: OK\n");
  printf("  witnessed censorship without forfeit -> SLASH; below M / equivocated -> stands: OK\n");
  printf("  witness: unexcused witnessed MISSING -> SLASH, excused -> stands: OK\n");
  test_no_acceptable_log();
  printf("  no acceptable candidate log -> VOID_SERVER_FAULT, slashed (total Judge): OK\n");
  test_timeout_void();
  printf("  JudgeTimeoutVoid + terminal: OK\n");
  test_bad_evidence_named();
  printf("  unauthenticated evidence named: OK\n");
  printf("test_judge: OK\n");
  return 0;
}
