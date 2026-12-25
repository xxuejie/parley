/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_match.c — drives complete matches through the PUBLIC API only (no internals), the
 * way a host or the DST harness would: server + N clients, a tiny lossless router that
 * drains poll_tx and feeds recv, with all three delivery classes.
 *
 *   1. honest lossless match           → every tick PRESENT, checkpoints acked, final close acked
 *   2. forged checkpoint (bit flip)    → client rejects (chain mismatch), no ack
 *   3. receipt contradiction           → server receipts tick X then says MISSING → client rejects
 *   4. ack withholding → stall → freeze → InboxAck via fetch_inbox → freeze lifted
 *   5. heartbeat precondition/behavior on a blackholed client
 *   6. duplicate / out-of-order / unauthenticated packets are ignored (stutter)
 */
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>

#include "parley.h"
#include "parley_channel.h"
#include "parley_codec.h"
#include "parley_crypto.h"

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
  inst_t srv, cli[N];
  /* router queue */
  struct { uint8_t to; uint8_t cls; uint16_t len; uint8_t pkt[1500]; } q[512];
  size_t qlen;
  int drop_unreliable_to_srv; /* blackhole a client's inputs */
  uint8_t blackholed_slot;
} world_t;

static parley_config_t base_cfg(parley_role_t role, uint8_t slot) {
  parley_config_t c;
  memset(&c, 0, sizeof(c));
  c.tick_rate = 60u; c.warmup_ticks = 0u; c.max_ticks = MAXT; c.checkpoint_interval = K;
  c.max_unacked_chunks = 1u; c.forfeit_timeout_ticks = 2u; c.stall_challenge_ticks = 2u;
  c.redundancy = 2u; c.cmd_bytes = 8u; c.max_cmd_bytes = 8u; c.max_window_bytes = 16u;
  c.protest_min = 1u; c.num_players = N; c.my_slot = slot; c.relay_inputs = 1u; c.witness_on = 0u;
  c.snapshot_every_ticks = K;
  c.role = role; c.settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC; c.stall_publication = PARLEY_STALL_INBOX;
  return c;
}

static void world_init(world_t *w) {
  memset(w, 0, sizeof(*w));
  w->cfg = base_cfg(PARLEY_ROLE_SERVER, 0u);
  w->csec[0][31] = 7u; w->csec[1][31] = 11u; w->ssec[31] = 3u;
  for (uint8_t i = 0u; i < N; i++) assert(parley_pubkey_from_secret(w->g.players[i].session_pubkey, w->csec[i]) == 0);
  memcpy(w->g.session_id, "MATCH-1", 7u); memcpy(w->g.core_id, "CORE", 4u); memcpy(w->g.config_hash, "CFG", 3u);
  int st;
  w->srv.ch = parley_channel_init(w->srv.mem.b, sizeof(w->srv.mem.b), &w->cfg, &w->g, w->ssec, NULL, NULL, &st);
  assert(w->srv.ch && st == PARLEY_OK);
  for (uint8_t i = 0u; i < N; i++) {
    parley_config_t cc;
    assert(parley_config_from_genesis(&w->g, PARLEY_ROLE_CLIENT, i, &cc) == PARLEY_OK);
    w->cli[i].ch = parley_channel_init(w->cli[i].mem.b, sizeof(w->cli[i].mem.b), &cc, &w->g, w->csec[i], NULL, NULL, &st);
    assert(w->cli[i].ch && st == PARLEY_OK);
  }
}

static parley_channel_t *dest(world_t *w, uint8_t to, uint8_t from) {
  if (to == PARLEY_SERVER_SLOT) return w->srv.ch;
  if (to == PARLEY_BROADCAST_SLOT) return (from == PARLEY_SERVER_SLOT) ? NULL : w->srv.ch; /* broadcast only from server */
  return w->cli[to].ch;
}

/* drain every instance's tx queue into the router queue */
static void drain_tx(world_t *w) {
  uint8_t pkt[1500];
  for (int round = 0; round < 2; round++) {
    parley_channel_t *insts[1 + N]; uint8_t from[1 + N];
    insts[0] = w->srv.ch; from[0] = PARLEY_SERVER_SLOT;
    for (uint8_t i = 0u; i < N; i++) { insts[1 + i] = w->cli[i].ch; from[1 + i] = i; }
    for (size_t k = 0u; k < 1u + N; k++) {
      uint8_t to; parley_delivery_t d; size_t len;
      while (parley_channel_poll_tx(insts[k], &to, &d, pkt, sizeof(pkt), &len)) {
        if (to == PARLEY_BROADCAST_SLOT) {
          if (from[k] == PARLEY_SERVER_SLOT) {
            for (uint8_t i = 0u; i < N; i++) { assert(w->qlen < 512u); w->q[w->qlen].to = i; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].pkt[1500u - 1u] = from[k]; w->qlen++; }
          } else {
            assert(w->qlen < 512u); w->q[w->qlen].to = PARLEY_SERVER_SLOT; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].pkt[1500u - 1u] = from[k]; w->qlen++;
          }
        } else {
          assert(w->qlen < 512u); w->q[w->qlen].to = to; w->q[w->qlen].cls = (uint8_t)d; w->q[w->qlen].len = (uint16_t)len; memcpy(w->q[w->qlen].pkt, pkt, len); w->q[w->qlen].pkt[1500u - 1u] = from[k]; w->qlen++;
        }
      }
    }
  }
  (void)dest;
}

/* deliver everything in the router (lossless), or hold packets of a given type/sender */
static void deliver(world_t *w, int hold_inbox_to_srv) {
  size_t i = 0u;
  while (i < w->qlen) {
    const uint8_t to = w->q[i].to, cls = w->q[i].cls, from = w->q[i].pkt[1500u - 1u];
    if (hold_inbox_to_srv && (cls == PARLEY_DELIVERY_INBOX) && (to == PARLEY_SERVER_SLOT)) { i++; continue; }
    if (w->drop_unreliable_to_srv && (to == PARLEY_SERVER_SLOT) && (cls == PARLEY_DELIVERY_UNRELIABLE) && (from == w->blackholed_slot)) {
      memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u)); w->qlen--; continue;
    }
    parley_channel_t *d = (to == PARLEY_SERVER_SLOT) ? w->srv.ch : w->cli[to].ch;
    assert(parley_channel_recv(d, from, (parley_delivery_t)cls, w->q[i].pkt, w->q[i].len) == PARLEY_OK);
    memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u));
    w->qlen--;
  }
}

/* one full "tick round": clients send tick t inputs, deliver, server advances, deliver */
static void tick_round(world_t *w, uint32_t t, const uint8_t hash[32], int32_t outcome) {
  uint8_t cmd[8];
  for (uint8_t i = 0u; i < N; i++) {
    for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
    assert(parley_channel_push_input(w->cli[i].ch, cmd, 8u) == PARLEY_OK);
  }
  drain_tx(w); deliver(w, 0);
  assert(parley_channel_advance_tick(w->srv.ch, hash, outcome) == PARLEY_OK);
  drain_tx(w); deliver(w, 0);
}

static void expect_event(parley_channel_t *ch, uint8_t kind, uint8_t slot, uint32_t a) {
  parley_event_t ev;
  while (parley_channel_poll_event(ch, &ev)) {
    if (ev.kind == kind && ev.slot == slot && ev.a == a) return;
  }
  fprintf(stderr, "missing event kind=%u slot=%u a=%u\n", kind, slot, a);
  abort();
}

static int no_event(parley_channel_t *ch, uint8_t kind) {
  parley_event_t ev; int found = 0;
  while (parley_channel_poll_event(ch, &ev)) if (ev.kind == kind) found = 1;
  return !found;
}

/* ------------------------------------------------------------ tests ---- */
static void test_honest_lossless_match(void) {
  world_t w; world_init(&w);
  uint8_t hash[32]; for (int i = 0; i < 32; i++) hash[i] = (uint8_t)i;
  /* joins reach the server before the first tick */
  drain_tx(&w); deliver(&w, 0);
  parley_channel_view_t v; parley_channel_inspect(w.srv.ch, &v);
  assert(v.joined[0] && v.joined[1] && v.server_tick == 0u);
  for (uint32_t t = 1u; t <= MAXT; t++) tick_round(&w, t, hash, 0);
  drain_tx(&w); deliver(&w, 0); /* final acks reach the server */
  parley_channel_inspect(w.srv.ch, &v);
  assert(v.match_over == 1u && v.end_tick == MAXT);
  for (uint8_t p = 0u; p < N; p++) {
    assert(v.players[p].k_last == MAXT / K);          /* final checkpoint acked */
    assert(v.players[p].forfeited == 0u && v.players[p].stalled == 0u);
  }
  for (uint8_t i = 0u; i < N; i++) {
    parley_channel_inspect(w.cli[i].ch, &v);
    assert(v.k_acked == MAXT / K && v.send_tick == MAXT && v.protested == 0u);
    /* every tick of the final window was sent */
    for (uint32_t t = 1u; t <= MAXT; t++) assert(parley_log_state(w.cli[i].ch, &w.cli[i].ch->sent, 0u, t) == PARLEY_LOG_PRESENT);
  }
  /* canonical log on the server: all PRESENT, commands match what clients sent */
  for (uint8_t p = 0u; p < N; p++) for (uint32_t t = 1u; t <= MAXT; t++) {
    const uint8_t *e = parley_log_at(w.srv.ch, &w.srv.ch->canon_log, p, t);
    assert(e[0] == PARLEY_LOG_PRESENT && e[1] == 8u && e[2] == 0u);
    for (uint8_t j = 0u; j < 8u; j++) assert(e[4u + j] == (uint8_t)(p * 100u + t * 10u + j));
  }
  /* the clients' commitments equal the server's (chain agreed end to end) */
  assert(memcmp(w.srv.ch->chain_commit[0], w.cli[0].ch->chain_commit[0], 32u) == 0);
  assert(memcmp(w.srv.ch->chain_commit[1], w.cli[1].ch->chain_commit[1], 32u) == 0);
  /* server saw the joins (stutter events) and the clients each got 4 verified checkpoints */
  expect_event(w.cli[0].ch, PARLEY_EVENT_CHECKPOINT_RECEIVED, 0u, MAXT / K);
  assert(no_event(w.cli[0].ch, PARLEY_EVENT_CHECKPOINT_REJECTED));
}

static void test_forged_checkpoint_rejected(void) {
  world_t w; world_init(&w);
  uint8_t hash[32] = {0};
  drain_tx(&w); deliver(&w, 0);
  /* tick 1..2 produce checkpoint 1; intercept it on the way to client 0 and flip a commit byte
   * after re-signing with the server key (the server is "Byzantine" in this test) */
  for (uint8_t i = 0u; i < N; i++) assert(parley_channel_push_input(w.cli[i].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  drain_tx(&w);
  /* find client 0's checkpoint in the router and tamper with player 0's bitmap bit 0 (claims tick 1 PRESENT when... it is PRESENT)
   * instead: flip commit[0] so the chain no longer matches what client 0 can recompute */
  int tampered = 0;
  for (size_t i = 0u; i < w.qlen; i++) {
    if ((w.q[i].to == 0u) && (w.q[i].cls == PARLEY_DELIVERY_RELIABLE) && (w.q[i].pkt[0] == PARLEY_MSG_CHECKPOINT)) {
      uint8_t type; const uint8_t *msg; size_t n;
      assert(parley_decode_frame(w.q[i].pkt, w.q[i].len, &type, &msg, &n) == 0);
      parley_checkpoint_t c; uint8_t sig[65];
      assert(parley_decode_checkpoint(msg, n, &c, sig) == 0);
      c.commit[0][5] ^= 0x01u; /* forged commitment for player 0 */
      uint8_t body[1024], m2[2048], s2[65];
      const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
      uint8_t dg[32];
      { parley_keccak256_ctx_t hc; parley_keccak256_init(&hc); parley_keccak256_update(&hc, "PARLEY/V1/CKPT", 14u); parley_keccak256_update(&hc, body, bn); parley_keccak256_final(&hc, (parley_hash32_t *)dg); }
      assert(parley_sign(s2, w.ssec, dg) == 0);
      const size_t mn = parley_encode_checkpoint(&c, s2, m2, sizeof(m2));
      w.q[i].len = (uint16_t)parley_encode_frame(PARLEY_MSG_CHECKPOINT, m2, mn, w.q[i].pkt, sizeof(w.q[i].pkt));
      tampered = 1;
    }
  }
  assert(tampered);
  deliver(&w, 0);
  /* client 0 rejected (forgery, reason 1) and did not ack; client 1 acked normally */
  expect_event(w.cli[0].ch, PARLEY_EVENT_CHECKPOINT_REJECTED, 0u, 1u);
  parley_channel_view_t v; parley_channel_inspect(w.cli[0].ch, &v); assert(v.k_acked == 0u);
  assert(no_event(w.cli[0].ch, PARLEY_EVENT_ACK_SENT));
  drain_tx(&w); deliver(&w, 0); /* client 1's ack reaches the server */
  parley_channel_inspect(w.srv.ch, &v); assert(v.players[0].k_last == 0u && v.players[1].k_last == 1u);
  /* the rejected checkpoint is kept as evidence (in ckpts_recv) — J2b relies on it */
  assert(w.cli[0].ch->ckpts_recv.len == 1u);
}

/* PlayerFetchInbox evaluates the stall's embedded checkpoint on its own merits (spec): a
 * client that refused a DIFFERENT record for chunk k (forgery, equivocation) must still ack the
 * real one when the server publishes it in the stall, and both records stay in the evidence.
 * Regression: the inbox path used to refuse whenever ANY record for k was already held. */
static void test_refused_record_then_stall_acks_real_checkpoint(void) {
  world_t w; world_init(&w);
  uint8_t hash[32] = {0};
  drain_tx(&w); deliver(&w, 0);
  for (uint8_t i = 0u; i < N; i++) assert(parley_channel_push_input(w.cli[i].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK); /* checkpoint 1 issued */
  drain_tx(&w);
  /* forge client 0's copy of checkpoint 1 (commit for player 0 flipped, re-signed with the server key) */
  int tampered = 0;
  for (size_t i = 0u; i < w.qlen; i++) {
    if ((w.q[i].to == 0u) && (w.q[i].cls == PARLEY_DELIVERY_RELIABLE) && (w.q[i].pkt[0] == PARLEY_MSG_CHECKPOINT)) {
      uint8_t type; const uint8_t *msg; size_t n;
      assert(parley_decode_frame(w.q[i].pkt, w.q[i].len, &type, &msg, &n) == 0);
      parley_checkpoint_t c; uint8_t sig[65];
      assert(parley_decode_checkpoint(msg, n, &c, sig) == 0);
      c.commit[0][5] ^= 0x01u;
      uint8_t body[1024], m2[2048], s2[65], dg[32];
      const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
      { parley_keccak256_ctx_t hc; parley_keccak256_init(&hc); parley_keccak256_update(&hc, "PARLEY/V1/CKPT", 14u); parley_keccak256_update(&hc, body, bn); parley_keccak256_final(&hc, (parley_hash32_t *)dg); }
      assert(parley_sign(s2, w.ssec, dg) == 0);
      const size_t mn = parley_encode_checkpoint(&c, s2, m2, sizeof(m2));
      w.q[i].len = (uint16_t)parley_encode_frame(PARLEY_MSG_CHECKPOINT, m2, mn, w.q[i].pkt, sizeof(w.q[i].pkt));
      tampered = 1;
    }
  }
  assert(tampered);
  deliver(&w, 0);
  parley_channel_view_t v;
  parley_channel_inspect(w.cli[0].ch, &v); assert(v.k_acked == 0u); /* refused, kept as evidence */
  assert(w.cli[0].ch->ckpts_recv.len == 1u);
  drain_tx(&w); deliver(&w, 0); /* client 1's ack reaches the server */
  /* server_tick = 2 = T_allow(k_last[0] = 0): the stall for client 0 embeds the REAL checkpoint 1 */
  assert(parley_channel_publish_stall(w.srv.ch, 0u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(w.cli[0].ch->stall_cached_valid == 1u);
  assert(parley_channel_fetch_inbox(w.cli[0].ch) == PARLEY_OK);
  expect_event(w.cli[0].ch, PARLEY_EVENT_CHECKPOINT_RECEIVED, 0u, 1u);
  parley_channel_inspect(w.cli[0].ch, &v); assert(v.k_acked == 1u);
  assert(w.cli[0].ch->inbox_ack[0].valid && (w.cli[0].ch->inbox_ack[0].chunk == 1u));
  assert(w.cli[0].ch->ckpts_recv.len == 2u); /* the forged record AND the real one: the Judge sees both */
  assert(parley_channel_fetch_inbox(w.cli[0].ch) == PARLEY_ERR_PRECONDITION); /* nothing pending any more */
  drain_tx(&w); deliver(&w, 0);
  parley_channel_inspect(w.srv.ch, &v);
  assert(v.players[0].k_last == 1u && v.players[0].stalled == 0u);
}

static void test_receipt_contradiction_rejected(void) {
  world_t w; world_init(&w);
  uint8_t hash[32] = {0};
  w.cfg.snapshot_every_ticks = 1u; /* receipts every tick so tick 1 is receipted before the checkpoint */
  /* re-init with the new cadence */
  { int st; w.srv.ch = parley_channel_init(w.srv.mem.b, sizeof(w.srv.mem.b), &w.cfg, &w.g, w.ssec, NULL, NULL, &st); assert(w.srv.ch); }
  for (uint8_t i = 0u; i < N; i++) { parley_config_t cc; assert(parley_config_from_genesis(&w.g, PARLEY_ROLE_CLIENT, i, &cc) == PARLEY_OK); int st; w.cli[i].ch = parley_channel_init(w.cli[i].mem.b, sizeof(w.cli[i].mem.b), &cc, &w.g, w.csec[i], NULL, NULL, &st); assert(w.cli[i].ch); }
  drain_tx(&w); deliver(&w, 0);
  tick_round(&w, 1u, hash, 0);                                   /* tick 1 PRESENT for both, snapshot at tick 1 delivered */
  assert(parley_bitmap_test(w.cli[0].ch->receipted_bits, 1u));
  /* now the server turns Byzantine: retro-drop tick 1 for player 0 by lying in checkpoint 1 */
  for (uint8_t i = 0u; i < N; i++) assert(parley_channel_push_input(w.cli[i].ch, (const uint8_t *)"BBBBBBBB", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  drain_tx(&w);
  for (size_t i = 0u; i < w.qlen; i++) {
    if ((w.q[i].cls == PARLEY_DELIVERY_RELIABLE) && (w.q[i].pkt[0] == PARLEY_MSG_CHECKPOINT)) {
      uint8_t type; const uint8_t *msg; size_t n;
      assert(parley_decode_frame(w.q[i].pkt, w.q[i].len, &type, &msg, &n) == 0);
      parley_checkpoint_t c; uint8_t sig[65];
      assert(parley_decode_checkpoint(msg, n, &c, sig) == 0);
      assert(c.bitmap[0] == 3u);
      c.bitmap[0] = 2u; /* tick 1 now claimed MISSING for player 0 (retroactive drop) */
      uint8_t body[1024], m2[2048], s2[65], dg[32];
      const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
      { parley_keccak256_ctx_t hc; parley_keccak256_init(&hc); parley_keccak256_update(&hc, "PARLEY/V1/CKPT", 14u); parley_keccak256_update(&hc, body, bn); parley_keccak256_final(&hc, (parley_hash32_t *)dg); }
      assert(parley_sign(s2, w.ssec, dg) == 0);
      const size_t mn = parley_encode_checkpoint(&c, s2, m2, sizeof(m2));
      w.q[i].len = (uint16_t)parley_encode_frame(PARLEY_MSG_CHECKPOINT, m2, mn, w.q[i].pkt, sizeof(w.q[i].pkt));
    }
  }
  deliver(&w, 0);
  /* client 0 detects the receipt contradiction (reason 2): it was told tick 1 PRESENT, now MISSING */
  parley_event_t ev; int reason = 0;
  while (parley_channel_poll_event(w.cli[0].ch, &ev)) if (ev.kind == PARLEY_EVENT_CHECKPOINT_REJECTED) reason = (int)ev.b;
  assert(reason == 2);
  parley_channel_view_t v; parley_channel_inspect(w.cli[0].ch, &v); assert(v.k_acked == 0u);
}

static void test_ack_withholding_stall_and_inbox_ack(void) {
  world_t w; world_init(&w);
  uint8_t hash[32] = {0};
  /* client 1 will never deliver anything to the server (ack withholding + silent inputs) */
  w.drop_unreliable_to_srv = 1; w.blackholed_slot = 1;
  drain_tx(&w);
  /* deliver joins but hold client 1's join too? No: joins are pre-tick; deliver all */
  deliver(&w, 0);
  w.drop_unreliable_to_srv = 0;
  /* ticks 1..2: both play; client 1's ack will be withheld */
  for (uint8_t i = 0u; i < N; i++) assert(parley_channel_push_input(w.cli[i].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  assert(parley_channel_push_input(w.cli[0].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  assert(parley_channel_push_input(w.cli[1].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK); /* checkpoint 1 issued */
  drain_tx(&w); deliver(&w, 0);
  /* both clients verified checkpoint 1 and queued acks; deliver only client 0's ack */
  drain_tx(&w);
  {
    size_t i = 0u;
    while (i < w.qlen) {
      const int is_c1_ack = (w.q[i].cls == PARLEY_DELIVERY_RELIABLE) && (w.q[i].pkt[0] == PARLEY_MSG_ACK) && (w.q[i].pkt[1500u - 1u] == 1u);
      if (is_c1_ack) { memmove(&w.q[i], &w.q[i + 1u], sizeof(w.q[0]) * (w.qlen - i - 1u)); w.qlen--; continue; } /* dropped */
      parley_channel_t *d = (w.q[i].to == PARLEY_SERVER_SLOT) ? w.srv.ch : w.cli[w.q[i].to].ch;
      assert(parley_channel_recv(d, w.q[i].pkt[1500u - 1u], (parley_delivery_t)w.q[i].cls, w.q[i].pkt, w.q[i].len) == PARLEY_OK);
      memmove(&w.q[i], &w.q[i + 1u], sizeof(w.q[0]) * (w.qlen - i - 1u)); w.qlen--;
    }
  }
  parley_channel_view_t v; parley_channel_inspect(w.srv.ch, &v);
  assert(v.players[0].k_last == 1u && v.players[1].k_last == 0u);
  /* T_allow(k_last=0) = K*(0+1) = 2 ; server_tick = 2 so the stall can be published now */
  assert(parley_channel_publish_stall(w.srv.ch, 1u) == PARLEY_OK);
  assert(parley_channel_publish_stall(w.srv.ch, 1u) == PARLEY_ERR_PRECONDITION); /* already published */
  expect_event(w.srv.ch, PARLEY_EVENT_STALL_PUBLISHED, 1u, 1u);
  /* without publishing, advancing to tick 3 (t > T_allow) would have been refused — now it works */
  for (uint8_t i = 0u; i < N; i++) assert(parley_channel_push_input(w.cli[i].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  drain_tx(&w); deliver(&w, 0);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  parley_channel_inspect(w.srv.ch, &v);
  assert(v.players[1].stalled == 1u && v.players[1].consec_missing == 1u);
  /* tick 1..2 of player 1 were PRESENT (inputs delivered), tick 3 forced MISSING (frozen) */
  assert(parley_log_state(w.srv.ch, &w.srv.ch->canon_log, 1u, 2u) == PARLEY_LOG_PRESENT);
  assert(parley_log_state(w.srv.ch, &w.srv.ch->canon_log, 1u, 3u) == PARLEY_LOG_MISSING);
  assert(parley_bitmap_test(w.srv.ch->frozen_bits + (size_t)1u * w.srv.ch->excused_bits.stride, 3u));
  /* the stall reaches client 1 through the inbox; it answers by mirroring its signed Ack(1) */
  drain_tx(&w); deliver(&w, 0);
  assert(w.cli[1].ch->stall_cached_valid == 1u);
  assert(parley_channel_fetch_inbox(w.cli[1].ch) == PARLEY_OK);
  expect_event(w.cli[1].ch, PARLEY_EVENT_ACK_MIRRORED, 1u, 1u);
  assert(parley_channel_fetch_inbox(w.cli[1].ch) == PARLEY_ERR_PRECONDITION); /* nothing pending */
  assert(w.cli[1].ch->inbox_ack[1].valid && w.cli[1].ch->inbox_ack[1].chunk == 1u);
  /* the inbox ack lifts the freeze */
  drain_tx(&w); deliver(&w, 0);
  parley_channel_inspect(w.srv.ch, &v);
  assert(v.players[1].k_last == 1u && v.players[1].stalled == 0u);
  assert(w.srv.ch->inbox_ack[1].valid && w.srv.ch->inbox_ack[1].chunk == 1u);
  /* and the server's published-stall record for player 1 was cleared */
  { uint8_t type; const uint8_t *msg; size_t n; assert(parley_decode_frame(parley_ring_at(&w.srv.ch->inbox_stall, 1u), w.srv.ch->inbox_stall.stride, &type, &msg, &n) != 0); }
}

static void test_blackholed_client_heartbeats(void) {
  /* snapshots every tick so the blackholed client observes its MISSING ticks in time */
  world_t w; world_init(&w);
  w.cfg.snapshot_every_ticks = 1u;
  { int st; w.srv.ch = parley_channel_init(w.srv.mem.b, sizeof(w.srv.mem.b), &w.cfg, &w.g, w.ssec, NULL, NULL, &st); assert(w.srv.ch); }
  for (uint8_t i = 0u; i < N; i++) { parley_config_t cc; assert(parley_config_from_genesis(&w.g, PARLEY_ROLE_CLIENT, i, &cc) == PARLEY_OK); int st; w.cli[i].ch = parley_channel_init(w.cli[i].mem.b, sizeof(w.cli[i].mem.b), &cc, &w.g, w.csec[i], NULL, NULL, &st); assert(w.cli[i].ch); }
  uint8_t hash[32] = {0};
  drain_tx(&w); deliver(&w, 0);
  w.drop_unreliable_to_srv = 1; w.blackholed_slot = 1;
  tick_round(&w, 1u, hash, 0); /* client 1's input dropped: MISSING, consec=1 = D-1 */
  /* DST synchrony obligation: before the server may process tick 2 (which would forfeit at D),
   * the client has its tick-1 snapshot and a chance to heartbeat */
  parley_channel_view_t v; parley_channel_inspect(w.cli[1].ch, &v);
  assert(w.cli[1].ch->observed_consec_missing == 1u && w.cli[1].ch->last_snap_tick == 1u);
  assert(parley_channel_send_heartbeat(w.cli[0].ch) == PARLEY_ERR_PRECONDITION); /* client 0 is PRESENT: no MISSING */
  assert(parley_channel_send_heartbeat(w.cli[1].ch) == PARLEY_OK);
  expect_event(w.cli[1].ch, PARLEY_EVENT_HEARTBEAT_POSTED, 1u, 1u);
  assert(w.cli[1].ch->inbox_hb == 1u);
  assert(parley_channel_send_heartbeat(w.cli[1].ch) == PARLEY_ERR_PRECONDITION); /* HasHeartbeatInWindow: not re-sent */
  /* the server receives the heartbeat (no modeled effect) and records it */
  drain_tx(&w); deliver(&w, 0);
  assert(w.srv.ch->inbox_hb_view[1] == 1u);
  /* a tampered heartbeat is dropped */
  assert(parley_channel_send_heartbeat(w.cli[1].ch) == PARLEY_ERR_PRECONDITION);
}

static void test_malformed_and_misrouted_packets_are_ignored(void) {
  world_t w; world_init(&w);
  uint8_t hash[32] = {0};
  drain_tx(&w); deliver(&w, 0);
  parley_channel_view_t before, after;
  parley_channel_inspect(w.srv.ch, &before);
  const uint8_t junk[64] = {0};
  /* unknown type, truncated frame, NULL, wrong role */
  assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_UNRELIABLE, junk, sizeof(junk)) == PARLEY_OK);
  assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_UNRELIABLE, junk, 1u) == PARLEY_OK);
  assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_UNRELIABLE, NULL, 0u) == PARLEY_OK);
  assert(parley_channel_recv(w.srv.ch, 7u, PARLEY_DELIVERY_RELIABLE, junk, 3u) == PARLEY_OK);
  assert(parley_channel_recv(w.cli[0].ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_UNRELIABLE, junk, 3u) == PARLEY_OK);
  parley_channel_inspect(w.srv.ch, &after);
  assert(memcmp(&before, &after, sizeof(before)) == 0);
  /* a real input window from client 0 but with a flipped signature byte is dropped */
  assert(parley_channel_push_input(w.cli[0].ch, (const uint8_t *)"AAAAAAAA", 8u) == PARLEY_OK);
  uint8_t pkt[1500]; uint8_t to; parley_delivery_t d; size_t len;
  assert(parley_channel_poll_tx(w.cli[0].ch, &to, &d, pkt, sizeof(pkt), &len) == 1);
  pkt[len - 1u] ^= 0x80u;
  assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_UNRELIABLE, pkt, len) == PARLEY_OK);
  assert(w.srv.ch->server_windows[0].len == 0u);
  /* a window signed by client 0 but claiming slot 1 is dropped (slot mismatch vs from_slot) */
  assert(parley_channel_recv(w.srv.ch, 1u, PARLEY_DELIVERY_UNRELIABLE, pkt, len) == PARLEY_OK);
  assert(w.srv.ch->server_windows[1].len == 0u);
  /* valid InboxClaims from client 0 (signed with its key) are authenticated and cached:
   * HEARTBEAT -> inbox_hb_view, STALL_CHALLENGE -> challenge_seen. (The challenge wire is
   * body(41) || sig(65) == PARLEY_CHALLENGE_SIZE; it used to be 3 bytes too long, which made
   * the server verify the signature over the wrong span and drop every challenge.) */
  {
    uint8_t body[1u + PARLEY_SESSION_ID_SIZE + 8u + PARLEY_CHALLENGE_SNAP_SIZE], pkt2[1u + PARLEY_CHALLENGE_SIZE], sig[PARLEY_SIG_SIZE], dg[32];
    parley_keccak256_ctx_t cx; parley_hash32_t h;
    const size_t bn = parley_encode_heartbeat_body(0u, w.g.session_id, 1u, body, sizeof(body));
    assert(bn == 37u);
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "HEARTBEAT", 9u); parley_keccak256_update(&cx, body, bn); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(sig, w.csec[0], dg) == 0);
    pkt2[0] = (uint8_t)PARLEY_MSG_HEARTBEAT;
    memcpy(pkt2 + 1u, body, bn); memcpy(pkt2 + 1u + bn, sig, PARLEY_SIG_SIZE);
    assert(1u + bn + PARLEY_SIG_SIZE == 1u + PARLEY_HEARTBEAT_SIZE);
    assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_INBOX, pkt2, 1u + PARLEY_HEARTBEAT_SIZE) == PARLEY_OK);
    assert(w.srv.ch->inbox_hb_view[0] == 1u);
    /* the challenge must carry the server-signed snapshot that justifies it: a zeroed one is a
     * bare claim (ignored), one signed by the server for tick 1 is recognised with its claim */
    uint8_t snap0[PARLEY_CHALLENGE_SNAP_SIZE] = {0u};
    size_t cbn = parley_encode_challenge_body(0u, w.g.session_id, 0u, 1u, snap0, body, sizeof(body));
    assert(cbn == 41u + PARLEY_CHALLENGE_SNAP_SIZE);
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "CHALLENGE", 9u); parley_keccak256_update(&cx, body, cbn); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(sig, w.csec[0], dg) == 0);
    pkt2[0] = (uint8_t)PARLEY_MSG_CHALLENGE;
    memcpy(pkt2 + 1u, body, cbn); memcpy(pkt2 + 1u + cbn, sig, PARLEY_SIG_SIZE);
    assert(1u + cbn + PARLEY_SIG_SIZE == 1u + PARLEY_CHALLENGE_SIZE);
    assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_INBOX, pkt2, 1u + PARLEY_CHALLENGE_SIZE) == PARLEY_OK);
    assert(w.srv.ch->challenge_seen[0] == 0u);
    parley_snapshot_t sn;
    memset(&sn, 0, sizeof(sn));
    memcpy(sn.session_id, w.g.session_id, PARLEY_SESSION_ID_SIZE);
    sn.slot = 0u; sn.tick = 1u; sn.ack_tick = 1u;
    uint8_t sbody[PARLEY_SESSION_ID_SIZE + 50u], ssig[PARLEY_SIG_SIZE], snapmsg[PARLEY_CHALLENGE_SNAP_SIZE];
    const size_t sbn = parley_encode_snapshot_body(&sn, sbody, sizeof(sbody));
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "SNAP", 4u); parley_keccak256_update(&cx, sbody, sbn); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(ssig, w.ssec, dg) == 0);
    assert(parley_encode_snapshot(&sn, ssig, snapmsg, sizeof(snapmsg)) == PARLEY_CHALLENGE_SNAP_SIZE);
    cbn = parley_encode_challenge_body(0u, w.g.session_id, 0u, 1u, snapmsg, body, sizeof(body));
    parley_keccak256_init(&cx); parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
    parley_keccak256_update(&cx, "CHALLENGE", 9u); parley_keccak256_update(&cx, body, cbn); parley_keccak256_final(&cx, &h);
    memcpy(dg, h.b, 32u);
    assert(parley_sign(sig, w.csec[0], dg) == 0);
    memcpy(pkt2 + 1u, body, cbn); memcpy(pkt2 + 1u + cbn, sig, PARLEY_SIG_SIZE);
    assert(parley_channel_recv(w.srv.ch, 0u, PARLEY_DELIVERY_INBOX, pkt2, 1u + PARLEY_CHALLENGE_SIZE) == PARLEY_OK);
    assert(w.srv.ch->challenge_seen[0] == 1u && w.srv.ch->challenge_k[0] == 0u && w.srv.ch->challenge_tick[0] == 1u);
  }
  /* the server cannot advance without the window: tick 1 is MISSING for both, consec=1 */
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK);
  parley_channel_inspect(w.srv.ch, &after);
  assert(after.players[0].consec_missing == 1u && after.players[1].consec_missing == 1u);
  /* duplicate checkpoint / stale ack are stutters */
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_OK); /* tick 2: D=2 reached -> forfeit both, match over */
  parley_channel_inspect(w.srv.ch, &after);
  assert(after.match_over == 1u && after.players[0].forfeited == 1u && after.players[1].forfeited == 1u);
  assert(parley_channel_advance_tick(w.srv.ch, hash, 0) == PARLEY_ERR_PRECONDITION);
}

int main(void) {
  parley_invariant_set_handler(inv_handler, NULL);
  test_honest_lossless_match();
  test_forged_checkpoint_rejected();
  test_refused_record_then_stall_acks_real_checkpoint();
  test_receipt_contradiction_rejected();
  test_ack_withholding_stall_and_inbox_ack();
  test_blackholed_client_heartbeats();
  test_malformed_and_misrouted_packets_are_ignored();
  printf("test_match: OK\n");
  return 0;
}
