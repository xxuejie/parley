/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_channel.c — config validation, memory layout exactness, Init state (spec Init),
 * genesis binding (server signs, client verifies), and the instrumentation hooks.
 */
#include <assert.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parley.h"
#include "parley_channel.h"
#include "parley_codec.h"
#include "parley_crypto.h"
#include "parley_invariants.h"
#include "parley_codec.h"

/* instrumented-gate hooks (DST-style: record instead of abort) */
static int g_inv_hits = 0;
static char g_inv_expr[128];
static int g_trace_hits = 0;
static char g_trace_action[128];
static jmp_buf g_inv_jmp;
static int g_inv_armed; /* a misaligned buffer must trip PARLEY_INVARIANT: jump out before UBSan does */
static void inv_handler(void *ctx, const char *expr, const char *file, int line) {
  (void)ctx;
  (void)file;
  (void)line;
  g_inv_hits++;
  if (g_inv_armed) longjmp(g_inv_jmp, 1);
  (void)snprintf(g_inv_expr, sizeof(g_inv_expr), "%s", expr);
}

static void trace_sink(void *ctx, const void *obj, const char *action, const char *file, int line) {
  (void)ctx; (void)obj; (void)file; (void)line;
  g_trace_hits++;
  (void)snprintf(g_trace_action, sizeof(g_trace_action), "%s", action);
}

static parley_config_t arena_cfg(parley_role_t role, uint8_t my_slot) {
  parley_config_t c;
  memset(&c, 0, sizeof(c));
  c.tick_rate = 60u; c.warmup_ticks = 0u; c.max_ticks = 8u; c.checkpoint_interval = 2u;
  c.max_unacked_chunks = 1u; c.forfeit_timeout_ticks = 2u; c.stall_challenge_ticks = 2u;
  c.redundancy = 2u; c.cmd_bytes = 8u; c.max_cmd_bytes = 8u; c.max_window_bytes = 16u; c.snapshot_every_ticks = 2u;
  c.protest_min = 1u; c.num_players = 2u; c.my_slot = my_slot; c.relay_inputs = 1u; c.witness_on = 0u;
  c.role = role; c.settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC; c.stall_publication = PARLEY_STALL_INBOX;
  return c;
}

static void test_config_validate(void) {
  parley_config_t c = arena_cfg(PARLEY_ROLE_CLIENT, 1u);
  assert(parley_config_validate(&c) == PARLEY_OK);
  parley_config_t bad;
  bad = c; bad.max_ticks = 7u;              assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* not multiple of K */
  bad = c; bad.redundancy = 3u;             assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* R > K */
  bad = c; bad.cmd_bytes = 0u;              assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* var mode needs max_cmd_bytes */
  bad = c; bad.cmd_bytes = 0u; bad.max_cmd_bytes = 8u; assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* window < R*(8+2) */
  bad.max_window_bytes = 20u;            assert(parley_config_validate(&bad) == PARLEY_OK);
  bad.max_window_bytes = 19u;            assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG);
  bad = c; bad.my_slot = 2u;                assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* slot >= N */
  bad = c; bad.relay_inputs = 0u;           assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* OPTIMISTIC needs relay */
  bad = c; bad.relay_inputs = 0u; bad.settlement_mode = PARLEY_SETTLEMENT_ZK_REQUIRED; assert(parley_config_validate(&bad) == PARLEY_OK);
  bad = c; bad.max_window_bytes = 15u;      assert(parley_config_validate(&bad) == PARLEY_ERR_CONFIG); /* < R*cmd_bytes */
  assert(parley_config_validate(NULL) == PARLEY_ERR_ARG);
}

static void test_layout_exact_and_aligned(void) {
  parley_config_t c = arena_cfg(PARLEY_ROLE_SERVER, 0u);
  parley_layout_t L;
  assert(parley_channel_compute_layout(&c, &L) == PARLEY_OK);
  const size_t need = parley_channel_mem_size(&c);
  assert(need == L.total && need > 0u);
  /* framed sizes derived from the encoders */
  assert(L.ckpt_stride == 1u + parley_checkpoint_size(2u));
  assert(L.win_stride == 1u + parley_input_window_wire_size(16u));
  assert(L.ack_stride == 1u + PARLEY_ACK_SIZE);
  assert(L.stall_stride == 1u + parley_stall_size(2u));
  assert(L.log_stride == PARLEY_LOG_HDR + 8u);
  /* every offset is 8- or 16-byte aligned relative to a 16-aligned struct start */
  const size_t offs[] = {L.off_canon_log, L.off_excused_bits, L.off_server_windows, L.off_used_windows,
                         L.off_issued_ckpts, L.off_inbox_stall, L.off_sent, L.off_receipted_bits, L.off_cum_present,
                         L.off_ckpts_recv, L.off_stall_cached, L.off_tx};
  for (size_t i = 0u; i < sizeof(offs) / sizeof(offs[0]); i++) {
    assert((offs[i] % 8u) == 0u);
  }
  /* config must be valid to size */
  c.max_ticks = 7u;
  assert(parley_channel_mem_size(&c) == 0u);
}

static void test_server_init_and_client_join(void) {
  union { long double ld; uint8_t b[1 << 16]; } buf_s, buf_c;
  uint8_t ssec[32] = {0u}; ssec[31] = 1u;
  uint8_t csec[32] = {0u}; csec[31] = 2u;
  uint8_t spk[33], cpk[33];
  assert(parley_pubkey_from_secret(spk, ssec) == 0);
  assert(parley_pubkey_from_secret(cpk, csec) == 0);

  /* ---- server ---- */
  parley_config_t sc = arena_cfg(PARLEY_ROLE_SERVER, 0u);
  parley_genesis_t g; memset(&g, 0, sizeof(g));
  memcpy(g.session_id, "SESSION-0", 8u); memcpy(g.core_id, "CORE-0", 6u); memcpy(g.config_hash, "CFG-0", 5u);
  memcpy(g.players[0].session_pubkey, cpk, 33u); /* p1 = our client */
  uint8_t other[32] = {0u}; other[31] = 9u;
  assert(parley_pubkey_from_secret(g.players[1].session_pubkey, other) == 0);
  int st = 0;
  parley_channel_t *srv = parley_channel_init(buf_s.b, sizeof(buf_s.b), &sc, &g, ssec, NULL, NULL, &st);
  assert(srv != NULL && st == PARLEY_OK);
  assert(memcmp(g.server_pubkey, spk, 33u) == 0);
  assert(g.params.num_players == 2u && g.num_players == 2u);
  assert(g.params.role == PARLEY_ROLE_CLIENT && g.params.my_slot == 0u); /* role/slot not signed */
  assert(g.sig_server[64] <= 3u);
  /* server emits nothing at init; emits no join */
  uint8_t pkt[1500]; size_t len; uint8_t to; parley_delivery_t d;
  assert(parley_channel_poll_tx(srv, &to, &d, pkt, sizeof(pkt), &len) == 0);
  /* Init state == spec Init */
  assert(parley_inv_init_state(srv) && parley_inv_type_ok(srv) && parley_inv_rings_ok(srv));
  parley_channel_view_t v; parley_channel_inspect(srv, &v);
  assert(v.server_tick == 0u && v.match_over == 0u && v.players[1].k_last == 0u);
  /* instrumentation fired at init (PARLEY_TRACE "Init" + invariants evaluated) */
  assert(g_trace_hits >= 1 && strcmp(g_trace_action, "Init") == 0);
  assert(g_inv_hits == 0);

  /* ---- client verifies the signed genesis and emits SessionJoin ---- */
  parley_config_t cc; /* derive from what the server broadcast */
  assert(parley_config_from_genesis(&g, PARLEY_ROLE_CLIENT, 0u, &cc) == PARLEY_OK);
  parley_channel_t *cli = parley_channel_init(buf_c.b, sizeof(buf_c.b), &cc, &g, csec, NULL, NULL, &st);
  assert(cli != NULL && st == PARLEY_OK);
  assert(parley_channel_role(cli) == PARLEY_ROLE_CLIENT && parley_channel_my_slot(cli) == 0u);
  assert(parley_channel_poll_tx(cli, &to, &d, pkt, sizeof(pkt), &len) == 1);
  assert(d == PARLEY_DELIVERY_RELIABLE && to == PARLEY_BROADCAST_SLOT);
  assert(len == 1u + 1u + 32u + 32u + 65u); /* framed */
  assert(pkt[0] == PARLEY_MSG_SESSION_JOIN);
  /* server side decodes and verifies the join */
  uint8_t slot, sid[32], od[32], sig[65];
  assert(parley_decode_session_join(pkt + 1u, len - 1u, &slot, sid, od, sig) == 0 && slot == 0u);
  assert(memcmp(sid, g.session_id, 32u) == 0);
  parley_hash32_t open_dg;
  uint8_t open_body[2048];
  const size_t on = parley_encode_session_open_body(&g, open_body, sizeof(open_body));
  parley_keccak256_ctx_t hc; parley_keccak256_init(&hc);
  parley_keccak256_update(&hc, "PARLEY/V1/OPEN", 14u); parley_keccak256_update(&hc, open_body, on); parley_keccak256_final(&hc, &open_dg);
  assert(memcmp(od, open_dg.b, 32u) == 0);
  parley_hash32_t join_dg;
  parley_keccak256_init(&hc);
  parley_keccak256_update(&hc, "PARLEY/V1/JOIN", 14u); parley_keccak256_update(&hc, pkt + 1u, len - 1u - 65u); parley_keccak256_final(&hc, &join_dg);
  assert(parley_verify(sig, join_dg.b, cpk) == 1);
  assert(parley_verify(sig, join_dg.b, spk) == 0);
  assert(parley_channel_poll_tx(cli, &to, &d, pkt, sizeof(pkt), &len) == 0);
  parley_event_t ev;
  assert(parley_channel_poll_event(cli, &ev) == 1 && ev.kind == PARLEY_EVENT_SESSION_JOIN_SENT && ev.slot == 0u);
  assert(parley_channel_poll_event(cli, &ev) == 0);
  /* tampered genesis is rejected */
  parley_genesis_t bad = g; bad.config_hash[0] ^= 1u;
  assert(parley_channel_init(buf_c.b, sizeof(buf_c.b), &cc, &bad, csec, NULL, NULL, &st) == NULL && st == PARLEY_ERR_GENESIS);
  /* mismatched config is rejected */
  parley_config_t cc2 = cc; cc2.tick_rate = 30u;
  assert(parley_channel_init(buf_c.b, sizeof(buf_c.b), &cc2, &g, csec, NULL, NULL, &st) == NULL && st == PARLEY_ERR_GENESIS);
  /* too small, misaligned */
  assert(parley_channel_init(buf_c.b, 64u, &cc, &g, csec, NULL, NULL, &st) == NULL && st == PARLEY_ERR_TOO_SMALL);
  /* misaligned: a host bug, caught by the invariant gate (the production build has no
   * branch for it; misaligned memory is undefined behaviour, like any C object) */
  {
    const int before = g_inv_hits;
    if (setjmp(g_inv_jmp) == 0) {
      g_inv_armed = 1;
      (void)parley_channel_init(buf_c.b + 1u, sizeof(buf_c.b) - 1u, &cc, &g, csec, NULL, NULL, &st);
      g_inv_armed = 0;
      abort(); /* misaligned buffer must trip PARLEY_INVARIANT */
    }
    g_inv_armed = 0;
    assert(g_inv_hits == before + 1);
  }
}

static void test_rings_logs_bitmaps(void) {
  uint8_t store[64];
  parley_ring_t r;
  parley_ring_init(&r, store, 4u, 8u);
  uint8_t v[8] = {0u};
  for (int i = 0; i < 4; i++) { v[0] = (uint8_t)i; assert(parley_ring_push(&r, v, 8u) == 0); }
  assert(parley_ring_push(&r, v, 8u) != 0);           /* full */
  assert(parley_ring_at(&r, 0u)[0] == 0u && parley_ring_at(&r, 3u)[0] == 3u);
  assert(parley_ring_pop_oldest(&r) == 0);
  v[0] = 9u; assert(parley_ring_push(&r, v, 8u) == 0); /* wraps */
  assert(parley_ring_at(&r, r.head)[0] == 1u && parley_ring_at(&r, (uint16_t)((r.head + 3u) % 4u))[0] == 9u);
  assert(parley_ring_push(&r, v, 9u) != 0);            /* too big for stride */

  uint8_t bm[4] = {0u};
  parley_bitmap_set(bm, 0u); parley_bitmap_set(bm, 9u); parley_bitmap_set(bm, 31u);
  assert(parley_bitmap_test(bm, 0u) && parley_bitmap_test(bm, 9u) && parley_bitmap_test(bm, 31u) && !parley_bitmap_test(bm, 30u));
  parley_bitmap_clear(bm, 9u);
  assert(!parley_bitmap_test(bm, 9u) && parley_bitmap_test(bm, 31u));
}

static void test_codec_session_open_roundtrip(void) {
  parley_config_t c = arena_cfg(PARLEY_ROLE_SERVER, 0u);
  parley_genesis_t g; memset(&g, 0, sizeof(g));
  memcpy(g.session_id, "S", 1u); memcpy(g.core_id, "C", 1u); memcpy(g.config_hash, "H", 1u);
  g.params = c; g.num_players = 2u; g.server_pubkey[0] = 2u; g.sig_server[64] = 1u;
  uint8_t buf[2048];
  const size_t n = parley_encode_session_open(&g, buf, sizeof(buf));
  assert(n == parley_session_open_body_size(2u) + PARLEY_SIG_SIZE);
  parley_genesis_t d;
  assert(parley_decode_session_open(buf, n, &d) == 0);
  assert(memcmp(d.session_id, g.session_id, 32u) == 0 && memcmp(d.config_hash, g.config_hash, 32u) == 0);
  /* role/my_slot are not on the wire: compare the canonical parameter block instead */
  uint8_t pa[PARLEY_PARAMS_SIZE], pb[PARLEY_PARAMS_SIZE];
  assert(parley_encode_params(&d.params, pa, sizeof(pa)) == PARLEY_PARAMS_SIZE && parley_encode_params(&c, pb, sizeof(pb)) == PARLEY_PARAMS_SIZE);
  assert(memcmp(pa, pb, PARLEY_PARAMS_SIZE) == 0 && d.params.role == PARLEY_ROLE_CLIENT && d.params.my_slot == 0u);
  assert(memcmp(d.sig_server, g.sig_server, 65u) == 0);
  /* truncated / trailing bytes rejected */
  assert(parley_decode_session_open(buf, n - 1u, &d) != 0);
  buf[n - 1u] ^= 1u; assert(parley_decode_session_open(buf, n, &d) == 0); /* sig bytes are opaque here */
  uint8_t big[4096]; memcpy(big, buf, n); big[n] = 0u;
  assert(parley_decode_session_open(big, n + 1u, &d) != 0);                 /* trailing byte -> not canonical */
  /* short buffers */
  for (size_t i = 0u; i < n; i++) { parley_genesis_t x; assert(parley_decode_session_open(buf, i, &x) != 0); }
  /* params */
  uint8_t p[PARLEY_PARAMS_SIZE];
  assert(parley_encode_params(&c, p, sizeof(p)) == PARLEY_PARAMS_SIZE);
  assert(parley_encode_params(&c, p, PARLEY_PARAMS_SIZE - 1u) == 0u);
  parley_config_t pc; assert(parley_decode_params(p, PARLEY_PARAMS_SIZE, &pc) == 0 && pc.tick_rate == 60u && pc.num_players == 2u);
  assert(parley_decode_params(p, PARLEY_PARAMS_SIZE - 1u, &pc) != 0);
}

int main(void) {
  parley_invariant_set_handler(inv_handler, NULL);
  parley_trace_set_sink(trace_sink, NULL);
  test_config_validate();
  test_layout_exact_and_aligned();
  test_server_init_and_client_join();
  test_rings_logs_bitmaps();
  test_codec_session_open_roundtrip();
  printf("test_channel: OK\n");
  return 0;
}
