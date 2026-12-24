/* SPDX-License-Identifier: Apache-2.0 */
/* Runtime self-test for the wasm32 build, executed by wasm32/run_smoke.mjs inside a real
 * WebAssembly engine (Node). Exercises what the link smoke cannot: the secp256k1 and
 * Keccak-256 code paths under wasm32 (int128 helpers included), the codecs, and a lossless
 * 2-player match loopback driven only through the public Sans-I/O API.
 * Returns 0 on success, otherwise a nonzero error code (see the STEP macros). */
#include <string.h>
#include "parley.h"
#include "parley_crypto.h"

#define ST_MAXT 8u
#define ST_K 2u
#define ST_N 2u

typedef union { long double ld; uint8_t b[1u << 17]; } st_mem_t;

static struct {
  parley_config_t cfg;
  parley_genesis_t g;
  uint8_t ssec[32], csec[ST_N][32];
  st_mem_t srv, cli[ST_N];
} W; /* static: wasm linear memory (no stack-hungry frames) */

static struct { uint8_t to, cls, from; uint16_t len; uint8_t pkt[1500]; } Q[256];
static size_t qlen;

static parley_channel_t *ch_of(uint8_t to) { return (to == PARLEY_SERVER_SLOT) ? (parley_channel_t *)W.srv.b : (parley_channel_t *)W.cli[to].b; }

static int q_put(uint8_t to, uint8_t cls, uint8_t from, const uint8_t *pkt, size_t len) {
  if ((qlen >= 256u) || (len > 1500u)) return 100;
  Q[qlen].to = to; Q[qlen].cls = cls; Q[qlen].from = from; Q[qlen].len = (uint16_t)len;
  memcpy(Q[qlen].pkt, pkt, len); qlen++;
  return 0;
}

/* drain every instance's tx queue into the router (broadcast from the server fans out) */
static int drain_tx(void) {
  uint8_t pkt[1500];
  for (uint8_t round = 0u; round < 2u; round++) {
    for (uint8_t k = 0u; k < 1u + ST_N; k++) {
      uint8_t from = (k == 0u) ? PARLEY_SERVER_SLOT : (uint8_t)(k - 1u);
      parley_channel_t *inst = ch_of((k == 0u) ? PARLEY_SERVER_SLOT : (uint8_t)(k - 1u));
      uint8_t to; parley_delivery_t d; size_t len;
      while (parley_channel_poll_tx(inst, &to, &d, pkt, sizeof(pkt), &len)) {
        int rc;
        if (to == PARLEY_BROADCAST_SLOT) {
          if (from == PARLEY_SERVER_SLOT) {
            for (uint8_t i = 0u; i < ST_N; i++) { rc = q_put(i, (uint8_t)d, from, pkt, len); if (rc) return rc; }
          } else { rc = q_put(PARLEY_SERVER_SLOT, (uint8_t)d, from, pkt, len); if (rc) return rc; }
        } else { rc = q_put(to, (uint8_t)d, from, pkt, len); if (rc) return rc; }
      }
    }
  }
  return 0;
}

/* lossless delivery of everything routed */
static int deliver(void) {
  while (qlen != 0u) {
    parley_channel_t *d = ch_of(Q[0].to);
    if (parley_channel_recv(d, Q[0].from, (parley_delivery_t)Q[0].cls, Q[0].pkt, Q[0].len) != PARLEY_OK) return 101;
    memmove(&Q[0], &Q[1], sizeof(Q[0]) * (qlen - 1u)); qlen--;
  }
  return 0;
}

#define STEP(expr) do { int rc_ = (expr); if (rc_ != 0) return rc_; } while (0)

int parley_wasm32_selftest(void);
int parley_wasm32_selftest(void) {
  /* 0. the one compiler-rt helper the module imports: __int128 multiply must be exact
   *    (secp256k1's field arithmetic is built on it on this target) */
  {
    volatile unsigned __int128 a = (unsigned __int128)0xdeadbeefcafebabeULL; /* volatile: not constant-folded */
    volatile unsigned __int128 b = (unsigned __int128)0x0123456789abcdefULL;
    unsigned __int128 p = a * b; /* 0x00fd5bdeeeb2a01d 7eb689f4ea447d62 */
    unsigned __int128 expect = ((unsigned __int128)0x00fd5bdeeeb2a01dULL << 64) | 0x7eb689f4ea447d62ULL;
    if (p != expect) return 18;
  }
  /* 1. Keccak-256 (original 0x01 padding) known answers, streaming and one-shot */
  parley_hash32_t h, hs;
  parley_keccak256_ctx_t kc;
  static const uint8_t abc[32] = {0x4e,0x03,0x65,0x7a,0xea,0x45,0xa9,0x4f,0xc7,0xd4,0x7b,0xa8,0x26,0xc8,0xd6,0x67,
                                  0xc0,0xd1,0xe6,0xe3,0x3a,0x64,0xa0,0x36,0xec,0x44,0xf5,0x8f,0xa1,0x2d,0x6c,0x45};
  static const uint8_t empty[32] = {0xc5,0xd2,0x46,0x01,0x86,0xf7,0x23,0x3c,0x92,0x7e,0x7d,0xb2,0xdc,0xc7,0x03,0xc0,
                                    0xe5,0x00,0xb6,0x53,0xca,0x82,0x27,0x3b,0x7b,0xfa,0xd8,0x04,0x5d,0x85,0xa4,0x70};
  parley_keccak256(&h, "abc", 3u);
  if (memcmp(h.b, abc, 32u) != 0) return 1;
  parley_keccak256(&h, "", 0u);
  if (memcmp(h.b, empty, 32u) != 0) return 2;
  parley_keccak256_init(&kc); parley_keccak256_update(&kc, "a", 1u);
  for (int i = 0; i < 136; i++) parley_keccak256_update(&kc, "", 0u);
  parley_keccak256_update(&kc, "bc", 2u); parley_keccak256_final(&kc, &hs);
  if (memcmp(hs.b, abc, 32u) != 0) return 3;
  /* 2. secp256k1: derive, sign, verify, reject a tampered signature (int128 math lives here) */
  uint8_t sec[32] = {0}, pub[33], sig[65], bad[65];
  sec[31] = 7u;
  if (parley_pubkey_from_secret(pub, sec) != 0) return 4;
  if ((pub[0] != 2u) && (pub[0] != 3u)) return 19;
  if (!parley_pubkey_is_valid(pub)) return 5;
  if (parley_sign(sig, sec, abc) != 0) return 6;
  if (parley_verify(sig, abc, pub) != 1) return 7;
  memcpy(bad, sig, 65u); bad[64] ^= 1u;
  if (parley_verify(bad, abc, pub) != 0) return 8;
  /* 3. a lossless 2-player match: joins, 2 input ticks, checkpoint 1, acks back */
  parley_config_t *c = &W.cfg;
  memset(c, 0, sizeof(*c));
  c->tick_rate = 60u; c->warmup_ticks = 0u; c->max_ticks = ST_MAXT; c->checkpoint_interval = ST_K;
  c->max_unacked_chunks = 1u; c->forfeit_timeout_ticks = 2u; c->stall_challenge_ticks = 2u;
  c->redundancy = 2u; c->cmd_bytes = 8u; c->max_cmd_bytes = 8u; c->max_window_bytes = 16u;
  c->protest_min = 1u; c->num_players = ST_N; c->my_slot = 0u; c->relay_inputs = 1u; c->witness_on = 0u;
  c->snapshot_every_ticks = ST_K;
  c->role = PARLEY_ROLE_SERVER; c->settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC; c->stall_publication = PARLEY_STALL_INBOX;
  W.csec[0][31] = 7u; W.csec[1][31] = 11u; W.ssec[31] = 3u;
  for (uint8_t i = 0u; i < ST_N; i++) if (parley_pubkey_from_secret(W.g.players[i].session_pubkey, W.csec[i]) != 0) return 9;
  memcpy(W.g.session_id, "WASM-1", 6u); memcpy(W.g.core_id, "CORE", 4u); memcpy(W.g.config_hash, "CFG", 3u);
  int st = 0;
  parley_channel_t *srv = parley_channel_init(W.srv.b, sizeof(W.srv.b), c, &W.g, W.ssec, NULL, NULL, &st);
  if ((srv == NULL) || (st != PARLEY_OK)) return 10;
  for (uint8_t i = 0u; i < ST_N; i++) {
    parley_config_t cc;
    if (parley_config_from_genesis(&W.g, PARLEY_ROLE_CLIENT, i, &cc) != PARLEY_OK) return 11;
    parley_channel_t *cl = parley_channel_init(W.cli[i].b, sizeof(W.cli[i].b), &cc, &W.g, W.csec[i], NULL, NULL, &st);
    if ((cl == NULL) || (st != PARLEY_OK)) return 12;
  }
  qlen = 0u;
  STEP(drain_tx()); STEP(deliver()); /* joins reach the server */
  parley_channel_view_t v;
  parley_channel_inspect(srv, &v);
  if (!v.joined[0] || !v.joined[1] || (v.players[0].k_last != 0u)) return 13;
  for (uint32_t t = 1u; t <= ST_K; t++) {
    uint8_t cmd[8], hash[32];
    for (uint8_t i = 0u; i < ST_N; i++) {
      for (uint8_t j = 0u; j < 8u; j++) cmd[j] = (uint8_t)(i * 100u + t * 10u + j);
      if (parley_channel_push_input((parley_channel_t *)W.cli[i].b, cmd, 8u) != PARLEY_OK) return 14;
    }
    for (uint8_t j = 0u; j < 32u; j++) hash[j] = (uint8_t)(t * 32u + j);
    STEP(drain_tx()); STEP(deliver());
    if (parley_channel_advance_tick(srv, hash, 0) != PARLEY_OK) return 15;
    STEP(drain_tx()); STEP(deliver());
  }
  STEP(drain_tx()); STEP(deliver()); /* the checkpoint's acks reach the server */
  parley_channel_inspect(srv, &v);
  if ((v.players[0].k_last != 1u) || (v.players[1].k_last != 1u)) return 16; /* checkpoint 1 acked by both (sign+verify on both sides) */
  for (uint8_t i = 0u; i < ST_N; i++) {
    parley_channel_inspect((parley_channel_t *)W.cli[i].b, &v);
    if (v.k_acked != 1u) return 17;
  }
  return 0;
}
