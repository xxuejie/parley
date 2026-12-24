/* SPDX-License-Identifier: Apache-2.0 */
/*
 * eva_driver.c — Frama-C EVA driver: the whole core through its public API under
 * adversarial host inputs.
 *
 * `make eva` analyses the codec, channel and Judge TUs together with this driver and
 * tests/eva_stubs.c (unknown hashes and signatures, so every accept and reject path is
 * explored). The host is allowed to be sloppy where a real host could be: packets are
 * corrupted at a random byte, truncated, or delivered after the match ended; game inputs,
 * state hashes and the match outcome are unknown; inbox actions are tried at every tick.
 *
 * This is a REPORT, not a gate. Eva (Frama-C 33) joins all states at a function's return
 * point: a function that may fail while leaving outputs untouched, or one that returns 0/1
 * with side effects (parley_channel_poll_tx), loses the correlation between its result and
 * memory at the call site, and the conflation surfaces as over-approximated alarms. The
 * run is sound -- a real runtime error would appear here -- but most alarms are that
 * imprecision. Writing it still paid: it found a dead crypto-context slot that overlapped
 * the channel struct and a memcmp over struct padding. The codecs are proved exactly for
 * all inputs by CBMC (make cbmc); the state machine is covered by tests, sanitizers, fuzzing
 * and the TLC trace replay.
 */
#include <stdlib.h>
#include <string.h>

#include "parley.h"
#include "parley_channel.h"
#include "parley_judge.h"
#include "parley_inbox.h"
#include "parley_case.h"

extern int eva_untrusted;

#define MAXT 8u
#define K 2u
#define N 2u

static int nd(int lo, int hi) { return Frama_C_interval(lo, hi); }

typedef struct {
  parley_config_t cfg;
  parley_genesis_t g;
  uint8_t ssec[32], csec[N][32];
  parley_channel_t *srv, *cli[N];
  parley_judge_t *judge;
  uint8_t *settled;
  sim_inbox_t *inbox;
  struct { uint8_t to, from, cls; uint16_t len; uint8_t pkt[1200]; } q[32]; /* small: Eva models large heap blocks imprecisely */
  size_t qlen;
} world_t;

static void push_pkt(world_t *w, uint8_t to, uint8_t from, uint8_t cls, const uint8_t *pkt, size_t len) {
  if ((w->qlen >= 32u) || (len > 1200u)) exit(2); /* harness limit, not core */
  uint8_t i = (uint8_t)w->qlen++;
  w->q[i].to = to; w->q[i].from = from; w->q[i].cls = cls; w->q[i].len = (uint16_t)len;
  memcpy(w->q[i].pkt, pkt, len);
}

static void drain_tx(world_t *w) {
  uint8_t pkt[1200];
  parley_channel_t *insts[1 + N];
  uint8_t from[1 + N];
  insts[0] = w->srv; from[0] = PARLEY_SERVER_SLOT;
  for (uint8_t i = 0u; i < N; i++) { insts[1u + i] = w->cli[i]; from[1u + i] = i; }
  for (int round = 0; round < 3; round++) {
    for (size_t k = 0u; k < 1u + N; k++) {
      uint8_t to; parley_delivery_t d; size_t len;
      while (parley_channel_poll_tx(insts[k], &to, &d, pkt, sizeof(pkt), &len)) {
        if ((to == PARLEY_BROADCAST_SLOT) && (from[k] == PARLEY_SERVER_SLOT)) {
          for (uint8_t i = 0u; i < N; i++) push_pkt(w, i, from[k], (uint8_t)d, pkt, len);
        } else {
          push_pkt(w, (to == PARLEY_BROADCAST_SLOT) ? PARLEY_SERVER_SLOT : to, from[k], (uint8_t)d, pkt, len);
        }
      }
    }
  }
}

/* deliver everything, sloppily: every fourth packet is corrupted at a random byte, every
 * fifth is truncated; all of them are also delivered when the match is already over */
static void deliver(world_t *w) {
  size_t i = 0u;
  while (w->qlen != 0u) {
    uint8_t to = w->q[i].to, from = w->q[i].from, cls = w->q[i].cls;
    uint8_t pkt[1200];
    size_t len = w->q[i].len;
    memcpy(pkt, w->q[i].pkt, len);
    memmove(&w->q[i], &w->q[i + 1u], sizeof(w->q[0]) * (w->qlen - i - 1u));
    w->qlen--;
    if ((nd(0, 3) == 0) && (len != 0u)) pkt[nd(0, (int)len - 1)] ^= (uint8_t)nd(1, 255);
    if (nd(0, 4) == 0) len = (size_t)nd(0, (int)len);
    parley_channel_t *dst = (to == PARLEY_SERVER_SLOT) ? w->srv : w->cli[to];
    (void)parley_channel_recv(dst, from, (parley_delivery_t)cls, pkt, len);
    sim_inbox_observe(w->inbox, w->srv, to, from, (parley_delivery_t)cls, pkt, len);
  }
}

int main(void) {
  world_t *w = (world_t *)calloc(1u, sizeof(world_t));
  if (w == NULL) return 1;
  w->cfg.tick_rate = 60u; w->cfg.warmup_ticks = 0u; w->cfg.max_ticks = MAXT; w->cfg.checkpoint_interval = K;
  w->cfg.max_unacked_chunks = 1u; w->cfg.forfeit_timeout_ticks = 2u; w->cfg.stall_challenge_ticks = 2u;
  w->cfg.redundancy = 2u; w->cfg.cmd_bytes = 8u; w->cfg.max_cmd_bytes = 8u; w->cfg.max_window_bytes = 16u;
  w->cfg.protest_min = 1u; w->cfg.num_players = N; w->cfg.my_slot = 0u; w->cfg.relay_inputs = 1u; w->cfg.witness_on = 0u;
  w->cfg.snapshot_every_ticks = 1u; w->cfg.role = PARLEY_ROLE_SERVER;
  w->cfg.settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC; w->cfg.stall_publication = PARLEY_STALL_INBOX;
  Frama_C_make_unknown((char *)w->ssec, 32u);
  for (uint8_t i = 0u; i < N; i++) Frama_C_make_unknown((char *)w->csec[i], 32u);
  Frama_C_make_unknown((char *)w->g.session_id, 32u);
  w->g.num_players = N;
  int st = PARLEY_OK;
  size_t ms = parley_channel_mem_size(&w->cfg);
  w->srv = parley_channel_init(calloc(1u, ms), ms, &w->cfg, &w->g, w->ssec, NULL, NULL, &st);
  if ((w->srv == NULL) || (st != PARLEY_OK)) return 1;
  for (uint8_t i = 0u; i < N; i++) {
    parley_config_t cc;
    memset(&cc, 0, sizeof(cc)); /* initialized storage for the decoder (Eva precision) */
    if (parley_config_from_genesis(&w->g, PARLEY_ROLE_CLIENT, i, &cc) != PARLEY_OK) return 1;
    w->cli[i] = parley_channel_init(calloc(1u, ms), ms, &cc, &w->g, w->csec[i], NULL, NULL, &st);
    if ((w->cli[i] == NULL) || (st != PARLEY_OK)) return 1;
  }
  w->inbox = (sim_inbox_t *)calloc(1u, sizeof(sim_inbox_t));
  if (w->inbox == NULL) return 1;
  sim_inbox_init(w->inbox);
  w->judge = parley_judge_init(calloc(1u, parley_judge_mem_size(&w->g)), parley_judge_mem_size(&w->g), &w->g, 2u, 4u, &st);
  if ((w->judge == NULL) || (st != PARLEY_OK)) return 1;
  w->settled = (uint8_t *)calloc((size_t)N * MAXT, w->srv->canon_log.stride);
  if (w->settled == NULL) return 1;

  eva_untrusted = 1; /* from here on every signature is dubious: explore the reject paths too */
  drain_tx(w); deliver(w); /* joins */
  for (uint32_t t = 1u; t <= MAXT; t++) {
    uint8_t cmd[8], hash[32];
    for (uint8_t i = 0u; i < N; i++) {
      Frama_C_make_unknown((char *)cmd, 8u);
      if (nd(0, 4) != 0) (void)parley_channel_push_input(w->cli[i], cmd, 8u); /* sometimes a player skips a tick */
      (void)parley_channel_send_heartbeat(w->cli[i]);
    }
    drain_tx(w); deliver(w);
    for (uint8_t p = 0u; p < N; p++) (void)parley_channel_publish_stall(w->srv, p);
    drain_tx(w); deliver(w);
    Frama_C_make_unknown((char *)hash, 32u);
    int32_t outcome = (t == 4u) ? (int32_t)nd(0, 1) : 0; /* the game may end early */
    (void)parley_channel_advance_tick(w->srv, hash, outcome);
    drain_tx(w); deliver(w);
    for (uint8_t p = 0u; p < N; p++) {
      (void)parley_channel_fetch_inbox(w->cli[p]);
      (void)parley_channel_publish_stall(w->srv, p);
    }
    drain_tx(w); deliver(w);
    for (uint8_t i = 0u; i < N; i++) { /* stale / foreign / junk deliveries to the server */
      uint8_t junk[64];
      Frama_C_make_unknown((char *)junk, 64u);
      (void)parley_channel_recv(w->srv, (uint8_t)nd(0, N), PARLEY_DELIVERY_INBOX, junk, (size_t)nd(0, 64));
      (void)parley_channel_recv(w->cli[i], PARLEY_SERVER_SLOT, PARLEY_DELIVERY_RELIABLE, junk, (size_t)nd(0, 64));
    }
  }
  /* the close: the Judge on whatever evidence the sloppy host assembled */
  {
    const parley_channel_t *clis[N] = {w->cli[0], w->cli[1]};
    static const uint8_t honest[N] = {1u, 1u};
    static uint8_t connected[N];
    connected[0] = (uint8_t)nd(0, 1); connected[1] = (uint8_t)nd(0, 1);
    sim_case_t *cs = (sim_case_t *)calloc(1u, sizeof(sim_case_t));
    if (cs == NULL) return 1;
    sim_case_inputs_t in;
    memset(&in, 0, sizeof(in));
    in.srv = w->srv; in.cli = clis; in.byz_players = honest; in.connected = connected; in.inbox = w->inbox;
    sim_case_build(cs, &in);
    /* the Byzantine-server shopping: single-tick edits of the claimed log */
    uint8_t *cand = (uint8_t *)malloc((size_t)N * MAXT * w->srv->canon_log.stride);
    if (cand == NULL) return 1;
    parley_judge_result_t r;
    memset(&r, 0, sizeof(r));
    r.settled_log = w->settled; r.log_stride = w->srv->canon_log.stride;
    if (parley_judge_settle(w->judge, &cs->c, &r) == PARLEY_ERR_PRECONDITION) return 0; /* already terminal */
    for (uint8_t p = 0u; p < N; p++) {
      for (uint32_t t = 1u; t <= MAXT; t++) {
        memcpy(cand, w->srv->canon_log.data, (size_t)N * MAXT * w->srv->canon_log.stride);
        cand[((size_t)p * MAXT + (t - 1u)) * w->srv->canon_log.stride] = (uint8_t)nd(0, 2);
        in.claimed_log = cand;
        sim_case_build(cs, &in);
        if (parley_judge_settle(w->judge, &cs->c, &r) != PARLEY_OK) return 0;
      }
    }
    /* the other terminal path on a fresh Judge */
    parley_judge_t *j2 = parley_judge_init(calloc(1u, parley_judge_mem_size(&w->g)), parley_judge_mem_size(&w->g), &w->g, 2u, 4u, &st);
    if ((j2 == NULL) || (st != PARLEY_OK)) return 1;
    memset(&r, 0, sizeof(r)); r.settled_log = w->settled; r.log_stride = w->srv->canon_log.stride;
    (void)parley_judge_timeout_void(j2, &r);
    (void)parley_judge_state_str((parley_judge_state_t)r.state);
  }
  free(w);
  return 0;
}
