/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_sim.c — seeded Sans-I/O deterministic simulation harness (the C side of the C<->spec
 * trace-replay bridge, see spec/README.md).
 *
 *   parley_sim --seed 7 --ticks 8 --loss 0.15 --out trace.jsonl
 *   parley_sim --seed 5 --ticks 12 --loss 0.1 --byz-server 1 --byz-players p1 --byz-p 0.5 --out t.jsonl
 *
 * One server + N clients driven ONLY through the public API, with a host-owned network:
 * unreliable client windows may be dropped (the spec's NetDrop), everything else is
 * delivered in order. Every public call that is a spec action is traced by the sink in
 * parley_trace.c; the harness itself emits the whole-system Init state, each NetDrop, and
 * each Byzantine fault. scripts/trace_to_tla.py turns the JSONL into a TLA+ replay module
 * and TLC checks that every step is a legal ParleyChannel transition with all invariants
 * holding — so a fault hook must produce EXACTLY its spec action's effect.
 *
 * Byzantine hooks (named after the spec actions; all bounded by the spec's Byzantine
 * budgets MaxByzOps / MaxByzPlayerOps):
 *   ByzServerForge(p, t, c)       write a different command into the server's canonical log
 *                                 for an honest player's tick in a chunk not yet issued
 *   ByzServerRetroDrop(p, t)      mark a receipted PRESENT tick MISSING after the fact
 *   ByzServerEquivocate(p, k)     hand player p a second, differently-hashed server-signed
 *                                 checkpoint for chunk k (registered as the spec's ALT_HASH)
 *   ByzServerWithholdCkpt(p, k)   remove an un-acked non-final checkpoint in transit to p
 *                                 (and keep its retransmissions out of the spec's net)
 *   ByzServerLiveCensor(p, w)     drop a delivered window before its unprocessed ticks
 *   ByzServerStallForever         the server disappears (only JudgeTimeoutVoid remains)
 *   ByzPlayerWithholdAck(p)       consume a checkpoint without acking it
 *   ByzPlayerEquivocate(p, t)     sign a conflicting single-tick window for an already-sent t
 *   ByzPlayerDisconnect(p)       p goes silent and stops consuming
 *   ByzPlayerFrameWitness(p)     (witness on) a frozen p keeps sending witnessed inputs
 *                                past its T_allow while withholding acks, trying to get the
 *                                server slashed for ticks the witness saw (they are excused
 *                                when the stall was published first, so the attempt fails)
 *
 * --witness 1 turns the Tier-3 witness on (spec WitnessOn, StallPub = WITNESS): a client's
 * signed window never enters net, the witness hands it to the server inside the same step
 * (witness_send), and every tick of it beyond the server clock counts as witnessed on time.
 * At the Judge, witnessed ticks that settle MISSING are the server's fault unless they were
 * spent frozen under a properly published stall (excused_ticks): a Byzantine server that
 * censors every covering window gets slashed (VOID_SERVER_FAULT), a framing player does not.
 *
 * The spec reads whole-system state, so some preconditions are obligations on the
 * environment, discharged here before each ServerAdvanceTick (honest players only):
 *   - every connected client has sent its tick-t input (host pacing, t <= server_tick + 1)
 *   - a client at consec_missing = D-1 whose next tick would be missing (or past T_allow)
     * posted its inputs to the inbox (force inclusion)
 *   - pending inbox acks are delivered before the server advances
 *   - a stall is published (and answered through the inbox) before a player is frozen
 * If an obligation cannot be met the harness aborts loudly instead of producing an
 * illegal trace. Snapshots are delivered losslessly: the spec models
 * guard on the true consec_missing, whereas a C client behind a dropped snapshot would observe
 * a stale one (a known gap of this harness).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parley_codec.h"
#include "parley_crypto.h"
#include "parley_trace.h"
#include "parley_inbox.h"
#include "parley_case.h"

#define SIM_CMD_A "AAAAAAAA"
#define SIM_CMD_B "BBBBBBBB"
#define SIM_MAX_OPS 8

static void sim_fail(const char *msg) {
  fflush(stdout);
  fprintf(stderr, "parley_sim: %s\n", msg);
  abort();
}

/* ------------------------------------------------------------- helpers */
static uint8_t cmd_for_tick(uint32_t t) { return (t % 2u == 1u) ? 'A' : 'B'; }
static uint8_t other_cmd(uint8_t c) { return (c == 'A') ? 'B' : 'A'; }

/* the game's state hash as a replaying client computes it: the true hash, except for the
 * client flagged --bad-replay (its local replay disagrees with the server's
 * state_hash, so it acks without HAS_STATE_HASH and the close downgrades to ZK_COOP) */
struct sim_hash_ctx { sim_world_t *w; uint8_t slot; };
static uint8_t g_bad_replay_slot = 0xFFu;
static int sim_state_hash_cb(void *ctx, uint32_t tick, uint8_t out[32]) {
  sim_hash_ctx_t *c = (sim_hash_ctx_t *)ctx;
  sim_world_t *w = c->w;
  if (tick > w->cfg.max_ticks) return 0;
  memcpy(out, w->true_hash[tick], 32u);
  if (c->slot == g_bad_replay_slot) out[0] ^= 0xA5u;
  return 1;
}

static void net_add_msg(sim_world_t *w, const sim_msg_t *m) {
  if (!sim_msg_is_net(m) || m->ghost) return;
  /* spec prunedNet: a SNAP supersedes any older undelivered SNAP to the same player */
  if (m->pkt[0] == PARLEY_MSG_SNAPSHOT) {
    for (size_t i = 0u; i < w->netlen;) {
      if ((w->net[i].pkt[0] == PARLEY_MSG_SNAPSHOT) && (w->net[i].to == m->to)) {
        memmove(&w->net[i], &w->net[i + 1u], sizeof(sim_msg_t) * (w->netlen - i - 1u));
        w->netlen--;
      } else i++;
    }
  }
  if (w->netlen >= SIM_MAX_MSGS) sim_fail("net overflow");
  w->net[w->netlen++] = *m;
}

static void queue_remove_at(sim_world_t *w, size_t idx);
static int net_remove_msg(sim_world_t *w, const sim_msg_t *m);
static int msg_equal(const sim_msg_t *a, const sim_msg_t *b);

/* the spec's net is a set: consuming a record (delivering it, or a fault hook intercepting
 * it) removes every identical copy — a retransmission staged before the original arrived is
 * the same element. Called before the receive/interception when the trace is rendered inside it. */
static void net_consume_record(sim_world_t *w, const sim_msg_t *m) {
  for (size_t i = 0u; i < w->qlen;) {
    if (msg_equal(&w->q[i], m)) queue_remove_at(w, i);
    else i++;
  }
  while (net_remove_msg(w, m)) { /* identical copies still in the registry leave with it */ }
}

static int msg_equal(const sim_msg_t *a, const sim_msg_t *b) {
  return (a->to == b->to) && (a->from == b->from) && (a->cls == b->cls) && (a->len == b->len) && (memcmp(a->pkt, b->pkt, a->len) == 0);
}

static int net_remove_msg(sim_world_t *w, const sim_msg_t *m) {
  for (size_t i = 0u; i < w->netlen; i++) {
    if (msg_equal(&w->net[i], m)) {
      memmove(&w->net[i], &w->net[i + 1u], sizeof(sim_msg_t) * (w->netlen - i - 1u));
      w->netlen--;
      return 1;
    }
  }
  return 0;
}

static void queue_add(sim_world_t *w, const sim_msg_t *m) {
  if (w->qlen >= SIM_MAX_MSGS) sim_fail("queue overflow");
  w->q[w->qlen++] = *m;
}

/* insert at the front so it is delivered before anything already queued */
static void queue_add_front(sim_world_t *w, const sim_msg_t *m) {
  if (w->qlen >= SIM_MAX_MSGS) sim_fail("queue overflow");
  memmove(&w->q[1u], &w->q[0u], sizeof(sim_msg_t) * w->qlen);
  w->q[0u] = *m;
  w->qlen++;
}

static void queue_remove_at(sim_world_t *w, size_t i) {
  memmove(&w->q[i], &w->q[i + 1u], sizeof(sim_msg_t) * (w->qlen - i - 1u));
  w->qlen--;
}

/* ring helpers on the channels' internal rings (the DST may inspect/modify internals) */
static void ring_remove_at(parley_ring_t *r, uint16_t i) {
  /* compact logical positions: each entry after i moves one slot toward the head */
  for (uint16_t j = i; (j + 1u) < r->len; j++) {
    uint8_t *dst = parley_ring_at(r, (uint16_t)((r->head + j) % r->cap));
    const uint8_t *src = parley_ring_at(r, (uint16_t)((r->head + j + 1u) % r->cap));
    memcpy(dst, src, r->stride);
  }
  r->len--;
}

static void ring_push_pkt(parley_ring_t *r, const uint8_t *pkt, size_t len) {
  if (len > r->stride) sim_fail("ring push too large");
  if (r->len >= r->cap) (void)parley_ring_pop_oldest(r);
  uint8_t *slot = parley_ring_push_slot(r);
  memcpy(slot, pkt, len);
}

/* sign like the core does: Keccak-256(domain || kind || body) */
static void sim_digest(parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t out[32]) {
  parley_keccak256_ctx_t c;
  parley_hash32_t h;
  parley_keccak256_init(&c);
  parley_keccak256_update(&c, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  const char *k = parley_sign_kind_str(kind);
  parley_keccak256_update(&c, k, strlen(k));
  parley_keccak256_update(&c, body, n);
  parley_keccak256_final(&c, &h);
  memcpy(out, h.b, 32u);
}

static void sim_sign(const uint8_t secret[32], parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t sig[65]) {
  uint8_t dg[32];
  sim_digest(kind, body, n, dg);
  if (parley_sign(sig, secret, dg) != 0) sim_fail("sign");
}

/* move every channel's tx queue into the delivery queue; unreliable client windows are
 * subject to loss (the spec's NetDrop); retransmissions of a withheld checkpoint never
 * enter the spec's net */
/* stage one polled packet (from `ch`) into the delivery queue and the spec's net */
/* hand a posted input to the C server right now, inside the posting step and untraced (the
 * C's NetDeliverWin line is held back: the spec has no separate action for it) */
static void deliver_posted_input_now(sim_world_t *w, const sim_msg_t *m) {
  w->suppress_sink++;
  if (parley_channel_recv(w->srv, m->from, PARLEY_DELIVERY_INBOX, m->pkt, m->len) != PARLEY_OK) sim_fail("posted input: recv");
  w->suppress_sink--;
}

static void stage_tx_pkt(sim_world_t *w, parley_channel_t *ch, uint8_t to, parley_delivery_t cls, const uint8_t *buf, size_t len) {
  sim_msg_t m;
  m.to = to;
  m.from = (ch == w->srv) ? PARLEY_SERVER_SLOT : ch->cfg.my_slot;
  m.cls = (uint8_t)cls;
  m.len = (uint16_t)len;
  memcpy(m.pkt, buf, len);
  uint8_t targets[SIM_MAX_PLAYERS];
  uint8_t ntargets = 0u;
  if (to == PARLEY_BROADCAST_SLOT) {
    if (m.from == PARLEY_SERVER_SLOT) {
      for (uint8_t p = 0u; p < w->cfg.num_players; p++) targets[ntargets++] = p;
    } else {
      targets[ntargets++] = PARLEY_SERVER_SLOT;
    }
  } else {
    targets[ntargets++] = to;
  }
  for (uint8_t i = 0u; i < ntargets; i++) {
    sim_msg_t d = m;
    d.to = targets[i];
    if ((d.cls == PARLEY_DELIVERY_UNRELIABLE) && (d.pkt[0] == PARLEY_MSG_INPUT_WINDOW) && sim_flip(w, w->burst_bad ? 1.0 : w->loss)) {
      if (w->defer_drops) d.drop_pending = 1u; /* dropped right after the composed step's own line */
      else {
        sim_trace_emit(w, "NetDrop"); /* the window was staged in net at the previous traced state */
        continue;
      }
    }
    /* a snapshot may be lost (unreliable: superseded anyway) unless the recipient is at
     * consec_missing = D-1 */
    /* ByzServerWithholdSnap: no snapshots to a held player */
    if ((d.pkt[0] == PARLEY_MSG_SNAPSHOT) && (d.to < w->cfg.num_players) && w->snap_hold[d.to]) continue;
    /* a censoring server (inbox_mute) never takes p's posted inputs in: the post is on the
     * board (recorded above) but never reaches the server */
    if ((d.cls == PARLEY_DELIVERY_INBOX) && (d.pkt[0] == PARLEY_MSG_INPUT_WINDOW) && (d.from < w->cfg.num_players)) {
      sim_inbox_observe(w->inbox, w->srv, d.to, d.from, (parley_delivery_t)d.cls, d.pkt, d.len); /* on the board */
      /* spec: a server that honours the inbox takes the post in at posting time (so the step
       * that posts it leaves it in server_windows, with equivocation detected there); a
       * censoring server (inbox_mute) leaves it pending, which is what J10 punishes */
      if (!w->inbox_mute[d.from]) deliver_posted_input_now(w, &d);
      continue;
    }
    if ((d.cls == PARLEY_DELIVERY_UNRELIABLE) && (d.pkt[0] == PARLEY_MSG_SNAPSHOT) && (w->snap_loss > 0.0) &&
        (d.to < w->cfg.num_players) && (w->srv->consec_missing[d.to] + 1u < w->cfg.forfeit_timeout_ticks) && sim_flip(w, w->snap_loss)) {
      net_add_msg(w, &d); /* lost, but the spec never drops a snapshot: it lingers in net until superseded */
      continue;
    }
    /* reliable class: delivered delay_ack rounds later (Channel 0 is reliable and ordered);
     * joins and inbox posts stay immediate (pre-tick-0 and the synchrony obligation) */
    d.deliver_at = w->round + (((d.cls == PARLEY_DELIVERY_RELIABLE) && (d.pkt[0] != PARLEY_MSG_SESSION_JOIN)) ? (uint32_t)w->delay_ack : 0u);
    if ((d.pkt[0] == PARLEY_MSG_CHECKPOINT) && (d.cls == PARLEY_DELIVERY_RELIABLE) && (w->suppress_ckpt[d.to] != 0u)) {
      parley_checkpoint_t c;
      uint8_t sig[PARLEY_SIG_SIZE];
      uint8_t type;
      const uint8_t *msg;
      size_t n;
      /* spec retxCkpts(p) is empty once withheld[p]: no retransmission (tick < server tick)
       * reaches a withheld player; a fresh checkpoint (tick == server tick) still does */
      if ((parley_decode_frame(d.pkt, d.len, &type, &msg, &n) == 0) && (parley_decode_checkpoint(msg, n, &c, sig) == 0) && (c.tick < w->srv->server_tick)) continue;
    }
    d.ghost = (uint8_t)sim_msg_is_ghost(w, &d);
    d.drop_pending = 0u;
    if (d.deliver_at == 0u) d.deliver_at = w->round;
    /* the inbox board is public: a published stall or a posted claim is on it as soon as the
     * party stages it (spec ServerPublishStall / PlayerRecvSnap / PlayerFetchInbox /
     * PlayerSendInput's posted window), whether or not the recipient ever receives the packet */
    if ((d.cls == PARLEY_DELIVERY_INBOX) && (d.pkt[0] != PARLEY_MSG_ACK)) sim_inbox_observe(w->inbox, w->srv, d.to, d.from, (parley_delivery_t)d.cls, d.pkt, d.len);
    queue_add(w, &d);
    net_add_msg(w, &d);
  }
}

/* drop the windows whose loss was rolled inside the composed input step, each as its own NetDrop
 * step after the PlayerSendInput line */
static void drop_deferred(sim_world_t *w) {
  for (size_t i = 0u; i < w->qlen;) {
    if (w->q[i].drop_pending) {
      net_consume_record(w, &w->q[i]);
      sim_trace_emit(w, "NetDrop");
    } else i++;
  }
}

static void drain_tx(sim_world_t *w) {
  uint8_t buf[1500];
  parley_channel_t *insts[1u + SIM_MAX_PLAYERS];
  insts[0] = w->srv;
  for (uint8_t i = 0u; i < SIM_MAX_PLAYERS; i++) insts[1u + i] = (i < w->cfg.num_players) ? w->cli[i] : NULL;
  for (size_t k = 0u; k < 1u + w->cfg.num_players; k++) {
    parley_channel_t *ch = insts[k];
    if (ch == NULL) continue;
    uint8_t to;
    parley_delivery_t cls;
    size_t len;
    while (parley_channel_poll_tx(ch, &to, &cls, buf, sizeof(buf), &len)) stage_tx_pkt(w, ch, to, cls, buf, len);
  }
}

/* PlayerSendInput / ByzPlayerFrameWitness with the witness on (spec WitnessOn branch): the
 * signed window never enters net -- the witness receives it and hands it to the server before
 * the step ends, so the step leaves it in server_windows, and every tick of it beyond the
 * server clock counts as witnessed on time. Anything else the client had queued (acks,
 * challenges, posted inputs) is staged normally. Traced as `action`. */
static void witness_send(sim_world_t *w, uint8_t p, const uint8_t *cmd, size_t len, const char *action) {
  w->suppress_sink = 1; /* the C emits "PlayerSendInput" itself; we emit the composed step */
  if (parley_channel_push_input(w->cli[p], cmd, len) != PARLEY_OK) sim_fail("push_input");
  uint8_t buf[1500];
  uint8_t to;
  parley_delivery_t cls;
  size_t n;
  while (parley_channel_poll_tx(w->cli[p], &to, &cls, buf, sizeof(buf), &n)) {
    if ((buf[0] == PARLEY_MSG_INPUT_WINDOW) && (to == PARLEY_SERVER_SLOT) && (cls == PARLEY_DELIVERY_UNRELIABLE)) {
      parley_input_window_t iw;
      uint8_t sig[PARLEY_SIG_SIZE];
      uint8_t type;
      const uint8_t *msg;
      size_t mn;
      if ((parley_decode_frame(buf, n, &type, &msg, &mn) != 0) || (parley_decode_input_window(msg, mn, w->g.session_id, &iw, sig) != 0)) sim_fail("witness: bad window");
      if (parley_channel_recv(w->srv, p, PARLEY_DELIVERY_UNRELIABLE, buf, n) != PARLEY_OK) sim_fail("witness: recv");
      for (uint32_t tt = iw.base_tick; (tt < iw.base_tick + iw.count) && (tt <= w->cfg.max_ticks); tt++) {
        if (tt > w->srv->server_tick) parley_bitmap_set(w->witness[p], tt);
      }
    } else {
      stage_tx_pkt(w, w->cli[p], to, cls, buf, n);
    }
  }
  w->suppress_sink = 0;
  sim_trace_emit(w, action);
}

/* deliver q[idx]: a modeled action (sink fires) consumes it from net; an unmodeled one
 * (duplicate, inbox traffic, join) leaves the spec's net unchanged */
static uint8_t g_hook_every;             /* --hook-every 1: a forced hook keeps firing until its budget */
static const char *g_force_p_hook = NULL;  /* --p-hook NAME: apply this player hook on its first opportunity */
static int fake_snap_pending(sim_world_t *w, const sim_msg_t *m);
static int hk_fake_challenge_on_snap(sim_world_t *w, uint8_t p, const uint8_t *framed, size_t len);

static void deliver_idx(sim_world_t *w, size_t idx) {
  sim_msg_t m = w->q[idx];
  queue_remove_at(w, idx);
  /* a ghost (a retransmission the recipient already holds) is discarded by the host: the
   * spec's retxCkpts leaves it out of net, i.e. the recipient never processes it again.
   * (The C's own duplicate handling is covered by the match tests.) */
  if (m.ghost) return;
  const int eligible = sim_msg_is_net(&m);
  if (eligible) (void)net_remove_msg(w, &m);
  /* a delivered snapshot supersedes every older snapshot to the same player, delivered or
   * lost (spec PlayerRecvSnap: net' = net \ {SNAP to p with tick <= s.tick}) */
  if ((m.pkt[0] == PARLEY_MSG_SNAPSHOT) && (m.to < SIM_MAX_PLAYERS)) {
    parley_snapshot_t s;
    uint8_t sig[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(m.pkt, m.len, &type, &msg, &n) == 0) && (parley_decode_snapshot(msg, n, w->g.session_id, &s, sig) == 0)) {
      for (size_t i = 0u; i < w->qlen;) {
        if ((w->q[i].pkt[0] == PARLEY_MSG_SNAPSHOT) && (w->q[i].to == m.to)) queue_remove_at(w, i);
        else i++;
      }
      for (size_t i = 0u; i < w->netlen;) {
        if ((w->net[i].pkt[0] == PARLEY_MSG_SNAPSHOT) && (w->net[i].to == m.to)) {
          memmove(&w->net[i], &w->net[i + 1u], sizeof(sim_msg_t) * (w->netlen - i - 1u));
          w->netlen--;
        } else i++;
      }
    }
  }
  net_consume_record(w, &m); /* set semantics; before the receive (the trace renders inside it) */
  parley_channel_t *dst = (m.to == PARLEY_SERVER_SLOT) ? w->srv : w->cli[m.to];
  w->delivering = &m;
  w->sink_fired = 0;
  /* ByzPlayerFakeChallenge composes the receipt with the bare challenge: the C's own
   * PlayerRecvSnap line is held back and the composed step is emitted below */
  const int fake_snap = fake_snap_pending(w, &m);
  if (fake_snap) w->suppress_sink = 1;
  const int rc = parley_channel_recv(dst, m.from, (parley_delivery_t)m.cls, m.pkt, m.len);
  if (rc != PARLEY_OK) sim_fail("recv rejected a packet");
  if (fake_snap) {
    w->suppress_sink = 0;
    w->sink_fired = 1; /* the snapshot was consumed */
    if ((w->cli[m.to]->inbox_order == PARLEY_INBOX_NONE) && hk_fake_challenge_on_snap(w, m.to, m.pkt, m.len)) {
      if (!g_hook_every) g_force_p_hook = NULL; /* one shot unless --hook-every */
      sim_trace_emit(w, "ByzPlayerFakeChallenge");
    } else {
      sim_trace_emit(w, "PlayerRecvSnap"); /* the C challenged honestly (or the fake could not be built): its own step */
    }
  }
  w->delivering = NULL;
  /* the host's inbox board + the Judge's evidence, maintained at the spec's own events */
  if ((m.cls != PARLEY_DELIVERY_INBOX) || (m.pkt[0] == PARLEY_MSG_ACK)) {
    sim_inbox_observe(w->inbox, w->srv, m.to, m.from, (parley_delivery_t)m.cls, m.pkt, m.len); /* evidence + ServerRecvAck clearing */
  }
  if (!w->sink_fired) {
    if (eligible) net_add_msg(w, &m); /* not consumed by any spec action: lingers in net */
    return;
  }
  if ((strcmp(w->last_action, "ServerRecvAck") == 0) && (m.pkt[0] == PARLEY_MSG_ACK)) {
    parley_ack_msg_t a, ax;
    uint8_t sig[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if (parley_decode_frame(m.pkt, m.len, &type, &msg, &n) == 0 && parley_decode_ack(msg, n, &a, sig) == 0) {
      /* net' = {m ∈ net : ¬(ACK ∧ signer = p ∧ chunk ≤ newKL)} */
      const uint32_t nkl = w->srv->k_last[m.from];
      for (size_t i = 0u; i < w->qlen;) {
        sim_msg_t *x = &w->q[i];
        if ((x->pkt[0] == PARLEY_MSG_ACK) && (x->from == m.from) && (parley_decode_frame(x->pkt, x->len, &type, &msg, &n) == 0) &&
            (parley_decode_ack(msg, n, &ax, sig) == 0) && (ax.chunk <= nkl)) {
          (void)net_remove_msg(w, x);
          queue_remove_at(w, i);
          continue;
        }
        i++;
      }
      for (size_t i = 0u; i < w->netlen;) {
        sim_msg_t *x = &w->net[i];
        if ((x->pkt[0] == PARLEY_MSG_ACK) && (x->from == m.from) && (parley_decode_frame(x->pkt, x->len, &type, &msg, &n) == 0) &&
            (parley_decode_ack(msg, n, &ax, sig) == 0) && (ax.chunk <= nkl)) {
          memmove(&w->net[i], &w->net[i + 1u], sizeof(sim_msg_t) * (w->netlen - i - 1u));
          w->netlen--;
          continue;
        }
        i++;
      }
    }
  }
}

/* deliver everything pending, including what deliveries produce, until quiescent.
 * Messages to a disconnected player are parked (removed from the queue, kept in the
 * spec's net); nothing is delivered to the server once it is gone. */
static void deliver_all(sim_world_t *w) {
  size_t guard = 0u;
  for (;;) {
    drain_tx(w);
    /* park undeliverable messages */
    for (size_t i = 0u; i < w->qlen;) {
      const int dead = ((w->q[i].to == PARLEY_SERVER_SLOT) && w->server_gone) || ((w->q[i].to < SIM_MAX_PLAYERS) && !w->connected[w->q[i].to]);
      if (dead) queue_remove_at(w, i); /* stays in w->net */
      else i++;
    }
    size_t due = w->qlen;
    for (size_t i = 0u; i < w->qlen; i++) {
      if (w->q[i].deliver_at <= w->round) { due = i; break; }
    }
    if (due == w->qlen) return; /* nothing due this round: delayed packets stay in net */
    if (++guard > 100000u) sim_fail("delivery did not quiesce");
    deliver_idx(w, due);
  }
}

static uint32_t t_allow(const parley_config_t *c, uint32_t kl) {
  const uint32_t t = c->checkpoint_interval * (kl + c->max_unacked_chunks);
  return (t > c->warmup_ticks) ? t : c->warmup_ticks;
}

static uint32_t chunk_of(const parley_config_t *c, uint32_t t) { return ((t - 1u) / c->checkpoint_interval) + 1u; }

/* ------------------------------------------------------------- the world */
static uint8_t g_witness;                /* --witness 1: WitnessOn = TRUE, StallPub = "WITNESS" */
static const char *g_case_out = NULL;    /* --case-out FILE: write the Judge's evidence bundle + expected verdict */
static uint8_t g_delay_ack = 0;         /* --delay-ack N: reliable-class (Channel 0) delivery delay in rounds */
static double g_snap_loss = 0.0;        /* --snap-loss P: snapshot loss (never the snapshot a client is about to need) */
static double g_burst = 0.0;            /* --burst P: Gilbert-Elliott burst entry probability per round (a burst round: every datagram is lost; the inbox path is modelled reliable) */
static const char *g_expect = NULL;     /* --expect STATE: exit non-zero unless the Judge ends in this state */
static uint8_t g_byz_no_stall = 0;      /* --byz-no-stall 1: a Byzantine server that builds every stall its honest core requires but never posts one */

static void world_init(sim_world_t *w, uint64_t seed, uint32_t ticks, double loss, uint16_t snap_every) {
  memset(w, 0, sizeof(*w));
  w->rng = seed ? seed : 1u;
  w->loss = loss;
  w->delay_ack = g_delay_ack;
  w->snap_loss = g_snap_loss;
  w->burst = g_burst;
  parley_config_t *c = &w->cfg;
  memset(c, 0, sizeof(*c));
  c->tick_rate = 60u;
  c->warmup_ticks = 0u;
  c->max_ticks = ticks;
  c->checkpoint_interval = 2u;
  c->max_unacked_chunks = 1u;
  c->forfeit_timeout_ticks = 2u;
  c->stall_challenge_ticks = 2u;
  c->redundancy = 2u;
  c->cmd_bytes = 8u;
  c->max_cmd_bytes = 8u;
  c->max_window_bytes = 16u;
  c->protest_min = 1u;
  c->snapshot_every_ticks = snap_every;
  c->num_players = 2u;
  c->relay_inputs = 1u;
  c->role = PARLEY_ROLE_SERVER;
  c->settlement_mode = PARLEY_SETTLEMENT_OPTIMISTIC;
  c->stall_publication = g_witness ? PARLEY_STALL_WITNESS : PARLEY_STALL_INBOX;
  c->inbox_inputs = 1u; /* force inclusion on whenever there is an inbox (spec InboxInputs) */
  c->witness_on = g_witness;
  for (uint8_t i = 0u; i < SIM_MAX_PLAYERS; i++) w->connected[i] = 1u;
  for (uint32_t t = 0u; t <= ticks; t++) {
    parley_hash32_t h;
    parley_keccak256(&h, &t, sizeof(t));
    memcpy(w->true_hash[t], h.b, 32u);
  }
  w->ssec[31] = 0x11u;
  for (uint8_t i = 0u; i < (uint8_t)SIM_MAX_PLAYERS; i++) w->csec[i][31] = (uint8_t)(0x21u + i);
  parley_genesis_t *g = &w->g;
  memset(g, 0, sizeof(*g));
  memcpy(g->session_id, "PARLEY-SIM-1", 12u);
  memcpy(g->core_id, "SIM-CORE", 8u);
  memcpy(g->config_hash, "SIM-CFG", 7u);
  for (uint8_t i = 0u; i < c->num_players; i++) {
    if (parley_pubkey_from_secret(g->players[i].session_pubkey, w->csec[i]) != 0) sim_fail("pubkey");
  }
  int st = 0;
  w->smem = malloc(parley_channel_mem_size(c) + 64u);
  w->srv = parley_channel_init((void *)(((uintptr_t)w->smem + 15u) & ~(uintptr_t)15u), parley_channel_mem_size(c), c, g, w->ssec, NULL, NULL, &st);
  if (w->srv == NULL) sim_fail("server init");
  for (uint8_t i = 0u; i < c->num_players; i++) {
    parley_config_t cc;
    if (parley_config_from_genesis(g, PARLEY_ROLE_CLIENT, i, &cc) != PARLEY_OK) sim_fail("client cfg");
    w->cmem[i] = malloc(parley_channel_mem_size(&cc) + 64u);
    static sim_hash_ctx_t hash_ctx[SIM_MAX_PLAYERS];
    hash_ctx[i].w = w;
    hash_ctx[i].slot = i;
    w->hash_ctx[i] = &hash_ctx[i];
    w->cli[i] = parley_channel_init((void *)(((uintptr_t)w->cmem[i] + 15u) & ~(uintptr_t)15u), parley_channel_mem_size(&cc), &cc, g, w->csec[i], sim_state_hash_cb, w->hash_ctx[i], &st);
    if (w->cli[i] == NULL) sim_fail("client init");
  }
  parley_trace_set_sink(sim_trace_sink, w);
}

/* ------------------------------------------------- Byzantine fault hooks
 * Each hook applies its spec action's effect on the C state and emits one trace step
 * carrying the spec action's name. Guards mirror the spec exactly. */
static uint8_t g_byz_players[SIM_MAX_PLAYERS];   /* 1 = Byzantine */
static uint8_t g_byz_server;
static uint32_t g_max_server_ops, g_max_player_ops;
static double g_byz_p;
static double g_server_p = 1.0;         /* --server-p P: a forced server hook fires with probability P per opportunity */

static int is_honest(uint8_t p) { return (p < SIM_MAX_PLAYERS) && !g_byz_players[p]; }

/* ByzServerForge(p, t, c): c ≠ sent[p][t] into canon_log for a tick whose chunk is not yet issued */
static int hk_forge(sim_world_t *w) {
  if (w->srv->match_over || (w->srv->server_tick == 0u) || (w->byz_ops >= g_max_server_ops)) return 0;
  const uint32_t t = w->srv->server_tick;
  if ((w->n_issued != 0u) && (chunk_of(&w->cfg, t) <= w->issued[w->n_issued - 1u].chunk)) return 0; /* chunk already issued */
  uint8_t cands[SIM_MAX_PLAYERS];
  uint8_t n = 0u;
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) if (is_honest(p)) cands[n++] = p;
  if (n == 0u) return 0;
  const uint8_t p = cands[sim_rand(w) % n];
  uint8_t *e = parley_log_at(w->srv, &w->srv->canon_log, p, t);
  uint8_t cmd[8] = {other_cmd(cmd_for_tick(t)), 0, 0, 0, 0, 0, 0, 0};
  for (uint8_t i = 1u; i < 8u; i++) cmd[i] = cmd[0];
  if ((e[0] == PARLEY_LOG_PRESENT) && (memcmp(e + PARLEY_LOG_HDR, cmd, 8u) == 0)) return 0; /* spec: canon_log[p][t] # c */
  e[0] = PARLEY_LOG_PRESENT;
  e[1] = 8u;
  e[2] = 0u;
  memcpy(e + PARLEY_LOG_HDR, cmd, 8u);
  w->byz_ops++;
  sim_trace_emit(w, "ByzServerForge");
  return 1;
}

/* ByzServerRetroDrop(p, t): a receipted tick that is PRESENT becomes MISSING */
static int hk_retro_drop(sim_world_t *w) {
  if (w->srv->match_over || (w->byz_ops >= g_max_server_ops)) return 0; /* spec guard: ~match_over */
  uint32_t ticks[SIM_MAX_TICKS + 1u];
  size_t n = 0u;
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    if (!is_honest(p)) continue;
    for (uint32_t t = 1u; t <= w->srv->server_tick; t++) {
      const uint8_t *e = parley_log_at(w->srv, &w->srv->canon_log, p, t);
      const uint8_t *snt = parley_log_at(w->cli[p], &w->cli[p]->sent, 0u, t);
      /* spec: t ∈ receipted[p] (the CLIENT holds the receipt: a lost snapshot never counts;
       * w->receipted is server_receipted), canon_log[p][t] = sent[p][t] (not forged), PRESENT */
      if (parley_bitmap_test(w->cli[p]->receipted_bits, t) && (e[0] == PARLEY_LOG_PRESENT) && (snt[0] == PARLEY_LOG_PRESENT) &&
          (memcmp(e + PARLEY_LOG_HDR, snt + PARLEY_LOG_HDR, w->cfg.cmd_bytes) == 0)) ticks[n++] = ((uint32_t)p << 16) | t;
    }
  }
  if (n == 0u) return 0;
  const uint32_t pick = ticks[sim_rand(w) % n];
  const uint8_t p = (uint8_t)(pick >> 16);
  const uint32_t t = pick & 0xFFFFu;
  uint8_t *e = parley_log_at(w->srv, &w->srv->canon_log, p, t);
  e[0] = PARLEY_LOG_MISSING;
  e[1] = 0u;
  e[2] = 0u;
  w->byz_ops++;
  sim_trace_emit(w, "ByzServerRetroDrop");
  return 1;
}

/* ByzServerEquivocate(p, k): a second server-signed checkpoint for the newest issued chunk,
 * differing only in state_hash, handed to a player ahead of the real one */
static int hk_equivocate(sim_world_t *w) {
  if (w->byz_ops >= g_max_server_ops) return 0;
  if (w->n_issued == 0u) return 0;
  if (w->srv->match_over && !w->issued[w->n_issued - 1u].final) return 0;
  sim_ckpt_rec_t *real = &w->issued[w->n_issued - 1u];
  while ((real > w->issued) && (real->hash == -2)) real--; /* the newest REAL record (an alt is never equivocated) */
  parley_checkpoint_t c;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((parley_decode_frame(real->framed, real->framed_len, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) sim_fail("equivocate: bad issued record");
  if (real->alt_registered) return 0; /* spec: alt \notin issued_ckpts */
  if (w->srv->server_tick == real->tick) {
    /* the real copies are still in flight to every player: the alt goes to a player that
     * has NOT received the real one yet (it will be delivered first) */
  }
  memset(c.state_hash, 0xFF, 32u); /* ≠ TrueHash(tick): the spec's ALT_HASH */
  uint8_t body[2048], pkt[2048];
  const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
  sim_sign(w->ssec, PARLEY_SIGN_CKPT, body, bn, sig);
  const size_t mn = parley_encode_checkpoint(&c, sig, pkt, sizeof(pkt));
  uint8_t framed[1u + 2048u];
  const size_t fl = parley_encode_frame(PARLEY_MSG_CHECKPOINT, pkt, mn, framed, sizeof(framed));
  if ((bn == 0u) || (mn == 0u) || (fl == 0u)) sim_fail("equivocate: encode");
  uint8_t cands[SIM_MAX_PLAYERS];
  uint8_t nc = 0u;
  for (uint8_t q = 0u; q < w->cfg.num_players; q++) if (is_honest(q)) cands[nc++] = q; /* spec: p \in HonestPlayers */
  if (nc == 0u) return 0; /* no honest target: no equivocation, so no alt in issued_ckpts either */
  (void)sim_register_alt(w, real, framed, fl);
  const uint8_t p = cands[sim_rand(w) % nc];
  sim_msg_t m;
  m.to = p;
  m.from = PARLEY_SERVER_SLOT;
  m.cls = PARLEY_DELIVERY_RELIABLE;
  m.len = (uint16_t)fl;
  memcpy(m.pkt, framed, fl);
  queue_add_front(w, &m);
  net_add_msg(w, &m);
  w->byz_ops++;
  sim_trace_emit(w, "ByzServerEquivocate");
  return 1;
}

/* ByzServerWithholdCkpt(p, k): remove an un-acked non-final checkpoint in transit to p */
static int hk_withhold_ckpt(sim_world_t *w) {
  if (w->byz_ops >= g_max_server_ops || w->srv->match_over || w->server_gone) return 0; /* spec: ~match_over, ~server_gone */
  for (size_t i = 0u; i < w->qlen; i++) {
    sim_msg_t m = w->q[i]; /* a COPY: net_consume_record removes this very queue entry (memmove) */
    parley_checkpoint_t c;
    uint8_t sig[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((m.pkt[0] != PARLEY_MSG_CHECKPOINT) || (m.to >= SIM_MAX_PLAYERS) || !is_honest(m.to) || m.ghost) continue; /* spec: m \in net */
    if ((parley_decode_frame(m.pkt, m.len, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) continue;
    if (c.is_final || (c.chunk <= w->cli[m.to]->k_acked)) continue;
    const uint8_t p = m.to;
    net_consume_record(w, &m);
    w->withheld[p] = 1u;
    w->suppress_ckpt[p] = 1u; /* any: suppresses retransmissions, not fresh checkpoints */
    w->byz_ops++;
    sim_trace_emit(w, "ByzServerWithholdCkpt");
    return 1;
  }
  return 0;
}

/* ByzServerLiveCensor(p, w): drop a delivered window with unprocessed ticks */
static int hk_live_censor(sim_world_t *w) {
  if (w->srv->match_over || (w->byz_ops >= g_max_server_ops)) return 0;
  if (((w->loss > 0.0) || (w->burst > 0.0)) && (w->cfg.witness_on == 0u)) return 0; /* spec guard: WitnessOn ∨ ¬Lossy (Lossy = --loss ∨ --burst, as in the trace header) */
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    if (!is_honest(p)) continue;
    parley_ring_t *r = &w->srv->server_windows[p];
    for (uint16_t i = 0u; i < r->len; i++) {
      parley_input_window_t iw;
      uint8_t sig[PARLEY_SIG_SIZE];
      uint8_t type;
      const uint8_t *msg;
      size_t n;
      if (parley_decode_frame(parley_ring_at(r, (uint16_t)((r->head + i) % r->cap)), r->stride, &type, &msg, &n) != 0) continue;
      if (parley_decode_input_window(msg, n, w->g.session_id, &iw, sig) != 0) continue;
      if (iw.base_tick + iw.count - 1u <= w->srv->server_tick) continue; /* no tick beyond the clock to censor */
      /* spec: server_windows' = server_windows[p] \ {w}, a set: the datagram copy and the
       * identical inbox copy (force inclusion) leave together */
      {
        const uint8_t *victim = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
        for (uint16_t j = (uint16_t)(r->len - 1u); j > i; j--) {
          const uint16_t k = (uint16_t)((r->head + j) % r->cap);
          if (memcmp(parley_ring_at(r, k), victim, r->stride) == 0) ring_remove_at(r, j);
        }
        ring_remove_at(r, i);
      }
      w->inbox_mute[p] = 1u; /* spec: the inbox copies of p's windows stay pending from now on */
      w->byz_ops++;
      sim_trace_emit(w, "ByzServerLiveCensor");
      return 1;
    }
  }
  return 0;
}

/* ByzServerStallForever: only JudgeTimeoutVoid remains possible afterwards */
/* ByzServerWithholdSnap: stop sending snapshots to an honest player (the receipts that let it
 * see its inputs arrive). Against force inclusion this blinds nobody: the player posts every
 * window to the inbox regardless, and the Judge needs no receipt to see a censored tick. */
static int hk_withhold_snap(sim_world_t *w) {
  if (!g_byz_server || (w->byz_ops >= g_max_server_ops) || w->srv->match_over || w->server_gone) return 0;
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    if (!is_honest(p) || w->snap_hold[p]) continue;
    w->snap_hold[p] = 1u;
    w->byz_ops++;
    sim_trace_emit(w, "ByzServerWithholdSnap");
    return 1;
  }
  return 0;
}

static int hk_stall_forever(sim_world_t *w) {
  if ((w->srv->server_tick != 1u) && (w->srv->server_tick != w->cfg.checkpoint_interval)) return 0; /* spec bound: server_tick \in {1, K} */
  if (w->byz_ops >= g_max_server_ops || w->srv->match_over) return 0;
  w->server_gone = 1u;
  w->byz_ops++;
  sim_trace_emit(w, "ByzServerStallForever");
  return 1;
}

static const char *g_force_hook = NULL;    /* --hook NAME: apply this server hook on its first opportunity */

static int hook_named(const char *name, const char *want) { return (want != NULL) && (strcmp(name, want) == 0); }

static void server_hook(sim_world_t *w) {
  if (!g_byz_server || (w->byz_ops >= g_max_server_ops)) return;
  drain_tx(w); /* a fresh checkpoint is still in the server's tx ring: stage it into net/queue */
  if (g_force_hook != NULL) { /* forced: every opportunity (each with probability --server-p) until it applies */
    if ((g_server_p < 1.0) && !sim_flip(w, g_server_p)) return; /* no RNG draw at the default: seeded runs stay byte-identical */
    int (*fh[7])(sim_world_t *) = {hk_forge, hk_retro_drop, hk_equivocate, hk_withhold_ckpt, hk_live_censor, hk_stall_forever, hk_withhold_snap};
    const char *fn[7] = {"byz_server_forge", "byz_server_retro_drop", "byz_server_equivocate", "byz_server_withhold_ckpt", "byz_server_live_censor", "byz_server_stall_forever", "byz_server_withhold_snap"};
    for (int i = 0; i < 7; i++) {
      if (hook_named(fn[i], g_force_hook) && fh[i](w)) {
        if (!g_hook_every) g_force_hook = NULL; /* one shot unless --hook-every */
        return;
      }
    }
    return;
  }
  if (!sim_flip(w, g_byz_p)) return;
  /* try the hooks in a seeded random order until one applies */
  int (*hooks[7])(sim_world_t *) = {hk_forge, hk_retro_drop, hk_equivocate, hk_withhold_ckpt, hk_live_censor, hk_stall_forever, hk_withhold_snap};
  uint8_t order[7] = {0u, 1u, 2u, 3u, 4u, 5u, 6u};
  for (int i = 6; i > 0; i--) {
    const uint8_t j = (uint8_t)(sim_rand(w) % (uint8_t)(i + 1));
    const uint8_t tmp = order[i];
    order[i] = order[j];
    order[j] = tmp;
  }
  for (int i = 0; i < 6; i++) {
    if (hooks[order[i]](w)) return;
  }
}

/* ByzPlayerWithholdAck(p): consume a checkpoint without acking it */
static int hk_withhold_ack(sim_world_t *w, uint8_t p) {
  if (w->srv->match_over || !w->connected[p] || (w->byz_p_ops >= g_max_player_ops)) return 0;
  for (size_t i = 0u; i < w->qlen; i++) {
    sim_msg_t m = w->q[i];
    if ((m.pkt[0] != PARLEY_MSG_CHECKPOINT) || (m.to != p) || m.ghost) continue; /* spec: m \in net (a ghost is not) */
    net_consume_record(w, &m);
    ring_push_pkt(&w->cli[p]->ckpts_recv, m.pkt, m.len);
    w->byz_p_ops++;
    sim_trace_emit(w, "ByzPlayerWithholdAck");
    return 1;
  }
  return 0;
}

/* ByzPlayerEquivocate(p, t): a conflicting single-tick window for an already-sent tick */
static int hk_player_equivocate(sim_world_t *w, uint8_t p) {
  if (w->srv->match_over || !w->connected[p] || (w->byz_p_ops >= g_max_player_ops)) return 0;
  uint32_t cands[SIM_MAX_TICKS + 1u];
  size_t n = 0u;
  for (uint32_t t = 1u; t <= w->cli[p]->send_tick; t++) {
    if ((parley_log_state(w->cli[p], &w->cli[p]->sent, 0u, t) == PARLEY_LOG_PRESENT) && (w->equiv_injected[p][t] == 0u)) cands[n++] = t;
  }
  if (n == 0u) return 0;
  const uint32_t t = cands[sim_rand(w) % n];
  parley_input_window_t iw;
  uint8_t body[PARLEY_SESSION_ID_SIZE + 6u + PARLEY_MAX_WINDOW_BYTES];
  uint8_t pkt[14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE];
  uint8_t framed[1u + 14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE];
  uint8_t sig[PARLEY_SIG_SIZE];
  parley_memzero(&iw, sizeof(iw));
  memcpy(iw.session_id, w->g.session_id, PARLEY_SESSION_ID_SIZE);
  iw.slot = p;
  iw.base_tick = t;
  iw.count = 1u;
  iw.payload_len = 8u;
  memset(iw.payload, other_cmd(cmd_for_tick(t)), 8u);
  const size_t bn = parley_encode_input_window_body(&iw, body, sizeof(body));
  sim_sign(w->csec[p], PARLEY_SIGN_INWIN, body, bn, sig);
  const size_t mn = parley_encode_input_window(&iw, sig, pkt, sizeof(pkt));
  const size_t fl = parley_encode_frame(PARLEY_MSG_INPUT_WINDOW, pkt, mn, framed, sizeof(framed));
  if ((bn == 0u) || (mn == 0u) || (fl == 0u)) sim_fail("player equivocate: encode");
  w->equiv_injected[p][t] = 1u;
  sim_msg_t m;
  m.to = PARLEY_SERVER_SLOT;
  m.from = p;
  m.cls = PARLEY_DELIVERY_UNRELIABLE;
  m.len = (uint16_t)fl;
  memcpy(m.pkt, framed, fl);
  queue_add(w, &m);
  net_add_msg(w, &m);
  /* spec ByzPlayerEquivocate with InboxInputs: the conflicting window is also posted, in time
   * only when the tick is not yet processed (server_tick < t); a server that honours the inbox
   * takes that post in now, which is also where the equivocation is detected */
  if ((w->cfg.inbox_inputs != 0u) && (w->srv->server_tick < t)) stage_tx_pkt(w, w->cli[p], PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, framed, fl);
  w->byz_p_ops++;
  sim_trace_emit(w, "ByzPlayerEquivocate");
  return 1;
}

/* ByzPlayerDisconnect(p) */
static int hk_disconnect(sim_world_t *w, uint8_t p) {
  if (!w->connected[p] || (w->byz_p_ops >= g_max_player_ops)) return 0;
  w->connected[p] = 0u;
  w->byz_p_ops++;
  sim_trace_emit(w, "ByzPlayerDisconnect");
  return 1;
}

/* Under a Byzantine server a Byzantine player must not freeze (see (E) in the main loop):
 * withholding acks or disconnecting would leave the honest core unable to advance (it
 * insists on publishing the stall that the spec's reduction forbids). Equivocation never
 * freezes; the exhaustive BothByz config covers the freezing combinations at model scale. */
/* ByzPlayerFakeChallenge (spec): a Byzantine player challenges upon RECEIVING a snapshot it has
 * no right to challenge on, attaching that very snapshot (payload stripped) and claiming the
 * chunk it has acked: the plausible lie. For an honest server that snapshot's tick is never past
 * T_allow of a chunk >= the server's k_last, so the Judge treats the challenge as a bare claim:
 * no slash, and no blocked stall excuse. One composed step with the receipt, as in the spec. */
static int hk_fake_challenge_on_snap(sim_world_t *w, uint8_t p, const uint8_t *framed, size_t len) {
  parley_channel_t *ch = w->cli[p];
  uint8_t type, sig[PARLEY_SIG_SIZE], snapmsg[PARLEY_CHALLENGE_SNAP_SIZE];
  const uint8_t *msg;
  size_t n;
  parley_snapshot_t sn;
  if ((parley_decode_frame(framed, len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_SNAPSHOT) ||
      (parley_decode_snapshot(msg, n, w->g.session_id, &sn, sig) != 0)) return 0;
  sn.payload_len = 0u;
  if (parley_encode_snapshot(&sn, sig, snapmsg, sizeof(snapmsg)) != PARLEY_CHALLENGE_SNAP_SIZE) return 0;
  uint8_t cbody[1u + PARLEY_SESSION_ID_SIZE + 8u + PARLEY_CHALLENGE_SNAP_SIZE], cmsg[1u + PARLEY_CHALLENGE_SIZE], csig[PARLEY_SIG_SIZE];
  const size_t cbn = parley_encode_challenge_body(p, w->g.session_id, ch->k_acked, sn.tick, snapmsg, cbody, sizeof(cbody));
  if (cbn == 0u) sim_fail("fake challenge: encode");
  sim_sign(w->csec[p], PARLEY_SIGN_CHALLENGE, cbody, cbn, csig);
  cmsg[0] = (uint8_t)PARLEY_MSG_CHALLENGE; /* staged packets are framed [type][message] */
  memcpy(cmsg + 1u, cbody, cbn);
  memcpy(cmsg + 1u + cbn, csig, PARLEY_SIG_SIZE);
  ch->inbox_order = PARLEY_INBOX_CHALLENGE_FIRST; /* the client's own record of what it posted */
  ch->chal_k = ch->k_acked;
  ch->chal_tick = sn.tick;
  stage_tx_pkt(w, ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, cmsg, sizeof(cmsg));
  w->byz_p_ops++;
  return 1;
}

/* the fake challenge fires at the delivery of a snapshot to a Byzantine player (spec: the
 * receipt itself is the action), provided nothing is on record for it yet */
static int fake_snap_pending(sim_world_t *w, const sim_msg_t *m) {
  return (m->pkt[0] == PARLEY_MSG_SNAPSHOT) && !m->ghost && (m->to < w->cfg.num_players) && g_byz_players[m->to] &&
         (g_force_p_hook != NULL) && hook_named("byz_player_fake_challenge", g_force_p_hook) &&
         (w->cli[m->to]->inbox_order == PARLEY_INBOX_NONE) && (w->byz_p_ops < g_max_player_ops) && w->connected[m->to] &&
         !w->srv->match_over && (w->cfg.stall_publication != PARLEY_STALL_NONE);
}

static void player_hook(sim_world_t *w, uint8_t p) {
  if (!g_byz_players[p] || (w->byz_p_ops >= g_max_player_ops)) return;
  drain_tx(w); /* a fresh checkpoint is still in the server's tx ring: stage it into net/queue */
  const int may_freeze = !g_byz_server;
  if (g_force_p_hook != NULL) {
    int done = 0;
    if (may_freeze && hook_named("byz_player_withhold_ack", g_force_p_hook)) done = hk_withhold_ack(w, p);
    else if (hook_named("byz_player_equivocate", g_force_p_hook)) done = hk_player_equivocate(w, p);
    else if (may_freeze && hook_named("byz_player_disconnect", g_force_p_hook)) done = hk_disconnect(w, p);
    if (done && !g_hook_every) g_force_p_hook = NULL;
    return;
  }
  if (!sim_flip(w, g_byz_p)) return;
  if (!may_freeze) { (void)hk_player_equivocate(w, p); return; }
  if (sim_flip(w, 0.5)) {
    if (!hk_withhold_ack(w, p)) (void)hk_player_equivocate(w, p);
  } else {
    if (!hk_player_equivocate(w, p)) (void)hk_disconnect(w, p);
  }
}

/* --case-out: FILE is the Judge CLI bundle of the case just judged, FILE.expected the verdict
 * (the very values TLC verified in the trace, formatted by parley_judge_format_verdict). */
static void sim_case_out_write(sim_world_t *w, const char *path, const parley_genesis_t *g, const parley_judge_case_t *c,
                               uint32_t max_ticks, int server_gone) {
  char exp[1024];
  if (snprintf(exp, sizeof(exp), "%s.expected", path) >= (int)sizeof(exp)) sim_fail("case path too long");
  FILE *f = fopen(path, "w");
  if (f == NULL) sim_fail("cannot write case");
  sim_case_write(f, g, c, max_ticks, server_gone);
  fclose(f);
  f = fopen(exp, "w");
  if (f == NULL) sim_fail("cannot write expected");
  {
    static char text[1u << 20u];
    const size_t len = parley_judge_format_verdict(text, sizeof(text), g, c, &w->jres);
    if (len >= sizeof(text)) sim_fail("verdict text too long");
    fwrite(text, 1u, len, f);
  }
  fclose(f);
}

static sim_case_inputs_t g_case_inputs; /* set by sim_case_now(): the baseline (honest submission) */

/* the evidence bundle of the whole system as the Judge receives it: honest submission (the
 * server's canon_log, end_tick) and everything the clients and the inbox hold */
static sim_case_t *sim_case_now(sim_world_t *w) {
  sim_case_t *cs = (sim_case_t *)calloc(1u, sizeof(*cs));
  if (cs == NULL) sim_fail("oom");
  static const parley_channel_t *clis[SIM_MAX_PLAYERS];
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) clis[p] = w->cli[p];
  memset(&g_case_inputs, 0, sizeof(g_case_inputs));
  g_case_inputs.srv = w->srv;
  g_case_inputs.cli = clis;
  g_case_inputs.byz_players = g_byz_players;
  g_case_inputs.connected = w->connected;
  g_case_inputs.inbox = w->inbox;
  g_case_inputs.witness = SIM_CONST_BITMAPS(w->witness);
  g_case_inputs.excused = SIM_CONST_BITMAPS(w->excused);
  sim_case_build(cs, &g_case_inputs);
  return cs;
}

/* A Byzantine server that never publishes stalls. The honest core refuses to freeze a player
 * without a published stall (its own precondition), so the harness lets the core build it and
 * then never posts it: the trace step is suppressed and the STALL packet is pulled off the
 * wire before it can reach anyone. For the spec the stall never existed. */
static void fake_publish_stall(sim_world_t *w, uint8_t p) {
  w->suppress_sink = 1;
  (void)parley_channel_publish_stall(w->srv, p);
  w->suppress_sink = 0;
  uint8_t buf[1500];
  uint8_t to;
  parley_delivery_t cls;
  size_t len;
  while (parley_channel_poll_tx(w->srv, &to, &cls, buf, sizeof(buf), &len)) {
    if (buf[0] == PARLEY_MSG_STALL) { w->fake_stall[p] = 1u; continue; } /* never posted */
    stage_tx_pkt(w, w->srv, to, cls, buf, len);
  }
}

/* JudgeSettle: the host assembles the case (honest submission = canon_log; a Byzantine
 * server may shop for a candidate, the spec's CandidateLogs: single-tick changes) and the
 * Judge rules. The result is projected by sim_trace_emit(). */
static void judge_settle(sim_world_t *w) {
  const size_t log_bytes = (size_t)w->cfg.num_players * w->cfg.max_ticks * w->srv->canon_log.stride;
  parley_judge_result_t *r = &w->jres;
  memset(r, 0, sizeof(*r));
  r->settled_log = w->jsettled;
  r->log_stride = w->srv->canon_log.stride;
  sim_case_t *cs = sim_case_now(w);
  sim_case_inputs_t in = g_case_inputs;
  int rc = parley_judge_settle(w->judge, &cs->c, r);
  if (rc != PARLEY_OK) {
    uint8_t ep, ei;
    const parley_judge_evidence_kind_t ek = parley_judge_rejected_evidence(w->judge, &ep, &ei);
    sim_abort("judge: %d (rejected evidence kind %u, player %u, item %u)", rc, (unsigned)ek, ep, ei);
  }
  /* golden vector 1: the honest submission -- a verdict, or the Judge's refusal (reject) */
  if (g_case_out != NULL) sim_case_out_write(w, g_case_out, &w->g, &cs->c, w->cfg.max_ticks, 0);
  uint8_t *cand = NULL;
  if ((r->reject != PARLEY_JUDGE_REJ_NONE) && g_byz_server) {
    /* CandidateLogs: [canon_log EXCEPT ![p][t] = "MISSING"] and = c for c in Cmds */
    cand = (uint8_t *)malloc(log_bytes);
    if (cand == NULL) sim_fail("oom");
    for (int pass = 0; (pass < 2) && (r->reject != PARLEY_JUDGE_REJ_NONE); pass++) {
      for (uint8_t p = 0u; (p < w->cfg.num_players) && (r->reject != PARLEY_JUDGE_REJ_NONE); p++) {
        for (uint32_t t = 1u; (t <= w->srv->end_tick) && (r->reject != PARLEY_JUDGE_REJ_NONE); t++) {
          const uint8_t *e = parley_log_at(w->srv, &w->srv->canon_log, p, t);
          if (e[0] != PARLEY_LOG_PRESENT) continue;
          memcpy(cand, w->srv->canon_log.data, log_bytes);
          uint8_t *ce = cand + ((size_t)p * w->cfg.max_ticks + (t - 1u)) * w->srv->canon_log.stride;
          ce[0] = (pass == 0) ? PARLEY_LOG_MISSING : PARLEY_LOG_PRESENT;
          if (pass == 1) ce[PARLEY_LOG_HDR] = (uint8_t)(ce[PARLEY_LOG_HDR] ^ 1u); /* the other command */
          in.claimed_log = cand;
          sim_case_build(cs, &in);
          rc = parley_judge_settle(w->judge, &cs->c, r);
          if (rc != PARLEY_OK) sim_abort("judge (candidate): %d", rc);
        }
      }
    }
    /* golden vector 2: the candidate log the Judge accepted (cs is that case) */
    if ((g_case_out != NULL) && (r->reject == PARLEY_JUDGE_REJ_NONE)) {
      char settled_path[1024];
      if (snprintf(settled_path, sizeof(settled_path), "%s.settled", g_case_out) >= (int)sizeof(settled_path)) sim_fail("case path too long");
      sim_case_out_write(w, settled_path, &w->g, &cs->c, w->cfg.max_ticks, 0);
    }
  }
  w->jcase = (r->reject == PARLEY_JUDGE_REJ_NONE) ? &cs->c : NULL;
  if (r->reject == PARLEY_JUDGE_REJ_NONE) {
    sim_trace_emit(w, "JudgeSettle");
    free(cand);
    free(cs);
  } else {
    /* spec JudgeSettle, second disjunct: no candidate is acceptable, the server has produced
     * nothing it can account for: VOID_SERVER_FAULT with the server slashed */
    if (parley_judge_no_acceptable_log(w->judge, r) != PARLEY_OK) sim_abort("judge (no acceptable log)");
    sim_trace_emit(w, "JudgeSettle");
    free(cand);
    free(cs);
  }
}

/* ------------------------------------------------------------- main */
int main(int argc, char **argv) {
  uint64_t seed = 1u;
  uint32_t ticks = 8u;
  double loss = 0.15;
  uint16_t snap_every = 1u;
  const char *out = NULL;
  g_byz_p = 0.5;
  g_max_server_ops = 2u;
  g_max_player_ops = 2u;
  for (int i = 1; i < argc; i++) {
    if ((strcmp(argv[i], "--seed") == 0) && (i + 1 < argc)) seed = strtoull(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--ticks") == 0) && (i + 1 < argc)) ticks = (uint32_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--loss") == 0) && (i + 1 < argc)) loss = atof(argv[++i]);
    else if ((strcmp(argv[i], "--snap-every") == 0) && (i + 1 < argc)) snap_every = (uint16_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--byz-server") == 0) && (i + 1 < argc)) g_byz_server = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--hook") == 0) && (i + 1 < argc)) g_force_hook = argv[++i];
    else if ((strcmp(argv[i], "--p-hook") == 0) && (i + 1 < argc)) g_force_p_hook = argv[++i];
    else if ((strcmp(argv[i], "--witness") == 0) && (i + 1 < argc)) g_witness = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--delay-ack") == 0) && (i + 1 < argc)) g_delay_ack = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--snap-loss") == 0) && (i + 1 < argc)) g_snap_loss = atof(argv[++i]);
    else if ((strcmp(argv[i], "--burst") == 0) && (i + 1 < argc)) g_burst = atof(argv[++i]);
    else if ((strcmp(argv[i], "--expect") == 0) && (i + 1 < argc)) g_expect = argv[++i];
    else if ((strcmp(argv[i], "--byz-no-stall") == 0) && (i + 1 < argc)) g_byz_no_stall = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--bad-replay") == 0) && (i + 1 < argc)) g_bad_replay_slot = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--hook-every") == 0) && (i + 1 < argc)) g_hook_every = (uint8_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--server-p") == 0) && (i + 1 < argc)) g_server_p = strtod(argv[++i], NULL);
    else if ((strcmp(argv[i], "--case-out") == 0) && (i + 1 < argc)) g_case_out = argv[++i];
    else if ((strcmp(argv[i], "--byz-players") == 0) && (i + 1 < argc)) {
      memset(g_byz_players, 0, sizeof(g_byz_players));
      char *list = argv[++i];
      for (char *tok = strtok(list, ","); tok != NULL; tok = strtok(NULL, ",")) {
        if ((tok[0] == 'p') && (tok[1] >= '1') && (tok[1] <= '4')) g_byz_players[tok[1] - '1'] = 1u;
      }
    }
    else if ((strcmp(argv[i], "--byz-p") == 0) && (i + 1 < argc)) g_byz_p = atof(argv[++i]);
    else if ((strcmp(argv[i], "--max-server-ops") == 0) && (i + 1 < argc)) g_max_server_ops = (uint32_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--max-player-ops") == 0) && (i + 1 < argc)) g_max_player_ops = (uint32_t)strtoul(argv[++i], NULL, 10);
    else if ((strcmp(argv[i], "--out") == 0) && (i + 1 < argc)) out = argv[++i];
    else {
      fprintf(stderr, "usage: parley_sim [--seed N] [--ticks T] [--loss P] [--snap-every S] [--byz-server 0|1] [--byz-players p1,p2] [--byz-p P] [--max-server-ops N] [--max-player-ops N] [--hook byz_server_*] [--p-hook byz_player_*] [--witness 0|1] [--hook-every 0|1] [--server-p P] [--case-out FILE] [--delay-ack N] [--snap-loss P] [--burst P] [--byz-no-stall 0|1] [--bad-replay SLOT] [--expect STATE] --out trace.jsonl\n");
      return 2;
    }
  }
  if (out == NULL) sim_fail("--out is required");
  if (g_max_server_ops > SIM_MAX_OPS) g_max_server_ops = SIM_MAX_OPS;
  if (g_max_player_ops > SIM_MAX_OPS) g_max_player_ops = SIM_MAX_OPS;
  sim_world_t *w = (sim_world_t *)calloc(1u, sizeof(sim_world_t));
  if (w == NULL) sim_fail("oom");
  world_init(w, seed, ticks, loss, snap_every);
  /* the host's ordered inbox board and the offline Judge (spec constants M = 2, WT = 4) */
  w->inbox = (sim_inbox_t *)calloc(1u, sizeof(sim_inbox_t));
  if (w->inbox == NULL) sim_fail("oom");
  sim_inbox_init(w->inbox);
  {
    const size_t jm = parley_judge_mem_size(&w->g);
    void *jmem = calloc(1u, jm);
    int jst = PARLEY_OK;
    if (jmem == NULL) sim_fail("oom");
    w->judge = parley_judge_init(jmem, jm, &w->g, 2u, 4u, &jst);
    if ((w->judge == NULL) || (jst != PARLEY_OK)) sim_abort("judge init: %d", jst);
    w->jsettled = (uint8_t *)calloc((size_t)w->cfg.num_players * w->cfg.max_ticks, w->srv->canon_log.stride);
    if (w->jsettled == NULL) sim_fail("oom");
  }
  w->out = fopen(out, "w");
  if (w->out == NULL) sim_fail("cannot open output");
  parley_channel_view_t v;
  parley_channel_inspect(w->srv, &v);

  fprintf(w->out, "{\"config\":{\"K\":%u,\"U\":%u,\"D\":%u,\"Warmup\":%u,\"MaxTicks\":%u,\"R\":%u,\"ProtestMin\":%u,"
                   "\"StallPub\":\"%s\",\"ByzServer\":%s,\"ByzPlayers\":[",
          w->cfg.checkpoint_interval, w->cfg.max_unacked_chunks, w->cfg.forfeit_timeout_ticks, w->cfg.warmup_ticks, w->cfg.max_ticks,
          w->cfg.redundancy, w->cfg.protest_min,
          (w->cfg.stall_publication == PARLEY_STALL_INBOX) ? "INBOX" : (w->cfg.stall_publication == PARLEY_STALL_WITNESS) ? "WITNESS" : "NONE",
          g_byz_server ? "true" : "false");
  {
    int first = 1;
    for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
      if (!g_byz_players[p]) continue;
      fprintf(w->out, "%s\"%s\"", first ? "" : ",", sim_player_name(p));
      first = 0;
    }
  }
  fprintf(w->out, "],\"Lossy\":%s,\"WitnessOn\":%s,\"InboxInputs\":%s,\"M\":2,\"WT\":4,\"SnapEvery\":%u,\"MaxByzOps\":%u,\"MaxByzPlayerOps\":%u",
          ((loss > 0.0) || (w->burst > 0.0)) ? "true" : "false", (w->cfg.witness_on != 0u) ? "true" : "false", (w->cfg.inbox_inputs != 0u) ? "true" : "false",
          w->cfg.snapshot_every_ticks, g_max_server_ops, g_max_player_ops);
  if (g_bad_replay_slot < w->cfg.num_players) fprintf(w->out, ",\"bad_replay\":\"%s\"", sim_player_name(g_bad_replay_slot));
  fputs("},\"players\":[", w->out);
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) fprintf(w->out, "%s\"%s\"", p ? "," : "", sim_player_name(p));
  fprintf(w->out, "],\"byz_players\":[");
  {
    int first = 1;
    for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
      if (!g_byz_players[p]) continue;
      fprintf(w->out, "%s\"%s\"", first ? "" : ",", sim_player_name(p));
      first = 0;
    }
  }
  fprintf(w->out, "],\"seed\":%llu,\"loss\":%g}\n", (unsigned long long)seed, loss);

  /* Genesis: joins reach the server before the clock starts; then the whole-system Init state */
  deliver_all(w);
  parley_channel_inspect(w->srv, &v);
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) if (!v.joined[p]) sim_fail("joins did not reach the server");
  sim_trace_emit(w, "Init");

  for (uint32_t t = 1u; (t <= w->cfg.max_ticks) && !v.match_over && !w->server_gone; t++) {
    /* (A2) the network's burst state (Gilbert-Elliott): from good, a burst starts with
     *     probability `burst` per round; a burst ends with probability 1/2 per round (~2 ticks) */
    if (w->burst > 0.0) w->burst_bad = (uint8_t)(w->burst_bad ? !sim_flip(w, 0.5) : sim_flip(w, w->burst));
    w->round = t;
    /* (B) every connected client sends its tick-t input; lossy windows are dropped (NetDrop).
     *     With the witness on the window reaches the server inside the step (witness_send). A
     *     Byzantine player may keep sending witnessed inputs past its TAllow while withholding
     *     acks (ByzPlayerFrameWitness): same effect, traced as the fault it is. */
    for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
      if (!w->connected[p]) continue;
      const uint8_t cmd[8] = {cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t), cmd_for_tick(t)};
      if (w->cfg.witness_on == 0u) {
        /* composed step (the inbox copy is staged, and taken in, before the step's state line);
         * datagram loss rolled while staging is applied right after the line, as NetDrop */
        w->suppress_sink = 1;
        if (parley_channel_push_input(w->cli[p], cmd, 8u) != PARLEY_OK) sim_fail("push_input");
        w->defer_drops = 1;
        drain_tx(w);
        w->defer_drops = 0;
        w->suppress_sink = 0;
        sim_trace_emit(w, "PlayerSendInput");
        drop_deferred(w);
        continue;
      }
      const uint32_t ta = t_allow(&w->cfg, w->srv->k_last[p]);
      int frame = 0;
      if (g_byz_players[p] && (w->byz_p_ops < g_max_player_ops) && (w->srv->server_tick >= ta) && (t > ta)) {
        if (g_force_p_hook != NULL) frame = hook_named("byz_player_frame_witness", g_force_p_hook);
        else frame = sim_flip(w, g_byz_p);
        if (frame) {
          w->byz_p_ops++;
          if ((g_force_p_hook != NULL) && !g_hook_every) g_force_p_hook = NULL;
        }
      }
      witness_send(w, p, cmd, 8u, frame ? "ByzPlayerFrameWitness" : "PlayerSendInput");
    }
    drain_tx(w);
    /* (C) deliver the windows to the server (NetDeliverWin) plus anything pending */
    deliver_all(w);
    /* (C2) Byzantine faults before the tick: a window holding a future tick (the client may
     *     send one tick ahead) can be censored live; the previous tick can still be forged */
    server_hook(w);
    deliver_all(w);
    if (w->server_gone) break; /* only JudgeTimeoutVoid remains in the spec */
    /* (E) a player about to be frozen must have its stall published; an honest client
     *     answers through the inbox (a Byzantine player may not) */
    for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
      if ((w->cfg.stall_publication == PARLEY_STALL_NONE) || (t <= t_allow(&w->cfg, w->srv->k_last[p]))) continue;
      /* spec ServerPublishStall: ~ByzServer \/ p \in HonestPlayers. The honest core publishes
       * before freezing anyone, so a Byzantine player must never reach a freeze under a
       * Byzantine server (player_hook disables the freezing hooks in that mode). */
      /* a Byzantine server never posts a stall to a Byzantine player (spec reduction) and, in
       * --byz-no-stall mode, to nobody: the core still builds it (its own freeze precondition), the
       * harness just never posts it */
      if (g_byz_server && (!is_honest(p) || g_byz_no_stall)) { (void)fake_publish_stall(w, p); continue; }
      if (parley_channel_publish_stall(w->srv, p) == PARLEY_OK) {
        deliver_all(w);
        if (is_honest(p) && w->connected[p]) (void)parley_channel_fetch_inbox(w->cli[p]);
        deliver_all(w);
      }
    }
    /* (F) the tick */
    if (parley_channel_advance_tick(w->srv, w->true_hash[t], 0) != PARLEY_OK) sim_fail("advance_tick");
    /* (F2) Byzantine faults right after the tick: a fresh checkpoint can be withheld or
     *     equivocated before delivery; a fresh tick can be forged before its chunk is issued */
    server_hook(w);
    if (w->server_gone) break; /* the spec allows only JudgeTimeoutVoid afterwards */
    /* player faults right after the tick, while a fresh checkpoint is still in flight:
     * an ack withholder intercepts it here (it must reach the player's evidence ring, never
     * its ack path); equivocation / disconnection need no delivery */
    drain_tx(w);
    parley_channel_inspect(w->srv, &v);
    if (!v.match_over) {
      for (uint8_t p = 0u; p < w->cfg.num_players; p++) player_hook(w, p);
    }
    deliver_all(w);
  }
  if (!w->server_gone) deliver_all(w);
  /* the close grace window: packets still in flight (a delayed final ack or checkpoint) keep
   * arriving for up to delay_ack rounds while the Judge is still OPEN; the server still absorbs
   * acks and the clients still verify checkpoints after the match is over (both are spec-legal) */
  for (uint32_t grace = 0u; (grace < 2u * (uint32_t)w->delay_ack + 2u) && (w->qlen != 0u) && !w->server_gone; grace++) {
    w->round++;
    deliver_all(w);
  }
  /* the close: JudgeTimeoutVoid when the server is gone, JudgeSettle when the match is over */
  if (w->server_gone) {
    memset(&w->jres, 0, sizeof(w->jres));
    w->jres.settled_log = w->jsettled;
    w->jres.log_stride = w->srv->canon_log.stride;
    if (parley_judge_timeout_void(w->judge, &w->jres) != PARLEY_OK) sim_fail("judge timeout void");
    w->jcase = NULL;
    if (g_case_out != NULL) {
      sim_case_t *cs = sim_case_now(w);
      sim_case_out_write(w, g_case_out, &w->g, &cs->c, w->cfg.max_ticks, 1);
      free(cs);
    }
    sim_trace_emit(w, "JudgeTimeoutVoid");
  } else if (v.match_over) {
    judge_settle(w);
  }
  fclose(w->out);
  fprintf(stderr, "parley_sim: seed %llu ticks %u loss %g byz_server %u byz_players %u%u -> %zu traced steps, match_over=%u server_gone=%u\n",
          (unsigned long long)seed, w->cfg.max_ticks, loss, g_byz_server, g_byz_players[0], g_byz_players[1], w->steps, v.match_over, w->server_gone);
  if (g_expect != NULL) { /* golden check: the Judge's final state must be the expected one */
    const char *got = parley_judge_state_str((parley_judge_state_t)w->jres.state);
    if (strcmp(got, g_expect) != 0) {
      fprintf(stderr, "parley_sim: seed %llu: expected judge_state %s, got %s\n", (unsigned long long)seed, g_expect, got);
      return 1;
    }
  }
  return 0;
}
