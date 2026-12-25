/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_trace.c — the C -> TLA+ abstraction function (replayed through spec/TraceValidate.tla).
 *
 * One JSONL line per protocol step: {"action": <spec action name>, "state": {<40 vars>}}.
 * The TLA+ side (spec/TraceValidate.tla, generated per trace by scripts/trace_to_tla.py)
 * replays the states and requires every step to be a legal ParleyChannel!Next transition.
 *
 * What is projected from where:
 *   server channel   -> server_tick, match_over, end_tick, forfeited, consec_missing,
 *                       canon_log, k_last, stalled, server_windows, used_windows,
 *                       issued_ckpts (via the view's issued records), best_ack, equiv_proven,
 *                       inbox_stall (the server's published-stall slots)
 *   client channels  -> sent, send_tick, k_acked, receipted, ckpts_recv, protested,
 *                       issued_acks, inbox_order, inbox_ack, inbox_inputs, snap_hold, inbox_mute
 *   DST view         -> server_receipted (union at snapshot emission), excused_ticks
 *                       (fixed at freeze time from the client's inbox state), witness_ticks,
 *                       connected, true_hash (the simulation's "TrueHash")
 *   DST queue + tx   -> net (set semantics: identical records collapse, purges applied)
 *   constants        -> judge_* (OPEN until the C Judge exists), byz_* (0 in the honest DST)
 */
#include "parley_trace.h"
#include "parley_inbox.h"
#include "parley_judge.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "parley_codec.h"
#include "parley_crypto.h"

/* ------------------------------------------------------------- utilities */
void sim_abort(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fflush(stdout);
  fprintf(stderr, "parley_sim: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
  abort();
}

const char *sim_player_name(uint8_t slot) {
  static const char *names[SIM_MAX_PLAYERS] = {"p1", "p2", "p3", "p4"};
  if (slot == PARLEY_SERVER_SLOT) return "server";
  if (slot >= SIM_MAX_PLAYERS) sim_abort("bad slot %u", slot);
  return names[slot];
}

uint64_t sim_rand(sim_world_t *w) {
  uint64_t x = w->rng;
  x ^= x >> 12u;
  x ^= x << 25u;
  x ^= x >> 27u;
  w->rng = x;
  return x * 2685821657736338717ULL;
}

int sim_flip(sim_world_t *w, double p) {
  if (p <= 0.0) return 0;
  return ((double)(sim_rand(w) >> 11u) / 9007199254740992.0) < p;
}

/* abstract command: the DST's clients send CmdForTick(t) as 'A'*8 (odd) / 'B'*8 (even) */
int sim_abs_entry(const uint8_t *e) {
  if (e[0] == PARLEY_LOG_NONE) return 0;
  if (e[0] == PARLEY_LOG_MISSING) return 1;
  const uint16_t n = (uint16_t)((uint16_t)e[1] | ((uint16_t)e[2] << 8));
  if (n != 8u) sim_abort("non-canonical command length %u", n);
  int a = 1, b = 1;
  for (uint16_t i = 0u; i < 8u; i++) {
    if (e[PARLEY_LOG_HDR + i] != (uint8_t)'A') a = 0;
    if (e[PARLEY_LOG_HDR + i] != (uint8_t)'B') b = 0;
  }
  if (a) return 2;
  if (b) return 3;
  sim_abort("non-canonical command bytes");
  return -1;
}

const char *sim_abs_cmd(int x) {
  switch (x) {
    case 0: return "NONE";
    case 1: return "MISSING";
    case 2: return "cA";
    default: return "cB";
  }
}

/* TrueHash(t) = t: the DST's state hash is a deterministic function of the tick */
void sim_true_hash_of(sim_world_t *w, uint32_t tick, uint8_t out[32]) {
  memcpy(out, w->true_hash[tick], 32u);
}

static int client_holds_chunk(const sim_world_t *w, uint8_t p, uint32_t chunk);

/* spec retxCkpts: a retransmission (tick < server tick) of a checkpoint the recipient already
 * holds is a ghost: the C still receives it, the spec's net never regains it */
int sim_msg_is_ghost(const sim_world_t *w, const sim_msg_t *m) {
  parley_checkpoint_t c;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((m->pkt[0] != PARLEY_MSG_CHECKPOINT) || (m->cls != PARLEY_DELIVERY_RELIABLE) || (m->to >= SIM_MAX_PLAYERS)) return 0;
  if ((parley_decode_frame(m->pkt, m->len, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) return 0;
  return (c.tick < w->srv->server_tick) && client_holds_chunk(w, m->to, c.chunk);
}

static int client_holds_chunk(const sim_world_t *w, uint8_t p, uint32_t chunk) {
  const parley_ring_t *r = &w->cli[p]->ckpts_recv;
  for (uint16_t i = 0u; i < r->len; i++) {
    parley_checkpoint_t c;
    uint8_t sig[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(parley_ring_at(r, (uint16_t)((r->head + i) % r->cap)), r->stride, &type, &msg, &n) == 0) &&
        (parley_decode_checkpoint(msg, n, &c, sig) == 0) && (c.chunk == chunk)) return 1;
  }
  return 0;
}

int sim_msg_is_net(const sim_msg_t *m) {
  if (m->cls == PARLEY_DELIVERY_INBOX) return 0;
  if (m->len < 1u) return 0;
  switch (m->pkt[0]) {
    case PARLEY_MSG_INPUT_WINDOW: case PARLEY_MSG_SNAPSHOT: case PARLEY_MSG_CHECKPOINT: case PARLEY_MSG_ACK:
      return 1;
    default: return 0;
  }
}

/* ------------------------------------------------------- string buffer */
typedef struct { char *buf; size_t len, cap; } sb_t;

static void sb_put(sb_t *s, const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  const int need = vsnprintf(NULL, 0u, fmt, ap);
  va_end(ap);
  if (need < 0) sim_abort("vsnprintf");
  if (s->len + (size_t)need + 1u > s->cap) {
    s->cap = (s->len + (size_t)need + 1u) * 2u;
    s->buf = (char *)realloc(s->buf, s->cap);
    if (s->buf == NULL) sim_abort("oom");
  }
  va_start(ap, fmt);
  (void)vsnprintf(s->buf + s->len, s->cap - s->len, fmt, ap);
  va_end(ap);
  s->len += (size_t)need;
}

/* ------------------------------------------------------ record rendering */
/* Window(p, b, w) == [kind |-> "WIN", signer |-> p, base |-> b, cmds |-> w] */
static void render_win(sb_t *sb, sim_world_t *w, const uint8_t *framed, size_t flen) {
  parley_input_window_t iw;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((parley_decode_frame(framed, flen, &type, &msg, &n) != 0) || (parley_decode_input_window(msg, n, w->g.session_id, &iw, sig) != 0)) sim_abort("bad window in net");
  sb_put(sb, "{\"kind\":\"WIN\",\"signer\":\"%s\",\"base\":%u,\"cmds\":[", sim_player_name(iw.slot), iw.base_tick);
  for (uint32_t i = 0u; i < iw.count; i++) {
    uint8_t e[PARLEY_LOG_HDR + PARLEY_MAX_CMD_BYTES];
    parley_memzero(e, sizeof(e));
    e[0] = PARLEY_LOG_PRESENT;
    e[1] = (uint8_t)(w->cfg.cmd_bytes & 0xFFu);
    e[2] = (uint8_t)(w->cfg.cmd_bytes >> 8);
    memcpy(e + PARLEY_LOG_HDR, iw.payload + i * (uint32_t)w->cfg.cmd_bytes, w->cfg.cmd_bytes);
    sb_put(sb, "%s\"%s\"", (i != 0u) ? "," : "", sim_abs_cmd(sim_abs_entry(e)));
  }
  sb_put(sb, "]}");
}

/* Snap(p, t, S, h) == [kind |-> "SNAP", to |-> p, tick |-> t, present |-> S, hash |-> h] */
static void render_snap(sb_t *sb, sim_world_t *w, const uint8_t *framed, size_t flen) {
  parley_snapshot_t s;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((parley_decode_frame(framed, flen, &type, &msg, &n) != 0) || (parley_decode_snapshot(msg, n, w->g.session_id, &s, sig) != 0)) sim_abort("bad snapshot in net");
  if (memcmp(s.state_hash, w->true_hash[s.tick], 32u) != 0) sim_abort("snapshot signs a non-true hash");
  sb_put(sb, "{\"kind\":\"SNAP\",\"to\":\"%s\",\"tick\":%u,\"present\":{\"set\":[", sim_player_name(s.slot), s.tick);
  int first = 1;
  for (uint32_t i = 0u; (i < 64u) && (i < s.ack_tick); i++) {
    if (((s.present_bitmap >> i) & 1u) != 0u) {
      sb_put(sb, "%s%u", first ? "" : ",", s.ack_tick - i);
      first = 0;
    }
  }
  sb_put(sb, "]},\"hash\":%u}", s.tick);
}

/* Commit(p, k, t_end, log_p) == [p |-> p, k |-> k, tick |-> t_end, entries |-> [t \in 1..t_end |-> log_p[t]]] */
static void render_commit(sb_t *sb, const sim_ckpt_rec_t *r, uint8_t p) {
  sb_put(sb, "{\"p\":\"%s\",\"k\":%u,\"tick\":%u,\"entries\":[", sim_player_name(p), r->chunk, r->tick);
  for (uint32_t t = 1u; t <= r->tick; t++) sb_put(sb, "%s\"%s\"", (t != 1u) ? "," : "", sim_abs_cmd(r->entry[p][t]));
  sb_put(sb, "]}");
}

/* Ckpt(k, t_end, P, C, h, fin) == [kind |-> "CKPT", chunk |-> k, tick |-> t_end, present |-> P,
 *                                   commits |-> C, hash |-> h, final |-> fin] */
static void render_ckpt(sb_t *sb, sim_world_t *w, const sim_ckpt_rec_t *r) {
  sb_put(sb, "{\"kind\":\"CKPT\",\"chunk\":%u,\"tick\":%u,\"present\":{", r->chunk, r->tick);
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    sb_put(sb, "%s\"%s\":{\"set\":[", (p != 0u) ? "," : "", sim_player_name(p));
    int first = 1;
    for (uint32_t t = 1u; t <= r->tick; t++) {
      if (parley_bitmap_test(r->present[p], t)) {
        sb_put(sb, "%s%u", first ? "" : ",", t);
        first = 0;
      }
    }
    sb_put(sb, "]}");
  }
  sb_put(sb, "},\"commits\":{");
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    sb_put(sb, "%s\"%s\":", (p != 0u) ? "," : "", sim_player_name(p));
    render_commit(sb, r, p);
  }
  sb_put(sb, "},\"hash\":%d,\"final\":%s}", r->hash, r->final ? "true" : "false");
}

const sim_ckpt_rec_t *sim_find_issued_by_framed(sim_world_t *w, const uint8_t *framed, size_t len) {
  for (size_t i = 0u; i < w->n_issued; i++) {
    if ((w->issued[i].framed_len == len) && (memcmp(w->issued[i].framed, framed, len) == 0)) return &w->issued[i];
  }
  sim_abort("checkpoint packet referenced but never issued (%zu bytes)", len);
  return NULL;
}

const sim_ckpt_rec_t *sim_find_issued_by_body(sim_world_t *w, const uint8_t *body, size_t len) {
  for (size_t i = 0u; i < w->n_issued; i++) {
    if ((w->issued[i].framed_len == len + 1u) && (memcmp(w->issued[i].framed + 1u, body, len) == 0)) return &w->issued[i];
  }
  sim_abort("checkpoint body referenced but never issued (%zu bytes)", len);
  return NULL;
}

/* CkptMsg(p, c) == [kind |-> "CKPT_MSG", to |-> p, ckpt |-> c] */
static void render_ckpt_msg(sb_t *sb, sim_world_t *w, uint8_t to, const uint8_t *framed, size_t flen) {
  parley_checkpoint_t c;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((parley_decode_frame(framed, flen, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) sim_abort("bad checkpoint in net");
  sb_put(sb, "{\"kind\":\"CKPT_MSG\",\"to\":\"%s\",\"ckpt\":", sim_player_name(to));
  render_ckpt(sb, w, sim_find_issued_by_framed(w, framed, flen));
  sb_put(sb, "}");
}

/* Ack(p, k, t_end, c, pr, h) == [kind |-> "ACK", signer |-> p, chunk |-> k, tick |-> t_end,
 *                                 commit |-> c, protest |-> pr, hash |-> h] */
static void render_ack_fields(sb_t *sb, sim_world_t *w, uint8_t signer, uint32_t chunk, uint32_t tick, uint8_t flags) {
  sb_put(sb, "{\"kind\":\"ACK\",\"signer\":\"%s\",\"chunk\":%u,\"tick\":%u,\"commit\":", sim_player_name(signer), chunk, tick);
  const sim_ckpt_rec_t *r = w->cur_ack_rec; /* the checkpoint this ack commits to (set by the caller) */
  if (r == NULL) sim_abort("ack without a checkpoint record");
  render_commit(sb, r, signer);
  /* ackHash == IF c.hash = TrueHash(c.tick) THEN c.hash ELSE "NONE": HAS_STATE_HASH is set
   * exactly when the client's local replay hash equalled the checkpoint's signed hash */
  sb_put(sb, ",\"protest\":%s,\"hash\":", (flags & PARLEY_ACK_FLAG_PROTEST) ? "true" : "false");
  if (flags & PARLEY_ACK_FLAG_HAS_STATE_HASH) sb_put(sb, "%u}", tick);
  else sb_put(sb, "-1}"); /* the spec's NO_HASH */
}

/* the record an ack for (signer, chunk) commits to: the one that signer actually received */
static const sim_ckpt_rec_t *ack_record(sim_world_t *w, uint8_t signer, uint32_t chunk, uint32_t tick) {
  parley_channel_t *cli = w->cli[signer];
  const parley_ring_t *r = &cli->ckpts_recv;
  for (uint16_t i = r->len; i > 0u; i--) { /* newest matching first */
    const uint8_t *framed = parley_ring_at(r, (uint16_t)((r->head + i - 1u) % r->cap));
    parley_checkpoint_t c;
    uint8_t sig[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(framed, r->stride, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) continue;
    if ((c.chunk == chunk) && (c.tick == tick)) return sim_find_issued_by_framed(w, framed, n + 1u);
  }
  sim_abort("ack for chunk %u from %s without a received record", chunk, sim_player_name(signer));
  return NULL;
}

static void render_ack_pkt(sb_t *sb, sim_world_t *w, const uint8_t *framed, size_t flen) {
  parley_ack_msg_t a;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  if ((parley_decode_frame(framed, flen, &type, &msg, &n) != 0) || (parley_decode_ack(msg, n, &a, sig) != 0)) sim_abort("bad ack in net");
  w->cur_ack_rec = ack_record(w, a.slot, a.chunk, a.tick);
  render_ack_fields(sb, w, a.slot, a.chunk, a.tick, a.flags);
}

/* ----------------------------------------------------------------- net */
static int msg_purged_by_action(sim_world_t *w, const char *action, const sim_msg_t *m, const parley_ack_msg_t *ak) {
  /* ServerRecvAck: net' = {m ∈ net : ¬(ACK ∧ signer = p ∧ chunk ≤ newKL)} — judged on the
   * rendered message's OWN chunk (a newer ack from the same player stays in net) */
  if ((strcmp(action, "ServerRecvAck") == 0) && (m->pkt[0] == PARLEY_MSG_ACK) && (ak != NULL) && (ak->slot == m->from)) {
    parley_ack_msg_t ax;
    uint8_t sig[PARLEY_SIG_SIZE], type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(m->pkt, m->len, &type, &msg, &n) == 0) && (parley_decode_ack(msg, n, &ax, sig) == 0) && (ax.chunk <= w->srv->k_last[m->from])) return 1;
  }
  /* PlayerRecvSnap: net' = net \ {m ∈ net : SNAP ∧ to = p ∧ tick ≤ s.tick} (in-order delivery makes this a no-op) */
  if (((strcmp(action, "PlayerRecvSnap") == 0) || (strcmp(action, "ByzPlayerFakeChallenge") == 0)) && (m->pkt[0] == PARLEY_MSG_SNAPSHOT) && (w->delivering != NULL)) {
    parley_snapshot_t s, d;
    uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(m->pkt, m->len, &type, &msg, &n) == 0) && (parley_decode_snapshot(msg, n, w->g.session_id, &s, s1) == 0) &&
        (parley_decode_frame(w->delivering->pkt, w->delivering->len, &type, &msg, &n) == 0) && (parley_decode_snapshot(msg, n, w->g.session_id, &d, s2) == 0)) {
      if ((d.slot == m->to) && (s.tick <= d.tick)) return 1; /* only snapshots addressed to the same player */
    }
  }
  return 0;
}

static void render_one_net_msg(sb_t *sb, sim_world_t *w, const sim_msg_t *m) {
  switch (m->pkt[0]) {
    case PARLEY_MSG_INPUT_WINDOW: render_win(sb, w, m->pkt, m->len); break;
    case PARLEY_MSG_SNAPSHOT: render_snap(sb, w, m->pkt, m->len); break;
    case PARLEY_MSG_CHECKPOINT: render_ckpt_msg(sb, w, m->to, m->pkt, m->len); break;
    case PARLEY_MSG_ACK: render_ack_pkt(sb, w, m->pkt, m->len); break;
    default: sim_abort("non-net message rendered");
  }
}

typedef struct { char **items; size_t n; } seen_t;
/* the last tick a framed InputWindowPacket covers (base + count - 1); 0 if malformed */
static int posted_last_tick(sim_world_t *w, const uint8_t *framed, size_t len, uint32_t *last) {
  uint8_t type, sig[PARLEY_SIG_SIZE];
  const uint8_t *msg;
  size_t n;
  parley_input_window_t iw;
  if ((parley_decode_frame(framed, len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_INPUT_WINDOW)) return 0;
  if (parley_decode_input_window(msg, n, w->g.session_id, &iw, sig) != 0) return 0;
  *last = iw.base_tick + iw.count - 1u;
  return 1;
}

/* emit a record once (set semantics), growing the seen list (cap items) as needed */
static void add_seen(seen_t *seen, size_t *cap, const char *rec, FILE *f) {
  for (size_t j = 0u; j < seen->n; j++) {
    if (strcmp(seen->items[j], rec) == 0) return;
  }
  if (seen->n >= *cap) {
    *cap = (seen->n + 1u) * 2u;
    seen->items = (char **)realloc(seen->items, *cap * sizeof(char *));
    if (seen->items == NULL) sim_abort("oom");
  }
  {
    const size_t n = strlen(rec) + 1u;
    seen->items[seen->n] = (char *)malloc(n);
    if (seen->items[seen->n] == NULL) sim_abort("oom");
    memcpy(seen->items[seen->n], rec, n);
  }
  fputs(seen->n ? "," : "", f);
  fputs(rec, f);
  seen->n++;
}

static void net_add(seen_t *seen, sim_world_t *w, FILE *f, const sim_msg_t *m, const char *action, const parley_ack_msg_t *ak) {
  if (!sim_msg_is_net(m) || msg_purged_by_action(w, action, m, ak)) return;
  sb_t sb = {0};
  render_one_net_msg(&sb, w, m);
  for (size_t j = 0u; j < seen->n; j++) {
    if (strcmp(seen->items[j], sb.buf) == 0) { free(sb.buf); return; } /* set semantics: identical record */
  }
  seen->items[seen->n++] = sb.buf;
  fputs(seen->n == 1u ? "" : ",", f);
  fputs(sb.buf, f);
}

/* net = set of distinct records over (DST net multiset ∪ staged tx), minus the action's purge */
static void write_net(sim_world_t *w, FILE *f, const char *action) {
  parley_ack_msg_t ak;
  parley_ack_msg_t *akp = NULL;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((w->delivering != NULL) && (w->delivering->pkt[0] == PARLEY_MSG_ACK)) {
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if (parley_decode_frame(w->delivering->pkt, w->delivering->len, &type, &msg, &n) == 0 && parley_decode_ack(msg, n, &ak, sig) == 0) akp = &ak;
  }
  seen_t seen = {0};
  seen.items = (char **)calloc(w->netlen + 256u, sizeof(char *));
  if (seen.items == NULL) sim_abort("oom");
  /* spec prunedNet: a newer SNAP to p (even one still staged in a tx ring) supersedes the
   * older undelivered SNAPs to p that linger in the registry (e.g. for a disconnected player) */
  uint32_t snap_max[SIM_MAX_PLAYERS];
  for (uint8_t p = 0u; p < SIM_MAX_PLAYERS; p++) snap_max[p] = 0u;
  for (size_t k = 0u; k < 1u + w->cfg.num_players; k++) {
    const parley_channel_t *ch = (k == 0u) ? w->srv : ((k - 1u) < w->cfg.num_players) ? w->cli[k - 1u] : NULL;
    if (ch == NULL) continue;
    const parley_ring_t *r = &ch->tx;
    for (uint16_t i = 0u; i < r->len; i++) {
      const uint8_t *e = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
      uint8_t type;
      const uint8_t *msg;
      size_t n;
      parley_snapshot_t s;
      uint8_t ssig[PARLEY_SIG_SIZE];
      /* (a snapshot staged for a player the server holds back is never sent: it supersedes nothing) */
      if ((e[0] < SIM_MAX_PLAYERS) && !w->snap_hold[e[0]] && (e[4] == PARLEY_MSG_SNAPSHOT) &&
          (parley_decode_frame(e + 4u, (size_t)((uint16_t)e[2] | ((uint16_t)e[3] << 8)), &type, &msg, &n) == 0) &&
          (parley_decode_snapshot(msg, n, w->g.session_id, &s, ssig) == 0) && (s.tick > snap_max[e[0]])) snap_max[e[0]] = s.tick;
    }
  }
  fputs("\"net\":{\"set\":[", f);
  for (size_t k = 0u; k < w->netlen; k++) {
    const sim_msg_t *m = &w->net[k];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    parley_snapshot_t s;
    uint8_t msig[PARLEY_SIG_SIZE];
    if ((m->pkt[0] == PARLEY_MSG_SNAPSHOT) && (m->to < SIM_MAX_PLAYERS) &&
        (parley_decode_frame(m->pkt, m->len, &type, &msg, &n) == 0) && (parley_decode_snapshot(msg, n, w->g.session_id, &s, msig) == 0) &&
        (s.tick < snap_max[m->to])) continue; /* superseded */
    net_add(&seen, w, f, m, action, akp);
  }
  /* staged: everything still in a channel's tx queue is already in the spec's net */
  const parley_channel_t *insts[1u + SIM_MAX_PLAYERS];
  insts[0] = w->srv;
  for (uint8_t i = 0u; i < SIM_MAX_PLAYERS; i++) insts[1u + i] = (i < w->cfg.num_players) ? w->cli[i] : NULL;
  for (size_t k = 0u; k < 1u + w->cfg.num_players; k++) {
    const parley_channel_t *ch = insts[k];
    if (ch == NULL) continue;
    const parley_ring_t *r = &ch->tx;
    for (uint16_t i = 0u; i < r->len; i++) {
      const uint8_t *e = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
      sim_msg_t tmp;
      tmp.to = e[0];
      tmp.from = (ch == w->srv) ? PARLEY_SERVER_SLOT : ch->cfg.my_slot;
      tmp.cls = e[1];
      tmp.len = (uint16_t)((uint16_t)e[2] | ((uint16_t)e[3] << 8));
      memcpy(tmp.pkt, e + 4u, tmp.len);
      if (sim_msg_is_ghost(w, &tmp)) continue; /* spec retxCkpts leaves it out of net */
      /* ByzServerWithholdSnap: a snapshot to a held player is never sent (stage_tx_pkt drops it) */
      if ((tmp.pkt[0] == PARLEY_MSG_SNAPSHOT) && (tmp.to < SIM_MAX_PLAYERS) && w->snap_hold[tmp.to]) continue;
      /* spec retxCkpts(p) is empty once withheld[p]: a retransmission (tick < server tick) to a
       * withheld player never enters net either (stage_tx_pkt drops it; the tx scan must agree) */
      if ((tmp.cls == PARLEY_DELIVERY_RELIABLE) && (tmp.pkt[0] == PARLEY_MSG_CHECKPOINT) && (tmp.to < SIM_MAX_PLAYERS) && (w->suppress_ckpt[tmp.to] != 0u)) {
        parley_checkpoint_t pc;
        uint8_t psig[PARLEY_SIG_SIZE], ptype;
        const uint8_t *pmsg;
        size_t pn;
        if ((parley_decode_frame(tmp.pkt, tmp.len, &ptype, &pmsg, &pn) == 0) && (parley_decode_checkpoint(pmsg, pn, &pc, psig) == 0) && (pc.tick < w->srv->server_tick)) continue;
      }
      net_add(&seen, w, f, &tmp, action, akp);
    }
  }
  fputs("]}", f);
  for (size_t j = 0u; j < seen.n; j++) free(seen.items[j]);
  free(seen.items);
}

/* ------------------------------------------------------------- state */
static void write_log(FILE *f, const parley_channel_t *ch, const parley_ring_t *log, uint32_t row) {
  fputc('[', f);
  for (uint32_t t = 1u; t <= ch->cfg.max_ticks; t++) fprintf(f, "%s\"%s\"", (t != 1u) ? "," : "", sim_abs_cmd(sim_abs_entry(parley_log_at(ch, log, row, t))));
  fputc(']', f);
}

static void write_tick_set(FILE *f, const uint8_t *bm, uint32_t max_ticks) {
  fputs("{\"set\":[", f);
  int first = 1;
  for (uint32_t t = 1u; t <= max_ticks; t++) {
    if (parley_bitmap_test(bm, t)) {
      fprintf(f, "%s%u", first ? "" : ",", t);
      first = 0;
    }
  }
  fputs("]}", f);
}

static void write_windows(FILE *f, sim_world_t *w, const parley_ring_t *r) {
  fputs("{\"set\":[", f);
  for (uint16_t i = 0u; i < r->len; i++) {
    sb_t sb = {0};
    render_win(&sb, w, parley_ring_at(r, (uint16_t)((r->head + i) % r->cap)), r->stride);
    fputs(i ? "," : "", f);
    fputs(sb.buf, f);
    free(sb.buf);
  }
  fputs("]}", f);
}

static void write_ack_or_none(FILE *f, sim_world_t *w, const parley_ack_t *a) {
  if ((a == NULL) || !a->valid) {
    fputs("{\"kind\":\"NONE\"}", f);
    return;
  }
  sb_t sb = {0};
  w->cur_ack_rec = ack_record(w, a->slot, a->chunk, a->tick);
  render_ack_fields(&sb, w, a->slot, a->chunk, a->tick, a->flags);
  fputs(sb.buf, f);
  free(sb.buf);
}

/* inbox_order[p] as the spec sees it: a challenge posted by p dominates; otherwise a stall
 * the server has published counts (ServerPublishStall sets STALL_FIRST) even before the client
 * has received it; ServerRecvAck clears the published stall. */
/* TAllow(kl) = max(Warmup, K * (kl + U)) (spec) */
static uint32_t spec_t_allow(const parley_config_t *c, uint32_t kl) {
  const uint32_t t = c->checkpoint_interval * (kl + c->max_unacked_chunks);
  return (t > c->warmup_ticks) ? t : c->warmup_ticks;
}

/* ChallengeValid(p, kl) (spec): the challenge on record claimed a chunk >= kl and attached a
 * server-signed snapshot past T_allow of the claimed chunk */
static int spec_challenge_valid(sim_world_t *w, uint8_t p, uint32_t kl) {
  uint8_t type, slot, sid[PARLEY_SESSION_ID_SIZE], snap[PARLEY_CHALLENGE_SNAP_SIZE], sig[PARLEY_SIG_SIZE];
  const uint8_t *msg;
  size_t n;
  uint32_t k, tick;
  if (!w->inbox->has_challenge[p] || (parley_decode_frame(w->inbox->challenge[p], w->inbox->challenge_len[p], &type, &msg, &n) != 0) ||
      (type != PARLEY_MSG_CHALLENGE) || (parley_decode_challenge(msg, n, &slot, sid, &k, &tick, snap, sig) != 0)) return 0;
  return (k >= kl) && (tick > spec_t_allow(&w->cfg, k));
}

static const char *spec_inbox_order(sim_world_t *w, uint8_t p) {
  if (w->cli[p]->inbox_order == PARLEY_INBOX_CHALLENGE_FIRST) return "CHALLENGE_FIRST";
  parley_stall_msg_t st;
  uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  const uint8_t *fr = parley_ring_at(&w->srv->inbox_stall, p);
  if (!w->fake_stall[p] && (parley_decode_frame(fr, w->srv->inbox_stall.stride, &type, &msg, &n) == 0) && (type == PARLEY_MSG_STALL) && (parley_decode_stall(msg, n, &st, s1, s2) == 0)) return "STALL_FIRST";
  return "NONE";
}

void sim_trace_emit(sim_world_t *w, const char *action) {
  FILE *f = w->out;
  const parley_channel_t *srv = w->srv;
  const uint8_t N = w->cfg.num_players;
  fprintf(f, "{\"action\":\"%s\",\"state\":{", action);
  fprintf(f, "\"server_tick\":%u,\"match_over\":%s,\"end_tick\":%u,", srv->server_tick, srv->match_over ? "true" : "false", srv->end_tick);
  fputs("\"forfeited\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), srv->forfeited[p] ? "true" : "false");
  fputs("},\"consec_missing\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%u", p ? "," : "", sim_player_name(p), srv->consec_missing[p]);
  fputs("},\"canon_log\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_log(f, srv, &srv->canon_log, p);
  }
  fputs("},\"k_last\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%u", p ? "," : "", sim_player_name(p), srv->k_last[p]);
  fputs("},\"stalled\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), srv->stalled[p] ? "true" : "false");
  fputs("},\"server_windows\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_windows(f, w, &srv->server_windows[p]);
  }
  fputs("},\"used_windows\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_windows(f, w, &srv->used_windows[p]);
  }
  fputs("},\"server_receipted\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_tick_set(f, w->receipted[p], w->cfg.max_ticks);
  }
  fputs("},\"issued_ckpts\":{\"set\":[", f);
  for (size_t i = 0u; i < w->n_issued; i++) {
    sb_t sb = {0};
    render_ckpt(&sb, w, &w->issued[i]);
    fputs(i ? "," : "", f);
    fputs(sb.buf, f);
    free(sb.buf);
  }
  fputs("]},\"best_ack\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_ack_or_none(f, w, &srv->best_ack[p]);
  }
  fprintf(f, "},\"server_gone\":%s", w->server_gone ? "true" : "false");
  /* clients */
  fputs(",\"sent\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_log(f, w->cli[p], &w->cli[p]->sent, 0u);
  }
  fputs("},\"send_tick\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%u", p ? "," : "", sim_player_name(p), w->cli[p]->send_tick);
  fputs("},\"k_acked\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%u", p ? "," : "", sim_player_name(p), w->cli[p]->k_acked);
  fputs("},\"connected\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->connected[p] ? "true" : "false");
  fputs("},\"receipted\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_tick_set(f, w->cli[p]->receipted_bits, w->cfg.max_ticks);
  }
  fputs("},\"ckpts_recv\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":{\"set\":[", p ? "," : "", sim_player_name(p));
    const parley_ring_t *r = &w->cli[p]->ckpts_recv;
    for (uint16_t i = 0u; i < r->len; i++) {
      const uint8_t *framed = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
      parley_checkpoint_t c;
      uint8_t sig[PARLEY_SIG_SIZE];
      uint8_t type;
      const uint8_t *msg;
      size_t n;
      if ((parley_decode_frame(framed, r->stride, &type, &msg, &n) != 0) || (parley_decode_checkpoint(msg, n, &c, sig) != 0)) sim_abort("bad checkpoint in ckpts_recv");
      sb_t sb = {0};
      render_ckpt(&sb, w, sim_find_issued_by_framed(w, framed, n + 1u));
      fputs(i ? "," : "", f);
      fputs(sb.buf, f);
      free(sb.buf);
    }
    fputs("]}", f);
  }
  fputs("},\"protested\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->cli[p]->protested ? "true" : "false");
  fputs("},\"issued_acks\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":{\"set\":[", p ? "," : "", sim_player_name(p));
    for (uint8_t i = 0u; i < w->cli[p]->issued_acks_len; i++) {
      sb_t sb = {0};
      w->cur_ack_rec = ack_record(w, w->cli[p]->issued_acks[i].slot, w->cli[p]->issued_acks[i].chunk, w->cli[p]->issued_acks[i].tick);
      render_ack_fields(&sb, w, w->cli[p]->issued_acks[i].slot, w->cli[p]->issued_acks[i].chunk, w->cli[p]->issued_acks[i].tick, w->cli[p]->issued_acks[i].flags);
      fputs(i ? "," : "", f);
      fputs(sb.buf, f);
      free(sb.buf);
    }
    fputs("]}", f);
  }
  fputs("},\"equiv_proven\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), srv->equiv_proven[p] ? "true" : "false");
  fputs("},", f);
  write_net(w, f, action);
  /* inbox_stall[p]: the server's published-stall slot holds the embedded Checkpoint record (or NoCkpt) */
  fputs(",\"inbox_stall\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    const uint8_t *fr = parley_ring_at(&srv->inbox_stall, p);
    parley_stall_msg_t st;
    uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if (!w->fake_stall[p] && (parley_decode_frame(fr, srv->inbox_stall.stride, &type, &msg, &n) == 0) && (type == PARLEY_MSG_STALL) && (parley_decode_stall(msg, n, &st, s1, s2) == 0)) {
      sb_t sb = {0};
      render_ckpt(&sb, w, sim_find_issued_by_body(w, msg + 41u, n - 41u - PARLEY_SIG_SIZE));
      fputs(sb.buf, f);
      free(sb.buf);
    } else {
      fputs("{\"kind\":\"NONE\"}", f);
    }
  }
  /* inbox_order[p]: the inbox's total order. A challenge posted by p dominates; otherwise
   * a stall the server has published (spec: ServerPublishStall sets STALL_FIRST) counts even
   * before the client has received it; ServerRecvAck clears the published stall. */
  fputs("},\"inbox_order\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":\"%s\"", p ? "," : "", sim_player_name(p), spec_inbox_order(w, p));
  /* inbox_chal[p]: the challenge on record, ChalRec(k, tick), from the client's own record of
   * what it posted (set in the posting step, like inbox_order; the mock inbox sees the packet
   * only when the tx ring is drained) */
  fputs("},\"inbox_chal\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    if (w->cli[p]->inbox_order == PARLEY_INBOX_CHALLENGE_FIRST) fprintf(f, "{\"kind\":\"CHAL\",\"k\":%u,\"tick\":%u}", w->cli[p]->chal_k, w->cli[p]->chal_tick);
    else fputs("{\"kind\":\"NONE\"}", f);
  }
  fputs("},\"inbox_ack\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_ack_or_none(f, w, &w->cli[p]->inbox_ack[p]);
  }
  /* inbox_inputs[p]: the windows p posted to the inbox IN TIME (spec: posted before the tick
   * they were sent for was processed; a late post is no evidence and is not kept), as plain
   * windows. Source: the board, plus a post still in the client's tx ring (staged at the next
   * drain) -- the post is made in the step that sends the window. */
  fputs("},\"inbox_inputs\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":{\"set\":[", p ? "," : "", sim_player_name(p));
    seen_t seen = {0};
    seen.items = (char **)calloc(w->inbox->n_posted[p] + 8u, sizeof(char *));
    if (seen.items == NULL) sim_abort("oom");
    size_t cap = w->inbox->n_posted[p] + 8u;
    for (uint8_t i = 0u; i < w->inbox->n_posted[p]; i++) {
      uint32_t last_tick;
      if (!posted_last_tick(w, w->inbox->posted[p][i], w->inbox->posted_len[p][i], &last_tick) || (w->inbox->posted_tick[p][i] >= last_tick)) continue; /* late */
      sb_t sb = {0};
      render_win(&sb, w, w->inbox->posted[p][i], w->inbox->posted_len[p][i]);
      add_seen(&seen, &cap, sb.buf, f);
      free(sb.buf);
    }
    {
      const parley_ring_t *r = &w->cli[p]->tx;
      for (uint16_t i = 0u; i < r->len; i++) {
        const uint8_t *e = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
        uint32_t last_tick;
        if ((e[0] != PARLEY_SERVER_SLOT) || (e[1] != PARLEY_DELIVERY_INBOX) || (e[4] != PARLEY_MSG_INPUT_WINDOW)) continue;
        if (!posted_last_tick(w, e + 4u, (size_t)((uint16_t)e[2] | ((uint16_t)e[3] << 8)), &last_tick) || (srv->server_tick >= last_tick)) continue; /* late */
        sb_t sb = {0};
        render_win(&sb, w, e + 4u, (size_t)((uint16_t)e[2] | ((uint16_t)e[3] << 8)));
        add_seen(&seen, &cap, sb.buf, f);
        free(sb.buf);
      }
    }
    for (size_t i = 0u; i < seen.n; i++) free(seen.items[i]);
    free(seen.items);
    fputs("]}", f);
  }
  fputs("},\"witness_ticks\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_tick_set(f, w->witness[p], w->cfg.max_ticks);
  }
  fputs("},\"excused_ticks\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":", p ? "," : "", sim_player_name(p));
    write_tick_set(f, w->excused[p], w->cfg.max_ticks);
  }
  /* the Judge: judge_state, settled, settled_forfeit, tail_judged, judged_k_last,
   * server_slashed as the last JudgeSettle / JudgeTimeoutVoid left them (OPEN before) */
  fprintf(f, "},\"judge_state\":\"%s\",\"settled\":{", parley_judge_state_str((parley_judge_state_t)w->jres.state));
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":[", p ? "," : "", sim_player_name(p));
    const size_t stride = w->srv->canon_log.stride;
    for (uint32_t t = 1u; t <= w->cfg.max_ticks; t++) {
      const uint8_t *e = w->jsettled + ((size_t)p * w->cfg.max_ticks + (t - 1u)) * stride;
      fprintf(f, "%s\"%s\"", (t != 1u) ? "," : "", sim_abs_cmd(sim_abs_entry(e)));
    }
    fputc(']', f);
  }
  fputs("},\"settled_forfeit\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->jres.settled_forfeit[p] ? "true" : "false");
  /* tail_judged[p]: the windows the Judge accepted as p's tail (indices into the case) */
  fputs("},\"tail_judged\":{", f);
  for (uint8_t p = 0u; p < N; p++) {
    fprintf(f, "%s\"%s\":{\"set\":[", p ? "," : "", sim_player_name(p));
    if (w->jcase != NULL) {
      const parley_judge_player_evidence_t *e = &w->jcase->players[p];
      for (uint8_t i = 0u; i < w->jres.tail_len[p]; i++) {
        sb_t sb = {0};
        const uint8_t idx = w->jres.tail_idx[p][i];
        if (idx >= e->n_used) sim_abort("bad tail index");
        render_win(&sb, w, e->used_windows[idx], e->used_lens[idx]);
        fputs(i ? "," : "", f);
        fputs(sb.buf, f);
        free(sb.buf);
      }
    }
    fputs("]}", f);
  }
  fputs("},\"judged_k_last\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%u", p ? "," : "", sim_player_name(p), w->jres.judged_k_last[p]);
  fprintf(f, "},\"server_slashed\":%s,\"withheld\":{", w->jres.server_slashed ? "true" : "false");
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->withheld[p] ? "true" : "false");
  fputs("},\"snap_hold\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->snap_hold[p] ? "true" : "false");
  fputs("},\"inbox_mute\":{", f);
  for (uint8_t p = 0u; p < N; p++) fprintf(f, "%s\"%s\":%s", p ? "," : "", sim_player_name(p), w->inbox_mute[p] ? "true" : "false");
  fprintf(f, "},\"byz_ops\":%u,\"byz_p_ops\":%u}}\n", w->byz_ops, w->byz_p_ops);
  w->steps++;
}

/* --------------------------------------------------------------- sink */
void sim_register_issued(sim_world_t *w, const parley_channel_t *srv) {
  if (srv->last_ckpt_chunk == 0u) return;
  if ((w->n_issued != 0u) && (w->issued[w->n_issued - 1u].chunk >= srv->last_ckpt_chunk)) return;
  /* real checkpoints are issued in order; alt (equivocating) records share a chunk with their real one */
  size_t n_real = 0u;
  for (size_t i = 0u; i < w->n_issued; i++) if (w->issued[i].hash != -2) n_real++;
  if (srv->last_ckpt_chunk != (uint32_t)n_real + 1u) sim_abort("checkpoints issued out of order");
  if (w->n_issued >= SIM_MAX_ISSUED) sim_abort("too many checkpoints");
  sim_ckpt_rec_t *r = &w->issued[w->n_issued++];
  r->hash = (int32_t)srv->server_tick;
  r->chunk = srv->last_ckpt_chunk;
  r->tick = srv->server_tick;
  const parley_ring_t *rings = &srv->issued_ckpts;
  parley_checkpoint_t c;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  /* is_final, tick and the exact wire packet come from the newest issued packet */
  r->final = 0u;
  r->framed_len = 0u;
  if (parley_decode_frame(parley_ring_at(rings, (uint16_t)((rings->head + rings->len - 1u) % rings->cap)), rings->stride, &type, &msg, &n) == 0 &&
      parley_decode_checkpoint(msg, n, &c, sig) == 0 && c.chunk == r->chunk) {
    r->final = c.is_final;
    r->tick = c.tick;
    r->framed_len = (uint16_t)(n + 1u);
    memcpy(r->framed, msg - 1u, n + 1u);
  } else {
    sim_abort("newest issued packet does not match last_ckpt_chunk");
  }
  parley_memzero(r->present, sizeof(r->present));
  const uint32_t t_start = (r->chunk - 1u) * w->cfg.checkpoint_interval + 1u; /* present = the wire's per-chunk bitmap */
  /* entries are what the (path-dependent) chain binds: earlier chunks exactly as the previous
   * REAL record committed them, this chunk from the current canonical log */
  const sim_ckpt_rec_t *prev = NULL;
  for (size_t i = w->n_issued - 1u; i > 0u; i--) { /* entries before r */
    if (w->issued[i - 1u].hash != -2) { prev = &w->issued[i - 1u]; break; }
  }
  for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
    for (uint32_t t = 1u; t <= r->tick; t++) {
      if (t < t_start) {
        if ((prev == NULL) || (prev->tick < t)) sim_abort("chain snapshot without a previous record");
        r->entry[p][t] = prev->entry[p][t];
        continue;
      }
      const int x = sim_abs_entry(parley_log_at(srv, &srv->canon_log, p, t));
      r->entry[p][t] = (uint8_t)x;
      if ((x >= 2) && (t >= t_start)) parley_bitmap_set(r->present[p], t);
    }
  }
}

sim_ckpt_rec_t *sim_register_alt(sim_world_t *w, sim_ckpt_rec_t *real, const uint8_t *framed, size_t len) {
  if (w->n_issued >= SIM_MAX_ISSUED) sim_abort("too many checkpoints");
  sim_ckpt_rec_t *r = &w->issued[w->n_issued++];
  *r = *real;
  r->alt_registered = 0u;
  real->alt_registered = 1u;
  r->hash = -2; /* ALT_HASH: the spec's distinct model value for an equivocating checkpoint */
  r->framed_len = (uint16_t)len;
  memcpy(r->framed, framed, len);
  return r;
}

void sim_trace_sink(void *ctx, const void *obj, const char *action, const char *file, int line) {
  (void)file;
  (void)line;
  sim_world_t *w = (sim_world_t *)ctx;
  const parley_channel_t *ch = (const parley_channel_t *)obj;
  if (w->suppress_sink) return; /* a composed step (witness_send) emits its own state line */
  w->sink_fired = 1;
  snprintf(w->last_action, sizeof(w->last_action), "%s", action);
  if (strcmp(action, "Init") == 0) return; /* the harness emits the whole-system Init state itself */
  if (strcmp(action, "ServerAdvanceTick") == 0) {
    const parley_channel_t *srv = (const parley_channel_t *)ch;
    const uint32_t t = srv->server_tick;
    sim_register_issued(w, srv);
    /* snapshots emitted at this tick: cadence or frozen (spec snapMsgs) */
    for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
      if (((t % w->cfg.snapshot_every_ticks) == 0u) || srv->stalled[p]) {
        for (uint32_t tt = 1u; tt <= t; tt++) {
          if (parley_log_state(srv, &srv->canon_log, p, tt) == PARLEY_LOG_PRESENT) parley_bitmap_set(w->receipted[p], tt);
        }
      }
    }
    /* excused_ticks'[p]: frozen under a legitimately published stall (evaluated with the
     * client's inbox state, which this action leaves unchanged) */
    if (w->cfg.stall_publication != PARLEY_STALL_NONE) {
      for (uint8_t p = 0u; p < w->cfg.num_players; p++) {
        if (!srv->stalled[p]) continue;
        const uint32_t kd = srv->k_last[p] + 1u;
        const uint8_t *fr = parley_ring_at(&srv->inbox_stall, p);
        parley_stall_msg_t st;
        uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
        uint8_t type;
        const uint8_t *msg;
        size_t n;
        const int published = !w->fake_stall[p] && (parley_decode_frame(fr, srv->inbox_stall.stride, &type, &msg, &n) == 0) && (type == PARLEY_MSG_STALL) &&
                              (parley_decode_stall(msg, n, &st, s1, s2) == 0) && (st.k_due == kd);
        /* unchallenged: STALL_FIRST, or a challenge on record that is not valid for this stall
         * (a bare challenge neither slashes nor un-excuses) */
        const int stall_first = strcmp(spec_inbox_order(w, p), "STALL_FIRST") == 0;
        const int bare_challenge = (w->cli[p]->inbox_order == PARLEY_INBOX_CHALLENGE_FIRST) && !spec_challenge_valid(w, p, kd - 1u);
        const int has_ack = w->cli[p]->inbox_ack[p].valid && (w->cli[p]->inbox_ack[p].chunk >= kd);
        if (published && (stall_first || bare_challenge) && !has_ack) parley_bitmap_set(w->excused[p], t);
      }
    }
  }
  sim_trace_emit(w, action);
}
