/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_channel_actions.c — the protocol actions, transcribed 1:1 from
 * spec/ParleyChannel.tla. One public call == exactly one TLA+ Next action (or a legal
 * stutter), so DST traces of this core replay against the spec (PARLEY_TRACE_TLA).
 *
 * Conventions
 *   - A modeled precondition the ACTOR can observe is enforced: the call returns
 *     PARLEY_ERR_PRECONDITION and changes nothing (the action is disabled, as in the spec).
 *   - A precondition that references ANOTHER participant's private state (the spec reads
 *     whole-system state: "connected honest players have already sent tick t", "the client
 *     has a heartbeat on record", "pending inbox acks were delivered") is an obligation on
 *     the host / DST harness, documented at the action. The core never fabricates it.
 *   - The core may be STRICTER than the spec (ignore a malformed message the spec would
 *     accept): a stutter is always a legal spec behavior, so strictness never breaks replay.
 *   - PARLEY_INVARIANT(...) after every step is the runtime-invariant check (parley_base.h).
 *   - Actions are atomic: all checks precede the first mutation, or mutations roll back.
 */
#include "parley_channel.h"

#include <string.h>

#include "parley_codec.h"
#include "parley_crypto.h"
#include "parley_invariants.h"

/* ------------------------------------------------------------- helpers -- */
static int role_is(const parley_channel_t *ch, parley_role_t r) { return (ch != NULL) && (ch->cfg.role == r); }
static uint32_t K_(const parley_channel_t *ch) { return ch->cfg.checkpoint_interval; }
static uint32_t U_(const parley_channel_t *ch) { return ch->cfg.max_unacked_chunks; }
static uint32_t D_(const parley_channel_t *ch) { return ch->cfg.forfeit_timeout_ticks; }

/* TAllow(kl) == MAX2(Warmup, K * (kl + U)) */
static uint32_t t_allow(const parley_channel_t *ch, uint32_t kl) {
  const uint32_t t = K_(ch) * (kl + U_(ch));
  return (t > ch->cfg.warmup_ticks) ? t : ch->cfg.warmup_ticks;
}
/* ChunkOf(t) == ((t - 1) \div K) + 1 */
static uint32_t chunk_of(const parley_channel_t *ch, uint32_t t) { return ((t - 1u) / K_(ch)) + 1u; }

static void digest_of(parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t out[PARLEY_DIGEST_SIZE]) {
  parley_keccak256_ctx_t c;
  parley_hash32_t h;
  parley_keccak256_init(&c);
  parley_keccak256_update(&c, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  const char *k = parley_sign_kind_str(kind);
  parley_keccak256_update(&c, k, strlen(k));
  parley_keccak256_update(&c, body, n);
  parley_keccak256_final(&c, &h);
  memcpy(out, h.b, PARLEY_DIGEST_SIZE);
}

static int sign_as(const parley_channel_t *ch, parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t sig[PARLEY_SIG_SIZE]) {
  uint8_t dg[PARLEY_DIGEST_SIZE];
  digest_of(kind, body, n, dg);
  return parley_sign(sig, ch->my_secret, dg);
}

/* verify a signature made by `slot` (a player slot or PARLEY_SERVER_SLOT) */
static int verify_from(const parley_channel_t *ch, uint8_t slot, const uint8_t sig[PARLEY_SIG_SIZE],
                       parley_sign_kind_t kind, const uint8_t *body, size_t n) {
  uint8_t dg[PARLEY_DIGEST_SIZE];
  digest_of(kind, body, n, dg);
  if (slot == PARLEY_SERVER_SLOT) return parley_verify(sig, dg, ch->genesis.server_pubkey);
  if (slot >= ch->cfg.num_players) return 0;
  return parley_verify(sig, dg, ch->genesis.players[slot].session_pubkey);
}

/* log entries: [state u8][len u16 LE][cmd...] */
static void log_set(uint8_t *e, uint8_t state, const uint8_t *cmd, size_t len) {
  e[0] = state;
  e[1] = (uint8_t)(len & 0xFFu);
  e[2] = (uint8_t)(len >> 8);
  if (len != 0u) memcpy(e + PARLEY_LOG_HDR, cmd, len);
}
static uint16_t log_len(const uint8_t *e) { return (uint16_t)((uint16_t)e[1] | ((uint16_t)e[2] << 8)); }
static const uint8_t *log_cmd(const uint8_t *e) { return e + PARLEY_LOG_HDR; }

static void emit_ev(parley_channel_t *ch, uint8_t kind, uint8_t slot, uint32_t a, uint32_t b,
                    const uint8_t hash[PARLEY_DIGEST_SIZE]) {
  if (ch->evt_len >= PARLEY_EVT_RING) return; /* informational only */
  parley_event_t *e = &ch->events[(ch->evt_head + ch->evt_len) % PARLEY_EVT_RING];
  e->kind = kind;
  e->slot = slot;
  e->a = a;
  e->b = b;
  if (hash != NULL) memcpy(e->hash, hash, PARLEY_DIGEST_SIZE); else parley_memzero(e->hash, PARLEY_DIGEST_SIZE);
  ch->evt_len++;
}

/* tx queue entries: [to u8][delivery u8][len u16 LE][framed packet] */
static size_t tx_free(const parley_channel_t *ch) { return (size_t)(ch->tx.cap - ch->tx.len); }

static int tx_push_raw(parley_channel_t *ch, uint8_t to, parley_delivery_t d, const uint8_t *framed, size_t framed_len) {
  if ((framed == NULL) || (framed_len == 0u) || (framed_len + 4u > ch->tx.stride) || (tx_free(ch) == 0u)) return PARLEY_ERR_FULL;
  uint8_t *slot = parley_ring_push_slot(&ch->tx);
  slot[0] = to;
  slot[1] = (uint8_t)d;
  slot[2] = (uint8_t)(framed_len & 0xFFu);
  slot[3] = (uint8_t)((framed_len >> 8) & 0xFFu);
  memcpy(slot + 4u, framed, framed_len);
  return PARLEY_OK;
}

static int tx_push_frame(parley_channel_t *ch, uint8_t to, parley_delivery_t d, parley_msg_type_t type,
                         const uint8_t *msg, size_t msg_len) {
  uint8_t framed[1u + 14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE];
  if (msg_len + 1u > sizeof(framed)) return PARLEY_ERR_FULL;
  const size_t n = parley_encode_frame(type, msg, msg_len, framed, sizeof(framed));
  if (n == 0u) return PARLEY_ERR_ARG;
  return tx_push_raw(ch, to, d, framed, n);
}

/* ring push that evicts the oldest element when full (evidence rings are bounded by design) */
static uint8_t *ring_push_evict(parley_ring_t *r, size_t len) {
  if (len > r->stride) return NULL;
  if (r->len >= r->cap) (void)parley_ring_pop_oldest(r);
  return parley_ring_push_slot(r);
}

#define STEP_INVARIANTS(ch) PARLEY_INVARIANT(parley_inv_type_ok(ch) && parley_inv_rings_ok(ch) && parley_inv_step_ok(ch))

/* ---------------------------------------------------------------------- --
 *  Window views: stored windows are framed wire packets; decoded on demand.
 * ------------------------------------------------------------------------ */
typedef struct {
  uint32_t base;
  uint8_t count;
  const uint8_t *payload; /* points into the stored packet */
  uint16_t payload_len;
  uint32_t newest;
} win_view_t;

static int win_view(const parley_channel_t *ch, const uint8_t *framed, size_t framed_len, win_view_t *v) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_input_window_t w;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((framed == NULL) || (parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_INPUT_WINDOW)) return -1;
  if (parley_decode_input_window(msg, n, ch->genesis.session_id, &w, sig) != 0) return -1;
  v->base = w.base_tick;
  v->count = w.count;
  v->payload = msg + 14u; /* wire: session_id_short(8) slot(1) base_tick(4) count(1) payload */
  v->payload_len = w.payload_len;
  v->newest = w.base_tick + (uint32_t)w.count - 1u;
  return 0;
}

/* cmd bytes of tick t inside a window (fixed or variable-length mode) */
static int win_cmd_at(const parley_channel_t *ch, const win_view_t *v, uint32_t t, const uint8_t **out, uint16_t *len) {
  if ((t < v->base) || (t >= v->base + (uint32_t)v->count)) return -1;
  const uint32_t idx = t - v->base;
  if (ch->cfg.cmd_bytes > 0u) {
    *out = v->payload + idx * (uint32_t)ch->cfg.cmd_bytes;
    *len = ch->cfg.cmd_bytes;
    return 0;
  }
  uint32_t off = 0u;
  for (uint32_t i = 0u; i <= idx; i++) {
    if (off + 2u > v->payload_len) return -1;
    const uint16_t l = (uint16_t)((uint16_t)v->payload[off] | ((uint16_t)v->payload[off + 1u] << 8));
    off += 2u;
    if (off + l > v->payload_len) return -1;
    if (i == idx) {
      *out = v->payload + off;
      *len = l;
      return 0;
    }
    off += l;
  }
  return -1;
}

static int log_matches_cmd(const uint8_t *log_entry, const uint8_t *c, uint16_t l) {
  if (log_entry[0] != PARLEY_LOG_PRESENT) return 0;
  const uint16_t ll = log_len(log_entry);
  if (ll != l) return 0;
  return (ll == 0u) || (memcmp(c, log_cmd(log_entry), ll) == 0);
}

/* ConsistentWindows(p, t): w covers t and every earlier DECIDED PRESENT tick of w agrees with canon_log */
static int win_consistent(const parley_channel_t *ch, uint8_t p, const win_view_t *v, uint32_t t) {
  if ((t < v->base) || (t >= v->base + (uint32_t)v->count)) return 0;
  for (uint32_t t0 = v->base; t0 < t; t0++) {
    const uint8_t *e = parley_log_at(ch, &ch->canon_log, p, t0);
    if (e[0] == PARLEY_LOG_PRESENT) {
      const uint8_t *c;
      uint16_t l;
      if (win_cmd_at(ch, v, t0, &c, &l) != 0) return 0;
      if (!log_matches_cmd(e, c, l)) return 0;
    }
  }
  return 1;
}

/* WindowsConflict(w1, w2): they disagree on a shared tick */
static int windows_conflict(const parley_channel_t *ch, const win_view_t *a, const win_view_t *b) {
  const uint32_t lo = (a->base > b->base) ? a->base : b->base;
  const uint32_t ha = a->base + (uint32_t)a->count, hb = b->base + (uint32_t)b->count;
  const uint32_t hi = (ha < hb) ? ha : hb;
  for (uint32_t t = lo; t < hi; t++) {
    const uint8_t *ca, *cb;
    uint16_t la, lb;
    if ((win_cmd_at(ch, a, t, &ca, &la) != 0) || (win_cmd_at(ch, b, t, &cb, &lb) != 0)) return 1;
    if ((la != lb) || ((la != 0u) && (memcmp(ca, cb, la) != 0))) return 1;
  }
  return 0;
}

/* any window in ring r conflicting with w? */
static int ring_conflicts_with(const parley_channel_t *ch, const parley_ring_t *r, const win_view_t *w, uint32_t *tick,
                               const uint8_t **hit, size_t *hit_len) {
  for (uint16_t i = 0u; i < r->len; i++) {
    uint8_t *e = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
    win_view_t v;
    if (win_view(ch, e, r->stride, &v) != 0) continue;
    if (windows_conflict(ch, w, &v)) {
      *tick = (v.base > w->base) ? v.base : w->base;
      if (hit != NULL) { *hit = e; *hit_len = r->stride; }
      return 1;
    }
  }
  return 0;
}

/* equiv_proven[p] := TRUE and keep the pair as evidence (the server submits the two
 * windows as a Player Equivocation Proof; they must survive ring pruning) */
static void record_equivocation(parley_channel_t *ch, uint8_t p, const uint8_t *w1, size_t l1, const uint8_t *w2, size_t l2, uint32_t tick) {
  ch->equiv_proven[p] = 1u;
  ch->equiv_tick[p] = tick;
  const size_t cap = ch->server_windows[p].stride;
  if ((l1 <= cap) && (l2 <= cap)) {
    memcpy(ch->equiv_ev[p][0], w1, l1);
    memcpy(ch->equiv_ev[p][1], w2, l2);
    ch->equiv_ev_len[p][0] = (uint16_t)l1;
    ch->equiv_ev_len[p][1] = (uint16_t)l2;
  }
}

/* drop every window whose newest tick is <= threshold (ring compaction) */
static void windows_drop_upto(const parley_channel_t *ch, parley_ring_t *r, uint32_t threshold) {
  uint16_t kept = 0u;
  for (uint16_t i = 0u; i < r->len; i++) {
    const uint16_t idx = (uint16_t)((r->head + i) % r->cap);
    uint8_t *src = parley_ring_at(r, idx);
    win_view_t v;
    const int dead = (win_view(ch, src, r->stride, &v) != 0) || (v.newest <= threshold);
    if (!dead) {
      if (kept != i) {
        uint8_t *dst = parley_ring_at(r, (uint16_t)((r->head + kept) % r->cap));
        memmove(dst, src, r->stride);
      }
      kept++;
    }
  }
  r->len = kept;
}

/* C_p(k) = Keccak-256(C_p(k-1) || k || bitmap_p(k) || present_cmds_p(k)) over `log` (canon_log or sent) */
/* row = row of `log` holding the commands (server: the player's row; client: row 0 of sent) */
static void chain_advance(const parley_channel_t *ch, const parley_ring_t *log, uint32_t row, uint32_t k, uint64_t bitmap,
                          uint32_t t_end, const uint8_t c_prev[32], uint8_t out[32]) {
  parley_keccak256_ctx_t c;
  const uint32_t t_start = (k - 1u) * K_(ch) + 1u;
  parley_chain_step_init(&c, c_prev, k, bitmap);
  for (uint32_t i = 0u; (i < K_(ch)) && (i < 64u) && (t_start + i <= t_end); i++) {
    if (((bitmap >> i) & 1u) != 0u) {
      const uint8_t *e = parley_log_at(ch, log, row, t_start + i);
      if (ch->cfg.cmd_bytes == 0u) {
        const uint8_t lb[2] = {(uint8_t)(log_len(e) & 0xFFu), (uint8_t)(log_len(e) >> 8)};
        parley_chain_step_cmd(&c, lb, 2u);
      }
      parley_chain_step_cmd(&c, log_cmd(e), log_len(e));
    }
  }
  parley_chain_step_final(&c, out);
}

/* framed issued checkpoint with chunk == k (newest first), NULL if none; *len = framed length */
static const uint8_t *find_issued(const parley_channel_t *ch, uint32_t k, size_t *len) {
  const parley_ring_t *r = &ch->issued_ckpts;
  for (uint16_t i = r->len; i > 0u; i--) {
    const uint16_t idx = (uint16_t)((r->head + i - 1u) % r->cap);
    const uint8_t *cand = parley_ring_at(r, idx);
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    parley_checkpoint_t c;
    uint8_t sig[PARLEY_SIG_SIZE];
    if ((parley_decode_frame(cand, r->stride, &type, &msg, &n) != 0) || (type != PARLEY_MSG_CHECKPOINT)) continue;
    if (parley_decode_checkpoint(msg, n, &c, sig) != 0) continue;
    if (c.chunk == k) {
      *len = n + 1u;
      return cand;
    }
  }
  return NULL;
}

/* framed checkpoint stored in a ring (ckpts_recv / inbox_stall), decoded */
static int ckpt_from_ring(const uint8_t *framed, size_t framed_len, parley_checkpoint_t *c) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((framed == NULL) || (parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_CHECKPOINT)) return -1;
  return parley_decode_checkpoint(msg, n, c, sig);
}

static int stall_published_for(const parley_channel_t *ch, uint8_t p, uint32_t kd) {
  parley_stall_msg_t st;
  uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  const uint8_t *framed = parley_ring_at(&ch->inbox_stall, p);
  if ((parley_decode_frame(framed, ch->inbox_stall.stride, &type, &msg, &n) != 0) || (type != PARLEY_MSG_STALL)) return 0;
  if (parley_decode_stall(msg, n, &st, s1, s2) != 0) return 0;
  return (st.slot == p) && (st.k_due == kd);
}

/* ====================================================================== ==
 *  CLIENT — PlayerSendInput(p)
 *    connected[p] (host) ; t = send_tick[p] + 1 <= MaxTicks ; t <= server_tick + 1 (host pacing)
 *    sent'[p][t] = c ; window = ticks [max(1,t-R+1) .. t] of sent[p] ; net' ∪= {w}
 * ========================================================================== */
int parley_channel_push_input(parley_channel_t *ch, const uint8_t *cmd, size_t len) {
  if (!role_is(ch, PARLEY_ROLE_CLIENT)) return PARLEY_ERR_ROLE;
  if ((cmd == NULL) && (len != 0u)) return PARLEY_ERR_ARG;
  if (ch->seen_final) return PARLEY_ERR_PRECONDITION;
  if (ch->cfg.cmd_bytes > 0u) {
    if (len != ch->cfg.cmd_bytes) return PARLEY_ERR_ARG;
  } else if (len > ch->cfg.max_cmd_bytes) {
    return PARLEY_ERR_ARG;
  }
  const uint32_t t = ch->send_tick + 1u;
  if (t > ch->cfg.max_ticks) return PARLEY_ERR_PRECONDITION;
  if (tx_free(ch) == 0u) return PARLEY_ERR_FULL;

  parley_input_window_t w;
  parley_memzero(&w, sizeof(w));
  memcpy(w.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
  w.slot = ch->cfg.my_slot;
  w.base_tick = (t > ch->cfg.redundancy) ? (t - ch->cfg.redundancy + 1u) : 1u;
  w.count = (uint8_t)(t - w.base_tick + 1u);
  for (uint32_t tt = w.base_tick; tt <= t; tt++) {
    const uint8_t *e = parley_log_at(ch, &ch->sent, 0u, tt);
    const uint8_t *c = (tt == t) ? cmd : log_cmd(e);
    const uint16_t l = (tt == t) ? (uint16_t)len : ((e[0] == PARLEY_LOG_PRESENT) ? log_len(e) : 0u);
    if (ch->cfg.cmd_bytes == 0u) {
      if ((size_t)w.payload_len + 2u > sizeof(w.payload)) return PARLEY_ERR_FULL;
      w.payload[w.payload_len] = (uint8_t)(l & 0xFFu);
      w.payload[w.payload_len + 1u] = (uint8_t)(l >> 8);
      w.payload_len = (uint16_t)(w.payload_len + 2u);
    }
    if (((size_t)w.payload_len + l > sizeof(w.payload)) || ((size_t)w.payload_len + l > ch->cfg.max_window_bytes)) return PARLEY_ERR_FULL;
    if (l != 0u) memcpy(w.payload + w.payload_len, c, l);
    w.payload_len = (uint16_t)(w.payload_len + l);
  }
  uint8_t body[PARLEY_SESSION_ID_SIZE + 6u + PARLEY_MAX_WINDOW_BYTES];
  uint8_t msg[14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE];
  uint8_t sig[PARLEY_SIG_SIZE];
  const size_t bn = parley_encode_input_window_body(&w, body, sizeof(body));
  if ((bn == 0u) || (sign_as(ch, PARLEY_SIGN_INWIN, body, bn, sig) != 0)) return PARLEY_ERR_CRYPTO;
  const size_t mn = parley_encode_input_window(&w, sig, msg, sizeof(msg));
  if (mn == 0u) return PARLEY_ERR_FULL;

  uint8_t *e = parley_log_at(ch, &ch->sent, 0u, t);
  log_set(e, PARLEY_LOG_PRESENT, cmd, len);
  ch->send_tick = t;
  const int rc = tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_UNRELIABLE, PARLEY_MSG_INPUT_WINDOW, msg, mn);
  if (rc != PARLEY_OK) {
    log_set(e, PARLEY_LOG_NONE, NULL, 0u);
    ch->send_tick = t - 1u;
    return rc;
  }
  emit_ev(ch, PARLEY_EVENT_INPUT_WINDOW_SENT, ch->cfg.my_slot, t, w.base_tick, NULL);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "PlayerSendInput");
  return PARLEY_OK;
}

static uint64_t chunk_bitmap_of(const parley_channel_t *ch, uint8_t p, uint32_t k, uint32_t t_end);
static void stall_clear_if_resolved(parley_channel_t *ch, uint8_t p, uint32_t new_kl);

/* ====================================================================== ==
 *  SERVER — ServerAdvanceTick   (full definition in the spec)
 *    enforced here: ¬match_over ∧ server_tick < MaxTicks ∧ all players joined ∧
 *    (StallPub ≠ NONE ⇒ t > TAllow(k_last[p]) ⇒ Stall(k_last[p]+1) published)
 *    host duties: connected honest players have sent tick t; pending inbox acks delivered;
 *    clients at consec_missing = D-1 got their snapshot and a chance to heartbeat.
 * ========================================================================== */
int parley_channel_advance_tick(parley_channel_t *ch, const uint8_t state_hash[PARLEY_DIGEST_SIZE], int32_t outcome) {
  if (!role_is(ch, PARLEY_ROLE_SERVER)) return PARLEY_ERR_ROLE;
  if (state_hash == NULL) return PARLEY_ERR_ARG;
  if (ch->match_over || (ch->server_tick >= ch->cfg.max_ticks)) return PARLEY_ERR_PRECONDITION;
  const uint8_t N = ch->cfg.num_players;
  for (uint8_t p = 0u; p < N; p++) if (!ch->joined[p]) return PARLEY_ERR_PRECONDITION;
  const uint32_t t = ch->server_tick + 1u;
  if (ch->cfg.stall_publication != PARLEY_STALL_NONE) {
    for (uint8_t p = 0u; p < N; p++) {
      if ((t > t_allow(ch, ch->k_last[p])) && !stall_published_for(ch, p, ch->k_last[p] + 1u)) return PARLEY_ERR_PRECONDITION;
    }
  }
  if (tx_free(ch) < (size_t)(3u * N)) return PARLEY_ERR_FULL; /* N ckpt + N retransmit + N snap */

  /* ---- phase 1: decisions ---- */
  uint8_t new_stalled[PARLEY_MAX_PLAYERS], new_forf[PARLEY_MAX_PLAYERS], new_present[PARLEY_MAX_PLAYERS];
  uint32_t new_consec[PARLEY_MAX_PLAYERS], equiv_tick[PARLEY_MAX_PLAYERS];
  uint8_t new_equiv[PARLEY_MAX_PLAYERS];
  int16_t chosen[PARLEY_MAX_PLAYERS];
  const uint8_t *cmd[PARLEY_MAX_PLAYERS];
  uint16_t cmd_len[PARLEY_MAX_PLAYERS];
  for (uint8_t p = 0u; p < N; p++) {
    new_stalled[p] = (t > t_allow(ch, ch->k_last[p])) ? 1u : 0u;
    chosen[p] = -1;
    cmd[p] = NULL;
    cmd_len[p] = 0u;
    if (!new_stalled[p]) {
      const parley_ring_t *r = &ch->server_windows[p];
      for (uint16_t i = 0u; i < r->len; i++) {
        const uint16_t idx = (uint16_t)((r->head + i) % r->cap);
        win_view_t v;
        if (win_view(ch, parley_ring_at(r, idx), r->stride, &v) != 0) continue;
        if (win_consistent(ch, p, &v, t)) {
          if (win_cmd_at(ch, &v, t, &cmd[p], &cmd_len[p]) == 0) chosen[p] = (int16_t)idx;
          break;
        }
      }
    }
    new_present[p] = (chosen[p] >= 0) ? 1u : 0u;
    new_consec[p] = (t <= ch->cfg.warmup_ticks) ? 0u : (new_present[p] ? 0u : ((ch->consec_missing[p] + 1u > D_(ch)) ? D_(ch) : ch->consec_missing[p] + 1u));
    new_equiv[p] = ch->equiv_proven[p];
    equiv_tick[p] = 0u;
    if (!new_equiv[p]) {
      /* hasEquiv: two delivered windows of p disagreeing on a shared tick */
      const parley_ring_t *r = &ch->server_windows[p];
      for (uint16_t i = 0u; (i < r->len) && !new_equiv[p]; i++) {
        win_view_t a;
        if (win_view(ch, parley_ring_at(r, (uint16_t)((r->head + i) % r->cap)), r->stride, &a) != 0) continue;
        for (uint16_t j = (uint16_t)(i + 1u); (j < r->len) && !new_equiv[p]; j++) {
          win_view_t b;
          if (win_view(ch, parley_ring_at(r, (uint16_t)((r->head + j) % r->cap)), r->stride, &b) != 0) continue;
          if (windows_conflict(ch, &a, &b)) {
            new_equiv[p] = 1u;
            equiv_tick[p] = (a.base > b.base) ? a.base : b.base;
          }
        }
      }
    }
    new_forf[p] = (ch->forfeited[p] || new_equiv[p] || (new_consec[p] >= D_(ch))) ? 1u : 0u;
  }
  uint8_t over = ((t == ch->cfg.max_ticks) || (outcome != 0)) ? 1u : 0u;
  for (uint8_t p = 0u; p < N; p++) if (new_forf[p]) over = 1u;
  const uint8_t emit_ckpt = (((t % K_(ch)) == 0u) || over) ? 1u : 0u;
  const uint32_t k = chunk_of(ch, t);

  /* ---- phase 2: canon_log entries at t (the only early mutation; rolled back on failure) ---- */
  uint8_t *entry[PARLEY_MAX_PLAYERS];
  for (uint8_t p = 0u; p < N; p++) {
    entry[p] = parley_log_at(ch, &ch->canon_log, p, t);
    if (new_present[p]) log_set(entry[p], PARLEY_LOG_PRESENT, cmd[p], cmd_len[p]);
    else log_set(entry[p], PARLEY_LOG_MISSING, NULL, 0u);
  }
  parley_checkpoint_t c;
  uint8_t new_commit[PARLEY_MAX_PLAYERS][32];
  uint8_t ckpt_pkt[1u + 2048u];
  size_t ckpt_len = 0u;
  if (emit_ckpt) {
    parley_memzero(&c, sizeof(c));
    memcpy(c.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
    c.chunk = k;
    c.tick = t;
    c.num_players = N;
    memcpy(c.state_hash, state_hash, PARLEY_DIGEST_SIZE);
    c.outcome = outcome;
    c.is_final = over;
    for (uint8_t p = 0u; p < N; p++) {
      c.bitmap[p] = chunk_bitmap_of(ch, p, k, t);
      chain_advance(ch, &ch->canon_log, p, k, c.bitmap[p], t, ch->chain_commit[p], new_commit[p]);
      memcpy(c.commit[p], new_commit[p], 32u);
    }
    uint8_t body[PARLEY_SESSION_ID_SIZE + 8u + PARLEY_MAX_PLAYERS * 40u + 37u];
    uint8_t msg[2048];
    uint8_t sig[PARLEY_SIG_SIZE];
    const size_t bn = parley_encode_checkpoint_body(&c, body, sizeof(body));
    int ok = (bn != 0u) && (sign_as(ch, PARLEY_SIGN_CKPT, body, bn, sig) == 0);
    const size_t mn = ok ? parley_encode_checkpoint(&c, sig, msg, sizeof(msg)) : 0u;
    if (mn != 0u) ckpt_len = parley_encode_frame(PARLEY_MSG_CHECKPOINT, msg, mn, ckpt_pkt, sizeof(ckpt_pkt));
    if ((mn == 0u) || (ckpt_len == 0u)) {
      for (uint8_t p = 0u; p < N; p++) log_set(entry[p], PARLEY_LOG_NONE, NULL, 0u);
      return (bn == 0u) ? PARLEY_ERR_ARG : PARLEY_ERR_CRYPTO;
    }
  }

  /* ---- phase 3: commit ---- */
  ch->server_tick = t;
  for (uint8_t p = 0u; p < N; p++) {
    if (new_present[p]) {
      const parley_ring_t *r = &ch->server_windows[p];
      const uint8_t *src = parley_ring_at(r, (uint16_t)chosen[p]);
      uint8_t *slot = ring_push_evict(&ch->used_windows[p], r->stride);
      if (slot != NULL) memcpy(slot, src, r->stride);
      win_view_t v;
      (void)win_view(ch, src, r->stride, &v);
      ch->last_margin[p] = (int8_t)(((int32_t)v.newest > (int32_t)t) ? (int8_t)(v.newest - t) : -(int8_t)(t - v.newest));
      emit_ev(ch, PARLEY_EVENT_INPUT_INGESTED, p, t, v.base, NULL);
    } else {
      emit_ev(ch, PARLEY_EVENT_INPUT_MISSING, p, t, new_stalled[p], NULL);
    }
    if (new_equiv[p] && !ch->equiv_proven[p]) emit_ev(ch, PARLEY_EVENT_PLAYER_EQUIVOCATION, p, equiv_tick[p], 0u, NULL);
    if (new_forf[p] && !ch->forfeited[p]) emit_ev(ch, PARLEY_EVENT_PLAYER_FORFEITED, p, t, 0u, NULL);
    ch->equiv_proven[p] = new_equiv[p];
    ch->forfeited[p] = new_forf[p];
    const uint8_t was_stalled = ch->stalled[p];
    ch->stalled[p] = new_stalled[p];
    ch->consec_missing[p] = new_consec[p];
    if (new_stalled[p]) {
      parley_bitmap_set(ch->frozen_bits + (size_t)p * ch->excused_bits.stride, t);
      if (!was_stalled) emit_ev(ch, PARLEY_EVENT_PLAYER_STALLED, p, t, 0u, NULL);
    }
  }
  ch->match_over = over;
  if (over) ch->end_tick = t;
  if (emit_ckpt) {
    uint8_t *slot = ring_push_evict(&ch->issued_ckpts, ckpt_len);
    if (slot != NULL) memcpy(slot, ckpt_pkt, ckpt_len);
    for (uint8_t p = 0u; p < N; p++) memcpy(ch->chain_commit[p], new_commit[p], 32u);
    ch->last_ckpt_chunk = k;
    emit_ev(ch, PARLEY_EVENT_CHECKPOINT_ISSUED, PARLEY_SERVER_SLOT, k, t, state_hash);
    for (uint8_t p = 0u; p < N; p++) {
      if (tx_push_raw(ch, p, PARLEY_DELIVERY_RELIABLE, ckpt_pkt, ckpt_len) != PARLEY_OK) return PARLEY_ERR_FULL;
    }
  }
  /* retransmission every K/2 ticks of the newest checkpoint for k_last[p]+1 (spec RetxPeriod /
   * retxMsgs: a packet still in flight is absorbed by `net`, one already delivered re-enters) */
  {
    const uint32_t period = (K_(ch) >= 2u) ? (K_(ch) / 2u) : 1u;
    if ((t % period) == 0u) {
      for (uint8_t p = 0u; p < N; p++) {
        size_t len = 0u;
        const uint8_t *want = find_issued(ch, ch->k_last[p] + 1u, &len);
        if (want != NULL) {
          parley_checkpoint_t cc;
          if ((ckpt_from_ring(want, len, &cc) == 0) && (cc.tick < t)) (void)tx_push_raw(ch, p, PARLEY_DELIVERY_RELIABLE, want, len);
        }
      }
    }
  }
  /* snapshots: every player at the cadence, plus every tick a player is frozen (spec snapMsgs) */
  for (uint8_t p = 0u; p < N; p++) {
    if (((t % ch->cfg.snapshot_every_ticks) == 0u) || new_stalled[p]) {
      parley_snapshot_t s;
      parley_memzero(&s, sizeof(s));
      memcpy(s.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
      s.slot = p;
      s.seq = ++ch->snap_seq[p];
      s.tick = t;
      s.ack_tick = t;
      for (uint32_t i = 0u; (i < 64u) && (i < t); i++) {
        if (parley_log_state(ch, &ch->canon_log, p, t - i) == PARLEY_LOG_PRESENT) s.present_bitmap |= (uint64_t)1 << i;
      }
      s.input_buffer_margin = ch->last_margin[p];
      s.stalled = new_stalled[p];
      memcpy(s.state_hash, state_hash, PARLEY_DIGEST_SIZE);
      s.payload_len = 0u;
      uint8_t body[PARLEY_SESSION_ID_SIZE + 50u];
      uint8_t msg[63u + PARLEY_SIG_SIZE];
      uint8_t framed[1u + 63u + PARLEY_SIG_SIZE];
      uint8_t sig[PARLEY_SIG_SIZE];
      const size_t bn = parley_encode_snapshot_body(&s, body, sizeof(body));
      if ((bn == 0u) || (sign_as(ch, PARLEY_SIGN_SNAP, body, bn, sig) != 0)) return PARLEY_ERR_CRYPTO;
      const size_t mn = parley_encode_snapshot(&s, sig, msg, sizeof(msg));
      const size_t pn = (mn == 0u) ? 0u : parley_encode_frame(PARLEY_MSG_SNAPSHOT, msg, mn, framed, sizeof(framed));
      if ((pn == 0u) || (tx_push_raw(ch, p, PARLEY_DELIVERY_UNRELIABLE, framed, pn) != PARLEY_OK)) return PARLEY_ERR_FULL;
      emit_ev(ch, PARLEY_EVENT_SNAPSHOT_ISSUED, p, t, 0u, NULL);
    }
  }
  for (uint8_t p = 0u; p < N; p++) windows_drop_upto(ch, &ch->server_windows[p], t); /* spec prunedNet */
  emit_ev(ch, PARLEY_EVENT_TICK_ADVANCED, PARLEY_SERVER_SLOT, t, 0u, state_hash);
  if (over) emit_ev(ch, PARLEY_EVENT_MATCH_OVER, PARLEY_SERVER_SLOT, t, 0u, state_hash);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "ServerAdvanceTick");
  return PARLEY_OK;
}

/* bitmap of chunk k for player p over canon_log, ticks (K*(k-1)+1 .. t_end) */
static uint64_t chunk_bitmap_of(const parley_channel_t *ch, uint8_t p, uint32_t k, uint32_t t_end) {
  const uint32_t t_start = (k - 1u) * K_(ch) + 1u;
  uint64_t bm = 0u;
  for (uint32_t i = 0u; (i < K_(ch)) && (i < 64u) && (t_start + i <= t_end); i++) {
    if (parley_log_state(ch, &ch->canon_log, p, t_start + i) == PARLEY_LOG_PRESENT) bm |= (uint64_t)1 << i;
  }
  return bm;
}

/* ====================================================================== ==
 *  SERVER — ServerPublishStall(p)
 *    StallPub ≠ NONE ∧ ¬match_over ∧ server_tick ≥ TAllow(k_last[p]) ∧ Checkpoint(k_last[p]+1)
 *    issued ∧ not yet published for (p, k_due)
 *    effect: inbox_stall'[p] = Stall(p, k_due, T_allow, Checkpoint(k_due)) ; queued to the inbox
 * ========================================================================== */
int parley_channel_publish_stall(parley_channel_t *ch, uint8_t slot) {
  if (!role_is(ch, PARLEY_ROLE_SERVER)) return PARLEY_ERR_ROLE;
  if (slot >= ch->cfg.num_players) return PARLEY_ERR_ARG;
  if (ch->cfg.stall_publication == PARLEY_STALL_NONE) return PARLEY_ERR_PRECONDITION;
  if (ch->match_over || (ch->server_tick < t_allow(ch, ch->k_last[slot]))) return PARLEY_ERR_PRECONDITION;
  const uint32_t kd = ch->k_last[slot] + 1u;
  if (stall_published_for(ch, slot, kd)) return PARLEY_ERR_PRECONDITION;
  size_t ck_len = 0u;
  const uint8_t *ck = find_issued(ch, kd, &ck_len);
  if (ck == NULL) return PARLEY_ERR_PRECONDITION;
  if (tx_free(ch) == 0u) return PARLEY_ERR_FULL;

  /* framed: [STALL] header(41) || ckpt body || ckpt sig || stall sig */
  uint8_t framed[1u + 41u + 1u + 2048u];
  uint8_t type;
  const uint8_t *ck_msg;
  size_t ck_msg_len;
  (void)parley_decode_frame(ck, ck_len, &type, &ck_msg, &ck_msg_len);
  const size_t body_len = 41u + ck_msg_len - PARLEY_SIG_SIZE; /* header + ckpt body */
  framed[0] = (uint8_t)PARLEY_MSG_STALL;
  memcpy(framed + 1u, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
  framed[1u + PARLEY_SESSION_ID_SIZE] = slot;
  framed[1u + 33u] = (uint8_t)(kd & 0xFFu);
  framed[2u + 33u] = (uint8_t)((kd >> 8) & 0xFFu);
  framed[3u + 33u] = (uint8_t)((kd >> 16) & 0xFFu);
  framed[4u + 33u] = (uint8_t)((kd >> 24) & 0xFFu);
  const uint32_t ta = t_allow(ch, ch->k_last[slot]);
  framed[5u + 33u] = (uint8_t)(ta & 0xFFu);
  framed[6u + 33u] = (uint8_t)((ta >> 8) & 0xFFu);
  framed[7u + 33u] = (uint8_t)((ta >> 16) & 0xFFu);
  framed[8u + 33u] = (uint8_t)((ta >> 24) & 0xFFu);
  memcpy(framed + 1u + 41u, ck_msg, ck_msg_len);
  uint8_t sig[PARLEY_SIG_SIZE];
  if (sign_as(ch, PARLEY_SIGN_STALL, framed + 1u, body_len, sig) != 0) return PARLEY_ERR_CRYPTO;
  memcpy(framed + 1u + 41u + ck_msg_len, sig, PARLEY_SIG_SIZE);
  const size_t n = 1u + 41u + ck_msg_len + PARLEY_SIG_SIZE;
  if (n > ch->inbox_stall.stride) return PARLEY_ERR_FULL;

  uint8_t *dst = parley_ring_at(&ch->inbox_stall, slot);
  memcpy(dst, framed, n);
  const int rc = tx_push_raw(ch, slot, PARLEY_DELIVERY_INBOX, framed, n);
  if (rc != PARLEY_OK) {
    parley_memzero(dst, ch->inbox_stall.stride);
    return rc;
  }
  emit_ev(ch, PARLEY_EVENT_STALL_PUBLISHED, slot, kd, ta, NULL);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "ServerPublishStall");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  CLIENT — PlayerSendHeartbeat(p)
 *    HonestPlayers ∧ ¬match_over ∧ connected ∧ StallPub ≠ NONE ∧ server_tick > Warmup
 *    ∧ send_tick > server_tick - D ∧ consec_missing ≥ D - 1 ∧ ¬HasHeartbeatInWindow(p, server_tick+1)
 *    effect: inbox_hb'[p] = server_tick
 *    The client's view of server_tick is its newest verified snapshot tick (last_snap_tick);
 *    the DST's synchrony obligation guarantees it is current when this fires.
 * ========================================================================== */
int parley_channel_send_heartbeat(parley_channel_t *ch) {
  if (!role_is(ch, PARLEY_ROLE_CLIENT)) return PARLEY_ERR_ROLE;
  if (ch->cfg.stall_publication == PARLEY_STALL_NONE) return PARLEY_ERR_PRECONDITION;
  if (ch->seen_final || (ch->last_snap_tick <= ch->cfg.warmup_ticks)) return PARLEY_ERR_PRECONDITION;
  if ((ch->send_tick + D_(ch) <= ch->last_snap_tick) || (ch->observed_consec_missing + 1u < D_(ch))) return PARLEY_ERR_PRECONDITION;
  if (ch->inbox_hb + D_(ch) > ch->last_snap_tick + 1u) return PARLEY_ERR_PRECONDITION; /* a fresh heartbeat exists */
  if (tx_free(ch) == 0u) return PARLEY_ERR_FULL;
  uint8_t body[1u + PARLEY_SESSION_ID_SIZE + 4u];
  const size_t bn = parley_encode_heartbeat_body(ch->cfg.my_slot, ch->genesis.session_id, ch->last_snap_tick, body, sizeof(body));
  uint8_t msg[PARLEY_HEARTBEAT_SIZE];
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((bn == 0u) || (sign_as(ch, PARLEY_SIGN_HEARTBEAT, body, bn, sig) != 0)) return PARLEY_ERR_CRYPTO;
  memcpy(msg, body, bn);
  memcpy(msg + bn, sig, PARLEY_SIG_SIZE);
  ch->inbox_hb = ch->last_snap_tick;
  const int rc = tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, PARLEY_MSG_HEARTBEAT, msg, sizeof(msg));
  if (rc != PARLEY_OK) return rc;
  emit_ev(ch, PARLEY_EVENT_HEARTBEAT_POSTED, ch->cfg.my_slot, ch->last_snap_tick, 0u, NULL);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "PlayerSendHeartbeat");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  CLIENT — checkpoint verification (CkptValidForPlayer) and ack construction
 * ========================================================================== */
typedef struct {
  int ok;           /* valid */
  int reason;       /* 1 = forgery (PRESENT tick not sent, or chain mismatch), 2 = receipt contradiction */
  uint8_t protest;
  uint8_t has_state_hash;
  uint8_t commit[32];
} ckpt_check_t;

static void ckpt_verify_for_me(const parley_channel_t *ch, const parley_checkpoint_t *c, ckpt_check_t *r) {
  const uint8_t me = ch->cfg.my_slot;
  const uint32_t t_start = ((c->chunk - 1u) * K_(ch)) + 1u;
  const uint64_t bm = c->bitmap[me];
  r->ok = 0;
  r->reason = 0;
  r->protest = 0u;
  r->has_state_hash = 0u;
  /* (1) every PRESENT tick in the chunk span must have been sent by me */
  for (uint32_t i = 0u; (i < K_(ch)) && (i < 64u) && (t_start + i <= c->tick); i++) {
    if (((bm >> i) & 1u) != 0u) {
      const uint8_t *e = parley_log_at(ch, &ch->sent, 0u, t_start + i);
      if (e[0] != PARLEY_LOG_PRESENT) {
        r->reason = 1;
        return;
      }
    }
  }
  /* (2) receipts (per chunk, exactly the wire's bitmap): every tick of THIS chunk that the
   *     server ever receipted PRESENT must be PRESENT here. Earlier chunks are sealed under
   *     the cumulative commitment and judged against the signed receipts by the Judge. */
  {
    const uint32_t t_stop = (c->tick < t_start + K_(ch)) ? c->tick : (t_start + K_(ch) - 1u);
    for (uint32_t t = t_start; t <= t_stop; t++) {
      if ((((bm >> (t - t_start)) & 1u) == 0u) && parley_bitmap_test(ch->receipted_bits, t)) {
        r->reason = 2;
        return;
      }
    }
  }
  /* (3) chain: C_me(chunk) recomputed from my sent log must equal the claimed commitment */
  uint8_t expected[32];
  chain_advance(ch, &ch->sent, 0u, c->chunk, bm, c->tick, ch->chain_commit[me], expected);
  if (memcmp(expected, c->commit[me], 32u) != 0) {
    r->reason = 1;
    return;
  }
  memcpy(r->commit, expected, 32u);
  /* PROTEST: MISSING-but-sent ticks in this chunk >= protest_min, and sticky (spec MakePlayerAck:
   * protested[p] \/ ...): a player that protested once never acks cleanly again */
  {
    uint32_t missing_sent = 0u;
    for (uint32_t i = 0u; (i < K_(ch)) && (i < 64u) && (t_start + i <= c->tick); i++) {
      if (((bm >> i) & 1u) == 0u) {
        const uint8_t *e = parley_log_at(ch, &ch->sent, 0u, t_start + i);
        if (e[0] == PARLEY_LOG_PRESENT) missing_sent++;
      }
    }
    r->protest = (ch->protested || (missing_sent >= ch->cfg.protest_min)) ? 1u : 0u;
  }
  /* HAS_STATE_HASH: my local replay's true hash at c.tick equals the checkpoint's */
  if (ch->state_hash_fn != NULL) {
    uint8_t h[32];
    if (ch->state_hash_fn(ch->state_hash_ctx, c->tick, h) == 1) r->has_state_hash = (memcmp(h, c->state_hash, 32u) == 0) ? 1u : 0u;
  }
  r->ok = 1;
}

static void remember_ack(parley_channel_t *ch, const parley_ack_msg_t *m, const uint8_t sig[PARLEY_SIG_SIZE]) {
  parley_ack_t *a;
  if (ch->issued_acks_len < PARLEY_ACK_RING) a = &ch->issued_acks[ch->issued_acks_len++];
  else {
    memmove(&ch->issued_acks[0], &ch->issued_acks[1], sizeof(parley_ack_t) * (PARLEY_ACK_RING - 1u));
    a = &ch->issued_acks[PARLEY_ACK_RING - 1u];
  }
  a->valid = 1u;
  a->slot = m->slot;
  a->chunk = m->chunk;
  a->tick = m->tick;
  memcpy(a->commit, m->commit, 32u);
  a->flags = m->flags;
  memcpy(a->state_hash, m->state_hash, 32u);
  memcpy(a->sig, sig, PARLEY_SIG_SIZE);
}

/* commit a verified checkpoint on the client (shared by PlayerRecvCkpt and PlayerFetchInbox) */
static void accept_checkpoint(parley_channel_t *ch, const parley_checkpoint_t *c, const ckpt_check_t *r, uint8_t delivery) {
  const uint8_t me = ch->cfg.my_slot;
  const uint32_t t_start = ((c->chunk - 1u) * K_(ch)) + 1u;
  ch->k_acked = c->chunk;
  ch->last_ckpt_tick = c->tick;
  memcpy(ch->chain_commit[me], r->commit, 32u);
  for (uint32_t i = 0u; (i < K_(ch)) && (i < 64u) && (t_start + i <= c->tick); i++) {
    if (((c->bitmap[me] >> i) & 1u) != 0u) parley_bitmap_set(ch->cum_present, t_start + i);
  }
  ch->protested = (ch->protested || r->protest) ? 1u : 0u;
  if (c->is_final) ch->seen_final = 1u;
  parley_ack_msg_t m;
  uint8_t sig[PARLEY_SIG_SIZE];
  uint8_t msg[PARLEY_ACK_SIZE];
  parley_memzero(&m, sizeof(m));
  memcpy(m.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
  m.slot = me;
  m.chunk = c->chunk;
  m.tick = c->tick;
  memcpy(m.commit, r->commit, 32u);
  m.flags = (uint8_t)((r->protest ? PARLEY_ACK_FLAG_PROTEST : 0u) | (r->has_state_hash ? PARLEY_ACK_FLAG_HAS_STATE_HASH : 0u));
  if (r->has_state_hash) memcpy(m.state_hash, c->state_hash, 32u);
  uint8_t body[PARLEY_SESSION_ID_SIZE + 1u + 4u + 4u + PARLEY_DIGEST_SIZE + 1u + PARLEY_DIGEST_SIZE];
  const size_t bn = parley_encode_ack_body(&m, body, sizeof(body));
  if ((bn == 0u) || (sign_as(ch, PARLEY_SIGN_ACK, body, bn, sig) != 0) || (parley_encode_ack(&m, sig, msg, sizeof(msg)) != PARLEY_ACK_SIZE)) return;
  remember_ack(ch, &m, sig);
  if (delivery == PARLEY_DELIVERY_INBOX) {
    (void)tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, PARLEY_MSG_ACK, msg, sizeof(msg));
    ch->inbox_ack[me].valid = 1u;
    ch->inbox_ack[me].slot = me;
    ch->inbox_ack[me].chunk = m.chunk;
    ch->inbox_ack[me].tick = m.tick;
    memcpy(ch->inbox_ack[me].commit, m.commit, 32u);
    ch->inbox_ack[me].flags = m.flags;
    memcpy(ch->inbox_ack[me].state_hash, m.state_hash, 32u);
    memcpy(ch->inbox_ack[me].sig, sig, PARLEY_SIG_SIZE);
  } else {
    (void)tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_RELIABLE, PARLEY_MSG_ACK, msg, sizeof(msg));
  }
  emit_ev(ch, PARLEY_EVENT_ACK_SENT, me, c->chunk, m.flags, NULL);
}

/* ====================================================================== ==
 *  CLIENT — PlayerRecvCkpt(p)   (Channel 0)
 * ========================================================================== */
static int client_recv_checkpoint(parley_channel_t *ch, const uint8_t *framed, size_t framed_len) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_checkpoint_t c;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_CHECKPOINT)) return PARLEY_OK;
  if ((parley_decode_checkpoint(msg, n, &c, sig) != 0) || (memcmp(c.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) return PARLEY_OK;
  const size_t body_len = n - PARLEY_SIG_SIZE;
  if (verify_from(ch, PARLEY_SERVER_SLOT, sig, PARLEY_SIGN_CKPT, msg, body_len) != 1) return PARLEY_OK;
  if (c.chunk != ch->k_acked + 1u) return PARLEY_OK; /* duplicate (<= k_acked) or out of order: ignored (stutter) */
  if (ch->seen_final) return PARLEY_OK;
  if (tx_free(ch) == 0u) return PARLEY_ERR_FULL;
  uint8_t *slot = ring_push_evict(&ch->ckpts_recv, framed_len); /* evidence, both outcomes */
  if (slot != NULL) memcpy(slot, framed, framed_len);
  ckpt_check_t r;
  ckpt_verify_for_me(ch, &c, &r);
  if (r.ok) {
    accept_checkpoint(ch, &c, &r, PARLEY_DELIVERY_RELIABLE);
    emit_ev(ch, PARLEY_EVENT_CHECKPOINT_RECEIVED, ch->cfg.my_slot, c.chunk, c.tick, c.state_hash);
  } else {
    emit_ev(ch, PARLEY_EVENT_CHECKPOINT_REJECTED, ch->cfg.my_slot, c.chunk, (uint32_t)r.reason, NULL);
  }
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "PlayerRecvCkpt");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  CLIENT — PlayerRecvSnap(p)
 *    receipted' ∪= s.present ; if s.tick > TAllow(k_acked) ∧ no Checkpoint(k_acked+1) received
 *    ∧ inbox_order = NONE → inbox_order' = CHALLENGE_FIRST (and post the signed challenge)
 * ========================================================================== */
static int client_recv_snapshot(parley_channel_t *ch, const uint8_t *framed, size_t framed_len) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_snapshot_t s;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_SNAPSHOT)) return PARLEY_OK;
  if ((parley_decode_snapshot(msg, n, ch->genesis.session_id, &s, sig) != 0) || (s.slot != ch->cfg.my_slot)) return PARLEY_OK;
  uint8_t body[PARLEY_SESSION_ID_SIZE + 50u];
  const size_t bn = parley_encode_snapshot_body(&s, body, sizeof(body));
  if ((bn == 0u) || (verify_from(ch, PARLEY_SERVER_SLOT, sig, PARLEY_SIGN_SNAP, body, bn) != 1)) return PARLEY_OK;
  /* receipted: bit i = tick ack_tick - i (ticks <= 0 cannot be set) */
  for (uint32_t i = 0u; (i < 64u) && (i < s.ack_tick); i++) {
    if (((s.present_bitmap >> i) & 1u) != 0u) parley_bitmap_set(ch->receipted_bits, s.ack_tick - i);
  }
  if (s.tick >= ch->last_snap_tick) {
    ch->last_snap_tick = s.tick;
    ch->last_snap_stalled = s.stalled;
    /* observed consec_missing: clear bits ending at ack_tick, not below warmup+1 */
    uint32_t cm = 0u;
    for (uint32_t i = 0u; (i < 64u) && (i < s.ack_tick); i++) {
      const uint32_t tt = s.ack_tick - i;
      if (((s.present_bitmap >> i) & 1u) != 0u) break;
      if (tt == 0u || (tt <= ch->cfg.warmup_ticks)) break;
      cm++;
    }
    ch->observed_consec_missing = cm;
  }
  /* stall challenge */
  uint8_t got_next = 0u;
  for (uint16_t i = 0u; i < ch->ckpts_recv.len; i++) {
    parley_checkpoint_t c;
    if ((ckpt_from_ring(parley_ring_at(&ch->ckpts_recv, (uint16_t)((ch->ckpts_recv.head + i) % ch->ckpts_recv.cap)), ch->ckpts_recv.stride, &c) == 0) && (c.chunk == ch->k_acked + 1u)) got_next = 1u;
  }
  if ((ch->cfg.stall_publication != PARLEY_STALL_NONE) && (s.tick > t_allow(ch, ch->k_acked)) && !got_next && (ch->inbox_order == PARLEY_INBOX_NONE) && !ch->stall_cached_valid) {
    if (tx_free(ch) == 0u) return PARLEY_ERR_FULL;
    /* the evidence travels with the claim: this very snapshot, payload stripped (not signed) */
    parley_snapshot_t stripped = s;
    stripped.payload_len = 0u;
    uint8_t snapmsg[PARLEY_CHALLENGE_SNAP_SIZE];
    if (parley_encode_snapshot(&stripped, sig, snapmsg, sizeof(snapmsg)) != PARLEY_CHALLENGE_SNAP_SIZE) return PARLEY_ERR_CRYPTO;
    uint8_t cbody[1u + PARLEY_SESSION_ID_SIZE + 8u + PARLEY_CHALLENGE_SNAP_SIZE];
    uint8_t cmsg[PARLEY_CHALLENGE_SIZE];
    uint8_t csig[PARLEY_SIG_SIZE];
    const size_t cbn = parley_encode_challenge_body(ch->cfg.my_slot, ch->genesis.session_id, ch->k_acked, s.tick, snapmsg, cbody, sizeof(cbody));
    if ((cbn == 0u) || (sign_as(ch, PARLEY_SIGN_CHALLENGE, cbody, cbn, csig) != 0)) return PARLEY_ERR_CRYPTO;
    memcpy(cmsg, cbody, cbn);
    memcpy(cmsg + cbn, csig, PARLEY_SIG_SIZE);
    ch->inbox_order = PARLEY_INBOX_CHALLENGE_FIRST;
    ch->chal_k = ch->k_acked;
    ch->chal_tick = s.tick;
    if (tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, PARLEY_MSG_CHALLENGE, cmsg, sizeof(cmsg)) != PARLEY_OK) {
      ch->inbox_order = PARLEY_INBOX_NONE;
      return PARLEY_ERR_FULL;
    }
    emit_ev(ch, PARLEY_EVENT_STALL_CHALLENGE_POSTED, ch->cfg.my_slot, ch->k_acked, s.tick, NULL);
  }
  emit_ev(ch, PARLEY_EVENT_SNAPSHOT_RECEIVED, ch->cfg.my_slot, s.tick, s.present_bitmap != 0u, s.state_hash);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "PlayerRecvSnap");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  CLIENT — delivery of a published CheckpointStall (no modeled effect: the spec writes
 *  inbox_stall[p] atomically inside ServerPublishStall; the client only caches it)
 * ========================================================================== */
static int client_recv_stall(parley_channel_t *ch, const uint8_t *framed, size_t framed_len) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_stall_msg_t st;
  uint8_t ck_sig[PARLEY_SIG_SIZE], st_sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_STALL)) return PARLEY_OK;
  if ((parley_decode_stall(msg, n, &st, ck_sig, st_sig) != 0) || (st.slot != ch->cfg.my_slot)) return PARLEY_OK;
  if (memcmp(st.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0) return PARLEY_OK;
  uint8_t body[1u + 41u + 1024u];
  const size_t bn = parley_encode_stall_body(&st, body, sizeof(body));
  if ((bn == 0u) || (verify_from(ch, PARLEY_SERVER_SLOT, st_sig, PARLEY_SIGN_STALL, body, bn) != 1)) return PARLEY_OK;
  if ((verify_from(ch, PARLEY_SERVER_SLOT, ck_sig, PARLEY_SIGN_CKPT, msg + 41u, n - 41u - 2u * PARLEY_SIG_SIZE) != 1)) return PARLEY_OK;
  if (framed_len > ch->stall_cached_size) return PARLEY_ERR_FULL;
  memcpy(ch->stall_cached, framed, framed_len);
  ch->stall_cached_valid = 1u;
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  CLIENT — PlayerFetchInbox(p)
 *    StallPub ≠ NONE ∧ HasPendingStallAck(p)
 *    mirror: ∃ issued ack with chunk ≥ k_due → inbox_ack' = that ack (ack-drop stall defeat)
 *    else   verify the embedded checkpoint (CkptValidForPlayer) → InboxAck, or reject
 *    inbox_hb' = IF ¬match_over ∧ inbox_ack'[p] = ACK THEN MAX2(inbox_hb, server_tick)
 * ========================================================================== */
/* has the client already received (verified or rejected) a checkpoint for chunk k? */
/* the evidence ring holds framed checkpoints [CHECKPOINT][frame]; k-identical records are one
 * spec set element, so a refused record followed by the stall embedding a DIFFERENT record for
 * the same chunk (an equivocation) keeps both, while an identical one is not duplicated */
static int ckpt_ring_has_frame(const parley_channel_t *ch, const uint8_t *body, size_t len) {
  const parley_ring_t *r = &ch->ckpts_recv;
  for (uint16_t i = 0u; i < r->len; i++) {
    const uint8_t *e = parley_ring_at(r, (uint16_t)((r->head + i) % r->cap));
    if ((e[0] == PARLEY_MSG_CHECKPOINT) && (memcmp(e + 1u, body, len) == 0)) return 1;
  }
  return 0;
}

int parley_channel_fetch_inbox(parley_channel_t *ch) {
  if (!role_is(ch, PARLEY_ROLE_CLIENT)) return PARLEY_ERR_ROLE;
  if ((ch->cfg.stall_publication == PARLEY_STALL_NONE) || !ch->stall_cached_valid) return PARLEY_ERR_PRECONDITION;
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_stall_msg_t st;
  uint8_t ck_sig[PARLEY_SIG_SIZE], st_sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(ch->stall_cached, ch->stall_cached_size, &type, &msg, &n) != 0) || (type != PARLEY_MSG_STALL)) return PARLEY_ERR_ARG;
  if (parley_decode_stall(msg, n, &st, ck_sig, st_sig) != 0) return PARLEY_ERR_ARG;
  const uint8_t me = ch->cfg.my_slot;
  const uint32_t kd = st.k_due;
  if (ch->inbox_ack[me].valid && (ch->inbox_ack[me].chunk >= kd)) return PARLEY_ERR_PRECONDITION; /* already answered */
  /* mirror path: newest issued ack covers k_due */
  int have = 0u;
  for (uint8_t i = ch->issued_acks_len; i > 0u; i--) {
    if (ch->issued_acks[i - 1u].chunk >= kd) {
      have = 1u;
      break;
    }
  }
  /* pending (spec HasPendingStallAck): either an issued ack covers k_due, or the embedded
   * checkpoint is the next one for us and this exact record is not already in our evidence.
   * A DIFFERENT record for k_due refused earlier (e.g. an equivocating checkpoint) does not
   * make the stall not-pending: the spec evaluates the embedded record on its own merits and
   * keeps both records as evidence. */
  if (!have) {
    if (kd != ch->k_acked + 1u) return PARLEY_ERR_PRECONDITION;
    const size_t emb_len = n - 41u - PARLEY_SIG_SIZE;
    if (ckpt_ring_has_frame(ch, msg + 41u, emb_len)) return PARLEY_ERR_PRECONDITION;
  }
  if (have) {
    const parley_ack_t *a = NULL;
    for (uint8_t i = ch->issued_acks_len; i > 0u; i--) {
      if (ch->issued_acks[i - 1u].chunk >= kd) { a = &ch->issued_acks[i - 1u]; break; }
    }
    parley_ack_msg_t m;
    parley_memzero(&m, sizeof(m));
    memcpy(m.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE);
    m.slot = a->slot; m.chunk = a->chunk; m.tick = a->tick;
    memcpy(m.commit, a->commit, 32u); m.flags = a->flags; memcpy(m.state_hash, a->state_hash, 32u);
    uint8_t wire[PARLEY_ACK_SIZE];
    if (parley_encode_ack(&m, a->sig, wire, sizeof(wire)) != PARLEY_ACK_SIZE) return PARLEY_ERR_ARG;
    ch->inbox_ack[me] = *a;
    const int rc = tx_push_frame(ch, PARLEY_SERVER_SLOT, PARLEY_DELIVERY_INBOX, PARLEY_MSG_ACK, wire, sizeof(wire));
    if (rc != PARLEY_OK) return rc;
    emit_ev(ch, PARLEY_EVENT_ACK_MIRRORED, me, a->chunk, 0u, NULL);
  } else {
    parley_checkpoint_t c = st.ckpt;
    if (c.chunk != ch->k_acked + 1u) {
      ch->stall_cached_valid = 0u;
      return PARLEY_ERR_PRECONDITION; /* not pending for our state */
    }
    const size_t ck_framed_len = n - 41u - PARLEY_SIG_SIZE; /* not in the ring (checked above) */
    {
      uint8_t *slot = ring_push_evict(&ch->ckpts_recv, ck_framed_len + 1u);
      if (slot != NULL) { slot[0] = (uint8_t)PARLEY_MSG_CHECKPOINT; memcpy(slot + 1u, msg + 41u, ck_framed_len); }
    }
    ckpt_check_t r;
    ckpt_verify_for_me(ch, &c, &r);
    if (r.ok) {
      accept_checkpoint(ch, &c, &r, PARLEY_DELIVERY_INBOX);
      emit_ev(ch, PARLEY_EVENT_CHECKPOINT_RECEIVED, me, c.chunk, c.tick, c.state_hash);
    } else {
      emit_ev(ch, PARLEY_EVENT_CHECKPOINT_REJECTED, me, c.chunk, (uint32_t)r.reason, NULL);
    }
  }
  ch->stall_cached_valid = 0u;
  /* inbox_hb' (spec): ¬match_over ∧ inbox_ack'[p] = ACK ⇒ MAX2(inbox_hb, server_tick) */
  if (!ch->seen_final && ch->inbox_ack[me].valid && (ch->last_snap_tick > ch->inbox_hb)) ch->inbox_hb = ch->last_snap_tick;
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "PlayerFetchInbox");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  SERVER — NetDeliverWin
 *    ¬match_over ; net' \ {m} ; server_windows'[signer] ∪= {m} ;
 *    equiv_proven'[signer] |= ∃ w ∈ server_windows ∪ used_windows : WindowsConflict(m, w)
 * ========================================================================== */
static int server_recv_window(parley_channel_t *ch, uint8_t from_slot, const uint8_t *framed, size_t framed_len) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_input_window_t w;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_INPUT_WINDOW)) return PARLEY_OK;
  if (ch->match_over) return PARLEY_OK;
  if ((parley_decode_input_window(msg, n, ch->genesis.session_id, &w, sig) != 0) || (w.slot != from_slot)) return PARLEY_OK;
  uint8_t body[PARLEY_SESSION_ID_SIZE + 6u + PARLEY_MAX_WINDOW_BYTES];
  const size_t bn = parley_encode_input_window_body(&w, body, sizeof(body));
  if ((bn == 0u) || (verify_from(ch, from_slot, sig, PARLEY_SIGN_INWIN, body, bn) != 1)) return PARLEY_OK;
  win_view_t v;
  if (win_view(ch, framed, framed_len, &v) != 0) return PARLEY_OK;
  uint32_t tick = 0u;
  if (!ch->equiv_proven[from_slot]) {
    const uint8_t *hit = NULL;
    size_t hit_len = 0u;
    if (ring_conflicts_with(ch, &ch->server_windows[from_slot], &v, &tick, &hit, &hit_len) ||
        ring_conflicts_with(ch, &ch->used_windows[from_slot], &v, &tick, &hit, &hit_len)) {
      record_equivocation(ch, from_slot, hit, hit_len, framed, framed_len, tick);
      emit_ev(ch, PARLEY_EVENT_PLAYER_EQUIVOCATION, from_slot, tick, 0u, NULL);
    }
  }
  uint8_t *slot = ring_push_evict(&ch->server_windows[from_slot], framed_len);
  if (slot != NULL) memcpy(slot, framed, framed_len);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "NetDeliverWin");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  SERVER — ServerRecvAck (direct Channel 0 or inbox)
 *    a.chunk > k_last[signer] ⇒ k_last' = chunk ; stalled' = FALSE ; prune windows with all
 *    ticks ≤ K·chunk ; best_ack' = a ; clear a published stall with k_due ≤ chunk
 * ========================================================================== */
static int server_recv_ack(parley_channel_t *ch, uint8_t from_slot, const uint8_t *framed, size_t framed_len, int via_inbox) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_ack_msg_t a;
  uint8_t sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_ACK)) return PARLEY_OK;
  if (parley_decode_ack(msg, n, &a, sig) != 0) return PARLEY_OK;
  if ((a.slot != from_slot) || (memcmp(a.session_id, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) return PARLEY_OK;
  if (verify_from(ch, from_slot, sig, PARLEY_SIGN_ACK, msg, n - PARLEY_SIG_SIZE) != 1) return PARLEY_OK;
  if (a.chunk <= ch->k_last[from_slot]) return PARLEY_OK; /* stale/duplicate: stutter */
  /* stricter than the spec (legal): the ack must match an issued checkpoint */
  size_t issued_len = 0u;
  const uint8_t *issued = find_issued(ch, a.chunk, &issued_len);
  parley_checkpoint_t ic;
  if ((issued == NULL) || (ckpt_from_ring(issued, issued_len, &ic) != 0) || (ic.tick != a.tick) ||
      (memcmp(ic.commit[from_slot], a.commit, 32u) != 0)) {
    return PARLEY_OK;
  }
  const uint32_t newKL = a.chunk;
  ch->k_last[from_slot] = newKL;
  ch->stalled[from_slot] = 0u;
  windows_drop_upto(ch, &ch->server_windows[from_slot], K_(ch) * newKL);
  windows_drop_upto(ch, &ch->used_windows[from_slot], K_(ch) * newKL);
  if (!ch->best_ack[from_slot].valid || (newKL > ch->best_ack[from_slot].chunk)) {
    ch->best_ack[from_slot].valid = 1u;
    ch->best_ack[from_slot].slot = a.slot;
    ch->best_ack[from_slot].chunk = a.chunk;
    ch->best_ack[from_slot].tick = a.tick;
    memcpy(ch->best_ack[from_slot].commit, a.commit, 32u);
    ch->best_ack[from_slot].flags = a.flags;
    memcpy(ch->best_ack[from_slot].state_hash, a.state_hash, 32u);
    memcpy(ch->best_ack[from_slot].sig, sig, PARLEY_SIG_SIZE);
  }
  if (via_inbox) {
    ch->inbox_ack[from_slot] = ch->best_ack[from_slot];
  }
  stall_clear_if_resolved(ch, from_slot, newKL);
  emit_ev(ch, PARLEY_EVENT_CHECKPOINT_CONSUMED, from_slot, a.chunk, a.flags, NULL);
  STEP_INVARIANTS(ch);
  PARLEY_TRACE(ch, "ServerRecvAck");
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  SERVER — SessionJoin (pre-tick-0; not modeled: stutter)
 * ========================================================================== */
static int server_recv_join(parley_channel_t *ch, uint8_t from_slot, const uint8_t *framed, size_t framed_len) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  uint8_t slot, sid[32], od[32], sig[PARLEY_SIG_SIZE];
  if ((parley_decode_frame(framed, framed_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_SESSION_JOIN)) return PARLEY_OK;
  if (parley_decode_session_join(msg, n, &slot, sid, od, sig) != 0) return PARLEY_OK;
  if ((slot != from_slot) || (memcmp(sid, ch->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) return PARLEY_OK;
  uint8_t open_body[2048];
  const size_t on = parley_encode_session_open_body(&ch->genesis, open_body, sizeof(open_body));
  uint8_t od_expect[PARLEY_DIGEST_SIZE];
  uint8_t jd[PARLEY_DIGEST_SIZE];
  if (on == 0u) return PARLEY_OK;
  digest_of(PARLEY_SIGN_OPEN, open_body, on, od_expect);
  if (memcmp(od, od_expect, 32u) != 0) return PARLEY_OK;
  digest_of(PARLEY_SIGN_JOIN, msg, n - PARLEY_SIG_SIZE, jd);
  if (parley_verify(sig, jd, ch->genesis.players[slot].session_pubkey) != 1) return PARLEY_OK;
  ch->joined[slot] = 1u;
  return PARLEY_OK;
}

/* ====================================================================== ==
 *  Dispatch
 * ========================================================================== */
int parley_channel_recv(parley_channel_t *ch, uint8_t from_slot, parley_delivery_t delivery,
                        const uint8_t *pkt, size_t len) {
  if (ch == NULL) return PARLEY_ERR_ARG;
  if ((pkt == NULL) || (len < 2u)) return PARLEY_OK; /* malformed: dropped silently */
  const uint8_t type = pkt[0];
  const uint8_t *msg = pkt + 1u;
  const size_t n = len - 1u;
  (void)delivery;
  switch (ch->cfg.role) {
    case PARLEY_ROLE_SERVER:
      switch (type) {
        case PARLEY_MSG_INPUT_WINDOW: return server_recv_window(ch, from_slot, pkt, len);
        case PARLEY_MSG_ACK: return server_recv_ack(ch, from_slot, pkt, len, delivery == PARLEY_DELIVERY_INBOX);
        case PARLEY_MSG_SESSION_JOIN: return server_recv_join(ch, from_slot, pkt, len);
        case PARLEY_MSG_HEARTBEAT: {
          uint8_t slot, sid[32], sig[PARLEY_SIG_SIZE];
          uint32_t tick;
          if ((parley_decode_heartbeat(msg, n, &slot, sid, &tick, sig) != 0) || (slot != from_slot)) return PARLEY_OK;
          if (verify_from(ch, from_slot, sig, PARLEY_SIGN_HEARTBEAT, msg, n - PARLEY_SIG_SIZE) == 1) ch->inbox_hb_view[from_slot] = tick;
          return PARLEY_OK; /* no modeled effect */
        }
        case PARLEY_MSG_CHALLENGE: {
          uint8_t slot, sid[32], sig[PARLEY_SIG_SIZE], snap[PARLEY_CHALLENGE_SNAP_SIZE], ssig[PARLEY_SIG_SIZE];
          uint32_t ka, st;
          if ((parley_decode_challenge(msg, n, &slot, sid, &ka, &st, snap, sig) != 0) || (slot != from_slot)) return PARLEY_OK;
          if (verify_from(ch, from_slot, sig, PARLEY_SIGN_CHALLENGE, msg, n - PARLEY_SIG_SIZE) != 1) return PARLEY_OK;
          /* the embedded snapshot must be one of ours, addressed to the challenger, and match snap_tick */
          parley_snapshot_t sn;
          uint8_t sbody[PARLEY_SESSION_ID_SIZE + 50u];
          if (parley_decode_snapshot(snap, sizeof(snap), ch->genesis.session_id, &sn, ssig) != 0) return PARLEY_OK;
          const size_t sbn = parley_encode_snapshot_body(&sn, sbody, sizeof(sbody));
          if ((sbn == 0u) || (sn.slot != slot) || (sn.tick != st) || (verify_from(ch, PARLEY_SERVER_SLOT, ssig, PARLEY_SIGN_SNAP, sbody, sbn) != 1)) return PARLEY_OK;
          ch->challenge_seen[from_slot] = 1u;
          ch->challenge_k[from_slot] = ka;
          ch->challenge_tick[from_slot] = sn.tick;
          return PARLEY_OK; /* the Judge decides what the challenge is worth */
        }
        case PARLEY_MSG_CKPT_REQUEST: {
          uint32_t kk;
          uint8_t slot;
          if ((parley_decode_ckpt_request(msg, n, &slot, &kk) != 0) || (slot != from_slot) || (ch->match_over)) return PARLEY_OK;
          size_t l = 0u;
          const uint8_t *want = find_issued(ch, kk, &l);
          if (want != NULL) (void)tx_push_raw(ch, from_slot, PARLEY_DELIVERY_RELIABLE, want, l);
          return PARLEY_OK; /* retransmit of identical bytes: abstract no-op */
        }
        default: return PARLEY_OK;
      }
    case PARLEY_ROLE_CLIENT:
      switch (type) {
        case PARLEY_MSG_SNAPSHOT: return client_recv_snapshot(ch, pkt, len);
        case PARLEY_MSG_CHECKPOINT: return client_recv_checkpoint(ch, pkt, len);
        case PARLEY_MSG_STALL: return client_recv_stall(ch, pkt, len);
        default: return PARLEY_OK;
      }
    default: return PARLEY_ERR_ROLE;
  }
}

/* clear a published stall for p whose k_due <= new_kl (resolved by an ack) */
static void stall_clear_if_resolved(parley_channel_t *ch, uint8_t p, uint32_t new_kl) {
  uint8_t type;
  const uint8_t *msg;
  size_t n;
  parley_stall_msg_t st;
  uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
  uint8_t *fr = parley_ring_at(&ch->inbox_stall, p);
  if ((parley_decode_frame(fr, ch->inbox_stall.stride, &type, &msg, &n) != 0) || (type != PARLEY_MSG_STALL)) return;
  if ((parley_decode_stall(msg, n, &st, s1, s2) == 0) && (st.k_due <= new_kl)) parley_memzero(fr, ch->inbox_stall.stride);
}
