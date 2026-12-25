/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_judge.c — the offline Judge (include/parley_judge.h): spec JudgeSettle /
 * JudgeTimeoutVoid, rules J1–J9, 1:1 with spec/ParleyChannel.tla.
 *
 * Pure Sans-I/O: no allocation after init, no I/O, no clocks. Every piece of evidence is a
 * SIGNED wire packet that is decoded with the CBMC-verified decoders and verified against
 * the SessionOpen keys before it is used; a malformed or unauthenticated packet is a host
 * bug (PARLEY_ERR_ARG), never a verdict.
 *
 * Commitments on the wire are chain hashes C_p(k) (parley_codec.h), not the per-tick
 * commands the TLA+ records carry. "c.commits[p].entries[t] = claimed_log[p][t] for
 * t in 1..c.tick" is therefore realized as "C_p recomputed from claimed_log[p] over ticks
 * 1..c.tick equals c.commit[p]": any altered, added or dropped PRESENT tick in 1..c.tick
 * changes the hash (J2b), and likewise for the sealed chunk of an ack (J4).
 *
 * J10 force inclusion: every window p posted to the ordered inbox, with the server tick the
 * board stamped it with. A tick that settles MISSING although a consistent window covering it
 * was posted before that tick was processed (within the tail, outside a properly published
 * stall) is the server's doing: slash.
 */
#include "parley_judge.h"

#include <string.h>

#include "parley_base.h"
#include "parley_codec.h"
#include "parley_crypto.h"

#define PJ_MAX_EVID PARLEY_JUDGE_MAX_EVIDENCE

typedef struct {
  uint32_t chunk, tick;
  uint8_t commit[PARLEY_DIGEST_SIZE];
  uint8_t flags;
  uint8_t state_hash[PARLEY_DIGEST_SIZE];
} pj_ack_t;

typedef struct {
  uint32_t chunk, tick;
  uint8_t body_hash[PARLEY_DIGEST_SIZE]; /* of the canonical (signed) body: J2 "c1 # c2" */
  uint8_t commit[PARLEY_DIGEST_SIZE];    /* C_p(chunk) as signed, for this holder p */
} pj_held_t;

typedef struct {
  uint8_t honest, connected, forfeited;
  uint8_t n_acks, ack_sub_idx, protested;
  pj_ack_t acks[PARLEY_JUDGE_MAX_ACKS];
  uint8_t n_held;
  pj_held_t held[PJ_MAX_EVID];
  uint8_t inbox_order;
  uint8_t has_stall;
  uint32_t stall_chunk, stall_tick;
  uint8_t stall_commit[PARLEY_DIGEST_SIZE];
  uint8_t has_inbox_ack;
  uint32_t chal_k;      /* the challenge on record: claimed chunk (ChallengeValid) */
  uint32_t chal_tick;   /* ... and the attached server-signed snapshot's tick (0 = no valid snapshot) */
  uint32_t inbox_ack_chunk;
  uint8_t n_posted;
  uint8_t n_used;
  uint8_t win_ok[PJ_MAX_EVID]; /* window i verified (signature + shape) */
  uint8_t equiv_proven;
} pj_player_t;

struct parley_judge {
  parley_genesis_t genesis;
  uint16_t witness_m, witness_wt;
  uint8_t state; /* parley_judge_state_t */
  size_t mem_size;
  uint8_t n;
  uint32_t k, u, d, warmup, max_ticks;
  uint16_t r, cmd_bytes;
  uint8_t stall_pub_none, witness_on;
  pj_player_t pl[PARLEY_MAX_PLAYERS];
  uint8_t dbg_kind, dbg_player, dbg_item; /* the last rejected evidence (host diagnostics) */
  uint8_t *receipted; /* n * bitmap_bytes: live receipts per player (J3, premature forfeit) */
  uint8_t *excused;   /* n * bitmap_bytes: excused_ticks[p] (witness only) */
  uint8_t tail[];
};

/* ------------------------------------------------------------- helpers -- */
static uint8_t pj_log_state(const parley_judge_t *j, const parley_judge_case_t *c, uint8_t p, uint32_t t) {
  return c->claimed_log[((size_t)p * j->max_ticks + (t - 1u)) * c->log_stride];
}
static void pj_digest(parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t out[PARLEY_DIGEST_SIZE]) {
  parley_keccak256_ctx_t cx;
  parley_hash32_t h;
  const char *ks = parley_sign_kind_str(kind);
  parley_keccak256_init(&cx);
  parley_keccak256_update(&cx, PARLEY_DOMAIN, PARLEY_DOMAIN_LEN);
  parley_keccak256_update(&cx, ks, strlen(ks));
  parley_keccak256_update(&cx, body, n);
  parley_keccak256_final(&cx, &h);
  memcpy(out, h.b, PARLEY_DIGEST_SIZE);
}

/* 1 if `sig` is a valid signature of `body` by `slot` (PARLEY_SERVER_SLOT = the server) */
static int pj_verify(const parley_judge_t *j, uint8_t slot, const uint8_t sig[PARLEY_SIG_SIZE],
                     parley_sign_kind_t kind, const uint8_t *body, size_t n) {
  uint8_t dg[PARLEY_DIGEST_SIZE];
  const uint8_t *pk;
  if (slot == PARLEY_SERVER_SLOT) pk = j->genesis.server_pubkey;
  else if (slot < j->n) pk = j->genesis.players[slot].session_pubkey;
  else return 0;
  pj_digest(kind, body, n, dg);
  return parley_verify(sig, dg, pk);
}

/* TAllow(kl) == MAX(Warmup, K * (kl + U)) */
static uint32_t pj_t_allow(const parley_judge_t *j, uint32_t kl) {
  const uint32_t t = j->k * (kl + j->u);
  return (t > j->warmup) ? t : j->warmup;
}
/* ChunkOf(t) == ((t - 1) div K) + 1 */
static uint32_t pj_chunk_of(const parley_judge_t *j, uint32_t t) { return ((t - 1u) / j->k) + 1u; }

static int pj_bitmap_test(const uint8_t *bm, uint32_t t) { return (((uint32_t)bm[t >> 3] >> (t & 7u)) & 1u) != 0u; }
static void pj_bitmap_set(uint8_t *bm, uint32_t t) { bm[t >> 3] |= (uint8_t)((uint32_t)1u << (t & 7u)); }
static size_t pj_bitmap_bytes(uint32_t max_ticks) { return ((size_t)max_ticks + 7u) / 8u; }

/* C_p over `log` row p up to t_end: chunks 1..ChunkOf(t_end), each chunk's bitmap taken from
 * the PRESENT entries of the claimed log (ticks <= t_end), exactly as the server computed it
 * at issuance (chain_advance in parley_channel_actions.c). */
static void pj_chain(const parley_judge_t *j, const parley_judge_case_t *c, uint8_t p, uint32_t t_end,
                     uint8_t out[PARLEY_DIGEST_SIZE]) {
  uint8_t cur[PARLEY_DIGEST_SIZE];
  parley_chain_genesis(cur, j->genesis.session_id, p);
  const uint32_t kc = (t_end == 0u) ? 0u : pj_chunk_of(j, t_end);
  for (uint32_t k = 1u; k <= kc; k++) {
    const uint32_t t_start = (k - 1u) * j->k + 1u;
    uint64_t bitmap = 0u;
    for (uint32_t i = 0u; (i < j->k) && (i < 64u) && (t_start + i <= t_end); i++) {
      if (pj_log_state(j, c, p, t_start + i) == PARLEY_LOG_PRESENT) bitmap |= (uint64_t)1u << i;
    }
    parley_keccak256_ctx_t cx;
    parley_chain_step_init(&cx, cur, k, bitmap);
    for (uint32_t i = 0u; (i < j->k) && (i < 64u) && (t_start + i <= t_end); i++) {
      if (((bitmap >> i) & 1u) != 0u) {
        const uint8_t *e = c->claimed_log + ((size_t)p * j->max_ticks + (t_start + i - 1u)) * c->log_stride;
        const uint16_t len = (uint16_t)((uint16_t)e[1] | ((uint16_t)e[2] << 8));
        if (j->cmd_bytes == 0u) {
          const uint8_t lb[2] = {(uint8_t)(len & 0xFFu), (uint8_t)(len >> 8)};
          parley_chain_step_cmd(&cx, lb, 2u);
        }
        parley_chain_step_cmd(&cx, e + PARLEY_LOG_HDR, len);
      }
    }
    parley_chain_step_final(&cx, cur);
  }
  memcpy(out, cur, PARLEY_DIGEST_SIZE);
}

/* ------------------------------------------------------- window helpers -- */
/* WindowCmd(w, t): the command for tick t, or 0 if t is outside the window / malformed. */
static int pj_window_cmd(const parley_judge_t *j, const parley_input_window_t *w, uint32_t t,
                         const uint8_t **cmd, uint16_t *len) {
  if ((t < w->base_tick) || (t >= w->base_tick + w->count)) return 0;
  const uint32_t idx = t - w->base_tick;
  if (j->cmd_bytes != 0u) {
    *cmd = w->payload + idx * j->cmd_bytes;
    *len = j->cmd_bytes;
    return 1;
  }
  /* variable-length: count entries of [len u16 LE][bytes] */
  size_t off = 0u;
  for (uint32_t i = 0u; i < w->count; i++) {
    if (off + 2u > w->payload_len) return 0;
    const uint16_t l = (uint16_t)((uint16_t)w->payload[off] | ((uint16_t)w->payload[off + 1u] << 8));
    off += 2u;
    if (off + l > w->payload_len) return 0;
    if (i == idx) {
      *cmd = w->payload + off;
      *len = l;
      return 1;
    }
    off += l;
  }
  return 0;
}

static int pj_cmds_equal(const uint8_t *a, uint16_t la, const uint8_t *b, uint16_t lb) {
  return (la == lb) && ((la == 0u) || (memcmp(a, b, la) == 0));
}

/* WindowsConflict(w1, w2) == exists a shared tick with different commands */
static int pj_windows_conflict(const parley_judge_t *j, const parley_input_window_t *w1, const parley_input_window_t *w2) {
  const uint32_t lo = (w1->base_tick > w2->base_tick) ? w1->base_tick : w2->base_tick;
  const uint32_t hi1 = w1->base_tick + w1->count, hi2 = w2->base_tick + w2->count;
  const uint32_t hi = (hi1 < hi2) ? hi1 : hi2;
  for (uint32_t t = lo; t < hi; t++) {
    const uint8_t *c1, *c2; uint16_t l1, l2;
    if (pj_window_cmd(j, w1, t, &c1, &l1) && pj_window_cmd(j, w2, t, &c2, &l2) && !pj_cmds_equal(c1, l1, c2, l2)) return 1;
  }
  return 0;
}

/* the exact wire length of an InputWindowPacket: 1 (type) + 14 + payload + 65, with the payload
 * of exactly `count` commands (fixed: count * cmd_bytes; variable: count length-prefixed
 * records). A host may hand us a stride-padded ring copy; the signature is over the exact
 * body, so we re-decode at the exact length. Returns 0 if the entries do not parse. */
static size_t pj_window_wire_len(const parley_judge_t *j, const parley_input_window_t *w, size_t cap) {
  size_t plen;
  if (j->cmd_bytes != 0u) {
    plen = (size_t)w->count * j->cmd_bytes;
  } else {
    size_t off = 0u;
    for (uint32_t i = 0u; i < w->count; i++) {
      if (off + 2u > w->payload_len) return 0u;
      off += 2u + (size_t)((uint16_t)w->payload[off] | ((uint16_t)w->payload[off + 1u] << 8));
      if (off > w->payload_len) return 0u;
    }
    plen = off;
  }
  const size_t total = 1u + 14u + plen + PARLEY_SIG_SIZE;
  return (total <= cap) ? total : 0u;
}

/* decode + verify a framed InputWindowPacket signed by `signer`; shape-checked */
static int pj_load_window(const parley_judge_t *j, const uint8_t *framed, size_t len, uint8_t signer,
                          parley_input_window_t *w) {
  uint8_t type, sig[PARLEY_SIG_SIZE];
  const uint8_t *msg;
  size_t n;
  if ((framed == NULL) || (parley_decode_frame(framed, len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_INPUT_WINDOW)) return 0;
  if ((parley_decode_input_window(msg, n, j->genesis.session_id, w, sig) != 0) || (w->slot != signer)) return 0;
  if ((w->base_tick == 0u) || (w->count == 0u) || (w->count > j->r) || (w->base_tick + w->count - 1u > j->max_ticks)) return 0;
  const size_t exact = pj_window_wire_len(j, w, len);
  if (exact == 0u) return 0;
  if (exact != len) { /* stride-padded copy: decode again at the exact wire length */
    if ((parley_decode_frame(framed, exact, &type, &msg, &n) != 0) || (parley_decode_input_window(msg, n, j->genesis.session_id, w, sig) != 0)) return 0;
  }
  uint8_t body[PARLEY_SESSION_ID_SIZE + 6u + PARLEY_MAX_WINDOW_BYTES];
  const size_t bn = parley_encode_input_window_body(w, body, sizeof(body));
  return (bn != 0u) && (pj_verify(j, signer, sig, PARLEY_SIGN_INWIN, body, bn) == 1);
}

/* ------------------------------------------------------------- intake -- */
/* record which evidence was rejected so a host can name the offending packet */
#define PJ_FAIL(kind, p_, it_) do { j->dbg_kind = (uint8_t)(kind); j->dbg_player = (p_); j->dbg_item = (it_); return -1; } while (0)

static int pj_intake_acks(parley_judge_t *j, uint8_t p, const parley_judge_player_evidence_t *e) {
  pj_player_t *pl = &j->pl[p];
  if ((e->n_acks > PARLEY_JUDGE_MAX_ACKS) || ((e->n_acks != 0u) && ((e->acks == NULL) || (e->ack_lens == NULL)))) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, 0u);
  if ((e->ack_sub_idx != PARLEY_JUDGE_MAX_ACKS) && (e->ack_sub_idx >= e->n_acks)) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, 0u);
  pl->ack_sub_idx = e->ack_sub_idx;
  for (uint8_t i = 0u; i < e->n_acks; i++) {
    uint8_t type, sig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    parley_ack_msg_t a;
    if ((e->acks[i] == NULL) || (parley_decode_frame(e->acks[i], e->ack_lens[i], &type, &msg, &n) != 0) || (type != PARLEY_MSG_ACK)) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, i);
    if (parley_decode_ack(msg, n, &a, sig) != 0) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, i);
    if ((a.slot != p) || (memcmp(a.session_id, j->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, i);
    if (pj_verify(j, p, sig, PARLEY_SIGN_ACK, msg, n - PARLEY_SIG_SIZE) != 1) PJ_FAIL(PARLEY_JUDGE_EV_ACKS, p, i);
    pl->acks[i].chunk = a.chunk;
    pl->acks[i].tick = a.tick;
    memcpy(pl->acks[i].commit, a.commit, PARLEY_DIGEST_SIZE);
    pl->acks[i].flags = a.flags;
    memcpy(pl->acks[i].state_hash, a.state_hash, PARLEY_DIGEST_SIZE);
    if ((a.flags & PARLEY_ACK_FLAG_PROTEST) != 0u) pl->protested = 1u;
  }
  pl->n_acks = e->n_acks;
  return 0;
}

static int pj_intake_ckpts(parley_judge_t *j, uint8_t p, const parley_judge_player_evidence_t *e) {
  pj_player_t *pl = &j->pl[p];
  if ((e->n_ckpts > PJ_MAX_EVID) || ((e->n_ckpts != 0u) && ((e->ckpts == NULL) || (e->ckpt_lens == NULL)))) PJ_FAIL(PARLEY_JUDGE_EV_CKPTS, p, 0u);
  for (uint8_t i = 0u; i < e->n_ckpts; i++) {
    uint8_t type, sig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    parley_checkpoint_t c;
    if ((e->ckpts[i] == NULL) || (parley_decode_frame(e->ckpts[i], e->ckpt_lens[i], &type, &msg, &n) != 0) || (type != PARLEY_MSG_CHECKPOINT)) PJ_FAIL(PARLEY_JUDGE_EV_CKPTS, p, i);
    if (parley_decode_checkpoint(msg, n, &c, sig) != 0) PJ_FAIL(PARLEY_JUDGE_EV_CKPTS, p, i);
    if ((memcmp(c.session_id, j->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0) || (c.num_players != j->n)) PJ_FAIL(PARLEY_JUDGE_EV_CKPTS, p, i);
    if (pj_verify(j, PARLEY_SERVER_SLOT, sig, PARLEY_SIGN_CKPT, msg, n - PARLEY_SIG_SIZE) != 1) PJ_FAIL(PARLEY_JUDGE_EV_CKPTS, p, i);
    pl->held[i].chunk = c.chunk;
    pl->held[i].tick = c.tick;
    parley_hash32_t bh;
    parley_keccak256(&bh, msg, n - PARLEY_SIG_SIZE);
    memcpy(pl->held[i].body_hash, bh.b, PARLEY_DIGEST_SIZE);
    memcpy(pl->held[i].commit, c.commit[p], PARLEY_DIGEST_SIZE);
  }
  pl->n_held = e->n_ckpts;
  return 0;
}

static int pj_intake_snaps(parley_judge_t *j, uint8_t p, const parley_judge_player_evidence_t *e) {
  if ((e->n_snaps > PJ_MAX_EVID) || ((e->n_snaps != 0u) && ((e->snaps == NULL) || (e->snap_lens == NULL)))) PJ_FAIL(PARLEY_JUDGE_EV_SNAPS, p, 0u);
  uint8_t *rec = j->receipted + (size_t)p * pj_bitmap_bytes(j->max_ticks);
  for (uint8_t i = 0u; i < e->n_snaps; i++) {
    uint8_t type, sig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    parley_snapshot_t s;
    if ((e->snaps[i] == NULL) || (parley_decode_frame(e->snaps[i], e->snap_lens[i], &type, &msg, &n) != 0) || (type != PARLEY_MSG_SNAPSHOT)) PJ_FAIL(PARLEY_JUDGE_EV_SNAPS, p, i);
    if ((parley_decode_snapshot(msg, n, j->genesis.session_id, &s, sig) != 0) || (s.slot != p)) PJ_FAIL(PARLEY_JUDGE_EV_SNAPS, p, i);
    uint8_t body[PARLEY_SESSION_ID_SIZE + 50u];
    const size_t bn = parley_encode_snapshot_body(&s, body, sizeof(body));
    if ((bn == 0u) || (pj_verify(j, PARLEY_SERVER_SLOT, sig, PARLEY_SIGN_SNAP, body, bn) != 1)) PJ_FAIL(PARLEY_JUDGE_EV_SNAPS, p, i);
    if (s.ack_tick > j->max_ticks) PJ_FAIL(PARLEY_JUDGE_EV_SNAPS, p, i);
    /* receipted: bit i = tick ack_tick - i */
    for (uint32_t i2 = 0u; (i2 < 64u) && (i2 < s.ack_tick); i2++) {
      if (((s.present_bitmap >> i2) & 1u) != 0u) pj_bitmap_set(rec, s.ack_tick - i2);
    }
  }
  return 0;
}

static int pj_intake_windows(parley_judge_t *j, uint8_t p, const parley_judge_player_evidence_t *e) {
  pj_player_t *pl = &j->pl[p];
  if ((e->n_used > PJ_MAX_EVID) || ((e->n_used != 0u) && ((e->used_windows == NULL) || (e->used_lens == NULL)))) PJ_FAIL(PARLEY_JUDGE_EV_WINDOWS, p, 0u);
  parley_input_window_t w;
  for (uint8_t i = 0u; i < e->n_used; i++) {
    pl->win_ok[i] = (uint8_t)pj_load_window(j, e->used_windows[i], e->used_lens[i], p, &w);
    if (!pl->win_ok[i]) PJ_FAIL(PARLEY_JUDGE_EV_WINDOWS, p, i);
  }
  pl->n_used = e->n_used;
  if ((e->n_posted > PJ_MAX_EVID) || ((e->n_posted != 0u) && ((e->posted_windows == NULL) || (e->posted_lens == NULL) || (e->posted_ticks == NULL))))
    PJ_FAIL(PARLEY_JUDGE_EV_WINDOWS, p, 0u);
  for (uint8_t i = 0u; i < e->n_posted; i++) { /* authenticated now; re-read for J10 at settlement */
    if (!pj_load_window(j, e->posted_windows[i], e->posted_lens[i], p, &w)) PJ_FAIL(PARLEY_JUDGE_EV_WINDOWS, p, i);
    if (e->posted_ticks[i] > j->max_ticks) PJ_FAIL(PARLEY_JUDGE_EV_WINDOWS, p, i);
  }
  pl->n_posted = e->n_posted;
  return 0;
}

static int pj_intake_equiv(parley_judge_t *j, uint8_t p, const parley_judge_player_evidence_t *e) {
  pj_player_t *pl = &j->pl[p];
  if ((e->equiv_w1 == NULL) || (e->equiv_w2 == NULL)) return 0;
  parley_input_window_t w1, w2;
  if (!pj_load_window(j, e->equiv_w1, e->equiv_len1, p, &w1)) PJ_FAIL(PARLEY_JUDGE_EV_EQUIV, p, 0u);
  if (!pj_load_window(j, e->equiv_w2, e->equiv_len2, p, &w2)) PJ_FAIL(PARLEY_JUDGE_EV_EQUIV, p, 0u);
  pl->equiv_proven = (uint8_t)pj_windows_conflict(j, &w1, &w2);
  return 0;
}

static int pj_intake_inbox(parley_judge_t *j, uint8_t p, const parley_judge_inbox_view_t *v) {
  pj_player_t *pl = &j->pl[p];
  if ((v->order != PARLEY_INBOX_NONE) && (v->order != PARLEY_INBOX_STALL_FIRST) && (v->order != PARLEY_INBOX_CHALLENGE_FIRST)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
  pl->inbox_order = v->order;
  if (v->stall != NULL) {
    uint8_t type, ck_sig[PARLEY_SIG_SIZE], st_sig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    parley_stall_msg_t st;
    if ((parley_decode_frame(v->stall, v->stall_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_STALL)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if ((parley_decode_stall(msg, n, &st, ck_sig, st_sig) != 0) || (st.slot != p)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (memcmp(st.session_id, j->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    uint8_t body[1u + 41u + 1024u];
    const size_t bn = parley_encode_stall_body(&st, body, sizeof(body));
    if ((bn == 0u) || (pj_verify(j, PARLEY_SERVER_SLOT, st_sig, PARLEY_SIGN_STALL, body, bn) != 1)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (pj_verify(j, PARLEY_SERVER_SLOT, ck_sig, PARLEY_SIGN_CKPT, msg + 41u, n - 41u - 2u * PARLEY_SIG_SIZE) != 1) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (st.ckpt.chunk != st.k_due) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    pl->has_stall = 1u;
    pl->stall_chunk = st.ckpt.chunk;
    pl->stall_tick = st.ckpt.tick;
    memcpy(pl->stall_commit, st.ckpt.commit[p], PARLEY_DIGEST_SIZE);
  }
  if (v->ack != NULL) {
    uint8_t type, sig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    parley_ack_msg_t a;
    if ((parley_decode_frame(v->ack, v->ack_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_ACK)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (parley_decode_ack(msg, n, &a, sig) != 0) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if ((a.slot != p) || (memcmp(a.session_id, j->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (pj_verify(j, p, sig, PARLEY_SIGN_ACK, msg, n - PARLEY_SIG_SIZE) != 1) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    pl->has_inbox_ack = 1u;
    pl->inbox_ack_chunk = a.chunk;
  }
  if (v->order == PARLEY_INBOX_CHALLENGE_FIRST) {
    uint8_t type, slot, sid[PARLEY_SESSION_ID_SIZE], sig[PARLEY_SIG_SIZE], snap[PARLEY_CHALLENGE_SNAP_SIZE], ssig[PARLEY_SIG_SIZE];
    const uint8_t *msg;
    size_t n;
    uint32_t ka, st_;
    if ((v->challenge == NULL) || (parley_decode_frame(v->challenge, v->challenge_len, &type, &msg, &n) != 0) || (type != PARLEY_MSG_CHALLENGE)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (parley_decode_challenge(msg, n, &slot, sid, &ka, &st_, snap, sig) != 0) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if ((slot != p) || (memcmp(sid, j->genesis.session_id, PARLEY_SESSION_ID_SIZE) != 0)) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    if (pj_verify(j, p, sig, PARLEY_SIGN_CHALLENGE, msg, n - PARLEY_SIG_SIZE) != 1) PJ_FAIL(PARLEY_JUDGE_EV_INBOX, p, 0u);
    /* ChallengeValid (spec): the attached snapshot must be the server's own, addressed to p,
     * and its tick must be past T_allow of the claimed chunk. A stale or foreign snapshot is a
     * bare claim: the challenge is on record but worth nothing. */
    pl->chal_k = ka;
    pl->chal_tick = 0u; /* invalid until the snapshot checks out */
    parley_snapshot_t sn;
    uint8_t sbody[PARLEY_SESSION_ID_SIZE + 50u];
    if ((parley_decode_snapshot(snap, sizeof(snap), j->genesis.session_id, &sn, ssig) == 0) && (sn.slot == p) && (sn.tick == st_)) {
      const size_t sbn = parley_encode_snapshot_body(&sn, sbody, sizeof(sbody));
      if ((sbn != 0u) && (pj_verify(j, PARLEY_SERVER_SLOT, ssig, PARLEY_SIGN_SNAP, sbody, sbn) == 1)) pl->chal_tick = sn.tick;
    }
  }
  return 0;
}

/* settled' = EmptyLog when the match is voided (and for JudgeTimeoutVoid) */
static void pj_write_empty_log(const parley_judge_t *j, parley_judge_result_t *r) {
  if (r->settled_log == NULL) return;
  for (uint8_t p = 0u; p < j->n; p++) {
    for (uint32_t t = 1u; t <= j->max_ticks; t++) {
      uint8_t *e = r->settled_log + ((size_t)p * j->max_ticks + (t - 1u)) * r->log_stride;
      memset(e, 0, r->log_stride);
      e[0] = PARLEY_LOG_NONE;
    }
  }
}

static void pj_reset_player(pj_player_t *pl) {
  memset(pl, 0, sizeof(*pl));
  pl->ack_sub_idx = PARLEY_JUDGE_MAX_ACKS;
}

/* ---------------------------------------------------------------- API -- */
size_t parley_judge_mem_size(const parley_genesis_t *genesis) {
  const size_t bb = pj_bitmap_bytes(genesis->params.max_ticks);
  return sizeof(parley_judge_t) + 2u * (size_t)genesis->num_players * bb + 15u;
}

parley_judge_t *parley_judge_init(void *mem, size_t len, const parley_genesis_t *genesis,
                                  uint16_t witness_m, uint16_t witness_wt, int *status) {
  if (status != NULL) *status = PARLEY_ERR_ARG;
  if ((mem == NULL) || (genesis == NULL) || (genesis->num_players == 0u) || (genesis->num_players > PARLEY_MAX_PLAYERS)) return NULL;
  if (parley_config_validate(&genesis->params) != PARLEY_OK) {
    if (status != NULL) *status = PARLEY_ERR_CONFIG;
    return NULL;
  }
  if (len < parley_judge_mem_size(genesis)) {
    if (status != NULL) *status = PARLEY_ERR_TOO_SMALL;
    return NULL;
  }
  parley_judge_t *j = (parley_judge_t *)mem;
  memset(j, 0, sizeof(*j));
  j->genesis = *genesis;
  j->witness_m = witness_m;
  j->witness_wt = witness_wt;
  j->state = PARLEY_JUDGE_OPEN;
  j->n = genesis->num_players;
  j->k = genesis->params.checkpoint_interval;
  j->u = genesis->params.max_unacked_chunks;
  j->d = genesis->params.forfeit_timeout_ticks;
  j->warmup = genesis->params.warmup_ticks;
  j->max_ticks = genesis->params.max_ticks;
  j->r = genesis->params.redundancy;
  j->cmd_bytes = genesis->params.cmd_bytes;
  j->stall_pub_none = (genesis->params.stall_publication == PARLEY_STALL_NONE) ? 1u : 0u;
  j->witness_on = genesis->params.witness_on;
  for (uint8_t p = 0u; p < j->n; p++) pj_reset_player(&j->pl[p]);
  const size_t bb = pj_bitmap_bytes(j->max_ticks);
  uint8_t *t = j->tail;
  j->receipted = t; t += (size_t)j->n * bb;
  j->excused = t;
  j->mem_size = len;
  if (status != NULL) *status = PARLEY_OK;
  return j;
}

parley_judge_state_t parley_judge_state(const parley_judge_t *j) { return (parley_judge_state_t)j->state; }

parley_judge_evidence_kind_t parley_judge_rejected_evidence(const parley_judge_t *j, uint8_t *player, uint8_t *item) {
  if (player != NULL) *player = j->dbg_player;
  if (item != NULL) *item = j->dbg_item;
  return (parley_judge_evidence_kind_t)j->dbg_kind;
}

const char *parley_judge_state_str(parley_judge_state_t st) {
  switch (st) {
    case PARLEY_JUDGE_OPEN: return "OPEN";
    case PARLEY_JUDGE_SETTLED_OPTIMISTIC: return "SETTLED_OPTIMISTIC";
    case PARLEY_JUDGE_SETTLED_ZK_COOP: return "SETTLED_ZK_COOP";
    case PARLEY_JUDGE_SETTLED_UNILATERAL: return "SETTLED_UNILATERAL";
    case PARLEY_JUDGE_VOID_SERVER_FAULT: return "VOID_SERVER_FAULT";
    case PARLEY_JUDGE_VOID_DISPUTED: return "VOID_DISPUTED";
    case PARLEY_JUDGE_VOID_TIMEOUT: return "VOID_TIMEOUT";
    default: return "?";
  }
}

/* PrematureForfeit(p, claimed_end) == exists t in receipted[p] : t > claimed_end - D /\ t <= claimed_end */
static int pj_premature_forfeit(const parley_judge_t *j, uint8_t p, uint32_t claimed_end) {
  const uint8_t *rec = j->receipted + (size_t)p * pj_bitmap_bytes(j->max_ticks);
  const uint32_t lo = (claimed_end > j->d) ? claimed_end - j->d : 0u; /* exclusive */
  for (uint32_t t = lo + 1u; t <= claimed_end; t++) {
    if (pj_bitmap_test(rec, t)) return 1;
  }
  return 0;
}

/* ExcessWitnessDrops(p, log) == WitnessOn /\ exists a : |{t in a..MIN(MaxTicks, a+WT-1) :
   t in witness_ticks[p] /\ log[p][t] = MISSING /\ t notin excused_ticks[p]}| >= M */
static int pj_excess_witness_drops(const parley_judge_t *j, const parley_judge_case_t *c, uint8_t p,
                                   const parley_judge_player_evidence_t *e) {
  if (!j->witness_on || (e->witness_bits == NULL)) return 0;
  const uint8_t *wit = e->witness_bits;
  const uint8_t *exc = j->excused + (size_t)p * pj_bitmap_bytes(j->max_ticks);
  for (uint32_t a = 1u; a <= j->max_ticks; a++) {
    uint32_t cnt = 0u;
    const uint32_t end = (a + j->witness_wt - 1u < j->max_ticks) ? a + j->witness_wt - 1u : j->max_ticks;
    for (uint32_t t = a; t <= end; t++) {
      if (pj_bitmap_test(wit, t) && (pj_log_state(j, c, p, t) == PARLEY_LOG_MISSING) && !pj_bitmap_test(exc, t)) cnt++;
    }
    if (cnt >= j->witness_m) return 1;
  }
  return 0;
}

/* TailWindows(p, kl, log): used windows of p that cover a PRESENT tick beyond K*kl and agree
 * with the log on every such tick. Fills idx[], returns the count (<= PARLEY_JUDGE_MAX_TAIL). */
static uint8_t pj_tail_windows(const parley_judge_t *j, const parley_judge_case_t *c, uint8_t p, uint32_t kl,
                               const parley_judge_player_evidence_t *e, uint8_t *idx) {
  uint8_t n = 0u;
  parley_input_window_t w;
  const uint32_t sealed_tick = j->k * kl;
  for (uint8_t i = 0u; i < e->n_used; i++) {
    if (!pj_load_window(j, e->used_windows[i], e->used_lens[i], p, &w)) continue; /* verified at intake; cannot fail */
    int covers = 0, agrees = 1;
    for (uint32_t t = w.base_tick; (t < w.base_tick + w.count) && (t <= j->max_ticks); t++) {
      if ((t > sealed_tick) && (pj_log_state(j, c, p, t) == PARLEY_LOG_PRESENT)) {
        const uint8_t *wc; uint16_t wl;
        covers = 1;
        if (!pj_window_cmd(j, &w, t, &wc, &wl)) { agrees = 0; break; }
        const uint8_t *le = c->claimed_log + ((size_t)p * j->max_ticks + (t - 1u)) * c->log_stride;
        const uint16_t ll = (uint16_t)((uint16_t)le[1] | ((uint16_t)le[2] << 8));
        if (!pj_cmds_equal(wc, wl, le + PARLEY_LOG_HDR, ll)) { agrees = 0; break; }
      }
    }
    if (covers && agrees && (n < PARLEY_JUDGE_MAX_TAIL)) idx[n++] = i;
  }
  return n;
}

/* J10 (spec ForceInclusionViolated(p, log, kl)): some window posted in time for its last tick t
 * (posted_tick < t; the earlier ticks of its span were already processed when it was posted),
 * t <= T_allow(kl), t not excused by a proper stall, the claimed log MISSING at t, and the window
 * agreeing with the log on every tick of its span the log shows as played. */
static int pj_force_inclusion_violated(const parley_judge_t *j, const parley_judge_case_t *c, uint8_t p, uint32_t kl) {
  const parley_judge_player_evidence_t *e = &c->players[p];
  const uint8_t *excused = j->excused + (size_t)p * pj_bitmap_bytes(j->max_ticks);
  const uint32_t cap = pj_t_allow(j, kl);
  for (uint8_t i = 0u; i < e->n_posted; i++) {
    parley_input_window_t w;
    if (!pj_load_window(j, e->posted_windows[i], e->posted_lens[i], p, &w)) continue;
    int consistent = 1;
    for (uint32_t t2 = w.base_tick; (t2 < w.base_tick + w.count) && consistent; t2++) {
      if (pj_log_state(j, c, p, t2) != PARLEY_LOG_PRESENT) continue;
      const uint8_t *wc; uint16_t wl;
      const uint8_t *le = c->claimed_log + ((size_t)p * j->max_ticks + (t2 - 1u)) * c->log_stride;
      const uint16_t ll = (uint16_t)((uint16_t)le[1] | ((uint16_t)le[2] << 8));
      if (!pj_window_cmd(j, &w, t2, &wc, &wl) || !pj_cmds_equal(wc, wl, le + PARLEY_LOG_HDR, ll)) consistent = 0;
    }
    if (!consistent) continue;
    {
      const uint32_t t = w.base_tick + w.count - 1u; /* the tick the window was posted for */
      if ((e->posted_ticks[i] < t) && (t <= cap) && !pj_bitmap_test(excused, t) && (pj_log_state(j, c, p, t) == PARLEY_LOG_MISSING)) return 1;
    }
  }
  return 0;
}

static int pj_verdict(const parley_judge_t *j, uint8_t p, uint32_t claimed_end, uint32_t kl);
static void pj_write_empty_log(const parley_judge_t *j, parley_judge_result_t *r);

int parley_judge_settle(parley_judge_t *j, const parley_judge_case_t *c, parley_judge_result_t *r) {
  if (r == NULL) return PARLEY_ERR_ARG;
  uint8_t *settled_log = r->settled_log; /* the caller's output buffer survives the reset */
  const size_t log_stride = r->log_stride;
  memset(r, 0, sizeof(*r));
  r->settled_log = settled_log;
  r->log_stride = log_stride;
  r->state = j->state;
  j->dbg_kind = PARLEY_JUDGE_EV_CASE; j->dbg_player = 0u; j->dbg_item = 0u;
  if ((c == NULL) || (c->players == NULL) || (c->claimed_log == NULL) || (r->settled_log == NULL)) return PARLEY_ERR_ARG;
  if (j->state != PARLEY_JUDGE_OPEN) return PARLEY_ERR_PRECONDITION;
  if ((c->log_stride < PARLEY_LOG_HDR + (size_t)j->cmd_bytes) || (c->claimed_end > j->max_ticks) ||
      (r->log_stride < c->log_stride) || (r->log_stride < PARLEY_LOG_HDR + (size_t)j->cmd_bytes)) {
    return PARLEY_ERR_ARG;
  }
  memset(j->receipted, 0, (size_t)j->n * pj_bitmap_bytes(j->max_ticks));
  memset(j->excused, 0, (size_t)j->n * pj_bitmap_bytes(j->max_ticks));
  for (uint8_t p = 0u; p < j->n; p++) {
    const parley_judge_player_evidence_t *e = &c->players[p];
    pj_reset_player(&j->pl[p]);
    j->pl[p].honest = e->honest;
    j->pl[p].connected = e->connected;
    j->pl[p].forfeited = e->forfeited;
    if ((pj_intake_acks(j, p, e) != 0) || (pj_intake_ckpts(j, p, e) != 0) || (pj_intake_snaps(j, p, e) != 0) ||
        (pj_intake_windows(j, p, e) != 0) || (pj_intake_equiv(j, p, e) != 0) || (pj_intake_inbox(j, p, &e->inbox) != 0)) {
      return PARLEY_ERR_ARG;
    }
    if (e->excused_bits != NULL) memcpy(j->excused + (size_t)p * pj_bitmap_bytes(j->max_ticks), e->excused_bits, pj_bitmap_bytes(j->max_ticks));
  }

  const uint32_t claimed_end = c->claimed_end;
  uint32_t kl_map[PARLEY_MAX_PLAYERS];
  uint8_t tail_len[PARLEY_MAX_PLAYERS];
  uint8_t tail_idx[PARLEY_MAX_PLAYERS][PARLEY_JUDGE_MAX_TAIL];
  for (uint8_t p = 0u; p < j->n; p++) {
    const pj_player_t *pl = &j->pl[p];
    kl_map[p] = (pl->ack_sub_idx < pl->n_acks) ? pl->acks[pl->ack_sub_idx].chunk : 0u;
    tail_len[p] = 0u;
  }

  /* J1: ticks > claimed_end must be NONE */
  for (uint8_t p = 0u; p < j->n; p++) {
    for (uint32_t t = claimed_end + 1u; t <= j->max_ticks; t++) {
      if (pj_log_state(j, c, p, t) != PARLEY_LOG_NONE) { r->reject = PARLEY_JUDGE_REJ_J1; return PARLEY_OK; }
    }
  }

  /* J2: server equivocation held by honest players */
  int slash = 0;
  for (uint8_t p = 0u; (p < j->n) && !slash; p++) {
    if (!j->pl[p].honest) continue;
    for (uint8_t q = p; (q < j->n) && !slash; q++) {
      if (!j->pl[q].honest) continue;
      for (uint8_t i = 0u; (i < j->pl[p].n_held) && !slash; i++) {
        for (uint8_t i2 = 0u; (i2 < j->pl[q].n_held) && !slash; i2++) {
          if (q == p && i2 <= i) continue;
          if ((j->pl[p].held[i].chunk == j->pl[q].held[i2].chunk) &&
              (memcmp(j->pl[p].held[i].body_hash, j->pl[q].held[i2].body_hash, PARLEY_DIGEST_SIZE) != 0)) slash = 1;
        }
      }
    }
  }
  /* J2b: a held (or published) checkpoint disagrees with the claimed log over 1..tick */
  uint8_t chain[PARLEY_DIGEST_SIZE];
  for (uint8_t p = 0u; (p < j->n) && !slash; p++) {
    const pj_player_t *pl = &j->pl[p];
    if (!pl->honest) continue;
    for (uint8_t i = 0u; (i < pl->n_held) && !slash; i++) {
      if (pl->held[i].tick <= claimed_end) {
        pj_chain(j, c, p, pl->held[i].tick, chain);
        if (memcmp(chain, pl->held[i].commit, PARLEY_DIGEST_SIZE) != 0) slash = 1;
      }
    }
    if (!slash && pl->has_stall && (pl->stall_tick <= claimed_end)) {
      pj_chain(j, c, p, pl->stall_tick, chain);
      if (memcmp(chain, pl->stall_commit, PARLEY_DIGEST_SIZE) != 0) slash = 1;
    }
  }
  /* J3: receipt contradiction */
  for (uint8_t p = 0u; (p < j->n) && !slash; p++) {
    if (!j->pl[p].honest) continue;
    const uint8_t *rec = j->receipted + (size_t)p * pj_bitmap_bytes(j->max_ticks);
    for (uint32_t t = 1u; (t <= j->max_ticks) && !slash; t++) {
      if (pj_bitmap_test(rec, t) && (pj_log_state(j, c, p, t) == PARLEY_LOG_MISSING)) slash = 1;
    }
  }

  if (slash) {
    r->state = PARLEY_JUDGE_VOID_SERVER_FAULT;
    r->server_slashed = 1u;
    j->state = PARLEY_JUDGE_VOID_SERVER_FAULT;
    for (uint8_t p = 0u; p < j->n; p++) r->judged_k_last[p] = kl_map[p];
    pj_write_empty_log(j, r);
    return PARLEY_OK;
  }

  /* J4: sealed chunks — the claimed log chains to every acked commitment */
  for (uint8_t p = 0u; p < j->n; p++) {
    const pj_player_t *pl = &j->pl[p];
    if (pl->ack_sub_idx < pl->n_acks) {
      pj_chain(j, c, p, pl->acks[pl->ack_sub_idx].tick, chain);
      if (memcmp(chain, pl->acks[pl->ack_sub_idx].commit, PARLEY_DIGEST_SIZE) != 0) { r->reject = PARLEY_JUDGE_REJ_J4; return PARLEY_OK; }
    }
  }

  /* tail_sub and J5 / J6 */
  for (uint8_t p = 0u; p < j->n; p++) {
    const parley_judge_player_evidence_t *e = &c->players[p];
    const pj_player_t *pl = &j->pl[p];
    const uint32_t kl = kl_map[p];
    const uint32_t t_allow = pj_t_allow(j, kl);
    const uint32_t sealed = (pl->ack_sub_idx < pl->n_acks) ? pl->acks[pl->ack_sub_idx].tick : 0u;
    const uint32_t cap = (claimed_end < t_allow) ? claimed_end : t_allow;
    tail_len[p] = pj_tail_windows(j, c, p, kl, e, tail_idx[p]);
    /* no PRESENT tick beyond T_allow */
    for (uint32_t t = t_allow + 1u; t <= claimed_end; t++) {
      if (pj_log_state(j, c, p, t) != PARLEY_LOG_MISSING) { r->reject = PARLEY_JUDGE_REJ_J5; return PARLEY_OK; }
    }
    /* every PRESENT tick in (sealed, cap] is covered by a tail window with the same command */
    for (uint32_t t = sealed + 1u; t <= cap; t++) {
      if ((pj_log_state(j, c, p, t) != PARLEY_LOG_NONE) && (pj_log_state(j, c, p, t) != PARLEY_LOG_MISSING)) {
        int covered = 0;
        parley_input_window_t w;
        for (uint8_t i = 0u; (i < tail_len[p]) && !covered; i++) {
          (void)pj_load_window(j, e->used_windows[tail_idx[p][i]], e->used_lens[tail_idx[p][i]], p, &w);
          const uint8_t *wc; uint16_t wl;
          if (pj_window_cmd(j, &w, t, &wc, &wl)) {
            const uint8_t *le = c->claimed_log + ((size_t)p * j->max_ticks + (t - 1u)) * c->log_stride;
            const uint16_t ll = (uint16_t)((uint16_t)le[1] | ((uint16_t)le[2] << 8));
            if (pj_cmds_equal(wc, wl, le + PARLEY_LOG_HDR, ll)) covered = 1;
          }
        }
        if (!covered) { r->reject = PARLEY_JUDGE_REJ_J5; return PARLEY_OK; }
      }
    }
    /* covering windows agree on overlapping ticks */
    parley_input_window_t w1, w2;
    for (uint8_t i = 0u; i < tail_len[p]; i++) {
      (void)pj_load_window(j, e->used_windows[tail_idx[p][i]], e->used_lens[tail_idx[p][i]], p, &w1);
      for (uint8_t i2 = (uint8_t)(i + 1u); i2 < tail_len[p]; i2++) {
        (void)pj_load_window(j, e->used_windows[tail_idx[p][i2]], e->used_lens[tail_idx[p][i2]], p, &w2);
        if (pj_windows_conflict(j, &w1, &w2)) { r->reject = PARLEY_JUDGE_REJ_J5; return PARLEY_OK; }
      }
    }
    /* J6: suffix monotonicity inside every tail window */
    for (uint8_t i = 0u; i < tail_len[p]; i++) {
      (void)pj_load_window(j, e->used_windows[tail_idx[p][i]], e->used_lens[tail_idx[p][i]], p, &w1);
      for (uint32_t t1 = w1.base_tick; (t1 < w1.base_tick + w1.count) && (t1 <= j->max_ticks); t1++) {
        if ((sealed < t1) && (t1 <= cap) && (pj_log_state(j, c, p, t1) == PARLEY_LOG_PRESENT)) {
          for (uint32_t t2 = t1 + 1u; (t2 < w1.base_tick + w1.count) && (t2 <= cap); t2++) {
            if (pj_log_state(j, c, p, t2) == PARLEY_LOG_MISSING) { r->reject = PARLEY_JUDGE_REJ_J6; return PARLEY_OK; }
          }
        }
      }
    }
  }

  /* verdicts (J7/J8) */
  int any_slash = 0, any_disputed = 0;
  for (uint8_t p = 0u; p < j->n; p++) {
    const int v = pj_verdict(j, p, claimed_end, kl_map[p]);
    if (v == 2) any_slash = 1;
    else if (v == 1) any_disputed = 1;
  }
  /* WitnessCensorship (spec): witnessed, on-time, unexcused inputs settling MISSING past the
   * threshold slash the server for EVERY player without an equivocation on record, whether or
   * not that player was forfeited (censor D-1 ticks, let one through, repeat: no forfeit). */
  for (uint8_t p = 0u; p < j->n; p++) {
    if (!j->pl[p].equiv_proven && pj_excess_witness_drops(j, c, p, &c->players[p])) any_slash = 1;
  }
  /* J10 force inclusion (spec ForceInclusionViolated): a posted, consistent input left MISSING */
  for (uint8_t p = 0u; p < j->n; p++) {
    if (!j->pl[p].equiv_proven && pj_force_inclusion_violated(j, c, p, kl_map[p])) any_slash = 1;
  }
  for (uint8_t p = 0u; p < j->n; p++) r->judged_k_last[p] = kl_map[p];
  if (any_slash || any_disputed) {
    r->state = any_slash ? PARLEY_JUDGE_VOID_SERVER_FAULT : PARLEY_JUDGE_VOID_DISPUTED;
    r->server_slashed = (uint8_t)any_slash;
    j->state = r->state;
    pj_write_empty_log(j, r);
    return PARLEY_OK;
  }
  /* J9: valid settlement */
  const uint32_t final_chunk = pj_chunk_of(j, claimed_end);
  int all_final = 1, all_optimistic = 1;
  for (uint8_t p = 0u; p < j->n; p++) {
    const pj_player_t *pl = &j->pl[p];
    const int has = pl->ack_sub_idx < pl->n_acks;
    if (!has || (pl->acks[pl->ack_sub_idx].chunk != final_chunk) || (pl->acks[pl->ack_sub_idx].tick != claimed_end)) all_final = 0;
    if (!pl->honest) continue;
    /* the FINAL ack's own flags (spec: ~ack_sub[p].protest /\ ack_sub[p].hash # NO_HASH) */
    if (!has || ((pl->acks[pl->ack_sub_idx].flags & (PARLEY_ACK_FLAG_PROTEST | PARLEY_ACK_FLAG_HAS_STATE_HASH)) != PARLEY_ACK_FLAG_HAS_STATE_HASH)) all_optimistic = 0;
    if (has) {
      for (uint8_t q = 0u; q < p; q++) {
        if (j->pl[q].honest && (j->pl[q].ack_sub_idx < j->pl[q].n_acks) &&
            (memcmp(pl->acks[pl->ack_sub_idx].state_hash, j->pl[q].acks[j->pl[q].ack_sub_idx].state_hash, PARLEY_DIGEST_SIZE) != 0)) all_optimistic = 0;
      }
    }
  }
  if (!all_final) all_optimistic = 0;
  r->state = all_optimistic ? PARLEY_JUDGE_SETTLED_OPTIMISTIC : (all_final ? PARLEY_JUDGE_SETTLED_ZK_COOP : PARLEY_JUDGE_SETTLED_UNILATERAL);
  j->state = r->state;
  r->server_slashed = 0u;
  for (uint8_t p = 0u; p < j->n; p++) {
    r->settled_forfeit[p] = j->pl[p].forfeited;
    r->tail_len[p] = tail_len[p];
    memcpy(r->tail_idx[p], tail_idx[p], PARLEY_JUDGE_MAX_TAIL);
  }
  /* settled' = claimed_log, re-strided into the caller's buffer */
  for (uint8_t p = 0u; p < j->n; p++) {
    for (uint32_t t = 1u; t <= j->max_ticks; t++) {
      memcpy(r->settled_log + ((size_t)p * j->max_ticks + (t - 1u)) * r->log_stride,
             c->claimed_log + ((size_t)p * j->max_ticks + (t - 1u)) * c->log_stride, c->log_stride);
    }
  }
  return PARLEY_OK;
}

/* ForfeitVerdict(p) : 0 OK, 1 DISPUTED, 2 SLASH */
static int pj_verdict(const parley_judge_t *j, uint8_t p, uint32_t claimed_end, uint32_t kl) {
  const pj_player_t *pl = &j->pl[p];
  if (!pl->forfeited) return 0;
  if (pl->equiv_proven) return 0;
  if (pj_premature_forfeit(j, p, claimed_end)) return 2;
  const int in_stall = claimed_end > pj_t_allow(j, kl);
  if (!in_stall) {
    return 0;
  }
  if (j->stall_pub_none) {
    if (pl->protested) return 1;
    return 0;
  }
  const uint32_t kd = kl + 1u;
  if (!pl->has_stall || (pl->stall_chunk != kd)) return 2;        /* HasStallInInbox(p, kd) */
  /* CHALLENGE_FIRST slashes only on a valid challenge (spec ChallengeValid): the claimed chunk is
   * the one the stall is about or a later one, and the attached server snapshot is past T_allow
   * of the claimed chunk */
  if ((pl->inbox_order == PARLEY_INBOX_CHALLENGE_FIRST) && (pl->chal_tick != 0u) && (pl->chal_k >= kl) && (pl->chal_tick > pj_t_allow(j, pl->chal_k))) return 2;
  if (pl->has_inbox_ack && (pl->inbox_ack_chunk >= kd)) return 1;  /* HasInboxAck(p, kd) */
  return 0;
}

int parley_judge_timeout_void(parley_judge_t *j, parley_judge_result_t *r) {
  if (r == NULL) return PARLEY_ERR_ARG;
  uint8_t *settled_log = r->settled_log;
  const size_t log_stride = r->log_stride;
  memset(r, 0, sizeof(*r));
  r->settled_log = settled_log;
  r->log_stride = log_stride;
  if (j->state != PARLEY_JUDGE_OPEN) return PARLEY_ERR_PRECONDITION;
  j->state = PARLEY_JUDGE_VOID_TIMEOUT;
  r->state = PARLEY_JUDGE_VOID_TIMEOUT;
  if (r->settled_log != NULL) pj_write_empty_log(j, r);
  return PARLEY_OK;
}

int parley_judge_no_acceptable_log(parley_judge_t *j, parley_judge_result_t *r) {
  if (r == NULL) return PARLEY_ERR_ARG;
  uint8_t *settled_log = r->settled_log;
  const size_t log_stride = r->log_stride;
  memset(r, 0, sizeof(*r));
  r->settled_log = settled_log;
  r->log_stride = log_stride;
  if (j->state != PARLEY_JUDGE_OPEN) return PARLEY_ERR_PRECONDITION;
  j->state = PARLEY_JUDGE_VOID_SERVER_FAULT;
  r->state = PARLEY_JUDGE_VOID_SERVER_FAULT;
  r->server_slashed = 1u;
  for (uint8_t p = 0u; p < j->n; p++) {
    r->judged_k_last[p] = (j->pl[p].ack_sub_idx < j->pl[p].n_acks) ? j->pl[p].acks[j->pl[p].ack_sub_idx].chunk : 0u;
  }
  if (r->settled_log != NULL) pj_write_empty_log(j, r);
  return PARLEY_OK;
}

/* ------------------------------------------------------------- printing -- */
/* snprintf-style text form of a verdict, shared by the Judge CLI and the DST's golden
 * files (the library itself never does I/O): writes at most cap bytes incl. the NUL and
 * returns the full length (like snprintf). Out is NULL to measure. */
typedef struct { char *dst; size_t cap, len; } pj_out;

static void pj_putc(pj_out *o, char c) {
  if ((o->dst != NULL) && (o->len + 1u < o->cap)) o->dst[o->len] = c;
  o->len++;
}
static void pj_puts(pj_out *o, const char *s) { while (*s != '\0') pj_putc(o, *s++); }
static void pj_putu(pj_out *o, unsigned v) {
  char tmp[12];
  unsigned n = 0u;
  do { tmp[n++] = (char)('0' + (v % 10u)); v /= 10u; } while (v != 0u);
  while (n != 0u) pj_putc(o, tmp[--n]);
}
static void pj_puthex(pj_out *o, const uint8_t *p, size_t n) {
  static const char hex[] = "0123456789abcdef";
  for (size_t i = 0u; i < n; i++) { pj_putc(o, hex[p[i] >> 4]); pj_putc(o, hex[p[i] & 15u]); }
}

size_t parley_judge_format_verdict(char *out, size_t cap, const parley_genesis_t *g, const parley_judge_case_t *c,
                                   const parley_judge_result_t *r) {
  pj_out o = { out, cap, 0u };
  const uint8_t n = g->num_players;
  const uint32_t max_ticks = g->params.max_ticks;
  pj_puts(&o, "state ");
  pj_puts(&o, parley_judge_state_str((parley_judge_state_t)r->state));
  pj_putc(&o, '\n');
  pj_puts(&o, "reject ");
  pj_putu(&o, (unsigned)r->reject);
  pj_puts(&o, "\nslashed ");
  pj_putu(&o, (unsigned)r->server_slashed);
  pj_puts(&o, "\nk_last");
  for (uint8_t i = 0u; i < n; i++) { pj_putc(&o, ' '); pj_putu(&o, r->judged_k_last[i]); }
  pj_puts(&o, "\nforfeit");
  for (uint8_t i = 0u; i < n; i++) { pj_putc(&o, ' '); pj_putu(&o, (unsigned)r->settled_forfeit[i]); }
  pj_putc(&o, '\n');
  for (uint8_t i = 0u; i < n; i++) {
    pj_puts(&o, "settled p");
    pj_putu(&o, (unsigned)i + 1u);
    for (uint32_t t = 1u; t <= max_ticks; t++) {
      const uint8_t *e = r->settled_log + ((size_t)i * max_ticks + (t - 1u)) * r->log_stride;
      if (e[0] == PARLEY_LOG_NONE) pj_puts(&o, " NONE");
      else if (e[0] == PARLEY_LOG_MISSING) pj_puts(&o, " MISSING");
      else {
        pj_putc(&o, ' ');
        pj_puthex(&o, e + PARLEY_LOG_HDR, (size_t)((uint16_t)e[1] | ((uint16_t)e[2] << 8)));
      }
    }
    pj_putc(&o, '\n');
  }
  for (uint8_t i = 0u; i < n; i++) {
    pj_puts(&o, "tail p");
    pj_putu(&o, (unsigned)i + 1u);
    pj_putc(&o, ' ');
    pj_putu(&o, (unsigned)r->tail_len[i]);
    for (uint8_t k = 0u; k < r->tail_len[i]; k++) {
      const uint8_t idx = r->tail_idx[i][k];
      pj_putc(&o, ' ');
      if (idx >= c->players[i].n_used) { pj_putc(&o, '?'); continue; }
      pj_puthex(&o, c->players[i].used_windows[idx], c->players[i].used_lens[idx]);
    }
    pj_putc(&o, '\n');
  }
  if ((out != NULL) && (cap != 0u)) {
    if (o.len < cap) out[o.len] = '\0';
    else out[cap - 1u] = '\0';
  }
  return o.len;
}
