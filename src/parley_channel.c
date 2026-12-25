/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_channel.c — Sans-I/O state-channel state machine (one participant per instance).
 * This file: configuration, memory layout, init/genesis binding, ring/log/bitmap
 * helpers, event & tx plumbing. The protocol actions (advance_tick, push_input,
 * publish_stall, recv) are in parley_channel_actions.c.
 */
#include "parley_channel.h"

#include <string.h>

#include "parley_codec.h"
#include "parley_crypto.h"
#include "parley_invariants.h"

/* ----------------------------------------------------------- config ------ */
int parley_config_validate(const parley_config_t *cfg) {
  if (cfg == NULL) {
    return PARLEY_ERR_ARG;
  }
  const uint32_t K = cfg->checkpoint_interval;
  const uint16_t R = cfg->redundancy;
  const uint32_t per_tick = (cfg->cmd_bytes > 0u) ? (uint32_t)cfg->cmd_bytes : (uint32_t)cfg->max_cmd_bytes + 2u;
  if ((K == 0u) || (K > PARLEY_MAX_CHECKPOINT_INTERVAL)) return PARLEY_ERR_CONFIG;
  if (cfg->max_unacked_chunks == 0u) return PARLEY_ERR_CONFIG;
  if (cfg->forfeit_timeout_ticks == 0u) return PARLEY_ERR_CONFIG;
  if (cfg->stall_challenge_ticks == 0u) return PARLEY_ERR_CONFIG;
  if ((R == 0u) || (R > K)) return PARLEY_ERR_CONFIG;
  if (cfg->max_ticks == 0u) return PARLEY_ERR_CONFIG;
  if ((cfg->max_ticks % K) != 0u) return PARLEY_ERR_CONFIG;
  if ((cfg->warmup_ticks % K) != 0u) return PARLEY_ERR_CONFIG;
  if (cfg->warmup_ticks > cfg->max_ticks) return PARLEY_ERR_CONFIG;
  if (cfg->cmd_bytes == 0u) {
    if ((cfg->max_cmd_bytes == 0u) || (cfg->max_cmd_bytes > PARLEY_MAX_CMD_BYTES)) return PARLEY_ERR_CONFIG;
  } else {
    if (cfg->max_cmd_bytes != cfg->cmd_bytes) return PARLEY_ERR_CONFIG;
    if (cfg->cmd_bytes > PARLEY_MAX_CMD_BYTES) return PARLEY_ERR_CONFIG;
  }
  if (cfg->max_window_bytes < (uint16_t)(R * per_tick)) return PARLEY_ERR_CONFIG;
  if (cfg->max_window_bytes > PARLEY_MAX_WINDOW_BYTES) return PARLEY_ERR_CONFIG;
  if ((uint32_t)cfg->max_window_bytes + 14u + PARLEY_SIG_SIZE > PARLEY_MTU) return PARLEY_ERR_CONFIG;
  if (cfg->protest_min == 0u) return PARLEY_ERR_CONFIG;
  if ((cfg->snapshot_every_ticks == 0u) || (cfg->snapshot_every_ticks > K)) return PARLEY_ERR_CONFIG;
  if ((cfg->num_players == 0u) || (cfg->num_players > PARLEY_MAX_PLAYERS)) return PARLEY_ERR_CONFIG;
  if ((cfg->role != PARLEY_ROLE_SERVER) && (cfg->role != PARLEY_ROLE_CLIENT)) return PARLEY_ERR_CONFIG;
  if ((cfg->settlement_mode != PARLEY_SETTLEMENT_OPTIMISTIC) && (cfg->settlement_mode != PARLEY_SETTLEMENT_ZK_REQUIRED)) return PARLEY_ERR_CONFIG;
  if ((cfg->stall_publication != PARLEY_STALL_NONE) && (cfg->stall_publication != PARLEY_STALL_INBOX) &&
      (cfg->stall_publication != PARLEY_STALL_WITNESS)) return PARLEY_ERR_CONFIG;
  if ((cfg->inbox_inputs != 0u) && (cfg->stall_publication == PARLEY_STALL_NONE)) return PARLEY_ERR_CONFIG; /* force inclusion rides on the inbox */
  if (cfg->role == PARLEY_ROLE_CLIENT) {
    if (cfg->my_slot >= cfg->num_players) return PARLEY_ERR_CONFIG;
  }
  if (cfg->settlement_mode == PARLEY_SETTLEMENT_OPTIMISTIC && cfg->relay_inputs == 0u) return PARLEY_ERR_CONFIG;
  return PARLEY_OK;
}

int parley_config_from_genesis(const parley_genesis_t *g, parley_role_t role, uint8_t my_slot, parley_config_t *cfg) {
  if ((g == NULL) || (cfg == NULL)) return PARLEY_ERR_ARG;
  parley_config_t c = g->params;
  c.role = role;
  c.my_slot = my_slot;
  c.num_players = g->num_players;
  const int rc = parley_config_validate(&c);
  if (rc != PARLEY_OK) return rc;
  *cfg = c;
  return PARLEY_OK;
}

/* ------------------------------------------------------------ layout ----- */
static int parley_add(size_t *off, size_t n, size_t align) {
  if (!parley_is_pow2(align)) return -1;
  const size_t pad = (align - (*off & (align - 1u))) & (align - 1u);
  if ((*off > SIZE_MAX - pad) || (pad > SIZE_MAX - *off)) return -1;
  *off += pad;
  if (*off > SIZE_MAX - n) return -1;
  *off += n;
  return 0;
}

/* Two configs describe the same session iff their canonical parameter blocks (the signed
 * bytes) are equal and the two unsigned fields agree. Never memcmp the structs: their
 * padding bytes are indeterminate. */
static int config_equal(const parley_config_t *a, const parley_config_t *b) {
  uint8_t ea[PARLEY_PARAMS_SIZE], eb[PARLEY_PARAMS_SIZE];
  if ((a->role != b->role) || (a->my_slot != b->my_slot)) return 0;
  if (parley_encode_params(a, ea, sizeof(ea)) != PARLEY_PARAMS_SIZE) return 0;
  if (parley_encode_params(b, eb, sizeof(eb)) != PARLEY_PARAMS_SIZE) return 0;
  return memcmp(ea, eb, PARLEY_PARAMS_SIZE) == 0;
}

int parley_channel_compute_layout(const parley_config_t *cfg, parley_layout_t *L) {
  if ((cfg == NULL) || (L == NULL)) return PARLEY_ERR_ARG;
  if (parley_config_validate(cfg) != PARLEY_OK) return PARLEY_ERR_CONFIG;
  const size_t N = cfg->num_players;
  const size_t T = cfg->max_ticks;
  parley_memzero(L, sizeof(*L));
  /* all stored packets are framed [type][message]; sizes derived from the encoders */
  L->log_stride = PARLEY_LOG_HDR + (size_t)cfg->max_cmd_bytes;
  L->win_stride = parley_frame_size(PARLEY_MSG_INPUT_WINDOW, parley_input_window_wire_size(cfg->max_window_bytes));
  L->ckpt_stride = parley_frame_size(PARLEY_MSG_CHECKPOINT, parley_checkpoint_size(cfg->num_players));
  L->ack_stride = parley_frame_size(PARLEY_MSG_ACK, PARLEY_ACK_SIZE);
  L->stall_stride = parley_frame_size(PARLEY_MSG_STALL, parley_stall_size(cfg->num_players));
  if ((L->win_stride == 0u) || (L->ckpt_stride == 0u) || (L->ack_stride == 0u) || (L->stall_stride == 0u)) return PARLEY_ERR_CONFIG;
  /* tx entry header is 4 bytes: [to][delivery][len u16 LE] */
  L->pkt_stride = 4u + parley_max_sz(L->win_stride, parley_max_sz(L->ckpt_stride, parley_max_sz(L->ack_stride, L->stall_stride)));
  L->bitmap_bytes = (T + 7u) / 8u;

  size_t off = 0u;
  size_t o_canon_log, o_excused, o_frozen, o_sw, o_uw, o_ick, o_is, o_sent, o_rec, o_cum, o_cr, o_sc, o_tx;
  size_t o_ev;
  /* everything 8-byte aligned */
  if (parley_add(&off, N * T * L->log_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_canon_log = off - N * T * L->log_stride;
  if (parley_add(&off, N * L->bitmap_bytes, 8u)) return PARLEY_ERR_CONFIG;
  o_excused = off - N * L->bitmap_bytes;
  if (parley_add(&off, N * L->bitmap_bytes, 8u)) return PARLEY_ERR_CONFIG;
  o_frozen = off - N * L->bitmap_bytes;
  if (parley_add(&off, N * PARLEY_SERVER_WIN_RING * L->win_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_sw = off - N * PARLEY_SERVER_WIN_RING * L->win_stride;
  if (parley_add(&off, N * PARLEY_USED_RING * L->win_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_uw = off - N * PARLEY_USED_RING * L->win_stride;
  if (parley_add(&off, PARLEY_CKPT_RING * L->ckpt_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_ick = off - PARLEY_CKPT_RING * L->ckpt_stride;
  if (parley_add(&off, N * L->stall_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_is = off - N * L->stall_stride;
  if (parley_add(&off, T * L->log_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_sent = off - T * L->log_stride;
  if (parley_add(&off, L->bitmap_bytes, 8u)) return PARLEY_ERR_CONFIG;
  o_rec = off - L->bitmap_bytes;
  if (parley_add(&off, L->bitmap_bytes, 8u)) return PARLEY_ERR_CONFIG;
  o_cum = off - L->bitmap_bytes;
  if (parley_add(&off, PARLEY_CKPT_RING * L->ckpt_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_cr = off - PARLEY_CKPT_RING * L->ckpt_stride;
  if (parley_add(&off, L->stall_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_sc = off - L->stall_stride;
  if (parley_add(&off, N * 2u * L->win_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_ev = off - N * 2u * L->win_stride;
  if (parley_add(&off, PARLEY_TX_RING * L->pkt_stride, 8u)) return PARLEY_ERR_CONFIG;
  o_tx = off - PARLEY_TX_RING * L->pkt_stride;

  L->off_canon_log = o_canon_log; L->off_excused_bits = o_excused;
  L->off_frozen_bits = o_frozen;
  L->off_server_windows = o_sw; L->off_used_windows = o_uw; L->off_issued_ckpts = o_ick;
  L->off_inbox_stall = o_is; L->off_sent = o_sent; L->off_receipted_bits = o_rec;
  L->off_cum_present = o_cum; L->off_ckpts_recv = o_cr;
  L->off_stall_cached = o_sc; L->off_equiv_ev = o_ev; L->off_tx = o_tx;
  L->total = sizeof(parley_channel_t) + off;
  return PARLEY_OK;
}

size_t parley_channel_mem_size(const parley_config_t *cfg) {
  parley_layout_t L;
  if (parley_channel_compute_layout(cfg, &L) != PARLEY_OK) return 0u;
  return L.total;
}

/* ------------------------------------------------------------- rings ----- */
uint8_t *parley_ring_at(const parley_ring_t *r, uint16_t i) {
  return r->data + (size_t)i * r->stride;
}

void parley_ring_init(parley_ring_t *r, uint8_t *data, uint32_t cap, uint32_t stride) {
  r->cap = (uint16_t)cap;
  r->head = 0u;
  r->len = 0u;
  r->stride = stride;
  r->data = data;
}

uint8_t *parley_ring_push_slot(parley_ring_t *r) {
  if (r->len >= r->cap) return NULL;
  const uint16_t idx = (uint16_t)((r->head + r->len) % r->cap);
  r->len++;
  return parley_ring_at(r, idx);
}

int parley_ring_push(parley_ring_t *r, const uint8_t *src, size_t len) {
  if (len > r->stride) return -1;
  uint8_t *dst = parley_ring_push_slot(r);
  if (dst == NULL) return -1;
  memcpy(dst, src, len);
  return 0;
}

int parley_ring_pop_oldest(parley_ring_t *r) {
  if (r->len == 0u) return -1;
  r->head = (uint16_t)((r->head + 1u) % r->cap);
  r->len--;
  return 0;
}

/* -------------------------------------------------------------- logs ----- */
uint8_t *parley_log_at(const parley_channel_t *ch, const parley_ring_t *log, uint32_t p, uint32_t t) {
  /* index = p * max_ticks + (t-1); t is 1-based like the spec. `p` is a ROW in this log:
   * the server's canon_log has one row per player, a client's sent log has a single row 0. */
  const uint32_t idx = (p * ch->cfg.max_ticks) + (t - 1u);
  PARLEY_INVARIANT((t >= 1u) && (t <= ch->cfg.max_ticks) && (idx < (uint32_t)log->cap));
  return parley_ring_at(log, (uint16_t)idx);
}

uint8_t parley_log_state(const parley_channel_t *ch, const parley_ring_t *log, uint32_t p, uint32_t t) {
  return *parley_log_at(ch, log, p, t);
}

/* ------------------------------------------------------------ bitmaps ---- */
void parley_bitmap_set(uint8_t *bm, uint32_t i) { bm[i >> 3] |= (uint8_t)((uint32_t)1u << (i & 7u)); }
void parley_bitmap_clear(uint8_t *bm, uint32_t i) { bm[i >> 3] &= (uint8_t)~((uint32_t)1u << (i & 7u)); }
int parley_bitmap_test(const uint8_t *bm, uint32_t i) { return (int)(((uint32_t)bm[i >> 3] >> (i & 7u)) & 1u); }

/* ---------------------------------------------------------- event queue --- */
int parley_channel_poll_event(parley_channel_t *ch, parley_event_t *ev) {
  if ((ch == NULL) || (ev == NULL)) return 0;
  if (ch->evt_len == 0u) return 0;
  *ev = ch->events[ch->evt_head];
  ch->evt_head = (uint16_t)((ch->evt_head + 1u) % PARLEY_EVT_RING);
  ch->evt_len--;
  return 1;
}

int parley_channel_poll_tx(parley_channel_t *ch, uint8_t *to_slot, parley_delivery_t *delivery,
                           uint8_t *out, size_t cap, size_t *len) {
  if ((ch == NULL) || (to_slot == NULL) || (delivery == NULL) || (out == NULL) || (len == NULL)) return 0;
  if (ch->tx.len == 0u) return 0;
  const uint8_t *pkt = parley_ring_at(&ch->tx, ch->tx.head);
  const uint16_t n = (uint16_t)(pkt[2] | ((uint16_t)pkt[3] << 8));
  if (cap < n) return 0; /* caller must provide a bigger buffer; packet stays queued */
  *to_slot = pkt[0];
  *delivery = (parley_delivery_t)pkt[1];
  memcpy(out, pkt + 4u, n);
  *len = n;
  parley_ring_pop_oldest(&ch->tx);
  return 1;
}

/* -------------------------------------------------------------- init ----- */
static void parley_emit(parley_channel_t *ch, uint8_t kind, uint8_t slot, uint32_t a, uint32_t b,
                        const uint8_t hash[PARLEY_DIGEST_SIZE]) {
  if (ch->evt_len >= PARLEY_EVT_RING) return; /* events are informational; drop when full */
  parley_event_t *e = &ch->events[(ch->evt_head + ch->evt_len) % PARLEY_EVT_RING];
  e->kind = kind; e->slot = slot; e->a = a; e->b = b;
  if (hash != NULL) memcpy(e->hash, hash, PARLEY_DIGEST_SIZE); else parley_memzero(e->hash, PARLEY_DIGEST_SIZE);
  ch->evt_len++;
}

/* tx queue entry: [to u8][delivery u8][len u16 LE][framed packet = type u8 || message] */
static int parley_tx_push(parley_channel_t *ch, uint8_t to, parley_delivery_t d, parley_msg_type_t type,
                          const uint8_t *msg, size_t n) {
  const size_t framed = 1u + n;
  if (framed + 4u > ch->tx.stride) return PARLEY_ERR_FULL;
  uint8_t *slot = parley_ring_push_slot(&ch->tx);
  if (slot == NULL) return PARLEY_ERR_FULL;
  slot[0] = to;
  slot[1] = (uint8_t)d;
  slot[2] = (uint8_t)(framed & 0xFFu);
  slot[3] = (uint8_t)((framed >> 8) & 0xFFu);
  slot[4] = (uint8_t)type;
  memcpy(slot + 5u, msg, n);
  return PARLEY_OK;
}

/* Signed-digest helper: digest = Keccak-256(domain || kind || body). */
static void parley_digest_of(parley_sign_kind_t kind, const uint8_t *body, size_t n, uint8_t out[PARLEY_DIGEST_SIZE]) {
  parley_keccak256_ctx_t c;
  parley_hash32_t h;
  parley_keccak256_init(&c);
  parley_keccak256_update(&c, PARLEY_DOMAIN, sizeof(PARLEY_DOMAIN) - 1u);
  const char *k = parley_sign_kind_str(kind);
  parley_keccak256_update(&c, k, strlen(k));
  parley_keccak256_update(&c, body, n);
  parley_keccak256_final(&c, &h);
  memcpy(out, h.b, PARLEY_DIGEST_SIZE);
}


const parley_genesis_t *parley_channel_genesis(const parley_channel_t *ch) { return &ch->genesis; }
parley_role_t parley_channel_role(const parley_channel_t *ch) { return ch->cfg.role; }
uint8_t parley_channel_my_slot(const parley_channel_t *ch) { return ch->cfg.my_slot; }

void parley_channel_inspect(const parley_channel_t *ch, parley_channel_view_t *view) {
  uint8_t i;
  parley_memzero(view, sizeof(*view));
  view->server_tick = ch->server_tick;
  view->match_over = ch->match_over;
  view->end_tick = ch->end_tick;
  view->k_acked = ch->k_acked;
  view->send_tick = ch->send_tick;
  view->protested = ch->protested;
  for (i = 0u; i < PARLEY_MAX_PLAYERS; i++) {
    view->joined[i] = ch->joined[i];
    view->players[i].slot = i;
    view->players[i].k_last = ch->k_last[i];
    view->players[i].stalled = ch->stalled[i];
    view->players[i].forfeited = ch->forfeited[i];
    view->players[i].consec_missing = ch->consec_missing[i];
  }
}

parley_channel_t *parley_channel_init(void *mem, size_t len, const parley_config_t *cfg,
                                      parley_genesis_t *genesis, const uint8_t secret[PARLEY_SECRET_SIZE],
                                      parley_state_hash_fn shf, void *shf_ctx, int *status) {
  int st = PARLEY_OK;
  parley_layout_t L;
  parley_channel_t *ch = (parley_channel_t *)mem;
  parley_memzero(&L, sizeof(L));
  if ((mem == NULL) || (cfg == NULL) || (genesis == NULL) || (secret == NULL)) {
    st = PARLEY_ERR_ARG; goto fail;
  }
  /* the host's buffer must be 16-byte aligned (as malloc/calloc guarantee): checked loudly
   * when PARLEY_CHECK_INVARIANTS is defined, a no-op in production, like any C object */
  PARLEY_INVARIANT(((uintptr_t)mem % 16u) == 0u);
  if (parley_channel_compute_layout(cfg, &L) != PARLEY_OK) { st = PARLEY_ERR_CONFIG; goto fail; }
  if (len < L.total) { st = PARLEY_ERR_TOO_SMALL; goto fail; }
  parley_memzero(mem, L.total);
  ch->cfg = *cfg;
  memcpy(ch->my_secret, secret, PARLEY_SECRET_SIZE);
  ch->state_hash_fn = shf; ch->state_hash_ctx = shf_ctx;
  ch->mem_size = L.total;
  uint8_t *tail = (uint8_t *)mem + sizeof(parley_channel_t);
  parley_ring_init(&ch->canon_log, tail + L.off_canon_log, (uint32_t)(cfg->num_players * cfg->max_ticks), (uint32_t)L.log_stride);
  ch->excused_bits.data = tail + L.off_excused_bits; ch->excused_bits.stride = (uint32_t)L.bitmap_bytes;
  parley_ring_init(&ch->issued_ckpts, tail + L.off_issued_ckpts, PARLEY_CKPT_RING, (uint32_t)L.ckpt_stride);
  parley_ring_init(&ch->inbox_stall, tail + L.off_inbox_stall, cfg->num_players, (uint32_t)L.stall_stride);
  parley_ring_init(&ch->sent, tail + L.off_sent, cfg->max_ticks, (uint32_t)L.log_stride);
  ch->receipted_bits = tail + L.off_receipted_bits;
  ch->cum_present = tail + L.off_cum_present;
  ch->frozen_bits = tail + L.off_frozen_bits;
  parley_ring_init(&ch->ckpts_recv, tail + L.off_ckpts_recv, PARLEY_CKPT_RING, (uint32_t)L.ckpt_stride);
  ch->stall_cached = tail + L.off_stall_cached;
  ch->stall_cached_size = L.stall_stride;
  for (uint8_t p = 0u; p < PARLEY_MAX_PLAYERS; p++) {
    ch->equiv_ev[p][0] = tail + L.off_equiv_ev + (size_t)p * 2u * L.win_stride;
    ch->equiv_ev[p][1] = ch->equiv_ev[p][0] + L.win_stride;
  }
  parley_ring_init(&ch->tx, tail + L.off_tx, PARLEY_TX_RING, (uint32_t)L.pkt_stride);
  for (uint8_t p = 0u; p < PARLEY_MAX_PLAYERS; p++) {
    parley_ring_init(&ch->server_windows[p], tail + L.off_server_windows + (size_t)p * PARLEY_SERVER_WIN_RING * L.win_stride,
                     PARLEY_SERVER_WIN_RING, (uint32_t)L.win_stride);
    parley_ring_init(&ch->used_windows[p], tail + L.off_used_windows + (size_t)p * PARLEY_USED_RING * L.win_stride,
                     PARLEY_USED_RING, (uint32_t)L.win_stride);
  }
  /* logs start as all NONE (spec Init) */
  for (uint32_t p = 0u; p < cfg->num_players; p++) {
    for (uint32_t t = 1u; t <= cfg->max_ticks; t++) {
      uint8_t *e = parley_log_at(ch, &ch->canon_log, p, t);
      e[0] = PARLEY_LOG_NONE; e[1] = 0u; e[2] = 0u; e[3] = 0u;
    }
  }
  for (uint32_t t = 1u; t <= cfg->max_ticks; t++) {
    uint8_t *e = parley_log_at(ch, &ch->sent, 0u, t);
    e[0] = PARLEY_LOG_NONE; e[1] = 0u; e[2] = 0u; e[3] = 0u;
  }
  PARLEY_INVARIANT(parley_inv_init_state(ch) && parley_inv_type_ok(ch) && parley_inv_rings_ok(ch));
  PARLEY_TRACE(ch, "Init");

  /* ---- genesis binding ---- */
  if (cfg->role == PARLEY_ROLE_SERVER) {
    uint8_t body[2048];
    parley_genesis_t g = *genesis;
    g.params = *cfg; g.params.role = PARLEY_ROLE_CLIENT; g.params.my_slot = 0u; /* role/slot are not signed */
    g.num_players = cfg->num_players;
    if (parley_pubkey_from_secret(g.server_pubkey, secret) != 0) { st = PARLEY_ERR_CRYPTO; goto fail; }
    for (uint8_t i = 0u; i < g.num_players; i++) {
      if (parley_pubkey_is_valid(g.players[i].session_pubkey) != 1) { st = PARLEY_ERR_GENESIS; goto fail; }
    }
    const size_t n = parley_encode_session_open_body(&g, body, sizeof(body));
    if (n == 0u) { st = PARLEY_ERR_GENESIS; goto fail; }
    parley_hash32_t dg;
    parley_digest_of(PARLEY_SIGN_OPEN, body, n, dg.b);
    if (parley_sign(g.sig_server, secret, dg.b) != 0) { st = PARLEY_ERR_CRYPTO; goto fail; }
    *genesis = g;
    ch->genesis = g;
  } else {
    /* client: verify the server's signature over the OPEN body and check params */
    uint8_t body[2048];
    const size_t n = parley_encode_session_open_body(genesis, body, sizeof(body));
    if (n == 0u) { st = PARLEY_ERR_GENESIS; goto fail; }
    parley_hash32_t dg;
    parley_digest_of(PARLEY_SIGN_OPEN, body, n, dg.b);
    if (parley_verify(genesis->sig_server, dg.b, genesis->server_pubkey) != 1) { st = PARLEY_ERR_GENESIS; goto fail; }
    parley_config_t gc;
    if ((parley_config_from_genesis(genesis, PARLEY_ROLE_CLIENT, cfg->my_slot, &gc) != PARLEY_OK) ||
        !config_equal(&gc, cfg)) {
      st = PARLEY_ERR_GENESIS; goto fail;
    }
    ch->genesis = *genesis;
  }
  PARLEY_INVARIANT(parley_inv_init_state(ch) && parley_inv_type_ok(ch) && parley_inv_rings_ok(ch));

  /* C_p(0) = Keccak-256("PARLEY/V1/CHAIN" || session_id || p): server tracks every player, client itself */
  for (uint8_t p = 0u; p < cfg->num_players; p++) {
    parley_chain_genesis(ch->chain_commit[p], ch->genesis.session_id, p);
  }
  PARLEY_INVARIANT(parley_inv_init_state(ch) && parley_inv_type_ok(ch) && parley_inv_rings_ok(ch));

  /* ---- client: emit signed SessionJoin immediately (pre-tick-0; not a modeled action,
   *      so it is an abstract no-op = stuttering for trace replay) ---- */
  if (cfg->role == PARLEY_ROLE_CLIENT) {
    uint8_t open_body[2048];
    uint8_t body[1u + PARLEY_SESSION_ID_SIZE + PARLEY_DIGEST_SIZE];
    uint8_t msg[1u + PARLEY_SESSION_ID_SIZE + PARLEY_DIGEST_SIZE + PARLEY_SIG_SIZE];
    parley_hash32_t open_dg, join_dg;
    const size_t on = parley_encode_session_open_body(&ch->genesis, open_body, sizeof(open_body));
    const size_t jn = parley_encode_session_join_body(cfg->my_slot, ch->genesis.session_id, open_dg.b, body, sizeof(body));
    if ((on == 0u) || (jn == 0u)) { st = PARLEY_ERR_GENESIS; goto fail; }
    parley_digest_of(PARLEY_SIGN_OPEN, open_body, on, open_dg.b);
    /* body embeds the OPEN digest, so re-encode it now that open_dg is filled */
    if (parley_encode_session_join_body(cfg->my_slot, ch->genesis.session_id, open_dg.b, body, sizeof(body)) != jn) {
      st = PARLEY_ERR_GENESIS; goto fail;
    }
    parley_digest_of(PARLEY_SIGN_JOIN, body, jn, join_dg.b);
    if (parley_sign(msg + jn, secret, join_dg.b) != 0) { st = PARLEY_ERR_CRYPTO; goto fail; }
    memcpy(msg, body, jn);
    if (parley_tx_push(ch, PARLEY_BROADCAST_SLOT, PARLEY_DELIVERY_RELIABLE, PARLEY_MSG_SESSION_JOIN, msg, sizeof(msg)) != PARLEY_OK) {
      st = PARLEY_ERR_FULL; goto fail;
    }
    parley_emit(ch, PARLEY_EVENT_SESSION_JOIN_SENT, cfg->my_slot, 0u, 0u, NULL);
  }
  if (status != NULL) *status = st;
  return ch;
fail:
  if (status != NULL) *status = st;
  return NULL;
}
