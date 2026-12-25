/* SPDX-License-Identifier: Apache-2.0 */
/* REGRESSION FIXTURE — DO NOT USE: the pre-fix parley_decode_session_open (read PARLEY_PARAMS_SIZE
 * bytes past a short body by indexing the input directly). `make cbmc_regression` and the
 * fuzzer must both reject it. Generated from src/parley_codec.c at commit e5bbba4. */
/*
 * parley_codec.c — canonical encodings (see parley_codec.h).
 *
 * Rule: every encoder writes fields in the documented order through parley_writer_t into a
 * private buffer of the DERIVED size; on any overflow it returns 0 and writes nothing to
 * `out`. Every decoder reads through parley_reader_t, fails cleanly on short input or
 * trailing bytes, and leaves its output untouched on failure. Sizes below are computed
 * by the same arithmetic the encoders use and pinned with static asserts in tests.
 */
#include "parley_codec.h"

#include <string.h>

#include "parley_base.h"

/* ---------------------------------------------------------- helpers ---- */
static uint64_t session_short(const uint8_t session_id[32]) {
  /* first 8 bytes, little-endian: routing only (the signature covers all 32) */
  uint64_t v = 0u;
  for (int i = 7; i >= 0; i--) v = (v << 8) | (uint64_t)session_id[i];
  return v;
}

/* out <- body only if it fits; returns len or 0 */
static size_t emit(uint8_t *out, size_t cap, const uint8_t *body, size_t len) {
  if ((len == 0u) || (cap < len)) return 0u;
  memcpy(out, body, len);
  return len;
}

/* =============================================================== params == */
size_t parley_encode_params(const parley_config_t *cfg, uint8_t *out, size_t cap) {
  uint8_t buf[PARLEY_PARAMS_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  bool ok = true;
  ok = ok && parley_writer_put_u32le(&w, cfg->tick_rate);
  ok = ok && parley_writer_put_u32le(&w, cfg->warmup_ticks);
  ok = ok && parley_writer_put_u32le(&w, cfg->max_ticks);
  ok = ok && parley_writer_put_u32le(&w, cfg->checkpoint_interval);
  ok = ok && parley_writer_put_u16le(&w, cfg->max_unacked_chunks);
  ok = ok && parley_writer_put_u32le(&w, cfg->forfeit_timeout_ticks);
  ok = ok && parley_writer_put_u32le(&w, cfg->stall_challenge_ticks);
  ok = ok && parley_writer_put_u16le(&w, cfg->redundancy);
  ok = ok && parley_writer_put_u16le(&w, cfg->cmd_bytes);
  ok = ok && parley_writer_put_u16le(&w, cfg->max_cmd_bytes);
  ok = ok && parley_writer_put_u16le(&w, cfg->max_window_bytes);
  ok = ok && parley_writer_put_u16le(&w, cfg->protest_min);
  ok = ok && parley_writer_put_u16le(&w, cfg->snapshot_every_ticks);
  ok = ok && parley_writer_put_u8le(&w, cfg->num_players);
  ok = ok && parley_writer_put_u8le(&w, cfg->relay_inputs);
  ok = ok && parley_writer_put_u8le(&w, cfg->witness_on);
  ok = ok && parley_writer_put_u8le(&w, (uint8_t)cfg->settlement_mode);
  ok = ok && parley_writer_put_u8le(&w, (uint8_t)cfg->stall_publication);
  if (!ok || (w.off != PARLEY_PARAMS_SIZE)) return 0u;
  return emit(out, cap, buf, w.off);
}

int parley_decode_params(const uint8_t *in, size_t len, parley_config_t *cfg) {
  if (len != PARLEY_PARAMS_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  parley_config_t c;
  parley_memzero(&c, sizeof(c));
  uint8_t sm, sp;
  if (!parley_reader_get_u32le(&r, &c.tick_rate) ||
      !parley_reader_get_u32le(&r, &c.warmup_ticks) ||
      !parley_reader_get_u32le(&r, &c.max_ticks) ||
      !parley_reader_get_u32le(&r, &c.checkpoint_interval) ||
      !parley_reader_get_u16le(&r, &c.max_unacked_chunks) ||
      !parley_reader_get_u32le(&r, &c.forfeit_timeout_ticks) ||
      !parley_reader_get_u32le(&r, &c.stall_challenge_ticks) ||
      !parley_reader_get_u16le(&r, &c.redundancy) ||
      !parley_reader_get_u16le(&r, &c.cmd_bytes) ||
      !parley_reader_get_u16le(&r, &c.max_cmd_bytes) ||
      !parley_reader_get_u16le(&r, &c.max_window_bytes) ||
      !parley_reader_get_u16le(&r, &c.protest_min) ||
      !parley_reader_get_u16le(&r, &c.snapshot_every_ticks) ||
      !parley_reader_get_u8le(&r, &c.num_players) ||
      !parley_reader_get_u8le(&r, &c.relay_inputs) ||
      !parley_reader_get_u8le(&r, &c.witness_on) ||
      !parley_reader_get_u8le(&r, &sm) ||
      !parley_reader_get_u8le(&r, &sp)) {
    return -1;
  }
  c.role = PARLEY_ROLE_CLIENT;
  c.my_slot = 0u;
  c.settlement_mode = (parley_settlement_mode_t)sm;
  c.stall_publication = (parley_stall_publication_t)sp;
  *cfg = c;
  return 0;
}

/* ======================================================== SessionOpen == */
size_t parley_session_open_body_size(uint8_t num_players) {
  return PARLEY_SESSION_ID_SIZE + PARLEY_CORE_ID_SIZE + PARLEY_CONFIG_HASH_SIZE + PARLEY_PARAMS_SIZE +
         1u + (size_t)num_players * (PARLEY_ACCOUNT_ID_SIZE + PARLEY_PUBKEY_SIZE) + PARLEY_PUBKEY_SIZE;
}

size_t parley_encode_session_open_body(const parley_genesis_t *g, uint8_t *out, size_t cap) {
  if (g->num_players > PARLEY_MAX_PLAYERS) return 0u;
  uint8_t buf[PARLEY_SESSION_ID_SIZE + PARLEY_CORE_ID_SIZE + PARLEY_CONFIG_HASH_SIZE + PARLEY_PARAMS_SIZE + 1u +
              PARLEY_MAX_PLAYERS * (PARLEY_ACCOUNT_ID_SIZE + PARLEY_PUBKEY_SIZE) + PARLEY_PUBKEY_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  uint8_t params[PARLEY_PARAMS_SIZE];
  if (parley_encode_params(&g->params, params, sizeof(params)) != PARLEY_PARAMS_SIZE) return 0u;
  bool ok = true;
  ok = ok && parley_writer_put_bytes(&w, g->session_id, PARLEY_SESSION_ID_SIZE);
  ok = ok && parley_writer_put_bytes(&w, g->core_id, PARLEY_CORE_ID_SIZE);
  ok = ok && parley_writer_put_bytes(&w, g->config_hash, PARLEY_CONFIG_HASH_SIZE);
  ok = ok && parley_writer_put_bytes(&w, params, PARLEY_PARAMS_SIZE);
  ok = ok && parley_writer_put_u8le(&w, g->num_players);
  for (uint8_t i = 0u; ok && (i < g->num_players); i++) {
    ok = ok && parley_writer_put_bytes(&w, g->players[i].account_id, PARLEY_ACCOUNT_ID_SIZE);
    ok = ok && parley_writer_put_bytes(&w, g->players[i].session_pubkey, PARLEY_PUBKEY_SIZE);
  }
  ok = ok && parley_writer_put_bytes(&w, g->server_pubkey, PARLEY_PUBKEY_SIZE);
  if (!ok || (w.off != parley_session_open_body_size(g->num_players))) return 0u;
  return emit(out, cap, buf, w.off);
}

size_t parley_encode_session_open(const parley_genesis_t *g, uint8_t *out, size_t cap) {
  const size_t body = parley_session_open_body_size(g->num_players);
  if ((cap < body) || ((cap - body) < PARLEY_SIG_SIZE)) return 0u;
  if (parley_encode_session_open_body(g, out, cap) != body) return 0u;
  memcpy(out + body, g->sig_server, PARLEY_SIG_SIZE);
  return body + PARLEY_SIG_SIZE;
}

int parley_decode_session_open(const uint8_t *in, size_t len, parley_genesis_t *g) {
  if (len < PARLEY_SIG_SIZE) return -1;
  const size_t body_len = len - PARLEY_SIG_SIZE;
  parley_reader_t r;
  parley_reader_init(&r, in, body_len);
  parley_genesis_t t;
  parley_memzero(&t, sizeof(t));
  if (!parley_reader_get_bytes(&r, t.session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_bytes(&r, t.core_id, PARLEY_CORE_ID_SIZE) ||
      !parley_reader_get_bytes(&r, t.config_hash, PARLEY_CONFIG_HASH_SIZE) ||
      (parley_decode_params(in + r.off, PARLEY_PARAMS_SIZE, &t.params) != 0)) {
    return -1;
  }
  r.off += PARLEY_PARAMS_SIZE;
  if (!parley_reader_get_u8le(&r, &t.num_players) || (t.num_players == 0u) || (t.num_players > PARLEY_MAX_PLAYERS)) {
    return -1;
  }
  for (uint8_t i = 0u; i < t.num_players; i++) {
    if (!parley_reader_get_bytes(&r, t.players[i].account_id, PARLEY_ACCOUNT_ID_SIZE) ||
        !parley_reader_get_bytes(&r, t.players[i].session_pubkey, PARLEY_PUBKEY_SIZE)) {
      return -1;
    }
  }
  if (!parley_reader_get_bytes(&r, t.server_pubkey, PARLEY_PUBKEY_SIZE) || (r.off != body_len)) {
    return -1;
  }
  memcpy(t.sig_server, in + body_len, PARLEY_SIG_SIZE);
  *g = t;
  return 0;
}

size_t parley_encode_session_join_body(uint8_t slot, const uint8_t session_id[32],
                                       const uint8_t open_digest[32], uint8_t *out, size_t cap) {
  uint8_t buf[1u + PARLEY_SESSION_ID_SIZE + PARLEY_DIGEST_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  const bool ok = parley_writer_put_u8le(&w, slot) &&
                  parley_writer_put_bytes(&w, session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_bytes(&w, open_digest, PARLEY_DIGEST_SIZE);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

int parley_decode_session_join(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32],
                               uint8_t open_digest[32], uint8_t sig[65]) {
  if (len != 1u + PARLEY_SESSION_ID_SIZE + PARLEY_DIGEST_SIZE + PARLEY_SIG_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  uint8_t s;
  if (!parley_reader_get_u8le(&r, &s) ||
      !parley_reader_get_bytes(&r, session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_bytes(&r, open_digest, PARLEY_DIGEST_SIZE) ||
      !parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) {
    return -1;
  }
  *slot = s;
  return 0;
}

/* ====================================================== InputWindow == */
size_t parley_input_window_wire_size(uint16_t payload_len) {
  return 14u + (size_t)payload_len + PARLEY_SIG_SIZE;
}

size_t parley_encode_input_window_body(const parley_input_window_t *w, uint8_t *out, size_t cap) {
  const size_t n = PARLEY_SESSION_ID_SIZE + 1u + 4u + 1u + (size_t)w->payload_len;
  uint8_t buf[PARLEY_SESSION_ID_SIZE + 1u + 4u + 1u + PARLEY_MAX_WINDOW_BYTES];
  if (w->payload_len > PARLEY_MAX_WINDOW_BYTES) return 0u;
  parley_writer_t wr;
  parley_writer_init(&wr, buf, sizeof(buf));
  const bool ok = parley_writer_put_bytes(&wr, w->session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u8le(&wr, w->slot) &&
                  parley_writer_put_u32le(&wr, w->base_tick) &&
                  parley_writer_put_u8le(&wr, w->count) &&
                  parley_writer_put_bytes(&wr, w->payload, w->payload_len);
  if (!ok || (wr.off != n)) return 0u;
  return emit(out, cap, buf, wr.off);
}

size_t parley_encode_input_window(const parley_input_window_t *w, const uint8_t sig[65], uint8_t *out, size_t cap) {
  const size_t n = parley_input_window_wire_size(w->payload_len);
  if (cap < n) return 0u;
  parley_writer_t wr;
  parley_writer_init(&wr, out, cap);
  const bool ok = parley_writer_put_u64le(&wr, session_short(w->session_id)) &&
                  parley_writer_put_u8le(&wr, w->slot) &&
                  parley_writer_put_u32le(&wr, w->base_tick) &&
                  parley_writer_put_u8le(&wr, w->count) &&
                  parley_writer_put_bytes(&wr, w->payload, w->payload_len) &&
                  parley_writer_put_bytes(&wr, sig, PARLEY_SIG_SIZE);
  if (!ok || (wr.off != n)) return 0u;
  return wr.off;
}

int parley_decode_input_window(const uint8_t *in, size_t len, const uint8_t session_id[32],
                               parley_input_window_t *w, uint8_t sig[65]) {
  if ((len < 14u + 1u + PARLEY_SIG_SIZE) || (len > 14u + PARLEY_MAX_WINDOW_BYTES + PARLEY_SIG_SIZE)) return -1;
  const size_t payload_len = len - 14u - PARLEY_SIG_SIZE;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  parley_input_window_t t;
  parley_memzero(&t, sizeof(t));
  uint64_t sid_short;
  if (!parley_reader_get_u64le(&r, &sid_short) ||
      !parley_reader_get_u8le(&r, &t.slot) ||
      !parley_reader_get_u32le(&r, &t.base_tick) ||
      !parley_reader_get_u8le(&r, &t.count) ||
      (t.count == 0u) ||
      !parley_reader_get_bytes(&r, t.payload, payload_len)) {
    return -1;
  }
  /* the routing short id must agree with the full session id the signature covers */
  if (sid_short != session_short(session_id)) return -1;
  memcpy(t.session_id, session_id, PARLEY_SESSION_ID_SIZE);
  t.payload_len = (uint16_t)payload_len;
  if (!parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) return -1;
  *w = t;
  return 0;
}

/* ========================================================= Snapshot == */
size_t parley_snapshot_wire_size(uint16_t payload_len) {
  return 63u + (size_t)payload_len + PARLEY_SIG_SIZE;
}

size_t parley_encode_snapshot_body(const parley_snapshot_t *s, uint8_t *out, size_t cap) {
  uint8_t buf[PARLEY_SESSION_ID_SIZE + 1u + 4u + 4u + 8u + 1u + PARLEY_DIGEST_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  const bool ok = parley_writer_put_bytes(&w, s->session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u8le(&w, s->slot) &&
                  parley_writer_put_u32le(&w, s->tick) &&
                  parley_writer_put_u32le(&w, s->ack_tick) &&
                  parley_writer_put_u64le(&w, s->present_bitmap) &&
                  parley_writer_put_u8le(&w, s->stalled) &&
                  parley_writer_put_bytes(&w, s->state_hash, PARLEY_DIGEST_SIZE);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

size_t parley_encode_snapshot(const parley_snapshot_t *s, const uint8_t sig[65], uint8_t *out, size_t cap) {
  if (s->payload_len > sizeof(s->payload)) return 0u;
  const size_t n = parley_snapshot_wire_size(s->payload_len);
  if (cap < n) return 0u;
  parley_writer_t w;
  parley_writer_init(&w, out, cap);
  const bool ok = parley_writer_put_u64le(&w, session_short(s->session_id)) &&
                  parley_writer_put_u8le(&w, s->slot) &&
                  parley_writer_put_u32le(&w, s->seq) &&
                  parley_writer_put_u32le(&w, s->tick) &&
                  parley_writer_put_u32le(&w, s->ack_tick) &&
                  parley_writer_put_u64le(&w, s->present_bitmap) &&
                  parley_writer_put_u8le(&w, (uint8_t)s->input_buffer_margin) &&
                  parley_writer_put_u8le(&w, s->stalled) &&
                  parley_writer_put_bytes(&w, s->state_hash, PARLEY_DIGEST_SIZE) &&
                  parley_writer_put_bytes(&w, s->payload, s->payload_len) &&
                  parley_writer_put_bytes(&w, sig, PARLEY_SIG_SIZE);
  if (!ok || (w.off != n)) return 0u;
  return w.off;
}

int parley_decode_snapshot(const uint8_t *in, size_t len, const uint8_t session_id[32],
                           parley_snapshot_t *s, uint8_t sig[65]) {
  if ((len < 63u + PARLEY_SIG_SIZE) || (len > 63u + 1024u + PARLEY_SIG_SIZE)) return -1;
  const size_t payload_len = len - 63u - PARLEY_SIG_SIZE;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  parley_snapshot_t t;
  parley_memzero(&t, sizeof(t));
  uint64_t sid_short, bm;
  uint8_t margin;
  if (!parley_reader_get_u64le(&r, &sid_short) ||
      !parley_reader_get_u8le(&r, &t.slot) ||
      !parley_reader_get_u32le(&r, &t.seq) ||
      !parley_reader_get_u32le(&r, &t.tick) ||
      !parley_reader_get_u32le(&r, &t.ack_tick) ||
      !parley_reader_get_u64le(&r, &bm) ||
      !parley_reader_get_u8le(&r, &margin) ||
      !parley_reader_get_u8le(&r, &t.stalled) ||
      (t.stalled > 1u) ||
      !parley_reader_get_bytes(&r, t.state_hash, PARLEY_DIGEST_SIZE) ||
      !parley_reader_get_bytes(&r, t.payload, payload_len)) {
    return -1;
  }
  if (sid_short != session_short(session_id)) return -1;
  if (!parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) return -1;
  memcpy(t.session_id, session_id, PARLEY_SESSION_ID_SIZE);
  t.present_bitmap = bm;
  t.input_buffer_margin = (int8_t)margin;
  t.payload_len = (uint16_t)payload_len;
  *s = t;
  return 0;
}

/* ======================================================= Checkpoint == */
size_t parley_checkpoint_size(uint8_t num_players) {
  return PARLEY_SESSION_ID_SIZE + 4u + 4u + (size_t)num_players * (8u + PARLEY_DIGEST_SIZE) +
         PARLEY_DIGEST_SIZE + 4u + 1u + PARLEY_SIG_SIZE;
}

size_t parley_encode_checkpoint_body(const parley_checkpoint_t *c, uint8_t *out, size_t cap) {
  if (c->num_players > PARLEY_MAX_PLAYERS) return 0u;
  uint8_t buf[PARLEY_SESSION_ID_SIZE + 8u + PARLEY_MAX_PLAYERS * (8u + PARLEY_DIGEST_SIZE) + PARLEY_DIGEST_SIZE + 5u];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  bool ok = parley_writer_put_bytes(&w, c->session_id, PARLEY_SESSION_ID_SIZE) &&
            parley_writer_put_u32le(&w, c->chunk) && parley_writer_put_u32le(&w, c->tick);
  for (uint8_t p = 0u; ok && (p < c->num_players); p++) ok = ok && parley_writer_put_u64le(&w, c->bitmap[p]);
  for (uint8_t p = 0u; ok && (p < c->num_players); p++) ok = ok && parley_writer_put_bytes(&w, c->commit[p], PARLEY_DIGEST_SIZE);
  ok = ok && parley_writer_put_bytes(&w, c->state_hash, PARLEY_DIGEST_SIZE) &&
       parley_writer_put_i32le(&w, c->outcome) && parley_writer_put_u8le(&w, c->is_final);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

size_t parley_encode_checkpoint(const parley_checkpoint_t *c, const uint8_t sig[65], uint8_t *out, size_t cap) {
  const size_t body = parley_checkpoint_size(c->num_players) - PARLEY_SIG_SIZE;
  if (cap < body + PARLEY_SIG_SIZE) return 0u;
  const size_t n = parley_encode_checkpoint_body(c, out, cap);
  if (n != body) return 0u;
  memcpy(out + n, sig, PARLEY_SIG_SIZE);
  return n + PARLEY_SIG_SIZE;
}

int parley_decode_checkpoint(const uint8_t *in, size_t len, parley_checkpoint_t *c, uint8_t sig[65]) {
  /* N is implied by the length: everything after the fixed part is N*(8+32) */
  const size_t fixed = PARLEY_SESSION_ID_SIZE + 8u + PARLEY_DIGEST_SIZE + 5u + PARLEY_SIG_SIZE;
  if (len < fixed + (8u + PARLEY_DIGEST_SIZE)) return -1;
  const size_t rest = len - fixed;
  if ((rest % (8u + PARLEY_DIGEST_SIZE)) != 0u) return -1;
  const size_t nn = rest / (8u + PARLEY_DIGEST_SIZE);
  if (nn > PARLEY_MAX_PLAYERS) return -1;
  const uint8_t n = (uint8_t)nn;
  parley_checkpoint_t t;
  parley_memzero(&t, sizeof(t));
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  int32_t outcome = 0;
  uint8_t fin = 0u;
  bool ok = parley_reader_get_bytes(&r, t.session_id, PARLEY_SESSION_ID_SIZE) &&
            parley_reader_get_u32le(&r, &t.chunk) && parley_reader_get_u32le(&r, &t.tick);
  for (uint8_t p = 0u; ok && (p < n); p++) ok = ok && parley_reader_get_u64le(&r, &t.bitmap[p]);
  for (uint8_t p = 0u; ok && (p < n); p++) ok = ok && parley_reader_get_bytes(&r, t.commit[p], PARLEY_DIGEST_SIZE);
  ok = ok && parley_reader_get_bytes(&r, t.state_hash, PARLEY_DIGEST_SIZE) &&
       parley_reader_get_i32le(&r, &outcome) && parley_reader_get_u8le(&r, &fin) &&
       parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE);
  if (!ok || (fin > 1u)) return -1;
  t.num_players = n;
  t.outcome = outcome;
  t.is_final = fin;
  *c = t;
  return 0;
}

/* ============================================================= Ack == */
size_t parley_encode_ack_body(const parley_ack_msg_t *a, uint8_t *out, size_t cap) {
  uint8_t buf[PARLEY_SESSION_ID_SIZE + 1u + 4u + 4u + PARLEY_DIGEST_SIZE + 1u + PARLEY_DIGEST_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  const bool ok = parley_writer_put_bytes(&w, a->session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u8le(&w, a->slot) &&
                  parley_writer_put_u32le(&w, a->chunk) && parley_writer_put_u32le(&w, a->tick) &&
                  parley_writer_put_bytes(&w, a->commit, PARLEY_DIGEST_SIZE) &&
                  parley_writer_put_u8le(&w, a->flags) &&
                  parley_writer_put_bytes(&w, a->state_hash, PARLEY_DIGEST_SIZE);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

size_t parley_encode_ack(const parley_ack_msg_t *a, const uint8_t sig[65], uint8_t *out, size_t cap) {
  const size_t body = PARLEY_ACK_SIZE - PARLEY_SIG_SIZE;
  if (cap < PARLEY_ACK_SIZE) return 0u;
  if (parley_encode_ack_body(a, out, cap) != body) return 0u;
  memcpy(out + body, sig, PARLEY_SIG_SIZE);
  return PARLEY_ACK_SIZE;
}

int parley_decode_ack(const uint8_t *in, size_t len, parley_ack_msg_t *a, uint8_t sig[65]) {
  if (len != PARLEY_ACK_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  parley_ack_msg_t t;
  parley_memzero(&t, sizeof(t));
  if (!parley_reader_get_bytes(&r, t.session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_u8le(&r, &t.slot) ||
      !parley_reader_get_u32le(&r, &t.chunk) || !parley_reader_get_u32le(&r, &t.tick) ||
      !parley_reader_get_bytes(&r, t.commit, PARLEY_DIGEST_SIZE) ||
      !parley_reader_get_u8le(&r, &t.flags) ||
      !parley_reader_get_bytes(&r, t.state_hash, PARLEY_DIGEST_SIZE) ||
      !parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) {
    return -1;
  }
  if (t.flags & ~(uint8_t)(PARLEY_ACK_FLAG_PROTEST | PARLEY_ACK_FLAG_HAS_STATE_HASH)) return -1;
  *a = t;
  return 0;
}

/* =========================================================== Stall == */
size_t parley_stall_size(uint8_t num_players) {
  return 41u + parley_checkpoint_size(num_players) + PARLEY_SIG_SIZE;
}

size_t parley_encode_stall_body(const parley_stall_msg_t *st, uint8_t *out, size_t cap) {
  const size_t ck = parley_checkpoint_size(st->ckpt.num_players) - PARLEY_SIG_SIZE;
  uint8_t ckpt_body[PARLEY_SESSION_ID_SIZE + 8u + PARLEY_MAX_PLAYERS * 40u + PARLEY_DIGEST_SIZE + 5u];
  if (parley_encode_checkpoint_body(&st->ckpt, ckpt_body, sizeof(ckpt_body)) != ck) return 0u;
  if (cap < 41u + ck) return 0u;
  parley_writer_t w;
  parley_writer_init(&w, out, cap);
  const bool ok = parley_writer_put_bytes(&w, st->session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u8le(&w, st->slot) &&
                  parley_writer_put_u32le(&w, st->k_due) && parley_writer_put_u32le(&w, st->t_allow) &&
                  parley_writer_put_bytes(&w, ckpt_body, ck);
  if (!ok || (w.off != 41u + ck)) return 0u;
  return w.off;
}

size_t parley_encode_stall(const parley_stall_msg_t *st, const uint8_t ckpt_sig[65],
                           const uint8_t stall_sig[65], uint8_t *out, size_t cap) {
  const size_t n = parley_stall_size(st->ckpt.num_players);
  if ((cap < n) || (st->ckpt.num_players > PARLEY_MAX_PLAYERS)) return 0u;
  parley_writer_t w;
  parley_writer_init(&w, out, cap);
  bool ok = parley_writer_put_bytes(&w, st->session_id, PARLEY_SESSION_ID_SIZE) &&
            parley_writer_put_u8le(&w, st->slot) &&
            parley_writer_put_u32le(&w, st->k_due) && parley_writer_put_u32le(&w, st->t_allow);
  if (!ok || (w.off != 41u)) return 0u;
  const size_t full = parley_encode_checkpoint(&st->ckpt, ckpt_sig, out + 41u, cap - 41u);
  if (full != parley_checkpoint_size(st->ckpt.num_players)) return 0u;
  memcpy(out + 41u + full, stall_sig, PARLEY_SIG_SIZE);
  return n;
}

int parley_decode_stall(const uint8_t *in, size_t len, parley_stall_msg_t *st, uint8_t ckpt_sig[65],
                        uint8_t stall_sig[65]) {
  if (len < 41u + PARLEY_SIG_SIZE + PARLEY_SIG_SIZE) return -1;
  parley_stall_msg_t t;
  parley_memzero(&t, sizeof(t));
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  if (!parley_reader_get_bytes(&r, t.session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_u8le(&r, &t.slot) ||
      !parley_reader_get_u32le(&r, &t.k_due) || !parley_reader_get_u32le(&r, &t.t_allow)) {
    return -1;
  }
  const size_t rest = len - 41u;
  if (rest < PARLEY_SIG_SIZE) return -1;
  if (parley_decode_checkpoint(in + 41u, rest - PARLEY_SIG_SIZE, &t.ckpt, ckpt_sig) != 0) return -1;
  memcpy(stall_sig, in + 41u + (rest - PARLEY_SIG_SIZE), PARLEY_SIG_SIZE);
  if (t.ckpt.chunk != t.k_due) return -1;
  *st = t;
  return 0;
}

/* ================================================= CheckpointRequest == */
size_t parley_encode_ckpt_request(uint8_t slot, uint64_t session_id_short, uint32_t chunk_k, uint8_t *out, size_t cap) {
  if (cap < PARLEY_CKPT_REQUEST_SIZE) return 0u;
  parley_writer_t w;
  parley_writer_init(&w, out, cap);
  const bool ok = parley_writer_put_u64le(&w, session_id_short) && parley_writer_put_u8le(&w, slot) &&
                  parley_writer_put_u32le(&w, chunk_k);
  if (!ok || (w.off != PARLEY_CKPT_REQUEST_SIZE)) return 0u;
  return w.off;
}

int parley_decode_ckpt_request(const uint8_t *in, size_t len, uint8_t *slot, uint32_t *chunk_k) {
  if (len != PARLEY_CKPT_REQUEST_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  uint64_t sid;
  if (!parley_reader_get_u64le(&r, &sid) || !parley_reader_get_u8le(&r, slot) || !parley_reader_get_u32le(&r, chunk_k)) {
    return -1;
  }
  (void)sid;
  return 0;
}

/* ============================================== Heartbeat / Challenge == */
size_t parley_encode_heartbeat_body(uint8_t slot, const uint8_t session_id[32], uint32_t tick, uint8_t *out, size_t cap) {
  uint8_t buf[1u + PARLEY_SESSION_ID_SIZE + 4u];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  const bool ok = parley_writer_put_u8le(&w, slot) && parley_writer_put_bytes(&w, session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u32le(&w, tick);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

int parley_decode_heartbeat(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32], uint32_t *tick,
                            uint8_t sig[65]) {
  if (len != PARLEY_HEARTBEAT_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  if (!parley_reader_get_u8le(&r, slot) || !parley_reader_get_bytes(&r, session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_u32le(&r, tick) || !parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) {
    return -1;
  }
  return 0;
}

size_t parley_encode_challenge_body(uint8_t slot, const uint8_t session_id[32], uint32_t k_acked, uint32_t snap_tick,
                                    const uint8_t snapshot[PARLEY_CHALLENGE_SNAP_SIZE], uint8_t *out, size_t cap) {
  uint8_t buf[1u + PARLEY_SESSION_ID_SIZE + 8u + PARLEY_CHALLENGE_SNAP_SIZE];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof(buf));
  const bool ok = parley_writer_put_u8le(&w, slot) && parley_writer_put_bytes(&w, session_id, PARLEY_SESSION_ID_SIZE) &&
                  parley_writer_put_u32le(&w, k_acked) && parley_writer_put_u32le(&w, snap_tick) &&
                  parley_writer_put_bytes(&w, snapshot, PARLEY_CHALLENGE_SNAP_SIZE);
  if (!ok) return 0u;
  return emit(out, cap, buf, w.off);
}

int parley_decode_challenge(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32], uint32_t *k_acked,
                            uint32_t *snap_tick, uint8_t snapshot[PARLEY_CHALLENGE_SNAP_SIZE], uint8_t sig[65]) {
  if (len != PARLEY_CHALLENGE_SIZE) return -1;
  parley_reader_t r;
  parley_reader_init(&r, in, len);
  if (!parley_reader_get_u8le(&r, slot) || !parley_reader_get_bytes(&r, session_id, PARLEY_SESSION_ID_SIZE) ||
      !parley_reader_get_u32le(&r, k_acked) || !parley_reader_get_u32le(&r, snap_tick) ||
      !parley_reader_get_bytes(&r, snapshot, PARLEY_CHALLENGE_SNAP_SIZE) ||
      !parley_reader_get_bytes(&r, sig, PARLEY_SIG_SIZE)) {
    return -1;
  }
  return 0;
}

/* ============================================================= frame == */
static int type_valid(uint8_t t) {
  return (t >= (uint8_t)PARLEY_MSG_SESSION_OPEN) && (t <= (uint8_t)PARLEY_MSG_CHALLENGE);
}

size_t parley_frame_size(parley_msg_type_t type, size_t msg_size) {
  if (!type_valid((uint8_t)type) || (msg_size == 0u) || (msg_size > 0xFFFFu)) return 0u;
  return 1u + msg_size;
}

size_t parley_encode_frame(parley_msg_type_t type, const uint8_t *msg, size_t len, uint8_t *out, size_t cap) {
  const size_t n = parley_frame_size(type, len);
  if ((n == 0u) || (cap < n) || (msg == NULL)) return 0u;
  out[0] = (uint8_t)type;
  memcpy(out + 1u, msg, len);
  return n;
}

int parley_decode_frame(const uint8_t *in, size_t len, uint8_t *type, const uint8_t **msg, size_t *msg_len) {
  if ((in == NULL) || (len < 2u) || !type_valid(in[0])) return -1;
  *type = in[0];
  *msg = in + 1u;
  *msg_len = len - 1u;
  return 0;
}

/* ============================================================== chain == */
void parley_chain_genesis(uint8_t out[32], const uint8_t session_id[32], uint8_t slot) {
  parley_keccak256_ctx_t c;
  parley_hash32_t h;
  parley_keccak256_init(&c);
  parley_keccak256_update(&c, "PARLEY/V1/CHAIN", 15u);
  parley_keccak256_update(&c, session_id, PARLEY_SESSION_ID_SIZE);
  parley_keccak256_update(&c, &slot, 1u);
  parley_keccak256_final(&c, &h);
  memcpy(out, h.b, 32u);
}

void parley_chain_step_init(parley_keccak256_ctx_t *ctx, const uint8_t c_prev[32], uint32_t k, uint64_t bitmap) {
  uint8_t kb[4], bb[8];
  parley_keccak256_init(ctx);
  parley_keccak256_update(ctx, c_prev, 32u);
  for (int i = 0; i < 4; i++) kb[i] = (uint8_t)((k >> (8 * i)) & 0xFFu);
  for (int i = 0; i < 8; i++) bb[i] = (uint8_t)((bitmap >> (8 * i)) & 0xFFu);
  parley_keccak256_update(ctx, kb, 4u);
  parley_keccak256_update(ctx, bb, 8u);
}

void parley_chain_step_cmd(parley_keccak256_ctx_t *ctx, const uint8_t *cmd, size_t len) {
  if (len != 0u) parley_keccak256_update(ctx, cmd, len);
}

void parley_chain_step_final(parley_keccak256_ctx_t *ctx, uint8_t out[32]) {
  parley_hash32_t h;
  parley_keccak256_final(ctx, &h);
  memcpy(out, h.b, 32u);
}

