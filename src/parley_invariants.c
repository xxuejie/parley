/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_invariants.c — implementations of the C mirrors (see parley_invariants.h).
 * Compiled into the library in all builds so the prototypes stay type-checked, but the
 * bodies exist only when PARLEY_CHECK_INVARIANTS is defined: production objects contain
 * no code from this file and never reference it (PARLEY_INVARIANT discards its operand).
 */
#include "parley_invariants.h"

#if defined(PARLEY_CHECK_INVARIANTS)
#include <stdio.h>
#include <stdlib.h>

static uint16_t log_len_(const uint8_t *e) { return (uint16_t)((uint16_t)e[1] | ((uint16_t)e[2] << 8)); }

#include <string.h>

/* The ONLY mutable global in libparley, and only in instrumented builds: the violation
 * handler. Default aborts; the DST installs a recorder (seed, step, expression). */
static parley_invariant_handler_fn *g_inv_handler = NULL;
static void *g_inv_ctx = NULL;

static void parley_invariant_default_(void *ctx, const char *expr, const char *file, int line) {
  (void)ctx;
  (void)fprintf(stderr, "parley invariant violated: %s (%s:%d)\n", expr, file, line);
  abort();
}

void parley_invariant_set_handler(parley_invariant_handler_fn *fn, void *ctx) {
  g_inv_handler = fn;
  g_inv_ctx = ctx;
}

void parley_invariant_failed_(const char *expr, const char *file, int line) {
  if (g_inv_handler == NULL) {
    parley_invariant_default_(NULL, expr, file, line);
  }
  g_inv_handler(g_inv_ctx, expr, file, line);
}

/* Trace sink (trace replay, spec/TraceValidate.tla): default is a no-op; the DST installs the emitter. */
static parley_trace_sink_fn *g_trace_sink = NULL;
static void *g_trace_ctx = NULL;

void parley_trace_set_sink(parley_trace_sink_fn *sink, void *ctx) {
  g_trace_sink = sink;
  g_trace_ctx = ctx;
}

void parley_trace_emit_(const void *obj, const char *action, const char *file, int line) {
  if (g_trace_sink != NULL) {
    g_trace_sink(g_trace_ctx, obj, action, file, line);
  }
}

int parley_inv_init_state(const parley_channel_t *ch) {
  if (ch->server_tick != 0u || ch->match_over != 0u || ch->end_tick != 0u) return 0;
  if (ch->send_tick != 0u || ch->k_acked != 0u || ch->protested != 0u) return 0;
  if (ch->inbox_order != PARLEY_INBOX_NONE || ch->inbox_hb != 0u) return 0;
  if (ch->issued_acks_len != 0u || ch->issued_ckpts.len != 0u || ch->ckpts_recv.len != 0u) return 0;
  for (uint8_t p = 0u; p < PARLEY_MAX_PLAYERS; p++) {
    if (ch->forfeited[p] != 0u || ch->consec_missing[p] != 0u || ch->k_last[p] != 0u || ch->stalled[p] != 0u) return 0;
    if (ch->best_ack[p].valid != 0u || ch->inbox_ack[p].valid != 0u) return 0;
    if (ch->server_windows[p].len != 0u || ch->used_windows[p].len != 0u) return 0;
  }
  for (uint32_t p = 0u; p < ch->cfg.num_players; p++) {
    for (uint32_t t = 1u; t <= ch->cfg.max_ticks; t++) {
      if (parley_log_state(ch, &ch->canon_log, p, t) != PARLEY_LOG_NONE) return 0;
    }
  }
  for (uint32_t t = 1u; t <= ch->cfg.max_ticks; t++) {
    if (parley_log_state(ch, &ch->sent, 0u, t) != PARLEY_LOG_NONE) return 0;
  }
  for (size_t i = 0u; i < ch->excused_bits.stride * (size_t)ch->cfg.num_players; i++) {
    if (ch->excused_bits.data[i] != 0u) return 0;
  }
  for (size_t i = 0u; i < ch->excused_bits.stride; i++) {
    if (ch->receipted_bits[i] != 0u) return 0;
  }
  return 1;
}

int parley_inv_type_ok(const parley_channel_t *ch) {
  if (ch->server_tick > ch->cfg.max_ticks) return 0;
  if (ch->end_tick > ch->cfg.max_ticks) return 0;
  if (ch->send_tick > ch->cfg.max_ticks) return 0;
  const uint32_t max_chunks = ch->cfg.max_ticks / ch->cfg.checkpoint_interval;
  if (ch->k_acked > max_chunks) return 0;
  if (ch->protested > 1u || ch->match_over > 1u) return 0;
  if (ch->inbox_order > PARLEY_INBOX_CHALLENGE_FIRST) return 0;
  if (ch->inbox_hb > ch->cfg.max_ticks) return 0;
  for (uint8_t p = 0u; p < ch->cfg.num_players; p++) {
    if (ch->k_last[p] > max_chunks) return 0;
    if (ch->consec_missing[p] > ch->cfg.forfeit_timeout_ticks) return 0;
    if (ch->stalled[p] > 1u || ch->forfeited[p] > 1u) return 0;
  }
  for (uint32_t p = 0u; p < ch->cfg.num_players; p++) {
    for (uint32_t t = 1u; t <= ch->cfg.max_ticks; t++) {
      const uint8_t s = parley_log_state(ch, &ch->canon_log, p, t);
      if (s > PARLEY_LOG_PRESENT) return 0;
    }
  }
  for (uint32_t t = 1u; t <= ch->cfg.max_ticks; t++) {
    if (parley_log_state(ch, &ch->sent, 0u, t) > PARLEY_LOG_PRESENT) return 0;
  }
  return 1;
}

int parley_inv_rings_ok(const parley_channel_t *ch) {
  const parley_ring_t *rs[5] = {&ch->canon_log, &ch->issued_ckpts, &ch->inbox_stall, &ch->sent, &ch->ckpts_recv};
  for (size_t i = 0u; i < 5u; i++) {
    if (rs[i]->len > rs[i]->cap) return 0;
    if (rs[i]->head >= rs[i]->cap && rs[i]->cap != 0u) return 0;
  }
  for (uint8_t p = 0u; p < PARLEY_MAX_PLAYERS; p++) {
    if (ch->server_windows[p].len > ch->server_windows[p].cap) return 0;
    if (ch->used_windows[p].len > ch->used_windows[p].cap) return 0;
  }
  if (ch->tx.len > ch->tx.cap || ch->evt_len > PARLEY_EVT_RING) return 0;
  return 1;
}

int parley_inv_step_ok(const parley_channel_t *ch) {
  const uint8_t N = ch->cfg.num_players;
  const uint32_t T = ch->cfg.max_ticks;
  if (ch->cfg.role == PARLEY_ROLE_SERVER) {
    for (uint8_t p = 0u; p < N; p++) {
      for (uint32_t t = 1u; t <= T; t++) {
        const uint8_t st = parley_log_state(ch, &ch->canon_log, p, t);
        if (t <= ch->server_tick) {
          if (st == PARLEY_LOG_NONE) return 0;
        } else if (st != PARLEY_LOG_NONE) {
          return 0;
        }
        if ((st == PARLEY_LOG_PRESENT) && (ch->cfg.cmd_bytes > 0u) && (log_len_(parley_log_at(ch, &ch->canon_log, p, t)) != ch->cfg.cmd_bytes)) return 0;
      }
      if (ch->k_last[p] > ch->last_ckpt_chunk) return 0;
      if (ch->stalled[p]) {
        const uint32_t ta = ch->cfg.checkpoint_interval * (ch->k_last[p] + ch->cfg.max_unacked_chunks);
        const uint32_t taw = (ta > ch->cfg.warmup_ticks) ? ta : ch->cfg.warmup_ticks;
        if (ch->server_tick <= taw) return 0;
      }
      if (ch->best_ack[p].valid && (ch->best_ack[p].chunk > ch->k_last[p])) return 0;
    }
    if (!ch->match_over && (ch->server_tick == T)) return 0; /* max ticks reached => over */
  } else {
    for (uint32_t t = 1u; t <= T; t++) {
      const uint8_t *e = parley_log_at(ch, &ch->sent, 0u, t);
      if (t <= ch->send_tick) {
        if (e[0] != PARLEY_LOG_PRESENT) return 0;
      } else if (e[0] != PARLEY_LOG_NONE) {
        return 0;
      }
    }
    for (size_t i = 0u; i < ch->excused_bits.stride; i++) {
      const uint8_t rb = ch->receipted_bits[i], cb = ch->cum_present[i];
      if (rb != 0u || cb != 0u) {
        /* any set bit must be a tick <= max_ticks (trivially true) and <= last known ticks */
        for (uint32_t k = 0u; k < 8u; k++) {
          const uint32_t tick = (uint32_t)i * 8u + k;
          if ((tick == 0u) || (tick > T)) {
            if (((rb >> k) & 1u) || ((cb >> k) & 1u)) return 0;
          }
        }
      }
    }
    const uint32_t chunk_of_last = (ch->last_ckpt_tick == 0u) ? 0u : (((ch->last_ckpt_tick - 1u) / ch->cfg.checkpoint_interval) + 1u);
    if (chunk_of_last != ch->k_acked) return 0;
    for (uint8_t i = 0u; i < ch->issued_acks_len; i++) {
      if (ch->issued_acks[i].chunk > ch->k_acked) return 0;
    }
    if (ch->inbox_ack[ch->cfg.my_slot].valid && (ch->inbox_ack[ch->cfg.my_slot].chunk > ch->k_acked)) return 0;
  }
  return 1;
}

#else
/* Production: no code. A typedef keeps -pedantic happy (ISO C forbids an empty TU). */
typedef int parley_invariants_empty_t;
#endif /* PARLEY_CHECK_INVARIANTS */
