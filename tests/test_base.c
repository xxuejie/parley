/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_base.c — unit tests for src/parley_base.h (built with ASan/UBSan and both
 * instrumentation gates enabled). Also exercises the ENABLED path of the gates by
 * defining the two hooks locally.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "parley_base.h"

/* --- instrumented-gate hooks (only linked when the gates are enabled) --- */
static int g_invariant_hits = 0;
static char g_last_expr[128];
static int g_trace_hits = 0;
static char g_last_action[128];

static void inv_handler(void *ctx, const char *expr, const char *file, int line) {
  (void)ctx;
  (void)file;
  (void)line;
  g_invariant_hits++;
  (void)snprintf(g_last_expr, sizeof(g_last_expr), "%s", expr);
}

static void trace_sink(void *ctx, const void *obj, const char *action, const char *file, int line) {
  (void)ctx; (void)obj; (void)file; (void)line;
  g_trace_hits++;
  (void)snprintf(g_last_action, sizeof(g_last_action), "%s", action);
}

/* --- writer / reader --- */
static void test_writer_reader_roundtrip(void) {
  uint8_t buf[32];
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof buf);
  assert(parley_writer_put_u8le(&w, 0x12u));
  assert(parley_writer_put_u16le(&w, 0x3456u));
  assert(parley_writer_put_u32le(&w, 0x789ABCDEu));
  assert(parley_writer_put_u64le(&w, UINT64_C(0x0123456789ABCDEF)));
  const uint8_t payload[3] = {1u, 2u, 3u};
  assert(parley_writer_put_bytes(&w, payload, sizeof payload));
  assert(parley_writer_put_bytes(&w, NULL, 0u)); /* zero-length never touches src */
  assert(w.off == 18u);
  /* exact little-endian layout on the wire */
  const uint8_t expect[18] = {0x12u, 0x56u, 0x34u, 0xDEu, 0xBCu, 0x9Au, 0x78u,
                              0xEFu, 0xCDu, 0xABu, 0x89u, 0x67u, 0x45u, 0x23u, 0x01u,
                              1u, 2u, 3u};
  assert(memcmp(buf, expect, sizeof expect) == 0);

  parley_reader_t r;
  parley_reader_init(&r, buf, w.off);
  uint8_t u8 = 0u;
  uint16_t u16 = 0u;
  uint32_t u32 = 0u;
  uint64_t u64 = 0u;
  uint8_t out[3] = {0u, 0u, 0u};
  assert(parley_reader_get_u8le(&r, &u8) && u8 == 0x12u);
  assert(parley_reader_get_u16le(&r, &u16) && u16 == 0x3456u);
  assert(parley_reader_get_u32le(&r, &u32) && u32 == 0x789ABCDEu);
  assert(parley_reader_get_u64le(&r, &u64) && u64 == UINT64_C(0x0123456789ABCDEF));
  assert(parley_reader_get_bytes(&r, out, sizeof out) && memcmp(out, payload, 3u) == 0);
  assert(parley_reader_get_bytes(&r, NULL, 0u));
  assert(r.off == w.off);
}

static void test_bounds_are_enforced_without_side_effects(void) {
  uint8_t buf[3] = {0xFFu, 0xFFu, 0xFFu};
  parley_writer_t w;
  parley_writer_init(&w, buf, sizeof buf);
  assert(!parley_writer_put_u32le(&w, 1u)); /* needs 4 */
  assert(w.off == 0u);
  assert(!parley_writer_put_bytes(&w, buf, 4u));
  assert(w.off == 0u);
  assert(parley_writer_put_u16le(&w, 0x0102u));
  assert(!parley_writer_put_u16le(&w, 1u)); /* only 1 left */
  assert(w.off == 2u);
  assert(buf[2] == 0xFFu); /* untouched */

  parley_reader_t r;
  parley_reader_init(&r, buf, 1u);
  uint16_t u16 = 0x77u;
  assert(!parley_reader_get_u16le(&r, &u16));
  assert(u16 == 0x77u); /* *out untouched on failure */
  assert(r.off == 0u);
  uint8_t u8 = 0u;
  assert(parley_reader_get_u8le(&r, &u8) && u8 == 0x02u);
  assert(!parley_reader_get_u8le(&r, &u8));
  assert(r.off == 1u);
  uint8_t dst[2] = {9u, 9u};
  assert(!parley_reader_get_bytes(&r, dst, 2u));
  assert(dst[0] == 9u && dst[1] == 9u);
}

/* --- arena --- */
static void test_arena_alignment_and_exhaustion(void) {
  /* a union with the widest standard type forces suitable (>= 16 on x86-64) alignment */
  union {
    long double force;
    void *p;
    uint8_t b[64];
  } u;
  assert(((uintptr_t)u.b % 16u) == 0u); /* holds on all supported ABIs */
  parley_arena_t a;
  parley_arena_init(&a, u.b, sizeof u.b);
  uint8_t *p0 = (uint8_t *)parley_arena_alloc(&a, 1u, 16u);
  assert(p0 == u.b);
  uint8_t *p1 = (uint8_t *)parley_arena_alloc(&a, 1u, 1u);
  assert(p1 == u.b + 1);
  uint8_t *p2 = (uint8_t *)parley_arena_alloc(&a, 1u, 16u);
  assert(p2 == u.b + 16);
  assert(parley_arena_used(&a) == 17u);
  assert(parley_arena_alloc(&a, 1u, 0u) == NULL); /* align must be a power of two */
  assert(parley_arena_alloc(&a, 1u, 3u) == NULL);
  assert(parley_arena_used(&a) == 17u);
  assert(parley_arena_alloc(&a, 64u, 1u) == NULL); /* exhausted */
  assert(parley_arena_used(&a) == 17u);
  assert(parley_arena_alloc(&a, 1u, 64u) == NULL); /* cannot align within capacity */
  uint8_t *p3 = (uint8_t *)parley_arena_alloc(&a, 47u, 1u); /* exactly fills 17..64 */
  assert(p3 == u.b + 17u);
  assert(parley_arena_used(&a) == 64u);
  assert(parley_arena_alloc(&a, 1u, 1u) == NULL);
  assert(parley_arena_alloc(&a, 0u, 1u) != NULL); /* zero-byte always fits */
}

/* --- instrumentation gates (enabled build) --- */
static void test_gates_fire_when_enabled(void) {
  g_invariant_hits = 0;
  PARLEY_INVARIANT(1 == 1);
  assert(g_invariant_hits == 0);
  PARLEY_INVARIANT(2 + 2 == 5);
  assert(g_invariant_hits == 1);
  assert(strcmp(g_last_expr, "2 + 2 == 5") == 0);

  g_trace_hits = 0;
  PARLEY_TRACE(&g_trace_hits, "PlayerSendInput");
  assert(g_trace_hits == 1);
  assert(strcmp(g_last_action, "PlayerSendInput") == 0);
}

int main(void) {
  parley_invariant_set_handler(inv_handler, NULL);
  parley_trace_set_sink(trace_sink, NULL);
  test_writer_reader_roundtrip();
  test_bounds_are_enforced_without_side_effects();
  test_arena_alignment_and_exhaustion();
  test_gates_fire_when_enabled();
  printf("test_base: OK\n");
  return 0;
}
