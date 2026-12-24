/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_base.h — TigerStyle C99 foundation for libparley (internal header).
 *
 *   - Strict C99 (-std=c99 -pedantic), fixed-width types, octets (CHAR_BIT == 8).
 *   - Bounded little-endian writer/reader: every access is bounds-checked, loads and
 *     stores are byte-by-byte (no unaligned casts, no #pragma pack).
 *   - Caller-owned bump arena: zero dynamic allocation after init.
 *   - Compile-time instrumentation gates (stripped from production builds):
 *       PARLEY_CHECK_INVARIANTS : PARLEY_INVARIANT(cond) checks a C mirror of a TLA+
 *                                 invariant and reports violations through
 *                                 parley_invariant_failed_() (DST-only TU).
 *       PARLEY_TRACE_TLA        : PARLEY_TRACE(obj, action) emits an abstracted TLA+
 *                                 state snapshot through parley_trace_emit_()
 *                                 (DST-only TU).
 *     When undefined, both macros expand to UNEVALUATED constant expressions:
 *     zero code, zero branches, no symbol references — but still type-checked.
 *     `make check-strip` proves the production object code is identical.
 *
 * Every external function in libparley has a prototype; nothing here allocates,
 * reads a clock, touches a socket, or uses a mutable global.
 */
#ifndef PARLEY_BASE_H
#define PARLEY_BASE_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/***************************************************************************
 * Compile-time assertions                                                   */
/***************************************************************************/
#define PARLEY_ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

#define PARLEY_SA_CAT_(a, b) a##b
#define PARLEY_SA_CAT(a, b) PARLEY_SA_CAT_(a, b)
/* File-scope only (C99 has no _Static_assert): a negative-size array fails to compile.
 * The typedef name embeds __LINE__, so a translation unit must not assert at a line number
 * already used by an included header's own assert. */
#define PARLEY_STATIC_ASSERT(cond) \
  typedef char PARLEY_SA_CAT(parley_static_assert_, __LINE__)[(cond) ? 1 : -1]

PARLEY_STATIC_ASSERT(CHAR_BIT == 8);
PARLEY_STATIC_ASSERT(sizeof(uint8_t) == 1u);
PARLEY_STATIC_ASSERT(sizeof(uint16_t) == 2u);
PARLEY_STATIC_ASSERT(sizeof(uint32_t) == 4u);
PARLEY_STATIC_ASSERT(sizeof(uint64_t) == 8u);

static inline size_t parley_min_sz(size_t a, size_t b) { return a < b ? a : b; }
static inline size_t parley_max_sz(size_t a, size_t b) { return a > b ? a : b; }

/***************************************************************************
 * Bounded byte slice                                                        */
/***************************************************************************/
typedef struct parley_slice {
  const uint8_t *p; /* may be NULL only when n == 0 */
  size_t n;
} parley_slice_t;

static inline bool parley_slice_valid(const parley_slice_t s) {
  return (s.n == 0u) || (s.p != NULL);
}

/***************************************************************************
 * Little-endian bounded writer (encode side)                                */
/***************************************************************************/
typedef struct parley_writer {
  uint8_t *p; /* backing buffer; may be NULL only when n == 0 */
  size_t n;   /* capacity */
  size_t off; /* bytes written so far; always <= n */
} parley_writer_t;

static inline void parley_writer_init(parley_writer_t *w, uint8_t *p, size_t n) {
  w->p = p;
  w->n = n;
  w->off = 0u;
}

static inline size_t parley_writer_remaining(const parley_writer_t *w) {
  return w->n - w->off;
}

/* All puts return false (and leave the writer untouched) when out of room. */
static inline bool parley_writer_put_u8le(parley_writer_t *w, uint8_t v) {
  if (parley_writer_remaining(w) < 1u) {
    return false;
  }
  w->p[w->off] = v;
  w->off += 1u;
  return true;
}

static inline bool parley_writer_put_u16le(parley_writer_t *w, uint16_t v) {
  if (parley_writer_remaining(w) < 2u) {
    return false;
  }
  uint8_t *p = w->p + w->off;
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  w->off += 2u;
  return true;
}

static inline bool parley_writer_put_u32le(parley_writer_t *w, uint32_t v) {
  if (parley_writer_remaining(w) < 4u) {
    return false;
  }
  uint8_t *p = w->p + w->off;
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
  w->off += 4u;
  return true;
}

static inline bool parley_writer_put_i32le(parley_writer_t *w, int32_t v) {
  return parley_writer_put_u32le(w, (uint32_t)v);
}

static inline bool parley_writer_put_u64le(parley_writer_t *w, uint64_t v) {
  if (parley_writer_remaining(w) < 8u) {
    return false;
  }
  uint8_t *p = w->p + w->off;
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
  p[4] = (uint8_t)((v >> 32) & 0xFFu);
  p[5] = (uint8_t)((v >> 40) & 0xFFu);
  p[6] = (uint8_t)((v >> 48) & 0xFFu);
  p[7] = (uint8_t)((v >> 56) & 0xFFu);
  w->off += 8u;
  return true;
}

static inline bool parley_writer_put_bytes(parley_writer_t *w, const uint8_t *src, size_t n) {
  if (n == 0u) {
    return true;
  }
  if (parley_writer_remaining(w) < n) {
    return false;
  }
  memcpy(w->p + w->off, src, n);
  w->off += n;
  return true;
}

/***************************************************************************
 * Little-endian bounded reader (decode side)                                */
/***************************************************************************/
typedef struct parley_reader {
  const uint8_t *p; /* may be NULL only when n == 0 */
  size_t n;         /* length of valid input */
  size_t off;       /* bytes consumed so far; always <= n */
} parley_reader_t;

static inline void parley_reader_init(parley_reader_t *r, const uint8_t *p, size_t n) {
  r->p = p;
  r->n = n;
  r->off = 0u;
}

static inline size_t parley_reader_remaining(const parley_reader_t *r) {
  return r->n - r->off;
}

/* All gets return false (and leave both reader and *out untouched) on short input. */
static inline bool parley_reader_get_u8le(parley_reader_t *r, uint8_t *out) {
  if (parley_reader_remaining(r) < 1u) {
    return false;
  }
  *out = r->p[r->off];
  r->off += 1u;
  return true;
}

static inline bool parley_reader_get_u16le(parley_reader_t *r, uint16_t *out) {
  if (parley_reader_remaining(r) < 2u) {
    return false;
  }
  const uint32_t b0 = r->p[r->off];
  const uint32_t b1 = r->p[r->off + 1u];
  *out = (uint16_t)(b0 | (b1 << 8));
  r->off += 2u;
  return true;
}

static inline bool parley_reader_get_u32le(parley_reader_t *r, uint32_t *out) {
  if (parley_reader_remaining(r) < 4u) {
    return false;
  }
  const uint32_t b0 = r->p[r->off];
  const uint32_t b1 = r->p[r->off + 1u];
  const uint32_t b2 = r->p[r->off + 2u];
  const uint32_t b3 = r->p[r->off + 3u];
  *out = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24);
  r->off += 4u;
  return true;
}

static inline bool parley_reader_get_i32le(parley_reader_t *r, int32_t *out) {
  uint32_t u;
  if (!parley_reader_get_u32le(r, &u)) return false;
  *out = (int32_t)u;
  return true;
}

static inline bool parley_reader_get_u64le(parley_reader_t *r, uint64_t *out) {
  if (parley_reader_remaining(r) < 8u) {
    return false;
  }
  const uint64_t b0 = r->p[r->off];
  const uint64_t b1 = r->p[r->off + 1u];
  const uint64_t b2 = r->p[r->off + 2u];
  const uint64_t b3 = r->p[r->off + 3u];
  const uint64_t b4 = r->p[r->off + 4u];
  const uint64_t b5 = r->p[r->off + 5u];
  const uint64_t b6 = r->p[r->off + 6u];
  const uint64_t b7 = r->p[r->off + 7u];
  *out = b0 | (b1 << 8) | (b2 << 16) | (b3 << 24) | (b4 << 32) | (b5 << 40) | (b6 << 48) | (b7 << 56);
  r->off += 8u;
  return true;
}

static inline bool parley_reader_get_bytes(parley_reader_t *r, uint8_t *dst, size_t n) {
  if (n == 0u) {
    return true;
  }
  if (parley_reader_remaining(r) < n) {
    return false;
  }
  memcpy(dst, r->p + r->off, n);
  r->off += n;
  return true;
}

/***************************************************************************
 * Bump arena over a caller-owned buffer (zero malloc after init)           */
/***************************************************************************/
typedef struct parley_arena {
  uint8_t *base; /* must be suitably aligned for the strictest alignment ever requested */
  size_t n;      /* capacity */
  size_t off;    /* bytes consumed; always <= n */
} parley_arena_t;

static inline void parley_arena_init(parley_arena_t *a, uint8_t *base, size_t n) {
  a->base = base;
  a->n = n;
  a->off = 0u;
}

static inline bool parley_is_pow2(size_t v) {
  return (v != 0u) && ((v & (v - 1u)) == 0u);
}

/*
 * Returns a region of n bytes aligned to align (a power of two), or NULL on
 * exhaustion / bad alignment. Alignment is relative to base: the caller must
 * pass a base that is itself aligned to align.
 */
static inline void *parley_arena_alloc(parley_arena_t *a, size_t n, size_t align) {
  if (!parley_is_pow2(align)) {
    return NULL;
  }
  const size_t mask = align - 1u;
  const size_t pad = (align - (a->off & mask)) & mask;
  if (pad > (a->n - a->off)) {
    return NULL;
  }
  const size_t start = a->off + pad;
  if (n > (a->n - start)) {
    return NULL;
  }
  a->off = start + n;
  return a->base + start;
}

static inline size_t parley_arena_used(const parley_arena_t *a) { return a->off; }

/***************************************************************************
 * Instrumentation gates (see file header)                                   */
/***************************************************************************/
#if defined(PARLEY_CHECK_INVARIANTS)
/* Called on violation; the default aborts. A harness installs its own recorder with
 * parley_invariant_set_handler() (e.g. to log the seed/step before aborting). */
typedef void parley_invariant_handler_fn(void *ctx, const char *expr, const char *file, int line);
void parley_invariant_set_handler(parley_invariant_handler_fn *fn, void *ctx);
void parley_invariant_failed_(const char *expr, const char *file, int line);
#define PARLEY_INVARIANT(cond)                                        \
  do {                                                                \
    if (!(cond)) {                                                    \
      parley_invariant_failed_(#cond, __FILE__, __LINE__);            \
    }                                                                 \
  } while (0)
#else
/* Unevaluated: the expression is type-checked but never executed; compiles to nothing. */
#define PARLEY_INVARIANT(cond) ((void)sizeof((cond) ? 1 : 0))
#endif

#if defined(PARLEY_TRACE_TLA)
/* Trace sink: receives (obj, action) after every step in instrumented builds. The
 * default sink does nothing; the DST harness installs the abstraction-function
 * emitter (sim/parley_trace.c) with parley_trace_set_sink(). */
typedef void parley_trace_sink_fn(void *ctx, const void *obj, const char *action, const char *file, int line);
void parley_trace_set_sink(parley_trace_sink_fn *sink, void *ctx);
void parley_trace_emit_(const void *obj, const char *action, const char *file, int line);
#define PARLEY_TRACE(obj, action) parley_trace_emit_((obj), (action), __FILE__, __LINE__)
#else
#define PARLEY_TRACE(obj, action) ((void)sizeof((obj)), (void)sizeof((action)))
#endif

#ifdef __cplusplus
}
#endif

#endif /* PARLEY_BASE_H */
