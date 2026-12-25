/* SPDX-License-Identifier: Apache-2.0 */
/*
 * eva_stubs.c — Frama-C EVA stubs for the two vendored crypto libraries.
 *
 * EVA analyses the whole core (codec, channel, judge) with the signature / hash layer
 * replaced by these contracts: hashes and signatures become UNKNOWN bytes (every consumer
 * branch is explored) and parley_verify() may succeed or fail once the harness is set up,
 * so the honest and the "unauthenticated" paths of every action are both checked for runtime
 * errors. The real implementations are assured separately (tests, vectors, sanitizers).
 */
#include <stdlib.h>
#include <string.h>

#include "parley.h"
#include "parley_crypto.h"

int parley_pubkey_from_secret(uint8_t pubkey33[PARLEY_PUBKEY_SIZE], const uint8_t secret[PARLEY_SECRET_SIZE]) {
  Frama_C_make_unknown((char *)pubkey33, PARLEY_PUBKEY_SIZE);
  return 0;
}
int parley_pubkey_is_valid(const uint8_t pubkey33[PARLEY_PUBKEY_SIZE]) {
  (void)pubkey33;
  return 1; /* the harness generates well-formed keys */
}

/* The harness trusts signatures while it sets the channels up (so that init cannot fail on
 * an undecided genesis check: Eva joins a function's return states and would conflate a
 * failed init with a successful one), then flips this to explore every reject path. */
int eva_untrusted;

static int verify_result(void) { return eva_untrusted ? Frama_C_interval(0, 1) : 1; }

int parley_sign(uint8_t sig65[PARLEY_SIG_SIZE], const uint8_t secret[PARLEY_SECRET_SIZE], const uint8_t digest[PARLEY_DIGEST_SIZE]) {
  (void)secret; (void)digest;
  Frama_C_make_unknown((char *)sig65, PARLEY_SIG_SIZE);
  return 0;
}
/* EVM-style recover-and-compare: while trusted every signature verifies; afterwards an
 * unknown signature verifies or not, so the honest and the unauthenticated paths of every
 * action are both explored. */
int parley_verify(const uint8_t sig65[PARLEY_SIG_SIZE], const uint8_t digest[PARLEY_DIGEST_SIZE], const uint8_t pubkey33[PARLEY_PUBKEY_SIZE]) {
  (void)sig65; (void)digest; (void)pubkey33;
  return verify_result();
}

/* the signing-kind strings (real ones, so strlen sees proper strings) */
const char *parley_sign_kind_str(parley_sign_kind_t kind) {
  static const char *const names[] = {"OPEN", "JOIN", "INWIN", "SNAP", "CKPT", "ACK", "STALL", "CHALLENGE", "RESERVED8"};
  return names[kind];
}

/* Keccak-256 (one-shot and streaming): unknown digests. */
void parley_keccak256(parley_hash32_t *out, const void *data, size_t len) {
  (void)data; (void)len;
  Frama_C_make_unknown((char *)out->b, PARLEY_DIGEST_SIZE);
}
void parley_keccak256_init(parley_keccak256_ctx_t *ctx) { Frama_C_make_unknown((char *)ctx, sizeof(*ctx)); }
void parley_keccak256_update(parley_keccak256_ctx_t *ctx, const void *data, size_t len) { (void)ctx; (void)data; (void)len; }
void parley_keccak256_final(parley_keccak256_ctx_t *ctx, parley_hash32_t *out) {
  (void)ctx;
  Frama_C_make_unknown((char *)out->b, PARLEY_DIGEST_SIZE);
}
void parley_memzero(void *p, size_t n) { memset(p, 0, n); }

/* the DST's diagnostic abort (sim/parley_case.c links against it) */
void sim_abort(const char *fmt, ...) { (void)fmt; exit(1); }
