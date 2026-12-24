/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_crypto.c — zero-malloc wrappers over vendored libsecp256k1 (recovery) and
 * Keccak-256 (XKCP). See parley_crypto.h. No hand-rolled cryptography.
 *
 * The XKCP sponge header needs the permutation's SnP header and the generated-style
 * config.h (vendor-config/xkcp) selecting KeccakP-1600; the Makefile supplies the paths.
 */
#include "parley_base.h"
#include "parley_crypto.h"

#include <string.h>

#include "secp256k1.h"
#include "secp256k1_preallocated.h"
#include "secp256k1_recovery.h"

const char *parley_sign_kind_str(parley_sign_kind_t kind) {
  switch (kind) {
    case PARLEY_SIGN_OPEN: return "OPEN";
    case PARLEY_SIGN_JOIN: return "JOIN";
    case PARLEY_SIGN_INWIN: return "INWIN";
    case PARLEY_SIGN_SNAP: return "SNAP";
    case PARLEY_SIGN_CKPT: return "CKPT";
    case PARLEY_SIGN_ACK: return "ACK";
    case PARLEY_SIGN_STALL: return "STALL";
    case PARLEY_SIGN_CHALLENGE: return "CHALLENGE";
    case PARLEY_SIGN_HEARTBEAT: return "HEARTBEAT";
    default: return "";
  }
}

void parley_memzero(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  size_t i;
  for (i = 0u; i < n; i++) {
    v[i] = 0u;
  }
}

/* Stack context for the secp256k1 primitives (sizeof(context) + alignment slack). */
#define PARLEY_CTX_ALIGN __attribute__((aligned(16)))
#define PARLEY_CTX_STACK 1024u

/* --- Keccak-256 (XKCP): the sponge over Keccak-f[1600] ----------------------- */
#include "KeccakP-1600-SnP.h"
#include "KeccakSponge.h"

#define PARLEY_DIGEST_SIZE_LOCAL 32u /* == PARLEY_DIGEST_SIZE (parley.h); this TU stays header-independent */



/* Keccak-256: rate 1088 bits, capacity 512 bits, original Keccak padding (0x01) */
#define PARLEY_KECCAK256_RATE_BITS 1088u
#define PARLEY_KECCAK256_CAP_BITS 512u
#define PARLEY_KECCAK256_SUFFIX 0x01u

/* the opaque context holds the sponge instance (8-byte aligned like it) */
PARLEY_STATIC_ASSERT(sizeof(parley_keccak256_ctx_t) >= sizeof(KeccakWidth1600_SpongeInstance));

static KeccakWidth1600_SpongeInstance *sponge(parley_keccak256_ctx_t *ctx) {
  return (KeccakWidth1600_SpongeInstance *)(void *)ctx->opaque;
}

void parley_keccak256_init(parley_keccak256_ctx_t *ctx) {
  parley_memzero(ctx, sizeof(*ctx));
  (void)KeccakWidth1600_SpongeInitialize(sponge(ctx), PARLEY_KECCAK256_RATE_BITS, PARLEY_KECCAK256_CAP_BITS);
}

void parley_keccak256_update(parley_keccak256_ctx_t *ctx, const void *data, size_t len) {
  if (len == 0u) return;
  (void)KeccakWidth1600_SpongeAbsorb(sponge(ctx), (const unsigned char *)data, len);
}

void parley_keccak256_final(parley_keccak256_ctx_t *ctx, parley_hash32_t *out) {
  (void)KeccakWidth1600_SpongeAbsorbLastFewBits(sponge(ctx), PARLEY_KECCAK256_SUFFIX);
  (void)KeccakWidth1600_SpongeSqueeze(sponge(ctx), out->b, PARLEY_DIGEST_SIZE_LOCAL);
  parley_memzero(ctx, sizeof(*ctx));
}

void parley_keccak256(parley_hash32_t *out, const void *data, size_t len) {
  parley_keccak256_ctx_t ctx;
  parley_keccak256_init(&ctx);
  parley_keccak256_update(&ctx, data, len);
  parley_keccak256_final(&ctx, out);
}

/* -------------------------------------------------------------- secp256k1 -- */
/* Every primitive creates its own small context on the stack (the precomputed tables are
 * static const in this build), so there is nothing to carry in a channel's arena. */

int parley_pubkey_from_secret(uint8_t pubkey33[33], const uint8_t secret[32]) {
  uint8_t ctxmem[PARLEY_CTX_STACK] PARLEY_CTX_ALIGN;
  secp256k1_context *ctx = secp256k1_context_preallocated_create(ctxmem, SECP256K1_CONTEXT_SIGN);
  secp256k1_pubkey pub;
  size_t len = 33u;
  int ok;
  if (ctx == NULL) {
    return -1;
  }
  ok = secp256k1_ec_pubkey_create(ctx, &pub, secret);
  if (ok == 1) {
    ok = secp256k1_ec_pubkey_serialize(ctx, pubkey33, &len, &pub, SECP256K1_EC_COMPRESSED);
  }
  secp256k1_context_preallocated_destroy(ctx);
  parley_memzero(ctxmem, sizeof(ctxmem));
  return (ok == 1) ? 0 : -1;
}

int parley_pubkey_is_valid(const uint8_t pubkey33[33]) {
  uint8_t ctxmem[PARLEY_CTX_STACK] PARLEY_CTX_ALIGN;
  secp256k1_context *ctx = secp256k1_context_preallocated_create(ctxmem, SECP256K1_CONTEXT_VERIFY);
  secp256k1_pubkey pub;
  int ok;
  if (ctx == NULL) {
    return 0;
  }
  ok = secp256k1_ec_pubkey_parse(ctx, &pub, pubkey33, 33u);
  secp256k1_context_preallocated_destroy(ctx);
  parley_memzero(ctxmem, sizeof(ctxmem));
  return (ok == 1) ? 1 : 0;
}

int parley_sign(uint8_t sig65[65], const uint8_t secret[32], const uint8_t digest[32]) {
  uint8_t ctxmem[PARLEY_CTX_STACK] PARLEY_CTX_ALIGN;
  secp256k1_context *ctx = secp256k1_context_preallocated_create(ctxmem, SECP256K1_CONTEXT_SIGN);
  secp256k1_ecdsa_recoverable_signature sig;
  int recid = 0;
  int ok;
  if (ctx == NULL) {
    return -1;
  }
  ok = secp256k1_ecdsa_sign_recoverable(ctx, &sig, digest, secret, NULL, NULL);
  if (ok == 1) {
    ok = secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, sig65, &recid, &sig);
  }
  secp256k1_context_preallocated_destroy(ctx);
  parley_memzero(ctxmem, sizeof(ctxmem));
  if (ok != 1) {
    return -1;
  }
  sig65[64] = (uint8_t)(recid & 0xFF);
  return 0;
}

int parley_verify(const uint8_t sig65[65], const uint8_t digest[32], const uint8_t pubkey33[33]) {
  uint8_t ctxmem[PARLEY_CTX_STACK] PARLEY_CTX_ALIGN;
  secp256k1_context *ctx = secp256k1_context_preallocated_create(ctxmem, SECP256K1_CONTEXT_VERIFY);
  secp256k1_ecdsa_recoverable_signature sig;
  secp256k1_pubkey recovered;
  secp256k1_pubkey expected;
  uint8_t serialized[33];
  size_t len = 33u;
  int ok;
  if (ctx == NULL) {
    return 0;
  }
  if ((sig65[64] > 3u) ||
      (secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &sig, sig65, (int)sig65[64]) != 1) ||
      (secp256k1_ecdsa_recover(ctx, &recovered, &sig, digest) != 1) ||
      (secp256k1_ec_pubkey_parse(ctx, &expected, pubkey33, 33u) != 1)) {
    ok = 0;
  } else {
    ok = (secp256k1_ec_pubkey_serialize(ctx, serialized, &len, &recovered, SECP256K1_EC_COMPRESSED) == 1) &&
         (memcmp(serialized, pubkey33, 33u) == 0);
  }
  secp256k1_context_preallocated_destroy(ctx);
  parley_memzero(ctxmem, sizeof(ctxmem));
  return ok;
}
