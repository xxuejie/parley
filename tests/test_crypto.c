/* SPDX-License-Identifier: Apache-2.0 */
/*
 * test_crypto.c — test vectors for the crypto wrapper (never hand-rolled primitives;
 * this pins OUR wrapping of the vendored ones).
 *
 *   Keccak-256("")      c5d24601 86f7233c 927e7db2 dcc703c0 e500b653 ca82273b 7bfad804 5d85a470
 *   Keccak-256("abc")   4e03657a ea45a94f c7d47ba8 26c8d667 c0d1e6e3 3a64a036 ec44f58f a12d6c45
 *   Keccak-256("The quick brown fox jumps over the lazy dog")
 *                       4d741b6f 1eb29cb2 a9b9911c 82f56fa8 d73b0495 9d3d9d22 2895df6c 0b28aa15
 *   (original Keccak padding 0x01, rate 136 B: Ethereum's keccak256, NOT FIPS SHA3-256)
 *   secp256k1: RFC 6979-style deterministic signatures are libsecp256k1's default nonce
 *   (RFC 6979); we verify sign->verify round-trips, recovery-id domain, tamper rejection,
 *   and a fixed vector for secret=1 -> pubkey = 0279BE667E... (generator point G).
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "parley_crypto.h"

static int hexval(char c) {
  if ((c >= '0') && (c <= '9')) return c - '0';
  if ((c >= 'a') && (c <= 'f')) return c - 'a' + 10;
  if ((c >= 'A') && (c <= 'F')) return c - 'A' + 10;
  return -1;
}

static void unhex(uint8_t *out, size_t n, const char *hex) {
  for (size_t i = 0u; i < n; i++) {
    out[i] = (uint8_t)((hexval(hex[2u * i]) * 16) + hexval(hex[2u * i + 1u]));
  }
}

static void test_keccak256_vectors(void) {
  parley_hash32_t h;
  uint8_t expect[32];
  /* well-known Keccak-256 vectors (Ethereum's keccak256) */
  parley_keccak256(&h, NULL, 0u);
  unhex(expect, 32u, "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");
  assert(memcmp(h.b, expect, 32u) == 0);
  parley_keccak256(&h, "abc", 3u);
  unhex(expect, 32u, "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45");
  assert(memcmp(h.b, expect, 32u) == 0);
  parley_keccak256(&h, "The quick brown fox jumps over the lazy dog", 43u);
  unhex(expect, 32u, "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15");
  assert(memcmp(h.b, expect, 32u) == 0);
  /* NOT the FIPS 202 padding: SHA3-256("") is a7ffc6f8...; the suffix must be 0x01 */
  unhex(expect, 32u, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
  parley_keccak256(&h, NULL, 0u);
  assert(memcmp(h.b, expect, 32u) != 0);
}

static void test_keccak256_streaming_matches_oneshot(void) {
  /* every split point across 0..200 bytes must agree with the one-shot hash and
   * with a single update of the whole buffer */
  uint8_t buf[300]; /* > 2 x the 136-byte rate: every split point incl. exactly-at-rate boundaries */
  for (size_t i = 0u; i < sizeof(buf); i++) buf[i] = (uint8_t)(i * 7u + 3u);
  for (size_t split = 0u; split <= sizeof(buf); split++) {
    parley_hash32_t a, b, c;
    parley_keccak256(&a, buf, sizeof(buf));
    parley_keccak256_ctx_t ctx;
    parley_keccak256_init(&ctx);
    parley_keccak256_update(&ctx, buf, split);
    parley_keccak256_update(&ctx, buf + split, sizeof(buf) - split);
    parley_keccak256_final(&ctx, &b);
    assert(memcmp(a.b, b.b, 32u) == 0);
    /* three-way split with a zero-length update in the middle */
    parley_keccak256_init(&ctx);
    parley_keccak256_update(&ctx, buf, split);
    parley_keccak256_update(&ctx, NULL, 0u);
    parley_keccak256_update(&ctx, buf + split, sizeof(buf) - split);
    parley_keccak256_final(&ctx, &c);
    assert(memcmp(a.b, c.b, 32u) == 0);
  }
  /* multi-block (1000 bytes = 15 blocks + 40) via many small updates */
  uint8_t big[1000];
  for (size_t i = 0u; i < sizeof(big); i++) big[i] = (uint8_t)(i ^ 0x5Au);
  parley_hash32_t a, b;
  parley_keccak256(&a, big, sizeof(big));
  parley_keccak256_ctx_t ctx;
  parley_keccak256_init(&ctx);
  for (size_t off = 0u; off < sizeof(big); off += 13u) {
    const size_t n = (sizeof(big) - off < 13u) ? (sizeof(big) - off) : 13u;
    parley_keccak256_update(&ctx, big + off, n);
  }
  parley_keccak256_final(&ctx, &b);
  assert(memcmp(a.b, b.b, 32u) == 0);
}

static void test_secp256k1(void) {
  /* secret key 1 -> pubkey == generator G (compressed) */
  uint8_t one[32] = {0u};
  one[31] = 1u;
  uint8_t g[33];
  unhex(g, 33u, "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798");
  uint8_t pk[33];
  assert(parley_pubkey_from_secret(pk, one) == 0);
  assert(memcmp(pk, g, 33u) == 0);
  assert(parley_pubkey_is_valid(pk) == 1);
  pk[0] = 0x05u; /* wrong prefix for this x */
  assert(parley_pubkey_is_valid(pk) == 0);
  /* invalid secret (== curve order) must fail */
  uint8_t order[32];
  unhex(order, 32u, "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141");
  assert(parley_pubkey_from_secret(pk, order) != 0);

  /* RFC 6979 deterministic: sign the same digest twice -> identical signature */
  uint8_t digest[32];
  unhex(digest, 32u, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  uint8_t s1[65], s2[65];
  assert(parley_sign(s1, one, digest) == 0);
  assert(parley_sign(s2, one, digest) == 0);
  assert(memcmp(s1, s2, 65u) == 0);
  assert(s1[64] <= 3u);
  assert(parley_verify(s1, digest, g) == 1);

  /* tampered digest / signature / pubkey must fail */
  uint8_t bad[32];
  memcpy(bad, digest, 32u); bad[0] ^= 1u;
  assert(parley_verify(s1, bad, g) == 0);
  uint8_t sig[65];
  memcpy(sig, s1, 65u); sig[10] ^= 1u;
  assert(parley_verify(sig, digest, g) == 0);
  uint8_t other[32] = {0u}; other[31] = 2u;
  uint8_t pk2[33];
  assert(parley_pubkey_from_secret(pk2, other) == 0);
  assert(parley_verify(s1, digest, pk2) == 0);
  /* out-of-domain recovery id */
  memcpy(sig, s1, 65u); sig[64] = 4u;
  assert(parley_verify(sig, digest, g) == 0);

}

int main(void) {
  test_keccak256_vectors();
  test_keccak256_streaming_matches_oneshot();
  test_secp256k1();
  printf("test_crypto: OK\n");
  return 0;
}
