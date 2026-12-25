/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_crypto.h — the ONLY place libparley touches secp256k1 or Keccak-256.
 *
 * Everything here is a thin, zero-malloc wrapper over the vendored, audited
 * primitives (extern/secp256k1, extern/xkcp). No hand-rolled cryptography.
 *
 *   digest = Keccak-256("PARLEY/V1/" || kind || canonical_body)   (the spec's Dolev-Yao records)
 *   sig    = secp256k1_sign_recoverable(sk, digest)  -> 65 bytes r||s||v
 *
 * No allocation at all: this libsecp256k1 keeps its precomputed tables in static const
 * storage, so each primitive builds its small context on the stack (~216 bytes).
 */
#ifndef PARLEY_CRYPTO_H
#define PARLEY_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PARLEY_DOMAIN "PARLEY/V1/"

/* Signing kinds (domain separation). Values are the on-the-wire/signed strings. */
typedef enum parley_sign_kind {
  PARLEY_SIGN_OPEN = 0,       /* "OPEN":  SessionOpen                */
  PARLEY_SIGN_JOIN = 1,       /* "JOIN":  SessionJoin                */
  PARLEY_SIGN_INWIN = 2,      /* "INWIN": InputWindowPacket          */
  PARLEY_SIGN_SNAP = 3,       /* "SNAP":  SnapshotPacket             */
  PARLEY_SIGN_CKPT = 4,       /* "CKPT":  Checkpoint                 */
  PARLEY_SIGN_ACK = 5,        /* "ACK":   CheckpointAck              */
  PARLEY_SIGN_STALL = 6,      /* "STALL": CheckpointStall            */
  PARLEY_SIGN_CHALLENGE = 7,  /* "CHALLENGE": InboxClaim{STALL_CHALLENGE} */
  PARLEY_SIGN_RESERVED8 = 8    /* was HEARTBEAT: retired with the heartbeat */
} parley_sign_kind_t;

const char *parley_sign_kind_str(parley_sign_kind_t kind);

/* --- Keccak-256 (XKCP, the Keccak Team's implementation) ---------------------
 * Original Keccak padding (0x01; the FIPS 202 SHA3-256 suffix is 0x06), rate 1088 bits =
 * 136 bytes, capacity 512: the hash of Ethereum (`keccak256`, the cheapest EVM precompile)
 * and of every digest here. The streaming form feeds the cumulative commitment chain. */
typedef struct parley_hash32 { uint8_t b[32]; } parley_hash32_t;

/* One-shot; `data` may be NULL only when len == 0. */
void parley_keccak256(parley_hash32_t *out, const void *data, size_t len);

/* Streaming (for the cumulative commitment chain). */
typedef struct parley_keccak256_ctx { uint64_t opaque[27]; } parley_keccak256_ctx_t; /* >= KeccakWidth1600_SpongeInstance */
void parley_keccak256_init(parley_keccak256_ctx_t *ctx);
void parley_keccak256_update(parley_keccak256_ctx_t *ctx, const void *data, size_t len);
void parley_keccak256_final(parley_keccak256_ctx_t *ctx, parley_hash32_t *out);

/* Constant-time buffer clear. */
void parley_memzero(void *p, size_t n);

/* --- secp256k1 ------------------------------------------------------------ */

int parley_pubkey_from_secret(uint8_t pubkey33[33], const uint8_t secret[32]); /* 0 ok */
/* 0 ok; digest is a 32-byte hash (any value; libsecp256k1 treats it modulo the order). */
int parley_sign(uint8_t sig65[65], const uint8_t secret[32], const uint8_t digest[32]);
/* EVM-style: recovers the signer from (sig, digest) and compares to pubkey33. */
int parley_verify(const uint8_t sig65[65], const uint8_t digest[32], const uint8_t pubkey33[33]);
int parley_pubkey_is_valid(const uint8_t pubkey33[33]);

#ifdef __cplusplus
}
#endif

#endif /* PARLEY_CRYPTO_H */
