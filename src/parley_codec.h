/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_codec.h — canonical (consensus) encodings of all protocol messages.
 *
 * Two serialization domains (ParleyChannel.tla: the signed records): these canonical bytes are what is HASHED and
 * SIGNED (and what the Judge and the zkVM see). Little-endian, fixed field order, explicit
 * lengths, never struct layout. Decoders are memory-safe for ALL byte strings (verified by
 * CBMC for every input up to MTU and fuzzed), never read out of bounds, reject trailing
 * bytes, and leave outputs untouched on failure.
 *
 * Sizes are DERIVED from the encoders (parley_*_size) and pinned with static asserts; no
 * hand-counted constants. Fixed header sizes:
 *   InputWindow   14 + payload + 65       (payload <= max_window_bytes)
 *   Snapshot      63 + payload + 65       (payload = state_payload, not signed)
 *   Checkpoint    40 + N*(8+32) + 102
 *   Ack           171
 *   Stall         41 + Checkpoint + 65   (signs the embedded checkpoint's body)
 *   CheckpointRequest 13   (unsigned hint; routed over the authenticated reliable channel)
 *   Heartbeat     102   InboxClaim{HEARTBEAT}
 *   Challenge     106   InboxClaim{STALL_CHALLENGE} (41 + 65)
 *
 * Digests: Keccak-256("PARLEY/V1/" || kind || body) with body = the fields marked [signed].
 */
#ifndef PARLEY_CODEC_H
#define PARLEY_CODEC_H

#include <stddef.h>
#include <stdint.h>

#include "parley.h"
#include "parley_crypto.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PARLEY_DOMAIN "PARLEY/V1/"
#define PARLEY_DOMAIN_LEN 10u

/* ---- canonical parameter block (part of SessionOpen and Checkpoint headers) ------- */
#define PARLEY_PARAMS_SIZE 43u /* 41 + snapshot_every_ticks(2) */
size_t parley_encode_params(const parley_config_t *cfg, uint8_t *out, size_t cap);
int parley_decode_params(const uint8_t *in, size_t len, parley_config_t *cfg); /* role/my_slot zeroed */

/* ---- SessionOpen / SessionJoin -------------------------------------------------- */
size_t parley_session_open_body_size(uint8_t num_players);
size_t parley_encode_session_open_body(const parley_genesis_t *g, uint8_t *out, size_t cap);
int parley_decode_session_open(const uint8_t *in, size_t len, parley_genesis_t *g); /* body || sig */
size_t parley_encode_session_open(const parley_genesis_t *g, uint8_t *out, size_t cap);
size_t parley_encode_session_join_body(uint8_t slot, const uint8_t session_id[32],
                                       const uint8_t open_digest[32], uint8_t *out, size_t cap);
int parley_decode_session_join(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32],
                               uint8_t open_digest[32], uint8_t sig[65]);

/* ---- InputWindowPacket (client -> server, unreliable) --------------------------- */
/* [signed] session_id[32] slot base_tick count cmds ; wire: session_id_short slot base count cmds sig */
typedef struct parley_input_window {
  uint8_t session_id[32];
  uint8_t slot;
  uint32_t base_tick;
  uint8_t count;                       /* 1..R */
  uint16_t payload_len;                /* bytes in payload */
  uint8_t payload[PARLEY_MAX_WINDOW_BYTES];
} parley_input_window_t;

size_t parley_input_window_wire_size(uint16_t payload_len);
/* Encodes the signed body (for the digest). */
size_t parley_encode_input_window_body(const parley_input_window_t *w, uint8_t *out, size_t cap);
/* Full wire packet with the given signature. */
size_t parley_encode_input_window(const parley_input_window_t *w, const uint8_t sig[65], uint8_t *out, size_t cap);
/* Parses the wire packet; session_id is NOT on the wire (only its short form) — the caller
 * supplies the expected full session_id to fill in. Returns -1 on malformed input. */
int parley_decode_input_window(const uint8_t *in, size_t len, const uint8_t session_id[32],
                               parley_input_window_t *w, uint8_t sig[65]);

/* ---- SnapshotPacket (server -> client, unreliable) ------------------------------ */
/* [signed] session_id[32] slot tick ack_tick present_bitmap stalled state_hash[32]
 * wire: session_id_short slot seq tick ack_tick present_bitmap margin(i8) stalled state_hash payload sig */
typedef struct parley_snapshot {
  uint8_t session_id[32];
  uint8_t slot;
  uint32_t seq;                        /* per-recipient monotonic (superseding) */
  uint32_t tick;
  uint32_t ack_tick;
  uint64_t present_bitmap;             /* bit i = tick (ack_tick - i) */
  int8_t input_buffer_margin;
  uint8_t stalled;
  uint8_t state_hash[32];
  uint16_t payload_len;
  uint8_t payload[1024];               /* opaque game state / delta (not signed) */
} parley_snapshot_t;

size_t parley_snapshot_wire_size(uint16_t payload_len);
size_t parley_encode_snapshot_body(const parley_snapshot_t *s, uint8_t *out, size_t cap);
size_t parley_encode_snapshot(const parley_snapshot_t *s, const uint8_t sig[65], uint8_t *out, size_t cap);
int parley_decode_snapshot(const uint8_t *in, size_t len, const uint8_t session_id[32],
                           parley_snapshot_t *s, uint8_t sig[65]);

/* ---- Checkpoint (server -> client, reliable) ------------------------------------ */
/* [signed] session_id[32] chunk tick bitmap[N] commit[N][32] state_hash[32] outcome is_final */
typedef struct parley_checkpoint {
  uint8_t session_id[32];
  uint32_t chunk;
  uint32_t tick;                       /* min(K*chunk, T_end) */
  uint8_t num_players;
  uint64_t bitmap[PARLEY_MAX_PLAYERS]; /* ascending: bit i = tick K*(chunk-1)+1+i */
  uint8_t commit[PARLEY_MAX_PLAYERS][32];
  uint8_t state_hash[32];
  int32_t outcome;
  uint8_t is_final;
} parley_checkpoint_t;

size_t parley_checkpoint_size(uint8_t num_players);
size_t parley_encode_checkpoint_body(const parley_checkpoint_t *c, uint8_t *out, size_t cap);
size_t parley_encode_checkpoint(const parley_checkpoint_t *c, const uint8_t sig[65], uint8_t *out, size_t cap);
int parley_decode_checkpoint(const uint8_t *in, size_t len, parley_checkpoint_t *c, uint8_t sig[65]);

/* ---- CheckpointAck (client -> server, reliable or inbox) ------------------------ */
/* [signed] session_id[32] slot chunk tick commit[32] flags state_hash[32] */
#define PARLEY_ACK_FLAG_PROTEST 0x01u
#define PARLEY_ACK_FLAG_HAS_STATE_HASH 0x02u
typedef struct parley_ack_msg {
  uint8_t session_id[32];
  uint8_t slot;
  uint32_t chunk;
  uint32_t tick;
  uint8_t commit[32];
  uint8_t flags;
  uint8_t state_hash[32];              /* local replay hash when HAS_STATE_HASH, else zero */
} parley_ack_msg_t;

#define PARLEY_ACK_SIZE 171u
size_t parley_encode_ack_body(const parley_ack_msg_t *a, uint8_t *out, size_t cap);
size_t parley_encode_ack(const parley_ack_msg_t *a, const uint8_t sig[65], uint8_t *out, size_t cap);
int parley_decode_ack(const uint8_t *in, size_t len, parley_ack_msg_t *a, uint8_t sig[65]);

/* ---- CheckpointStall (server -> inbox) ----------------------------------------- */
/* [signed] session_id[32] slot k_due t_allow || embedded checkpoint BODY (without its sig) */
typedef struct parley_stall_msg {
  uint8_t session_id[32];
  uint8_t slot;
  uint32_t k_due;
  uint32_t t_allow;
  parley_checkpoint_t ckpt;
} parley_stall_msg_t;

size_t parley_stall_size(uint8_t num_players);
size_t parley_encode_stall_body(const parley_stall_msg_t *st, uint8_t *out, size_t cap);
/* wire = header(41) || full checkpoint (with its sig) || stall sig */
size_t parley_encode_stall(const parley_stall_msg_t *st, const uint8_t ckpt_sig[65],
                           const uint8_t stall_sig[65], uint8_t *out, size_t cap);
int parley_decode_stall(const uint8_t *in, size_t len, parley_stall_msg_t *st, uint8_t ckpt_sig[65],
                        uint8_t stall_sig[65]);

/* ---- CheckpointRequest (client -> server, reliable, unsigned hint) --------------- */
#define PARLEY_CKPT_REQUEST_SIZE 13u
size_t parley_encode_ckpt_request(uint8_t slot, uint64_t session_id_short, uint32_t chunk_k, uint8_t *out, size_t cap);
int parley_decode_ckpt_request(const uint8_t *in, size_t len, uint8_t *slot, uint32_t *chunk_k);

/* ---- InboxClaim: HEARTBEAT / STALL_CHALLENGE (client -> inbox, signed) ---------- */
#define PARLEY_HEARTBEAT_SIZE 102u
/* [signed HEARTBEAT] session_id[32] slot tick */
size_t parley_encode_heartbeat_body(uint8_t slot, const uint8_t session_id[32], uint32_t tick, uint8_t *out, size_t cap);
int parley_decode_heartbeat(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32], uint32_t *tick,
                            uint8_t sig[65]);
#define PARLEY_CHALLENGE_SNAP_SIZE 128u /* the embedded snapshot message, payload stripped: parley_snapshot_wire_size(0) */
#define PARLEY_CHALLENGE_SIZE 234u /* body 41 + snapshot 128 + sig 65 */
/* [signed CHALLENGE] session_id[32] slot k_acked snap_tick */
/* STALL_CHALLENGE: the player claims the server is past T_allow(k_acked) without delivering
 * checkpoint k_acked+1, and embeds the server-signed snapshot that proves it (payload stripped:
 * the payload is not signed), so the inbox and the Judge verify the claim instead of trusting it. */
size_t parley_encode_challenge_body(uint8_t slot, const uint8_t session_id[32], uint32_t k_acked, uint32_t snap_tick,
                                    const uint8_t snapshot[PARLEY_CHALLENGE_SNAP_SIZE], uint8_t *out, size_t cap);
int parley_decode_challenge(const uint8_t *in, size_t len, uint8_t *slot, uint8_t session_id[32], uint32_t *k_acked,
                            uint32_t *snap_tick, uint8_t snapshot[PARLEY_CHALLENGE_SNAP_SIZE], uint8_t sig[65]);

/* ---- Framing: [type u8][message] ---------------------------------------------- */
size_t parley_frame_size(parley_msg_type_t type, size_t msg_size);            /* 1 + msg_size, or 0 */
size_t parley_encode_frame(parley_msg_type_t type, const uint8_t *msg, size_t len, uint8_t *out, size_t cap);
/* On success *msg points into `in`. */
int parley_decode_frame(const uint8_t *in, size_t len, uint8_t *type, const uint8_t **msg, size_t *msg_len);

/* ---- Commitment chain (ParleyChannel.tla: Commit) ------------------------------ */
/* C_p(0) = Keccak-256("PARLEY/V1/CHAIN" || session_id || p) */
void parley_chain_genesis(uint8_t out[32], const uint8_t session_id[32], uint8_t slot);
/* Streaming: feeds C_prev || k || bitmap || cmds; `cmds` is the encoded present_cmds of the chunk. */
void parley_chain_step_init(parley_keccak256_ctx_t *ctx, const uint8_t c_prev[32], uint32_t k, uint64_t bitmap);
void parley_chain_step_cmd(parley_keccak256_ctx_t *ctx, const uint8_t *cmd, size_t len); /* fixed: raw; variable: caller passes len-prefixed */
void parley_chain_step_final(parley_keccak256_ctx_t *ctx, uint8_t out[32]);

#ifdef __cplusplus
}
#endif

#endif /* PARLEY_CODEC_H */
