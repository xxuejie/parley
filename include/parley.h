/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley.h — public plain-C99 ABI of libparley (transport-agnostic Sans-I/O state channel).
 *
 *   One opaque parley_channel_t per participant (one server, N clients), living in a
 *   caller-owned buffer sized by parley_channel_mem_size(). No malloc, no sockets, no
 *   clocks, no globals: the host pumps time, inputs, and packets in, and drains packets
 *   and events out. Bindings (C#, JS/WASM, Go, Rust) are thin byte-slice wrappers.
 *
 *   Design: spec/ParleyChannel.tla — the TLA+ module and its comments are the design
 *   document (start with spec/README.md). Every public "action" call corresponds 1:1 to a
 *   TLA+ Next action, so DST traces of the C core replay against the spec (PARLEY_TRACE_TLA).
 *
 *   Compile-time instrumentation (undefined in production, zero code):
 *     PARLEY_CHECK_INVARIANTS  PARLEY_INVARIANT(cond) checks TLA+ invariants after each step
 *     PARLEY_TRACE_TLA         PARLEY_TRACE(ch, action) emits an abstracted TLA+ state snapshot
 */
#ifndef PARLEY_H
#define PARLEY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PARLEY_ABI_VERSION 1u

/* ---------------------------------------------------------------- limits -- */
#define PARLEY_MAX_PLAYERS 16u
#define PARLEY_MAX_CMD_BYTES 1024u
#define PARLEY_MAX_WINDOW_BYTES 1024u
#define PARLEY_MAX_CHECKPOINT_INTERVAL 64u
#define PARLEY_MTU 1200u

#define PARLEY_DIGEST_SIZE 32u
#define PARLEY_SIG_SIZE 65u       /* secp256k1 recoverable: r[32] || s[32] || v[1] */
#define PARLEY_PUBKEY_SIZE 33u    /* secp256k1 compressed */
#define PARLEY_SECRET_SIZE 32u
#define PARLEY_SESSION_ID_SIZE 32u
#define PARLEY_CORE_ID_SIZE 32u
#define PARLEY_CONFIG_HASH_SIZE 32u
#define PARLEY_ACCOUNT_ID_SIZE 20u
#define PARLEY_BROADCAST_SLOT 0xFFu
#define PARLEY_SERVER_SLOT 0xFEu

/* Every host-visible packet is [type u8][message]. The type byte is NOT signed; domain
 * separation lives in the digest ("PARLEY/V1/" || kind || body). A type-flipped packet
 * therefore fails signature verification and is dropped. */
typedef enum parley_msg_type {
  PARLEY_MSG_SESSION_OPEN = 0x01, PARLEY_MSG_SESSION_JOIN = 0x02, PARLEY_MSG_INPUT_WINDOW = 0x03,
  PARLEY_MSG_SNAPSHOT = 0x04,     PARLEY_MSG_CHECKPOINT = 0x05,    PARLEY_MSG_ACK = 0x06,
  PARLEY_MSG_STALL = 0x07,        PARLEY_MSG_CKPT_REQUEST = 0x08, PARLEY_MSG_HEARTBEAT = 0x09,
  PARLEY_MSG_CHALLENGE = 0x0A
} parley_msg_type_t;

/* ------------------------------------------------- canonical log format -- */
/* canon_log / sent / settled entries, stride PARLEY_LOG_HDR + max_cmd_bytes:
 * [state u8][len u16 LE][pad u8][cmd bytes]. This is the format the Judge takes a claimed
 * log in and returns a settled log in. */
#define PARLEY_LOG_NONE 0u
#define PARLEY_LOG_MISSING 1u
#define PARLEY_LOG_PRESENT 2u
#define PARLEY_LOG_HDR 4u

typedef enum parley_inbox_order {
  PARLEY_INBOX_NONE = 0,           /* neither a stall nor a challenge is on record for p */
  PARLEY_INBOX_STALL_FIRST = 1,    /* a stall was published before any challenge */
  PARLEY_INBOX_CHALLENGE_FIRST = 2 /* p challenged before any stall was published (sticky) */
} parley_inbox_order_t;

/* ----------------------------------------------------------------- enums -- */
typedef enum parley_role {
  PARLEY_ROLE_SERVER = 0,
  PARLEY_ROLE_CLIENT = 1
} parley_role_t;

/* How the host must route a packet (the transport is the host's job; the spec models only
 * these delivery classes: Channel 0 reliable, Channel 2 unreliable, the inbox). */
typedef enum parley_delivery {
  PARLEY_DELIVERY_UNRELIABLE = 0, /* Channel 2: InputWindowPacket, SnapshotPacket, relayed inputs */
  PARLEY_DELIVERY_RELIABLE = 1,   /* Channel 0: SessionOpen/Join, Checkpoint, CheckpointAck, CheckpointRequest, CheckpointStall */
  PARLEY_DELIVERY_INBOX = 2       /* ordered inbox: InboxAck, HEARTBEAT, STALL_CHALLENGE, stall publications */
} parley_delivery_t;

typedef enum parley_settlement_mode {
  PARLEY_SETTLEMENT_OPTIMISTIC = 0,
  PARLEY_SETTLEMENT_ZK_REQUIRED = 1
} parley_settlement_mode_t;

typedef enum parley_stall_publication {
  PARLEY_STALL_NONE = 0,
  PARLEY_STALL_INBOX = 1,
  PARLEY_STALL_WITNESS = 2
} parley_stall_publication_t;

/* Error codes (negative). */
typedef enum parley_status {
  PARLEY_OK = 0,
  PARLEY_ERR_ARG = -1,        /* NULL / malformed argument */
  PARLEY_ERR_CONFIG = -2,     /* config fails parley_config_validate */
  PARLEY_ERR_TOO_SMALL = -3,  /* buffer smaller than parley_channel_mem_size */
  PARLEY_ERR_ROLE = -4,       /* action not valid for this role */
  PARLEY_ERR_PRECONDITION = -8, /* action enabled-when false (nothing changed); mirrors the TLA+ guard */
  PARLEY_ERR_GENESIS = -5,    /* genesis inconsistent with config, or bad signature */
  PARLEY_ERR_CRYPTO = -6,     /* signing/verification failure */
  PARLEY_ERR_FULL = -7        /* an internal ring is full (cannot happen within limits) */
} parley_status_t;

/* ---------------------------------------------------------------- config -- */
/* The SessionOpen parameters (the spec's pre-tick-1 setup). Fixed for the whole session. */
typedef struct parley_config {
  uint32_t tick_rate;               /* 60 for action, 20/30 RTS, 0 = event-driven */
  uint32_t warmup_ticks;            /* multiple of checkpoint_interval, <= max_ticks */
  uint32_t max_ticks;               /* includes warmup; multiple of checkpoint_interval */
  uint32_t checkpoint_interval;     /* K, 1..64 */
  uint16_t max_unacked_chunks;      /* U, >= 1 */
  uint32_t forfeit_timeout_ticks;   /* D, >= 1 */
  uint32_t stall_challenge_ticks;   /* >= 1 */
  uint16_t redundancy;              /* R, 1..K */
  uint16_t cmd_bytes;               /* > 0: fixed per-tick payload; 0: variable-length */
  uint16_t max_cmd_bytes;           /* cmd_bytes > 0: must equal cmd_bytes; else 1..1024 */
  uint16_t max_window_bytes;        /* >= R * per-tick max; <= 1024 */
  uint16_t protest_min;             /* MISSING-but-sent ticks in a chunk that set PROTEST; >= 1 */
  uint16_t snapshot_every_ticks;    /* signed SnapshotPacket cadence, 1..K (production ~K/5 = 20 Hz) */
  uint8_t num_players;              /* N, 1..16 */
  uint8_t my_slot;                  /* this instance's slot (client); ignored for server */
  uint8_t relay_inputs;             /* server relays accepted windows to all players */
  uint8_t witness_on;               /* Tier-3 witness mirroring enabled */
  parley_role_t role;
  parley_settlement_mode_t settlement_mode;
  parley_stall_publication_t stall_publication;
} parley_config_t;

/* --------------------------------------------------------------- genesis -- */
typedef struct parley_player {
  uint8_t account_id[PARLEY_ACCOUNT_ID_SIZE];
  uint8_t session_pubkey[PARLEY_PUBKEY_SIZE];
} parley_player_t; /* slot == index */

/* SessionOpen: signed by the server's session key over "PARLEY/V1/OPEN" || body. */
typedef struct parley_genesis {
  uint8_t session_id[PARLEY_SESSION_ID_SIZE];
  uint8_t core_id[PARLEY_CORE_ID_SIZE];
  uint8_t config_hash[PARLEY_CONFIG_HASH_SIZE];
  parley_config_t params;      /* role / my_slot are not part of the signed body */
  uint8_t num_players;
  parley_player_t players[PARLEY_MAX_PLAYERS];
  uint8_t server_pubkey[PARLEY_PUBKEY_SIZE];
  uint8_t sig_server[PARLEY_SIG_SIZE];
} parley_genesis_t;

/* Optional host callback: the "true" state hash of the host's local replay at `tick`
 * (relay_inputs == 1). Return 1 and write 32 bytes, or 0 if unknown (thin client). */
typedef int parley_state_hash_fn(void *ctx, uint32_t tick, uint8_t out32[PARLEY_DIGEST_SIZE]);

/* ---------------------------------------------------------------- events -- */
typedef enum parley_event_kind {
  PARLEY_EVENT_NONE = 0,
  PARLEY_EVENT_SESSION_JOIN_SENT,        /* client: signed SessionJoin queued          */
  PARLEY_EVENT_INPUT_WINDOW_SENT,        /* client: signed InputWindowPacket queued (a=tick) */
  PARLEY_EVENT_SNAPSHOT_RECEIVED,        /* client: server receipt verified (a=tick, hash) */
  PARLEY_EVENT_CHECKPOINT_RECEIVED,      /* client: checkpoint verified & acked (a=chunk, b=tick) */
  PARLEY_EVENT_CHECKPOINT_REJECTED,      /* client: forgery (b=1) or receipt contradiction (b=2); no ack */
  PARLEY_EVENT_ACK_SENT,                 /* client: b=flags (bit0 PROTEST, bit1 HAS_STATE_HASH) */
  PARLEY_EVENT_ACK_MIRRORED,             /* client: existing ack mirrored to inbox (a=chunk) */
  PARLEY_EVENT_STALL_CHALLENGE_POSTED,   /* client: a=k_acked */
  PARLEY_EVENT_HEARTBEAT_POSTED,         /* client: a=tick */
  PARLEY_EVENT_CHECKPOINT_CONSUMED,      /* server: ack received for a=chunk from slot */
  PARLEY_EVENT_STALL_PUBLISHED,          /* server: stall for slot, a=k_due */
  PARLEY_EVENT_TICK_ADVANCED,            /* server: a=tick */
  PARLEY_EVENT_PLAYER_STALLED,           /* server: slot entered ACK_STALLED */
  PARLEY_EVENT_PLAYER_FORFEITED,         /* server: slot forfeited (a=tick) */
  PARLEY_EVENT_PLAYER_EQUIVOCATION,      /* server: conflicting windows for slot (a=tick) */
  PARLEY_EVENT_MATCH_OVER,               /* server: a=end_tick */
  PARLEY_EVENT_INPUT_INGESTED,           /* server: slot's input accepted for a=tick */
  PARLEY_EVENT_INPUT_MISSING,            /* server: slot MISSING at a=tick (b=1 stalled, 0 late/absent) */
  PARLEY_EVENT_CHECKPOINT_ISSUED,        /* server: a=chunk, b=tick (is_final in the packet) */
  PARLEY_EVENT_SNAPSHOT_ISSUED           /* server: snapshot queued for slot at a=tick */
} parley_event_kind_t;

typedef struct parley_event {
  uint8_t kind;    /* parley_event_kind_t */
  uint8_t slot;
  uint32_t a;
  uint32_t b;
  uint8_t hash[PARLEY_DIGEST_SIZE];
} parley_event_t;

/* -------------------------------------------------------------- channel -- */
typedef struct parley_channel parley_channel_t;

/* Returns 0 (PARLEY_OK) or a parley_status_t; also derives the canonical SessionOpen
 * parameter constraints of SessionOpen (see parley_config_t). */
int parley_config_validate(const parley_config_t *cfg);

/* Copy the protocol parameters out of a genesis, with this instance's role and slot. */
int parley_config_from_genesis(const parley_genesis_t *g, parley_role_t role, uint8_t my_slot, parley_config_t *cfg);

/* Exact bytes needed for a channel with this config. */
size_t parley_channel_mem_size(const parley_config_t *cfg);

/*
 * Initialize a channel in the caller's buffer. The buffer must be at least
 * parley_channel_mem_size(cfg) bytes and 16-byte aligned (as malloc/calloc provide); a
 * misaligned buffer is undefined behaviour, checked loudly when PARLEY_CHECK_INVARIANTS is
 * defined.
 *   cfg      : validated config (role, my_slot, params)
 *   genesis  : SERVER: in/out — session_id/core_id/config_hash/players/num_players must
 *              be set; params, server_pubkey and sig_server are filled and signed.
 *              CLIENT: in — must be complete and carry a valid sig_server; params must
 *              match cfg.
 *   secret   : server session key K_S (server) or player session key K_i (client)
 *   state_hash_fn/ctx: optional (NULL = thin client, never HAS_STATE_HASH)
 * On failure returns NULL and leaves *status set (if non-NULL).
 */
/*@
  requires cfg == NULL || \valid_read(cfg);
  requires genesis == NULL || \valid(genesis);
  requires secret == NULL || \valid_read(secret + (0 .. PARLEY_SECRET_SIZE - 1));
  requires status == NULL || \valid(status);
  assigns *status;
*/
parley_channel_t *parley_channel_init(void *mem, size_t len, const parley_config_t *cfg,
                                      parley_genesis_t *genesis, const uint8_t secret[PARLEY_SECRET_SIZE],
                                      parley_state_hash_fn state_hash_fn, void *state_hash_ctx,
                                      int *status);

const parley_genesis_t *parley_channel_genesis(const parley_channel_t *ch);
parley_role_t parley_channel_role(const parley_channel_t *ch);
uint8_t parley_channel_my_slot(const parley_channel_t *ch);

/* ---------------------------------------------------------- server actions */
/* ServerAdvanceTick: one tick. state_hash is the game's state hash at the new tick;
 * outcome 0 == RUNNING, non-zero ends the match (is_final checkpoint). */
int parley_channel_advance_tick(parley_channel_t *ch, const uint8_t state_hash[PARLEY_DIGEST_SIZE], int32_t outcome);
/* ServerPublishStall for slot (stall_publication != NONE). */
int parley_channel_publish_stall(parley_channel_t *ch, uint8_t slot);

/* ---------------------------------------------------------- client actions */
/* PlayerSendInput: the local input for tick = next unsent tick (host-paced). */
int parley_channel_push_input(parley_channel_t *ch, const uint8_t *cmd, size_t len);
/* PlayerSendHeartbeat: Tier-2 liveness claim; only fires when consec_missing >= D-1 and
 * the client is actively sending. */
int parley_channel_send_heartbeat(parley_channel_t *ch);
/* PlayerFetchInbox: answer a CheckpointStall delivered to this client — mirror an already
 * signed CheckpointAck(k >= k_due) to the inbox, or verify the embedded checkpoint and post
 * a fresh InboxAck (rejecting a forged one). PARLEY_ERR_PRECONDITION when nothing is pending. */
int parley_channel_fetch_inbox(parley_channel_t *ch);

/* ------------------------------------------------------------------- I/O -- */
/* One call == one receive action (NetDeliverWin / PlayerRecvSnap / PlayerRecvCkpt /
 * ServerRecvAck / ServerRecvInboxAck), or a pure delivery with no modeled effect (STALL to
 * a client, HEARTBEAT/CHALLENGE/JOIN to a server). Malformed, unauthenticated, or
 * out-of-order packets are dropped silently (PARLEY_OK, no event). */
int parley_channel_recv(parley_channel_t *ch, uint8_t from_slot, parley_delivery_t delivery,
                        const uint8_t *pkt, size_t len);

/* Drain outbound packets (to_slot == PARLEY_BROADCAST_SLOT means every other participant).
 * Returns 1 while a packet was written, 0 when the queue is empty. */
int parley_channel_poll_tx(parley_channel_t *ch, uint8_t *to_slot, parley_delivery_t *delivery,
                           uint8_t *out, size_t cap, size_t *len);

/* Drain events. Returns 1 while an event was written, 0 when empty. */
int parley_channel_poll_event(parley_channel_t *ch, parley_event_t *ev);

/* ------------------------------------------------------------ inspection -- */
typedef struct parley_player_view {
  uint8_t slot;
  uint32_t k_last;        /* server: last acked chunk */
  uint8_t stalled;
  uint8_t forfeited;
  uint32_t consec_missing;
} parley_player_view_t;

typedef struct parley_channel_view {
  uint32_t server_tick;
  uint8_t match_over;
  uint32_t end_tick;
  uint32_t k_acked;       /* client */
  uint32_t send_tick;     /* client: next tick to send is send_tick + 1 */
  uint8_t protested;      /* client */
  uint8_t joined[PARLEY_MAX_PLAYERS]; /* server: SessionJoin verified */
  parley_player_view_t players[PARLEY_MAX_PLAYERS];
} parley_channel_view_t;

void parley_channel_inspect(const parley_channel_t *ch, parley_channel_view_t *view);

#ifdef __cplusplus
}
#endif

#include "parley_judge.h"

#endif /* PARLEY_H */
