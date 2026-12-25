/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_channel.h — internal layout of parley_channel_t (Sans-I/O state channel).
 *
 * One channel instance owns the TLA+ state of ONE participant (the server, or client
 * `my_slot`); the host owns `net`, the inbox, `connected`, and all Byzantine-fault
 * bookkeeping, and the Judge is a separate module. The DST composes all of them into the
 * whole-system ParleyChannel.tla state via sim/parley_trace.c.
 *
 *   TLA+ variable (spec/ParleyChannel.tla)      C field (role)            note
 *   ----------------------------------------    ----------------------   ----------------------------------------
 *   server_tick                                 server_tick              S
 *   match_over, end_tick                        match_over, end_tick     S
 *   forfeited[p], consec_missing[p]             forfeited[], consec_missing[]
 *   canon_log[p][t] (NONE/MISSING/cmd)          canon_log[] stride log   S  PARLEY_LOG_*
 *   k_last[p], stalled[p]                       k_last[], stalled[]      S
 *   server_windows[p]                           server_windows[] ring    S  received (delivered) windows
 *   used_windows[p]                             used_windows[] ring     S  ingestion ring (tail evidence)
 *   server_receipted[p]                          (derived: canon_log PRESENT set)
 *   issued_ckpts                                issued_ckpts[] ring     S
 *   best_ack[p]                                 best_ack[]              S
 *   excused_ticks[p]                            excused_bits[]          S
 *   server_gone, withheld[p], byz_ops, byz_p_ops (host / DST only)
 *   sent[me][t], send_tick[me]                  sent[], send_tick       C
 *   k_acked[me], connected[me], protested[me]   k_acked, (host), protested  C
 *   receipted[me]                               receipted_bits          C
 *   ckpts_recv[me], issued_acks[me]             ckpts_recv[] ring, issued_acks[] ring  C
 *   inbox_stall[p]                              inbox_stall[]           S: published-per-player view; C: latest received
 *   inbox_order[me], inbox_hb[me]               inbox_order, inbox_hb  C
 *   inbox_ack[p]                                inbox_ack[]             S: latest ack polled from inbox; C: latest posted
*   witness_ticks[me]                           (witness infra; the DST composes it)
 *   net, settled, judge_state, ...              host / parley_judge
 */
#ifndef PARLEY_CHANNEL_H
#define PARLEY_CHANNEL_H

#include "parley.h"
#include "parley_base.h"

/* Ring capacities: sized so that no ring can overflow within the PARLEY_MAX_* limits. */
#define PARLEY_SERVER_WIN_RING 16u   /* recent delivered windows per player (R <= K <= 64) */
#define PARLEY_USED_RING 64u         /* >= K*U/R + 2 tail windows (192/4 + 2 = 50 at defaults) */
#define PARLEY_CKPT_RING 8u          /* issued (S) / received (C) checkpoints kept for evidence */
#define PARLEY_ACK_RING 8u           /* client: signed acks kept for inbox mirroring */
#define PARLEY_TX_RING 64u           /* one advance_tick emits <= 2N packets (N <= 16) */
#define PARLEY_EVT_RING 64u

typedef struct parley_ack {           /* CheckpointAck record (signed bytes kept verbatim) */
  uint8_t valid;
  uint8_t slot;
  uint32_t chunk;
  uint32_t tick;
  uint8_t commit[PARLEY_DIGEST_SIZE];
  uint8_t flags;                     /* bit0 PROTEST, bit1 HAS_STATE_HASH */
  uint8_t state_hash[PARLEY_DIGEST_SIZE];
  uint8_t sig[PARLEY_SIG_SIZE];
} parley_ack_t;

typedef struct parley_ring {
  uint16_t cap;      /* elements */
  uint16_t head;     /* next pop index */
  uint16_t len;      /* elements held */
  uint32_t stride;   /* bytes per element */
  uint8_t *data;
} parley_ring_t;

struct parley_channel {
  /* identity */
  parley_config_t cfg;
  parley_genesis_t genesis;
  uint8_t my_secret[PARLEY_SECRET_SIZE];
  parley_state_hash_fn *state_hash_fn;
  void *state_hash_ctx;
  size_t mem_size;

  /* ---- server role ---- */
  uint32_t server_tick;              /* server_tick */
  uint8_t match_over;                /* match_over */
  uint32_t end_tick;                 /* end_tick */
  uint8_t joined[PARLEY_MAX_PLAYERS];
  uint8_t forfeited[PARLEY_MAX_PLAYERS];
  uint32_t consec_missing[PARLEY_MAX_PLAYERS];
  uint32_t k_last[PARLEY_MAX_PLAYERS];
  uint8_t stalled[PARLEY_MAX_PLAYERS];
  parley_ack_t best_ack[PARLEY_MAX_PLAYERS];
  parley_ack_t inbox_ack[PARLEY_MAX_PLAYERS];      /* latest ack polled from the inbox per player */
  parley_ring_t canon_log;           /* N * max_ticks entries, stride log */
  parley_ring_t excused_bits;        /* N bitmaps of max_ticks bits (flat array, not a ring) */
  parley_ring_t server_windows[PARLEY_MAX_PLAYERS];
  parley_ring_t used_windows[PARLEY_MAX_PLAYERS];
  parley_ring_t issued_ckpts;       /* Ckpt records (full signed bytes), newest last */
  parley_ring_t inbox_stall;         /* N slots (stride stall): S = latest stall PUBLISHED for p; C = latest received at slot my_slot */
  uint32_t last_ckpt_chunk;          /* chunk of the newest issued checkpoint (0 = none) */
  uint8_t equiv_proven[PARLEY_MAX_PLAYERS];  /* conflicting signed windows for p (server) */
  uint32_t equiv_tick[PARLEY_MAX_PLAYERS];
  uint8_t *equiv_ev[PARLEY_MAX_PLAYERS][2];  /* the two conflicting signed windows (evidence for the Judge) */
  uint16_t equiv_ev_len[PARLEY_MAX_PLAYERS][2];
  uint32_t inbox_hb_view[PARLEY_MAX_PLAYERS]; /* latest heartbeat tick claimed by p (server cache, unmodeled) */
  uint32_t chal_k, chal_tick;                 /* client: the STALL_CHALLENGE it posted (claimed chunk, snapshot tick) */
  uint8_t challenge_seen[PARLEY_MAX_PLAYERS];  /* a STALL_CHALLENGE from p was verified (server cache, unmodeled) */
  uint32_t challenge_k[PARLEY_MAX_PLAYERS];    /* ... claiming chunk k, with a snapshot of this tick attached */
  uint32_t challenge_tick[PARLEY_MAX_PLAYERS];
  uint32_t snap_seq[PARLEY_MAX_PLAYERS];
  int8_t last_margin[PARLEY_MAX_PLAYERS];
  uint8_t chain_commit[PARLEY_MAX_PLAYERS][PARLEY_DIGEST_SIZE]; /* running C_p(k): server for all p; client for p = my_slot */
  uint8_t *frozen_bits;              /* N bitmaps of max_ticks: ticks p was frozen (t > T_allow) — DST derives excused_ticks */

  /* ---- client role ---- */
  uint32_t send_tick;                /* send_tick[me] */
  uint32_t k_acked;                  /* k_acked[me] */
  uint8_t protested;                 /* protested[me] */
  parley_ring_t sent;                /* max_ticks entries */
  uint8_t *receipted_bits;           /* max_ticks bits */
  parley_ring_t ckpts_recv;         /* evidence: verified AND rejected checkpoints (Ckpt records) */
  parley_ack_t issued_acks[PARLEY_ACK_RING];
  uint8_t issued_acks_len;
  uint8_t inbox_order;               /* parley_inbox_order_t */
  uint32_t inbox_hb;                 /* inbox_hb[me] */
  uint8_t *cum_present;              /* max_ticks bits: PRESENT per verified checkpoints (chunks 1..k_acked) */
  uint32_t last_snap_tick;           /* newest verified snapshot tick (client's view of server_tick) */
  uint32_t observed_consec_missing;  /* consec_missing[me] as of last_snap_tick (clear bits ending at ack_tick) */
  uint8_t last_snap_stalled;
  uint8_t stall_cached_valid;        /* a CheckpointStall was delivered to this client and not yet answered */
  uint8_t *stall_cached;             /* framed stall bytes (stall_stride) */
  size_t stall_cached_size;          /* capacity of stall_cached */
  uint8_t seen_final;                /* client has verified an is_final checkpoint */
  uint32_t last_ckpt_tick;           /* tick of the newest verified checkpoint (client) */

  /* ---- shared ---- */
  parley_ring_t tx;                  /* outbound packets: [to u8][delivery u8][len u16 LE][bytes] */
  parley_event_t events[PARLEY_EVT_RING];
  uint16_t evt_head, evt_len;

  uint8_t tail[];                    /* FAM: all variable-size regions carved by init */
};

/* Layout: computed once by parley_channel_compute_layout(); used by both
 * parley_channel_mem_size() (measure) and parley_channel_init() (place). */
typedef struct parley_layout {
  size_t log_stride;      /* PARLEY_LOG_HDR + max_cmd_bytes */
  size_t win_stride;      /* 14 + max_window_bytes + 65 */
  size_t ckpt_stride;     /* 32+4+4 + N*(8+32) + 32+4+1 + 65 */
  size_t ack_stride;      /* 32+1+4+4+32+1+32+65 */
  size_t stall_stride;    /* 41 + ckpt_stride + 65 */
  size_t pkt_stride;      /* 2 + max(win, ckpt, ack, stall) */
  size_t bitmap_bytes;    /* (max_ticks + 7) / 8 */
  /* offsets into tail[], in allocation order */
  size_t off_canon_log, off_excused_bits, off_frozen_bits, off_server_windows, off_used_windows,
         off_issued_ckpts, off_inbox_stall, off_sent, off_receipted_bits, off_cum_present,
         off_ckpts_recv, off_stall_cached, off_equiv_ev, off_tx;
  size_t total;
} parley_layout_t;

int parley_channel_compute_layout(const parley_config_t *cfg, parley_layout_t *L);

/* ring helpers (stride-addressed) */
uint8_t *parley_ring_at(const parley_ring_t *r, uint16_t i);
void parley_ring_init(parley_ring_t *r, uint8_t *data, uint32_t cap, uint32_t stride);
int parley_ring_push(parley_ring_t *r, const uint8_t *src, size_t len); /* len <= stride */
uint8_t *parley_ring_push_slot(parley_ring_t *r); /* returns slot to fill, or NULL if full */
int parley_ring_pop_oldest(parley_ring_t *r);     /* drops head */

/* log entry accessors (canon_log / sent) */
uint8_t *parley_log_at(const parley_channel_t *ch, const parley_ring_t *log, uint32_t p, uint32_t t);
uint8_t parley_log_state(const parley_channel_t *ch, const parley_ring_t *log, uint32_t p, uint32_t t);

/* bitmap helpers */
void parley_bitmap_set(uint8_t *bm, uint32_t i);
void parley_bitmap_clear(uint8_t *bm, uint32_t i);
int parley_bitmap_test(const uint8_t *bm, uint32_t i);

#endif /* PARLEY_CHANNEL_H */
