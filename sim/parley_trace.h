/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_trace.h — the DST world and the C -> TLA+ abstraction function (spec/TraceValidate.tla).
 *
 * The spec (spec/ParleyChannel.tla) describes ONE whole-system state; the C core splits it
 * across one channel per participant plus host-owned state (the network, the inbox, who is
 * connected). The DST composes all of them: `sim_world_t` holds the channels, the delivery
 * queue and the spec-shaped bookkeeping the core does not own, and `sim_trace_emit`
 * projects that onto the spec's 40 variables as one JSON state per step.
 *
 * Messages: the spec's `net` is a SET of records (retransmissions of identical bytes are
 * invisible; a duplicate that no action consumes lingers forever). The DST keeps `net[]`
 * as the multiset of messages the spec still holds, `q[]` as the physical FIFO it will
 * actually deliver from, and treats the channels' tx queues as "staged" (already in net).
 * Only data messages are net records: WIN, SNAP, CKPT_MSG and direct ACK. Inbox traffic
 * (STALL, InboxAck, CHALLENGE, posted inputs) and pre-tick JOIN are modeled as state changes
 * inside the sending action, never as net messages.
 */
#ifndef SIM_PARLEY_TRACE_H
#define SIM_PARLEY_TRACE_H

#include <stdint.h>
#include <stdio.h>

#include "parley.h"
#include "parley_codec.h"
#include "parley_channel.h"

#define SIM_MAX_PLAYERS 4u
#define SIM_MAX_TICKS 64u
#define SIM_BITMAP_BYTES ((SIM_MAX_TICKS + 7u) / 8u)
#define SIM_MAX_MSGS 8192u
#define SIM_MAX_ISSUED 128u

typedef struct {
  uint8_t to;    /* slot, PARLEY_SERVER_SLOT or PARLEY_BROADCAST_SLOT */
  uint8_t from;  /* sender slot or PARLEY_SERVER_SLOT */
  uint8_t cls;   /* parley_delivery_t */
  uint16_t len;
  uint8_t pkt[1500]; /* framed [type][message] */
  uint32_t deliver_at; /* host network: the round (tick) from which the packet may be delivered */
  uint8_t drop_pending; /* staged inside a composed input step: dropped (NetDrop) after the step's own line */
  uint8_t ghost;  /* a retransmission the recipient already holds: discarded by the host, never
                   * delivered, absent from the spec's net (spec retxCkpts omits it) */
} sim_msg_t;

/* the spec-shaped view of an issued checkpoint: cumulative present sets and the entries
 * the cumulative commitment covers, snapshotted from canon_log at issuance time */
typedef struct {
  uint32_t chunk;
  uint32_t tick;
  uint8_t final;
  uint8_t present[SIM_MAX_PLAYERS][SIM_BITMAP_BYTES];
  uint8_t entry[SIM_MAX_PLAYERS][SIM_MAX_TICKS + 1u]; /* 0 NONE, 1 MISSING, 2 cA, 3 cB */
  uint8_t framed[1u + 2048u];                       /* the exact wire packet this record projects */
  uint16_t framed_len;
  int32_t hash;                                     /* spec hash: tick (TrueHash) or -2 (ALT_HASH, an equivocating alt) */
  uint8_t alt_registered;                           /* real record whose alt is already in issued_ckpts (spec: alt \notin issued_ckpts) */
} sim_ckpt_rec_t;

/* the state-hash callback context of one client (sim/parley_sim.c) */
struct sim_hash_ctx;
typedef struct sim_hash_ctx sim_hash_ctx_t;

typedef struct {
  parley_config_t cfg;
  parley_genesis_t g;
  uint8_t ssec[32];
  uint8_t csec[SIM_MAX_PLAYERS][32];
  void *smem;
  void *cmem[SIM_MAX_PLAYERS];
  sim_hash_ctx_t *hash_ctx[SIM_MAX_PLAYERS]; /* allocated by world_init */
  parley_channel_t *srv;
  parley_channel_t *cli[SIM_MAX_PLAYERS];

  /* host-owned network */
  sim_msg_t q[SIM_MAX_MSGS];
  size_t qlen;      /* physical delivery queue (FIFO) */
  sim_msg_t net[SIM_MAX_MSGS];
  size_t netlen;    /* messages the spec's `net` still holds (set semantics by content) */

  /* spec view bookkeeping the core does not own */
  sim_ckpt_rec_t issued[SIM_MAX_ISSUED];
  size_t n_issued;
  uint8_t receipted[SIM_MAX_PLAYERS][SIM_BITMAP_BYTES]; /* server_receipted[p] */
  uint8_t excused[SIM_MAX_PLAYERS][SIM_BITMAP_BYTES];   /* excused_ticks[p] (fixed at freeze time) */
  uint8_t witness[SIM_MAX_PLAYERS][SIM_BITMAP_BYTES];   /* witness_ticks[p] (on-time witnessed) */
  uint8_t snap_hold[SIM_MAX_PLAYERS];                      /* spec snap_hold[p]: a Byzantine server stopped sending snapshots to p (--hook byz_server_withhold_snap) */
  uint8_t inbox_mute[SIM_MAX_PLAYERS];                     /* spec inbox_mute[p]: a censoring server leaves p's posted inputs pending */
  uint8_t connected[SIM_MAX_PLAYERS];
  uint8_t withheld[SIM_MAX_PLAYERS];                   /* spec withheld[p]: a checkpoint was withheld from p */
  uint8_t server_gone;
  uint32_t byz_ops, byz_p_ops;                        /* spec Byzantine action budgets */
  uint8_t suppress_ckpt[SIM_MAX_PLAYERS];              /* chunk whose retransmits to p are kept out of net (never in the spec's net) */
  uint8_t fake_stall[SIM_MAX_PLAYERS];                 /* the core built a stall for p that was never posted (--byz-no-stall): not in the spec */
  uint8_t equiv_injected[SIM_MAX_PLAYERS][SIM_MAX_TICKS + 1u]; /* (p,t) pairs already equivocated */
  uint8_t true_hash[SIM_MAX_TICKS + 1u][32];            /* the simulation's state hash per tick */

  double loss;      /* per-window drop probability (spec NetDrop) */
  /* host network time model: reliable-class packets (Channel 0) are delivered
   * delay_ack rounds after being staged; windows are lost i.i.d. with `loss` or, in a
   * Gilbert-Elliott burst, with probability 1 (the burst state flips with `burst` per round
   * and lasts ~2 rounds); snapshots are lost with `snap_loss` except when the recipient's
   * consec_missing is D-1 (the snapshot it needs to see its inputs arrive: the spec's inbox
   * synchrony assumption). Snapshots, inbox posts and joins are delivered in the round they
   * are staged: a later snapshot would hide the D-1 tick, and a late window is expired anyway. */
  uint8_t delay_ack;
  double snap_loss, burst;
  uint8_t burst_bad;
  uint32_t round;
  uint64_t rng;

  /* sink context */
  const sim_msg_t *delivering; /* the message being consumed by recv when the sink fires */
  int sink_fired;
  int suppress_sink;         /* a composed step (witness_send) emits its own state line */
  int defer_drops;           /* inside the composed input step: roll datagram loss now, apply it after the line */
  char last_action[32];      /* the spec action name of the last traced step */
  const sim_ckpt_rec_t *cur_ack_rec; /* set while rendering an ack: the checkpoint it commits to */
  /* the Judge (host side): the ordered inbox board, the judge instance, and the result of
   * the JudgeSettle / JudgeTimeoutVoid step, projected into judge_* / settled* */
  struct sim_inbox_t *inbox;
  struct parley_judge *judge;
  parley_judge_result_t jres;
  uint8_t *jsettled;          /* N * max_ticks * log_stride: the settled log */
  const struct parley_judge_case_t *jcase; /* the case that produced jres (tail rendering) */
  FILE *out;
  size_t steps;
} sim_world_t;

const char *sim_player_name(uint8_t slot);
void sim_abort(const char *fmt, ...);
uint64_t sim_rand(sim_world_t *w);            /* xorshift64*, uniform in [0, 2^64) */
int sim_flip(sim_world_t *w, double p);

/* projections */
int sim_abs_entry(const uint8_t *e);          /* 0 NONE, 1 MISSING, 2 cA, 3 cB */
const char *sim_abs_cmd(int x);                /* "NONE" "MISSING" "cA" "cB" */
void sim_true_hash_of(sim_world_t *w, uint32_t tick, uint8_t out[32]);

/* the trace sink installed with parley_trace_set_sink(); updates the view for `action`
 * then writes one JSON state line */
void sim_trace_sink(void *ctx, const void *obj, const char *action, const char *file, int line);
/* render the current whole-system state as one JSONL line tagged with `action` */
void sim_trace_emit(sim_world_t *w, const char *action);
/* a message is a spec `net` record (data traffic), as opposed to inbox/pre-tick traffic */
int sim_msg_is_net(const sim_msg_t *m);
int sim_msg_is_ghost(const sim_world_t *w, const sim_msg_t *m); /* retransmission the recipient holds */
/* issued-checkpoint registry: by exact wire packet, or by the checkpoint body+sig a stall embeds */
const sim_ckpt_rec_t *sim_find_issued_by_framed(sim_world_t *w, const uint8_t *framed, size_t len);
const sim_ckpt_rec_t *sim_find_issued_by_body(sim_world_t *w, const uint8_t *body, size_t len);
void sim_register_issued(sim_world_t *w, const parley_channel_t *srv); /* after a tick that issued a checkpoint */
sim_ckpt_rec_t *sim_register_alt(sim_world_t *w, sim_ckpt_rec_t *real, const uint8_t *framed, size_t len);

#endif /* SIM_PARLEY_TRACE_H */
