/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sim/parley_inbox.h — the host's ordered inbox (a mock of the on-chain inbox board) and the
 * Judge's evidence recorder for the DST.
 *
 * The spec's inbox_* variables are written by whole-system actions (ServerPublishStall,
 * ServerRecvAck, PlayerRecvSnap's challenge, PlayerFetchInbox, PlayerSendInput's posted window). The
 * recorder is maintained by the DST at exactly those events so that its state equals the
 * spec's; parley_trace.c cross-checks the derived inbox_order against the C view at every
 * traced step. The packets themselves (not just the derived flags) are what the Judge gets.
 */
#ifndef SIM_PARLEY_INBOX_H
#define SIM_PARLEY_INBOX_H

#include "parley.h"
#include "parley_codec.h"
#include "parley_trace.h"

#define SIM_INBOX_MAX_SNAPS 64u
#define SIM_INBOX_POSTED_MAX 48u   /* posted windows kept per player for the Judge (every tick + equivocations) */
#define SIM_INBOX_POSTED_SIZE (1u + 14u + 64u + PARLEY_SIG_SIZE) /* framed window with a payload of at most 64 bytes */

typedef struct sim_inbox_t {
  /* the spec's inbox_* state, as the board records it */
  uint8_t order[SIM_MAX_PLAYERS]; /* inbox_order[p]: parley_inbox_order_t */
  uint8_t has_stall[SIM_MAX_PLAYERS];
  uint8_t stall[SIM_MAX_PLAYERS][1u + 2048u]; /* framed CheckpointStall published for p (unresolved) */
  uint16_t stall_len[SIM_MAX_PLAYERS];
  uint8_t has_ack[SIM_MAX_PLAYERS];
  uint8_t ack[SIM_MAX_PLAYERS][1u + PARLEY_ACK_SIZE]; /* framed CheckpointAck p posted to the inbox */
  uint16_t ack_len[SIM_MAX_PLAYERS];
  /* force inclusion: every InputWindowPacket p posted to the inbox, with the server tick it
   * was posted at (the board's stamp): the Judge's J10 evidence */
  uint8_t n_posted[SIM_MAX_PLAYERS];
  uint8_t posted[SIM_MAX_PLAYERS][SIM_INBOX_POSTED_MAX][SIM_INBOX_POSTED_SIZE];
  const uint8_t *posted_ref[SIM_MAX_PLAYERS][SIM_INBOX_POSTED_MAX];
  size_t posted_len[SIM_MAX_PLAYERS][SIM_INBOX_POSTED_MAX];
  uint32_t posted_tick[SIM_MAX_PLAYERS][SIM_INBOX_POSTED_MAX];
  uint8_t has_challenge[SIM_MAX_PLAYERS];
  uint8_t challenge[SIM_MAX_PLAYERS][1u + PARLEY_CHALLENGE_SIZE]; /* framed STALL_CHALLENGE from p */
  uint16_t challenge_len[SIM_MAX_PLAYERS];
  /* live receipts: every signed SnapshotPacket addressed to p that p received */
  uint8_t n_snaps[SIM_MAX_PLAYERS];
  uint8_t snaps[SIM_MAX_PLAYERS][SIM_INBOX_MAX_SNAPS][PARLEY_MTU];
  uint16_t snap_len[SIM_MAX_PLAYERS][SIM_INBOX_MAX_SNAPS];
} sim_inbox_t;

void sim_inbox_init(sim_inbox_t *in);
/* ServerPublishStall(p): the stall is on the board; STALL_FIRST if nothing came before */
void sim_inbox_publish_stall(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len);
/* ServerRecvAck: a resolved stall (chunk <= k_last[p]) leaves the board; STALL_FIRST -> NONE */
void sim_inbox_sync_after_ack(sim_inbox_t *in, const parley_channel_t *srv);
/* PlayerRecvSnap challenge branch: CHALLENGE_FIRST if nothing came before (sticky) */
void sim_inbox_challenge(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len);
/* PlayerFetchInbox mirror: p's ack is on the board */
void sim_inbox_ack_posted(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len);
/* PlayerSendInput with InboxInputs: p posts a window to the inbox at server tick `tick` */
void sim_inbox_post_input(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len, uint32_t tick);
/* PlayerRecvSnap: evidence */
void sim_inbox_snapshot(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len);
/* everything above, dispatched on one delivered packet (what a host's inbox/evidence tap sees) */
void sim_inbox_observe(sim_inbox_t *in, const parley_channel_t *srv, uint8_t to, uint8_t from, parley_delivery_t cls,
                       const uint8_t *pkt, size_t len);

#endif /* SIM_PARLEY_INBOX_H */
