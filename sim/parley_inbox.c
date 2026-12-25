/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sim/parley_inbox.c — the DST's ordered inbox board (see parley_inbox.h). Every transition
 * mirrors one spec action; the recorder never invents state the spec does not have.
 */
#include "parley_inbox.h"

#include <string.h>

#include "parley_codec.h"

static void copy_pkt(uint8_t *dst, uint16_t *dlen, size_t cap, const uint8_t *src, size_t len) {
  if (len > cap) sim_abort("inbox packet too large");
  memcpy(dst, src, len);
  *dlen = (uint16_t)len;
}

void sim_inbox_init(sim_inbox_t *in) {
  memset(in, 0, sizeof(*in));
}

void sim_inbox_publish_stall(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len) {
  in->has_stall[p] = 1u;
  copy_pkt(in->stall[p], &in->stall_len[p], sizeof(in->stall[p]), framed, len);
  if (in->order[p] == PARLEY_INBOX_NONE) in->order[p] = PARLEY_INBOX_STALL_FIRST;
}

void sim_inbox_sync_after_ack(sim_inbox_t *in, const parley_channel_t *srv) {
  for (uint8_t p = 0u; p < srv->cfg.num_players; p++) {
    if (!in->has_stall[p]) continue;
    parley_stall_msg_t st;
    uint8_t s1[PARLEY_SIG_SIZE], s2[PARLEY_SIG_SIZE];
    uint8_t type;
    const uint8_t *msg;
    size_t n;
    if ((parley_decode_frame(in->stall[p], in->stall_len[p], &type, &msg, &n) != 0) || (parley_decode_stall(msg, n, &st, s1, s2) != 0)) sim_abort("bad stall on the board");
    if (st.ckpt.chunk <= srv->k_last[p]) { /* ServerRecvAck: clear resolved stall */
      in->has_stall[p] = 0u;
      if (in->order[p] == PARLEY_INBOX_STALL_FIRST) in->order[p] = PARLEY_INBOX_NONE;
    }
  }
}

void sim_inbox_challenge(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len) {
  in->has_challenge[p] = 1u;
  copy_pkt(in->challenge[p], &in->challenge_len[p], sizeof(in->challenge[p]), framed, len);
  if (in->order[p] == PARLEY_INBOX_NONE) in->order[p] = PARLEY_INBOX_CHALLENGE_FIRST;
}

void sim_inbox_ack_posted(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len) {
  in->has_ack[p] = 1u;
  copy_pkt(in->ack[p], &in->ack_len[p], sizeof(in->ack[p]), framed, len);
}

void sim_inbox_post_input(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len, uint32_t tick) {
  if (p >= SIM_MAX_PLAYERS) return;
  if (in->n_posted[p] >= SIM_INBOX_POSTED_MAX) sim_abort("inbox: too many posted inputs for p%u", (unsigned)p + 1u);
  if (len > SIM_INBOX_POSTED_SIZE) sim_abort("inbox: posted window too large (%zu bytes)", len);
  const uint8_t i = in->n_posted[p]++;
  memcpy(in->posted[p][i], framed, len);
  in->posted_ref[p][i] = in->posted[p][i];
  in->posted_len[p][i] = len;
  in->posted_tick[p][i] = tick;
}

void sim_inbox_snapshot(sim_inbox_t *in, uint8_t p, const uint8_t *framed, size_t len) {
  if (in->n_snaps[p] >= SIM_INBOX_MAX_SNAPS) sim_abort("too many snapshots for the Judge's evidence");
  const uint8_t i = in->n_snaps[p]++;
  copy_pkt(in->snaps[p][i], &in->snap_len[p][i], sizeof(in->snaps[p][i]), framed, len);
}

void sim_inbox_observe(sim_inbox_t *in, const parley_channel_t *srv, uint8_t to, uint8_t from, parley_delivery_t cls,
                       const uint8_t *pkt, size_t len) {
  switch (pkt[0]) {
    case PARLEY_MSG_STALL:
      if (to < SIM_MAX_PLAYERS) sim_inbox_publish_stall(in, to, pkt, len); /* ServerPublishStall */
      break;
    case PARLEY_MSG_CHALLENGE:
      if ((to == PARLEY_SERVER_SLOT) && (from < SIM_MAX_PLAYERS)) sim_inbox_challenge(in, from, pkt, len);
      break;
    case PARLEY_MSG_ACK:
      if ((to == PARLEY_SERVER_SLOT) && (from < SIM_MAX_PLAYERS)) {
        if (cls == PARLEY_DELIVERY_INBOX) sim_inbox_ack_posted(in, from, pkt, len); /* PlayerFetchInbox */
        sim_inbox_sync_after_ack(in, srv); /* ServerRecvAck: a resolved stall leaves the board */
      }
      break;
    case PARLEY_MSG_INPUT_WINDOW:
      if ((to == PARLEY_SERVER_SLOT) && (from < SIM_MAX_PLAYERS) && (cls == PARLEY_DELIVERY_INBOX)) sim_inbox_post_input(in, from, pkt, len, srv->server_tick);
      break;
    case PARLEY_MSG_SNAPSHOT:
      if (to < SIM_MAX_PLAYERS) sim_inbox_snapshot(in, to, pkt, len); /* PlayerRecvSnap: live receipts */
      break;
    default:
      break;
  }
}
