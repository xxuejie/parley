/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sim/parley_case.c — see parley_case.h. Everything the Judge sees is a packet a party
 * actually signed: the clients' evidence rings, the server's ingestion rings, the host's
 * inbox board, and the signed acks re-encoded byte-for-byte from the clients' records.
 */
#include "parley_case.h"

#include <stdio.h>
#include <string.h>

#include "parley_codec.h"

void sim_case_build(sim_case_t *cs, const sim_case_inputs_t *in) {
  const parley_channel_t *srv = in->srv;
  const uint8_t n = srv->cfg.num_players;
  memset(cs, 0, sizeof(*cs));
  cs->c.claimed_end = (in->claimed_end != 0u) ? in->claimed_end : srv->end_tick;
  cs->c.claimed_log = (in->claimed_log != NULL) ? in->claimed_log : srv->canon_log.data;
  cs->c.log_stride = srv->canon_log.stride;
  cs->c.players = cs->pl;
  for (uint8_t p = 0u; p < n; p++) {
    parley_judge_player_evidence_t *e = &cs->pl[p];
    const parley_channel_t *cli = in->cli[p];
    e->honest = (uint8_t)!in->byz_players[p];
    e->connected = in->connected[p];
    e->forfeited = srv->forfeited[p];
    /* acks the client signed, wire-encoded with the session id the body was signed over */
    e->n_acks = cli->issued_acks_len;
    e->ack_sub_idx = PARLEY_JUDGE_MAX_ACKS;
    for (uint8_t i = 0u; i < cli->issued_acks_len; i++) {
      const parley_ack_t *a = &cli->issued_acks[i];
      parley_ack_msg_t m;
      memset(&m, 0, sizeof(m));
      memcpy(m.session_id, srv->genesis.session_id, PARLEY_SESSION_ID_SIZE);
      m.slot = a->slot;
      m.chunk = a->chunk;
      m.tick = a->tick;
      memcpy(m.commit, a->commit, PARLEY_DIGEST_SIZE);
      m.flags = a->flags;
      memcpy(m.state_hash, a->state_hash, PARLEY_DIGEST_SIZE);
      uint8_t *out = cs->ack_wire[p][i];
      out[0] = (uint8_t)PARLEY_MSG_ACK;
      const size_t wl = parley_encode_ack(&m, a->sig, out + 1u, PARLEY_ACK_SIZE);
      if (wl != PARLEY_ACK_SIZE) sim_abort("ack re-encode");
      cs->acks[p][i] = out;
      cs->ack_lens[p][i] = 1u + PARLEY_ACK_SIZE;
      if (srv->best_ack[p].valid && (srv->best_ack[p].chunk == a->chunk) && (srv->best_ack[p].tick == a->tick) &&
          (memcmp(srv->best_ack[p].sig, a->sig, PARLEY_SIG_SIZE) == 0)) e->ack_sub_idx = i;
    }
    e->acks = cs->acks[p];
    e->ack_lens = cs->ack_lens[p];
    /* checkpoints the client holds (verified and rejected) */
    e->n_ckpts = 0u;
    for (uint16_t i = 0u; i < cli->ckpts_recv.len; i++) {
      const uint8_t *fr = parley_ring_at(&cli->ckpts_recv, (uint16_t)((cli->ckpts_recv.head + i) % cli->ckpts_recv.cap));
      uint8_t type, sig[PARLEY_SIG_SIZE];
      const uint8_t *msg;
      size_t len;
      parley_checkpoint_t c;
      if ((parley_decode_frame(fr, cli->ckpts_recv.stride, &type, &msg, &len) != 0) || (type != PARLEY_MSG_CHECKPOINT) ||
          (parley_decode_checkpoint(msg, len, &c, sig) != 0)) sim_abort("bad checkpoint in ckpts_recv");
      cs->ckpts[p][e->n_ckpts] = fr;
      cs->ckpt_lens[p][e->n_ckpts] = cli->ckpts_recv.stride;
      e->n_ckpts++;
    }
    e->ckpts = cs->ckpts[p];
    e->ckpt_lens = cs->ckpt_lens[p];
    /* live receipts */
    e->n_snaps = in->inbox->n_snaps[p];
    for (uint8_t i = 0u; i < e->n_snaps; i++) {
      cs->snaps[p][i] = in->inbox->snaps[p][i];
      cs->snap_lens[p][i] = in->inbox->snap_len[p][i];
    }
    e->snaps = cs->snaps[p];
    e->snap_lens = cs->snap_lens[p];
    /* ingestion ring: tail candidates */
    e->n_used = 0u;
    for (uint16_t i = 0u; i < srv->used_windows[p].len; i++) {
      const uint8_t *fr = parley_ring_at(&srv->used_windows[p], (uint16_t)((srv->used_windows[p].head + i) % srv->used_windows[p].cap));
      cs->used[p][e->n_used] = fr;
      cs->used_lens[p][e->n_used] = srv->used_windows[p].stride;
      e->n_used++;
    }
    e->used_windows = cs->used[p];
    e->used_lens = cs->used_lens[p];
    /* player equivocation seen by the server: the retained conflicting pair */
    if (srv->equiv_proven[p] && (srv->equiv_ev_len[p][0] != 0u) && (srv->equiv_ev_len[p][1] != 0u)) {
      e->equiv_w1 = srv->equiv_ev[p][0]; e->equiv_len1 = srv->equiv_ev_len[p][0];
      e->equiv_w2 = srv->equiv_ev[p][1]; e->equiv_len2 = srv->equiv_ev_len[p][1];
    }
    e->witness_bits = (in->witness != NULL) ? in->witness[p] : NULL;
    e->excused_bits = (in->excused != NULL) ? in->excused[p] : NULL;
    /* the inbox board */
    e->inbox.order = in->inbox->order[p];
    e->inbox.stall = in->inbox->has_stall[p] ? in->inbox->stall[p] : NULL;
    e->inbox.stall_len = in->inbox->stall_len[p];
    e->inbox.ack = in->inbox->has_ack[p] ? in->inbox->ack[p] : NULL;
    e->inbox.ack_len = in->inbox->ack_len[p];
    e->posted_windows = in->inbox->posted_ref[p];
    e->posted_lens = in->inbox->posted_len[p];
    e->posted_ticks = in->inbox->posted_tick[p];
    e->n_posted = in->inbox->n_posted[p];
    e->inbox.challenge = in->inbox->has_challenge[p] ? in->inbox->challenge[p] : NULL;
    e->inbox.challenge_len = in->inbox->challenge_len[p];
  }
}

/* -------------------------------------------------------------- writing -- */
static void whex(FILE *f, const uint8_t *p, size_t n) {
  for (size_t i = 0u; i < n; i++) fprintf(f, "%02x", p[i]);
}

static const char *order_name(uint8_t o) {
  return (o == PARLEY_INBOX_STALL_FIRST) ? "STALL_FIRST" : (o == PARLEY_INBOX_CHALLENGE_FIRST) ? "CHALLENGE_FIRST" : "NONE";
}

void sim_case_write(FILE *f, const parley_genesis_t *g, const parley_judge_case_t *c, uint32_t max_ticks, int server_gone) {
  uint8_t open[2048];
  const size_t on = parley_encode_session_open(g, open, sizeof(open));
  fprintf(f, "# parley Judge case (tools/parley_judge_cli.c <file>): %u players, claimed_end %u\n", g->num_players, c->claimed_end);
  fputs("open ", f);
  whex(f, open, on);
  fputc('\n', f);
  if (server_gone) {
    fputs("timeout\n", f);
    return;
  }
  fprintf(f, "claimed_end %u\n", c->claimed_end);
  const size_t bb = ((size_t)max_ticks + 7u) / 8u;
  for (uint8_t p = 0u; p < g->num_players; p++) {
    const parley_judge_player_evidence_t *e = &c->players[p];
    fprintf(f, "honest p%u %u\nconnected p%u %u\nforfeit p%u %u\n", p + 1u, e->honest, p + 1u, e->connected, p + 1u, e->forfeited);
    for (uint32_t t = 1u; t <= max_ticks; t++) {
      const uint8_t *en = c->claimed_log + ((size_t)p * max_ticks + (t - 1u)) * c->log_stride;
      if (en[0] == PARLEY_LOG_NONE) continue;
      fprintf(f, "log p%u %u ", p + 1u, t);
      if (en[0] == PARLEY_LOG_MISSING) fputs("MISSING\n", f);
      else { whex(f, en + PARLEY_LOG_HDR, (size_t)((uint16_t)en[1] | ((uint16_t)en[2] << 8))); fputc('\n', f); }
    }
    for (uint8_t i = 0u; i < e->n_acks; i++) { fprintf(f, "ack p%u ", p + 1u); whex(f, e->acks[i], e->ack_lens[i]); fputc('\n', f); }
    if (e->ack_sub_idx < e->n_acks) fprintf(f, "sub p%u %u\n", p + 1u, e->ack_sub_idx);
    else fprintf(f, "sub p%u none\n", p + 1u);
    for (uint8_t i = 0u; i < e->n_ckpts; i++) { fprintf(f, "ckpt p%u ", p + 1u); whex(f, e->ckpts[i], e->ckpt_lens[i]); fputc('\n', f); }
    for (uint8_t i = 0u; i < e->n_snaps; i++) { fprintf(f, "snap p%u ", p + 1u); whex(f, e->snaps[i], e->snap_lens[i]); fputc('\n', f); }
    for (uint8_t i = 0u; i < e->n_used; i++) { fprintf(f, "win p%u ", p + 1u); whex(f, e->used_windows[i], e->used_lens[i]); fputc('\n', f); }
    if ((e->equiv_w1 != NULL) && (e->equiv_w2 != NULL)) {
      fprintf(f, "equiv p%u ", p + 1u); whex(f, e->equiv_w1, e->equiv_len1); fputc(' ', f); whex(f, e->equiv_w2, e->equiv_len2); fputc('\n', f);
    }
    if (e->inbox.stall != NULL) { fprintf(f, "stall p%u ", p + 1u); whex(f, e->inbox.stall, e->inbox.stall_len); fputc('\n', f); }
    if (e->inbox.ack != NULL) { fprintf(f, "iack p%u ", p + 1u); whex(f, e->inbox.ack, e->inbox.ack_len); fputc('\n', f); }
    for (uint8_t i = 0u; i < e->n_posted; i++) { fprintf(f, "input p%u %u ", p + 1u, e->posted_ticks[i]); whex(f, e->posted_windows[i], e->posted_lens[i]); fputc('\n', f); }
    if (e->inbox.challenge != NULL) { fprintf(f, "chal p%u ", p + 1u); whex(f, e->inbox.challenge, e->inbox.challenge_len); fputc('\n', f); }
    fprintf(f, "order p%u %s\n", p + 1u, order_name(e->inbox.order));
    if (e->witness_bits != NULL) { fprintf(f, "witness p%u ", p + 1u); whex(f, e->witness_bits, bb); fputc('\n', f); }
    if (e->excused_bits != NULL) { fprintf(f, "excused p%u ", p + 1u); whex(f, e->excused_bits, bb); fputc('\n', f); }
  }
}
