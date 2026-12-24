/* SPDX-License-Identifier: Apache-2.0 */
/*
 * sim/parley_case.h — assemble a Judge case from a whole system (server + clients + the
 * host's inbox board), the way a host would collect evidence at close. Shared by the DST
 * (sim/parley_sim.c) and tests/test_judge.c.
 */
#ifndef SIM_PARLEY_CASE_H
#define SIM_PARLEY_CASE_H

#include "parley.h"
#include "parley_channel.h"
#include "parley_judge.h"
#include "parley_inbox.h"
#include "parley_trace.h"

typedef struct {
  const parley_channel_t *srv;
  const parley_channel_t *const *cli; /* [N] */
  const uint8_t *byz_players;         /* [N]: 1 = not honest (spec HonestPlayers) */
  const uint8_t *connected;           /* [N] */
  const uint8_t (*witness)[SIM_BITMAP_BYTES];  /* optional (witness_on) */
  const uint8_t (*excused)[SIM_BITMAP_BYTES];  /* optional (witness_on) */
  const sim_inbox_t *inbox;
  const uint8_t *claimed_log;         /* a candidate log; NULL = the server's canon_log */
  uint32_t claimed_end;               /* 0 = the server's end_tick */
} sim_case_inputs_t;

/* C99 has no implicit `uint8_t (*)[SIM_BITMAP_BYTES]` -> `const uint8_t (*)[SIM_BITMAP_BYTES]`
 * (pointer-to-array qualifiers; C23 added it, clang accepts it silently, gcc -pedantic does
 * not): add the qualifier explicitly at the call sites */
#define SIM_CONST_BITMAPS(p) ((const uint8_t (*)[SIM_BITMAP_BYTES])(p))

typedef struct {
  parley_judge_case_t c;
  parley_judge_player_evidence_t pl[SIM_MAX_PLAYERS];
  const uint8_t *acks[SIM_MAX_PLAYERS][PARLEY_ACK_RING];
  size_t ack_lens[SIM_MAX_PLAYERS][PARLEY_ACK_RING];
  const uint8_t *ckpts[SIM_MAX_PLAYERS][PARLEY_CKPT_RING];
  size_t ckpt_lens[SIM_MAX_PLAYERS][PARLEY_CKPT_RING];
  const uint8_t *snaps[SIM_MAX_PLAYERS][SIM_INBOX_MAX_SNAPS];
  size_t snap_lens[SIM_MAX_PLAYERS][SIM_INBOX_MAX_SNAPS];
  const uint8_t *used[SIM_MAX_PLAYERS][PARLEY_USED_RING];
  size_t used_lens[SIM_MAX_PLAYERS][PARLEY_USED_RING];
  uint8_t ack_wire[SIM_MAX_PLAYERS][PARLEY_ACK_RING][1u + PARLEY_ACK_SIZE]; /* re-encoded signed acks */
  uint8_t equiv_idx1[SIM_MAX_PLAYERS], equiv_idx2[SIM_MAX_PLAYERS];          /* conflicting used windows */
} sim_case_t;

void sim_case_build(sim_case_t *cs, const sim_case_inputs_t *in);

/* Write the case as a Judge CLI bundle (tools/parley_judge_cli.c documents the format):
 * the signed SessionOpen, then every packet of evidence as hex. `server_gone` writes the
 * `timeout` directive instead of a settlement case. */
void sim_case_write(FILE *f, const parley_genesis_t *g, const parley_judge_case_t *c, uint32_t max_ticks, int server_gone);

#endif /* SIM_PARLEY_CASE_H */
