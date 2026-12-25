/*
 * parley_judge.h — public ABI of the offline Judge (spec/ParleyChannel.tla: JudgeSettle /
 * JudgeTimeoutVoid, rules J1–J9).
 *
 * The Judge is a PURE verifier over SIGNED evidence. It never trusts the server's claimed
 * log: every commitment chain is recomputed from the claimed log and compared with what the
 * parties actually signed, every window / receipt / stall / ack / posted input is verified
 * against the SessionOpen keys before it is used. Sans-I/O like the channel: the host
 * assembles a case from packets it observed and gets the spec's verdict.
 *
 *   parley_judge_settle()            == JudgeSettle        for ONE candidate claimed log
 *   parley_judge_no_acceptable_log() == JudgeSettle's fallback: no candidate is acceptable
 *   parley_judge_timeout_void()      == JudgeTimeoutVoid
 *
 * The result carries the spec's (judge_state, settled, settled_forfeit, tail_judged,
 * judged_k_last, server_slashed). A candidate log that fails J1/J4/J5/J6 is NOT a verdict:
 * JudgeSettle is simply not enabled for it (result.reject != 0, the host may submit another
 * candidate — the spec's CandidateLogs). After a verdict the Judge is terminal.
 *
 * "Honest players" is a model concept of the spec (Byzantine actions target honest players
 * only; J2/J2b/J3 look at honest holders' evidence). The case says which players are honest
 * so that a replay matches the spec exactly; a production host marks every player honest:
 * more evidence can only yield more server slashes, never fewer.
 */
#ifndef PARLEY_JUDGE_H
#define PARLEY_JUDGE_H

#include <stddef.h>
#include <stdint.h>

#include "parley.h"

#ifdef __cplusplus
extern "C" {
#endif

#define PARLEY_JUDGE_ABI_VERSION 1u
#define PARLEY_JUDGE_MAX_EVIDENCE 64u   /* max packets of one kind per player in a case */
#define PARLEY_JUDGE_MAX_ACKS 16u
#define PARLEY_JUDGE_MAX_TAIL 64u       /* tail_judged[p]: indices into used_windows[p] */

typedef enum parley_judge_state {
  PARLEY_JUDGE_OPEN = 0,
  PARLEY_JUDGE_SETTLED_OPTIMISTIC = 1,
  PARLEY_JUDGE_SETTLED_ZK_COOP = 2,
  PARLEY_JUDGE_SETTLED_UNILATERAL = 3,
  PARLEY_JUDGE_VOID_SERVER_FAULT = 4,
  PARLEY_JUDGE_VOID_DISPUTED = 5,
  PARLEY_JUDGE_VOID_TIMEOUT = 6
} parley_judge_state_t;

typedef enum parley_judge_reject {
  PARLEY_JUDGE_REJ_NONE = 0,
  PARLEY_JUDGE_REJ_J1 = 1,  /* a tick > claimed_end is not NONE */
  PARLEY_JUDGE_REJ_J4 = 2,  /* sealed chunk: claimed log disagrees with the acked commitment */
  PARLEY_JUDGE_REJ_J5 = 3,  /* tail: PRESENT beyond T_allow, uncovered PRESENT tick, conflicting windows */
  PARLEY_JUDGE_REJ_J6 = 4   /* tail: a PRESENT tick followed by MISSING inside one window */
} parley_judge_reject_t;

/* The ordered inbox board's record for one player (what an on-chain inbox would show). */
typedef struct parley_judge_inbox_view {
  uint8_t order;                  /* parley_inbox_order_t, as the board records it */
  const uint8_t *stall;           /* framed CheckpointStall published for p and unresolved, or NULL */
  size_t stall_len;
  const uint8_t *ack;             /* framed CheckpointAck p posted to the inbox (latest), or NULL */
  size_t ack_len;
  const uint8_t *challenge;       /* framed STALL_CHALLENGE from p (required when order == CHALLENGE_FIRST) */
  size_t challenge_len;
} parley_judge_inbox_view_t;

typedef struct parley_judge_player_evidence {
  uint8_t honest;      /* spec HonestPlayers: whose evidence counts for J2 / J2b / J3 and optimism */
  uint8_t connected;
  uint8_t forfeited;   /* the server's claim (becomes settled_forfeit[p] on a valid settlement) */
  /* every CheckpointAck p signed (issued_acks[p]); ack_sub_idx is the sealed one (best_ack[p]),
   * PARLEY_JUDGE_MAX_ACKS when none */
  const uint8_t *const *acks; const size_t *ack_lens; uint8_t n_acks; uint8_t ack_sub_idx;
  /* checkpoints p holds (ckpts_recv[p]): verified and rejected ones alike (evidence) */
  const uint8_t *const *ckpts; const size_t *ckpt_lens; uint8_t n_ckpts;
  /* signed SnapshotPackets addressed to p that p received (its live receipts) */
  const uint8_t *const *snaps; const size_t *snap_lens; uint8_t n_snaps;
  /* InputWindowPackets of p the server ingested (used_windows[p]): the tail candidates */
  const uint8_t *const *used_windows; const size_t *used_lens; uint8_t n_used;
  /* inbox_inputs only: InputWindowPackets p posted to the ordered inbox (force inclusion), each
   * with the server tick the board stamped it with. J10: a tick posted before it was processed
   * that settles MISSING, outside a properly published stall, slashes the server. */
  const uint8_t *const *posted_windows; const size_t *posted_lens; const uint32_t *posted_ticks; uint8_t n_posted;
  /* equiv_proven[p]: two windows signed by p that disagree on a tick, or NULL */
  const uint8_t *equiv_w1; size_t equiv_len1;
  const uint8_t *equiv_w2; size_t equiv_len2;
  /* witness_on only: bitmaps of max_ticks bits (bit t-1 set == t witnessed / excused) */
  const uint8_t *witness_bits;
  const uint8_t *excused_bits;
  parley_judge_inbox_view_t inbox;
} parley_judge_player_evidence_t;

typedef struct parley_judge_case_t {
  uint32_t claimed_end;                         /* end_tick */
  const uint8_t *claimed_log;                   /* N * max_ticks entries, canonical log format */
  size_t log_stride;                            /* PARLEY_LOG_HDR + max_cmd_bytes */
  const parley_judge_player_evidence_t *players; /* N = genesis.num_players entries */
} parley_judge_case_t;

typedef struct parley_judge_result {
  uint8_t state;      /* parley_judge_state_t */
  uint8_t reject;     /* parley_judge_reject_t; nonzero => no verdict for this candidate */
  uint8_t server_slashed;
  uint8_t settled_forfeit[PARLEY_MAX_PLAYERS];
  uint32_t judged_k_last[PARLEY_MAX_PLAYERS];
  uint8_t tail_len[PARLEY_MAX_PLAYERS];
  uint8_t tail_idx[PARLEY_MAX_PLAYERS][PARLEY_JUDGE_MAX_TAIL]; /* indices into used_windows[p] */
  /* settled log: N * max_ticks entries of log_stride bytes, written by the Judge (all NONE
   * when void). Set settled_log to the destination before calling. */
  uint8_t *settled_log;
  size_t log_stride;
} parley_judge_result_t;

typedef struct parley_judge parley_judge_t;

/* witness_m / witness_wt are the spec constants M and WT (ExcessWitnessDrops); only read
 * when genesis.params.witness_on. */
size_t parley_judge_mem_size(const parley_genesis_t *genesis);
parley_judge_t *parley_judge_init(void *mem, size_t len, const parley_genesis_t *genesis,
                                  uint16_t witness_m, uint16_t witness_wt, int *status);
parley_judge_state_t parley_judge_state(const parley_judge_t *j);

/* JudgeSettle. Returns PARLEY_OK with a verdict or a J-rejection (result.reject);
 * PARLEY_ERR_PRECONDITION when the Judge is no longer OPEN; PARLEY_ERR_ARG for a malformed
 * case or evidence that is unauthenticated / misaddressed (the host's bug, not a verdict).
 * match_over, ~server_gone and "connected honest players have nothing pending" are the
 * host's obligations (the spec's action guard), not checked here. */
int parley_judge_settle(parley_judge_t *j, const parley_judge_case_t *c, parley_judge_result_t *r);

/* JudgeTimeoutVoid: the server stalled forever; every player voids. */
int parley_judge_timeout_void(parley_judge_t *j, parley_judge_result_t *r);

/* The Judge is total (spec JudgeSettle, second disjunct): when NONE of the logs the server may
 * submit (its own log and the single-tick edits of it) is acceptable, the server has produced
 * nothing it can account for, which is its fault: VOID_SERVER_FAULT with the server slashed.
 * The host calls this after parley_judge_settle rejected every candidate (it owns the
 * candidate list, exactly CandidateLogs in the spec); judged_k_last comes from the evidence of
 * the last case tried, which parley_judge_settle authenticated. */
int parley_judge_no_acceptable_log(parley_judge_t *j, parley_judge_result_t *r);

const char *parley_judge_state_str(parley_judge_state_t st);

/* After parley_judge_settle() returned PARLEY_ERR_ARG: which evidence was rejected. */
typedef enum parley_judge_evidence_kind {
  PARLEY_JUDGE_EV_NONE = 0, PARLEY_JUDGE_EV_ACKS, PARLEY_JUDGE_EV_CKPTS, PARLEY_JUDGE_EV_SNAPS,
  PARLEY_JUDGE_EV_WINDOWS, PARLEY_JUDGE_EV_EQUIV, PARLEY_JUDGE_EV_INBOX, PARLEY_JUDGE_EV_CASE
} parley_judge_evidence_kind_t;
parley_judge_evidence_kind_t parley_judge_rejected_evidence(const parley_judge_t *j, uint8_t *player, uint8_t *item);

/* Format a verdict in the fixed text form shared by the Judge CLI and the DST's golden
 * (.expected) files, snprintf-style: writes at most cap bytes (NUL included) and returns the
 * full length. state, reject, slashed, k_last, forfeit, one `settled <p> ...` line per player
 * (NONE | MISSING | hex(cmd)), one `tail <p> <n> <hex window>...` line per player. `c`
 * supplies the submitted tail windows; `g` the player count and max_ticks. */
size_t parley_judge_format_verdict(char *out, size_t cap, const parley_genesis_t *g, const parley_judge_case_t *c,
                                   const parley_judge_result_t *r);

#ifdef __cplusplus
}
#endif

#endif /* PARLEY_JUDGE_H */
