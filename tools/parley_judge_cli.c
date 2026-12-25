/*
 * parley_judge_cli.c — the offline Judge as a standalone tool (design: "Judge J: offline CLI
 * for dev/goldens"). It reads an evidence bundle (a "case" file), runs the same
 * parley_judge_settle / parley_judge_timeout_void the library exposes, and prints the verdict
 * in a fixed text form so golden files can be diffed.
 *
 *   parley_judge_cli <case-file>        # prints the verdict, exit 0 (exit 2 on a bad bundle)
 *
 * Case file: one directive per line, `#` starts a comment, hex is lowercase/uppercase bytes.
 * The bundle is exactly what the parties signed -- every packet is verified against the
 * SessionOpen keys before it is used (an unauthenticated packet is a bad bundle, never a
 * verdict). sim/parley_sim.c --case-out writes this format from a simulated match.
 *
 *   open <hex>            signed SessionOpen (body || sig_server): keys, parameters, players
 *   timeout               the server is gone: JudgeTimeoutVoid (nothing else is read)
 *   claimed_end <n>       end_tick of the claimed log
 *   log <p> <t> <NONE|MISSING|hex>   one entry of the claimed canonical log (default NONE)
 *   honest <p> <0|1>      evidence of dishonest players is ignored for J2/J2b/J3 (model)
 *   connected <p> <0|1>
 *   forfeit <p> <0|1>     the server's claim
 *   ack <p> <hex>         a CheckpointAck p signed (framed [type][msg]); repeatable
 *   sub <p> <index>       which of p's acks is the sealed one (default: none)
 *   ckpt <p> <hex>        a Checkpoint p holds, verified or rejected (framed); repeatable
 *   snap <p> <hex>        a SnapshotPacket addressed to p that p received (framed); repeatable
 *   win <p> <hex>         an InputWindowPacket of p the server ingested (framed); repeatable
 *   equiv <p> <hex> <hex> two windows signed by p that disagree on a tick
 *   stall <p> <hex>       the unresolved CheckpointStall published for p (framed)
 *   iack <p> <hex>        the CheckpointAck p posted to the inbox (framed)
 *   input <p> <tick> <hex>  an InputWindowPacket p posted to the inbox (framed), stamped with the
 *                         server tick it was posted at (force inclusion, J10); repeatable
 *   chal <p> <hex>        p's StallChallenge (framed), when order is CHALLENGE_FIRST
 *   order <p> <NONE|STALL_FIRST|CHALLENGE_FIRST>   the inbox board's record for p
 *   witness <p> <hex>     bitmap (bit t-1 = tick t witnessed on time), max_ticks bits
 *   excused <p> <hex>     bitmap of ticks excused by a properly published stall
 *
 * Players are p1, p2, ... (slot i is p<i+1>), as in the spec and the DST traces.
 *
 * Output (the .expected form):
 *   state <OPEN|SETTLED_OPTIMISTIC|SETTLED_ZK_COOP|SETTLED_UNILATERAL|VOID_SERVER_FAULT|VOID_DISPUTED|VOID_TIMEOUT>
 *   reject <0|1..4>       0 = a verdict; 1..4 = the candidate log failed J1/J4/J5/J6 (no verdict)
 *   slashed <0|1>
 *   k_last <p1> <p2> ...
 *   forfeit <p1> <p2> ...
 *   settled <p> <entry> <entry> ...   one line per player; entry = NONE | MISSING | hex(cmd)
 *   tail <p> <count> <hex window> ...  the windows accepted as p's tail (framed)
 * (formatted by parley_judge_format_verdict, which sim/parley_sim.c also uses for .expected files)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "parley.h"
#include "parley_codec.h"
#include "parley_judge.h"

#define MAX_PKTS 64u
#define MAX_HEX 2048u /* packets are <= PARLEY_MTU bytes; hex doubles it */

typedef struct {
  uint8_t data[MAX_HEX / 2u];
  size_t len;
} buf_t;

typedef struct {
  parley_genesis_t g;
  parley_judge_case_t c;
  parley_judge_player_evidence_t pl[PARLEY_MAX_PLAYERS];
  buf_t pkts[PARLEY_MAX_PLAYERS][6][MAX_PKTS]; /* [player][kind][index] */
  const uint8_t *acks[PARLEY_MAX_PLAYERS][MAX_PKTS], *ckpts[PARLEY_MAX_PLAYERS][MAX_PKTS];
  const uint8_t *snaps[PARLEY_MAX_PLAYERS][MAX_PKTS], *wins[PARLEY_MAX_PLAYERS][MAX_PKTS];
  size_t acks_len[PARLEY_MAX_PLAYERS][MAX_PKTS], ckpts_len[PARLEY_MAX_PLAYERS][MAX_PKTS];
  size_t snaps_len[PARLEY_MAX_PLAYERS][MAX_PKTS], wins_len[PARLEY_MAX_PLAYERS][MAX_PKTS];
  buf_t stall[PARLEY_MAX_PLAYERS], iack[PARLEY_MAX_PLAYERS], chal[PARLEY_MAX_PLAYERS], equiv[PARLEY_MAX_PLAYERS][2];
  buf_t posted_buf[PARLEY_MAX_PLAYERS][MAX_PKTS]; /* windows posted to the inbox */
  const uint8_t *posted[PARLEY_MAX_PLAYERS][MAX_PKTS];
  uint32_t posted_tick[PARLEY_MAX_PLAYERS][MAX_PKTS];
  size_t posted_len[PARLEY_MAX_PLAYERS][MAX_PKTS];
  buf_t witness[PARLEY_MAX_PLAYERS], excused[PARLEY_MAX_PLAYERS];
  uint8_t log[PARLEY_MAX_PLAYERS * 1024u * (PARLEY_LOG_HDR + PARLEY_MAX_CMD_BYTES)];
  size_t log_stride;
  uint8_t have_open, timeout;
} bundle_t;

static void fail(const char *msg, int lineno) {
  fprintf(stderr, "parley_judge_cli: %s (line %d)\n", msg, lineno);
  exit(2);
}

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
  const size_t n = strlen(s);
  if ((n % 2u) != 0u) return (size_t)-1;
  if (n / 2u > cap) return (size_t)-1;
  for (size_t i = 0u; i < n / 2u; i++) {
    unsigned v;
    if (sscanf(s + 2u * i, "%2x", &v) != 1) return (size_t)-1;
    out[i] = (uint8_t)v;
  }
  return n / 2u;
}

static int parse_player(const char *s, uint8_t n, uint8_t *slot) {
  if ((s[0] != 'p') || (s[1] == '\0')) return 0;
  char *end;
  const unsigned long v = strtoul(s + 1, &end, 10);
  if ((*end != '\0') || (v == 0u) || (v > n)) return 0;
  *slot = (uint8_t)(v - 1u);
  return 1;
}

static int parse_onoff(const char *s, uint8_t *out) {
  if (strcmp(s, "0") == 0) { *out = 0u; return 1; }
  if (strcmp(s, "1") == 0) { *out = 1u; return 1; }
  return 0;
}

static void put(buf_t *b, const char *hex, int lineno) {
  const size_t n = unhex(hex, b->data, sizeof(b->data));
  if (n == (size_t)-1) fail("bad hex", lineno);
  b->len = n;
}

static void load(const char *path, bundle_t *b) {
  FILE *f = fopen(path, "r");
  if (f == NULL) fail("cannot open case file", 0);
  memset(b, 0, sizeof(*b));
  b->log_stride = PARLEY_LOG_HDR + PARLEY_MAX_CMD_BYTES; /* largest; reset from the genesis once known */
  char line[MAX_HEX + 64u];
  int lineno = 0;
  while (fgets(line, sizeof(line), f) != NULL) {
    lineno++;
    char *tok[8];
    int ntok = 0;
    for (char *t = strtok(line, " \t\r\n"); (t != NULL) && (ntok < 8); t = strtok(NULL, " \t\r\n")) {
      if (t[0] == '#') break;
      tok[ntok++] = t;
    }
    if (ntok == 0) continue;
    const char *cmd = tok[0];
    uint8_t slot = 0;
    if ((strcmp(cmd, "open") == 0) && (ntok == 2)) {
      uint8_t wire[1024];
      const size_t n = unhex(tok[1], wire, sizeof(wire));
      if ((n == (size_t)-1) || (parley_decode_session_open(wire, n, &b->g) != 0)) fail("bad SessionOpen", lineno);
      b->have_open = 1u;
      for (uint8_t i = 0u; i < PARLEY_MAX_PLAYERS; i++) b->pl[i].ack_sub_idx = PARLEY_JUDGE_MAX_ACKS; /* no sealed ack unless said */
      b->log_stride = PARLEY_LOG_HDR + b->g.params.max_cmd_bytes;
      if (b->g.params.max_cmd_bytes == 0u) b->log_stride = PARLEY_LOG_HDR + 1024u;
      continue;
    }
    if ((strcmp(cmd, "timeout") == 0) && (ntok == 1)) { b->timeout = 1u; continue; }
    if (b->have_open == 0u) fail("directive before open", lineno);
    const uint8_t n = b->g.num_players;
    parley_judge_player_evidence_t *e = NULL;
    if ((ntok >= 2) && (strcmp(cmd, "claimed_end") != 0)) {
      if (!parse_player(tok[1], n, &slot)) fail("bad player", lineno);
      e = &b->pl[slot];
    }
    if ((strcmp(cmd, "claimed_end") == 0) && (ntok == 2)) {
      b->c.claimed_end = (uint32_t)strtoul(tok[1], NULL, 10);
    } else if ((strcmp(cmd, "log") == 0) && (ntok == 4)) {
      const uint32_t t = (uint32_t)strtoul(tok[2], NULL, 10);
      if ((t == 0u) || (t > b->g.params.max_ticks)) fail("bad tick", lineno);
      uint8_t *entry = b->log + ((size_t)slot * b->g.params.max_ticks + (t - 1u)) * b->log_stride;
      memset(entry, 0, b->log_stride);
      if (strcmp(tok[3], "NONE") == 0) entry[0] = PARLEY_LOG_NONE;
      else if (strcmp(tok[3], "MISSING") == 0) entry[0] = PARLEY_LOG_MISSING;
      else {
        uint8_t cmd_bytes[PARLEY_MAX_CMD_BYTES];
        const size_t len = unhex(tok[3], cmd_bytes, sizeof(cmd_bytes));
        if ((len == (size_t)-1) || (len > b->g.params.max_cmd_bytes)) fail("bad command", lineno);
        entry[0] = PARLEY_LOG_PRESENT;
        entry[1] = (uint8_t)(len & 0xFFu);
        entry[2] = (uint8_t)(len >> 8);
        memcpy(entry + PARLEY_LOG_HDR, cmd_bytes, len);
      }
    } else if ((strcmp(cmd, "honest") == 0) && (ntok == 3)) {
      if (!parse_onoff(tok[2], &e->honest)) fail("bad flag", lineno);
    } else if ((strcmp(cmd, "connected") == 0) && (ntok == 3)) {
      if (!parse_onoff(tok[2], &e->connected)) fail("bad flag", lineno);
    } else if ((strcmp(cmd, "forfeit") == 0) && (ntok == 3)) {
      if (!parse_onoff(tok[2], &e->forfeited)) fail("bad flag", lineno);
    } else if ((strcmp(cmd, "ack") == 0) && (ntok == 3)) {
      if (e->n_acks >= MAX_PKTS) fail("too many acks", lineno);
      const uint8_t idx = e->n_acks++;
      put(&b->pkts[slot][0][idx], tok[2], lineno);
      b->acks[slot][idx] = b->pkts[slot][0][idx].data;
      b->acks_len[slot][idx] = b->pkts[slot][0][idx].len;
    } else if ((strcmp(cmd, "sub") == 0) && (ntok == 3)) {
      if (strcmp(tok[2], "none") == 0) { e->ack_sub_idx = PARLEY_JUDGE_MAX_ACKS; continue; }
      const unsigned long v = strtoul(tok[2], NULL, 10);
      if (v >= e->n_acks) fail("sub index out of range", lineno);
      e->ack_sub_idx = (uint8_t)v;
    } else if ((strcmp(cmd, "ckpt") == 0) && (ntok == 3)) {
      if (e->n_ckpts >= MAX_PKTS) fail("too many checkpoints", lineno);
      const uint8_t idx = e->n_ckpts++;
      put(&b->pkts[slot][1][idx], tok[2], lineno);
      b->ckpts[slot][idx] = b->pkts[slot][1][idx].data;
      b->ckpts_len[slot][idx] = b->pkts[slot][1][idx].len;
    } else if ((strcmp(cmd, "snap") == 0) && (ntok == 3)) {
      if (e->n_snaps >= MAX_PKTS) fail("too many snapshots", lineno);
      const uint8_t idx = e->n_snaps++;
      put(&b->pkts[slot][2][idx], tok[2], lineno);
      b->snaps[slot][idx] = b->pkts[slot][2][idx].data;
      b->snaps_len[slot][idx] = b->pkts[slot][2][idx].len;
    } else if ((strcmp(cmd, "win") == 0) && (ntok == 3)) {
      if (e->n_used >= MAX_PKTS) fail("too many windows", lineno);
      const uint8_t idx = e->n_used++;
      put(&b->pkts[slot][3][idx], tok[2], lineno);
      b->wins[slot][idx] = b->pkts[slot][3][idx].data;
      b->wins_len[slot][idx] = b->pkts[slot][3][idx].len;
    } else if ((strcmp(cmd, "equiv") == 0) && (ntok == 4)) {
      put(&b->equiv[slot][0], tok[2], lineno);
      put(&b->equiv[slot][1], tok[3], lineno);
      e->equiv_w1 = b->equiv[slot][0].data; e->equiv_len1 = b->equiv[slot][0].len;
      e->equiv_w2 = b->equiv[slot][1].data; e->equiv_len2 = b->equiv[slot][1].len;
    } else if ((strcmp(cmd, "stall") == 0) && (ntok == 3)) {
      put(&b->stall[slot], tok[2], lineno);
      e->inbox.stall = b->stall[slot].data; e->inbox.stall_len = b->stall[slot].len;
    } else if ((strcmp(cmd, "iack") == 0) && (ntok == 3)) {
      put(&b->iack[slot], tok[2], lineno);
      e->inbox.ack = b->iack[slot].data; e->inbox.ack_len = b->iack[slot].len;
    } else if ((strcmp(cmd, "input") == 0) && (ntok == 4)) {
      if (e->n_posted >= MAX_PKTS) fail("too many posted inputs", lineno);
      const uint8_t idx = e->n_posted++;
      put(&b->posted_buf[slot][idx], tok[3], lineno);
      b->posted[slot][idx] = b->posted_buf[slot][idx].data;
      b->posted_tick[slot][idx] = (uint32_t)strtoul(tok[2], NULL, 10);
      b->posted_len[slot][idx] = b->posted_buf[slot][idx].len;
      e->posted_windows = b->posted[slot]; e->posted_lens = b->posted_len[slot]; e->posted_ticks = b->posted_tick[slot];
    } else if ((strcmp(cmd, "chal") == 0) && (ntok == 3)) {
      put(&b->chal[slot], tok[2], lineno);
      e->inbox.challenge = b->chal[slot].data; e->inbox.challenge_len = b->chal[slot].len;
    } else if ((strcmp(cmd, "order") == 0) && (ntok == 3)) {
      if (strcmp(tok[2], "NONE") == 0) e->inbox.order = PARLEY_INBOX_NONE;
      else if (strcmp(tok[2], "STALL_FIRST") == 0) e->inbox.order = PARLEY_INBOX_STALL_FIRST;
      else if (strcmp(tok[2], "CHALLENGE_FIRST") == 0) e->inbox.order = PARLEY_INBOX_CHALLENGE_FIRST;
      else fail("bad order", lineno);
    } else if ((strcmp(cmd, "witness") == 0) && (ntok == 3)) {
      put(&b->witness[slot], tok[2], lineno);
      e->witness_bits = b->witness[slot].data;
    } else if ((strcmp(cmd, "excused") == 0) && (ntok == 3)) {
      put(&b->excused[slot], tok[2], lineno);
      e->excused_bits = b->excused[slot].data;
    } else {
      fail("unknown directive", lineno);
    }
  }
  fclose(f);
  for (uint8_t i = 0u; i < b->g.num_players; i++) {
    parley_judge_player_evidence_t *e = &b->pl[i];
    /* the counts live in the evidence struct (incremented while parsing); wire the arrays */
    e->acks = b->acks[i]; e->ack_lens = b->acks_len[i];
    e->ckpts = b->ckpts[i]; e->ckpt_lens = b->ckpts_len[i];
    e->snaps = b->snaps[i]; e->snap_lens = b->snaps_len[i];
    e->used_windows = b->wins[i]; e->used_lens = b->wins_len[i];
  }
  b->c.claimed_log = b->log;
  b->c.log_stride = b->log_stride;
  b->c.players = b->pl;
}


int main(int argc, char **argv) {
  if (argc != 2) {
    fprintf(stderr, "usage: parley_judge_cli <case-file>\n");
    return 2;
  }
  static bundle_t b; /* large: the log and the packets */
  load(argv[1], &b);
  if (b.have_open == 0u) fail("no SessionOpen", 0);
  int st = PARLEY_OK;
  static uint8_t jmem[1u << 20u]; /* >= parley_judge_mem_size (held-checkpoint registry per player) */
  parley_judge_t *j = parley_judge_init(jmem, sizeof(jmem), &b.g, 2u, 4u, &st);
  if ((j == NULL) || (st != PARLEY_OK)) fail("judge init", 0);
  static uint8_t settled[PARLEY_MAX_PLAYERS * 1024u * (PARLEY_LOG_HDR + PARLEY_MAX_CMD_BYTES)];
  parley_judge_result_t r;
  memset(&r, 0, sizeof(r));
  r.settled_log = settled;
  r.log_stride = b.log_stride;
  if (b.timeout) {
    if (parley_judge_timeout_void(j, &r) != PARLEY_OK) fail("timeout void", 0);
  } else {
    const int rc = parley_judge_settle(j, &b.c, &r);
    if (rc == PARLEY_ERR_ARG) {
      uint8_t ep, ei;
      const parley_judge_evidence_kind_t ek = parley_judge_rejected_evidence(j, &ep, &ei);
      fprintf(stderr, "parley_judge_cli: unauthenticated or malformed evidence: kind %u, player %u, item %u\n", (unsigned)ek, ep, ei);
      return 2;
    }
    if (rc != PARLEY_OK) fail("settle", 0);
  }
  {
    static char text[1u << 20u];
    const size_t len = parley_judge_format_verdict(text, sizeof(text), &b.g, &b.c, &r);
    if (len >= sizeof(text)) fail("verdict text too long", 0);
    fwrite(text, 1u, len, stdout);
  }
  return 0;
}
