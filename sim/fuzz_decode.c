/* SPDX-License-Identifier: Apache-2.0 */
/*
 * fuzz_decode.c — libFuzzer harnesses for every decoder and the frame.
 *   clang -fsanitize=fuzzer,address,undefined -O1 -g -Iinclude -Isrc -Iextern/secp256k1/include \
 *         sim/fuzz_decode.c src/parley_codec.c src/parley_crypto.c <vendor objects> -o fuzz_decode
 * Every decoder is driven with arbitrary bytes; the harness asserts only the contracts the
 * decoders promise (never crash, outputs untouched on failure, outputs consistent on success).
 */
#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "parley_codec.h"

static const uint8_t kSid[32] = {1u};

static void fill(uint8_t *p, size_t n, uint8_t v) { for (size_t i = 0u; i < n; i++) p[i] = v; }

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size > 1500u) return 0;
  uint8_t sid[32];
  parley_input_window_t w;
  parley_snapshot_t s;
  parley_checkpoint_t c, c0;
  parley_ack_msg_t a;
  parley_stall_msg_t st;
  parley_genesis_t g;
  uint8_t s1[65], s2[65], sig[65];

  memcpy(sid, kSid, 32u);
  if (size >= 32u) memcpy(sid, data, 32u); /* arbitrary expected session id */

  (void)parley_decode_frame(data, size, &(uint8_t){0}, &(const uint8_t *){NULL}, &(size_t){0});

  fill((uint8_t *)&c, sizeof(c), 0x5Au);
  memcpy(&c0, &c, sizeof(c));
  if (parley_decode_checkpoint(data, size, &c, sig) != 0) assert(memcmp(&c, &c0, sizeof(c)) == 0);
  else assert(c.num_players >= 1u && c.num_players <= PARLEY_MAX_PLAYERS && c.is_final <= 1u);

  fill((uint8_t *)&a, sizeof(a), 0x5Au);
  if (parley_decode_ack(data, size, &a, sig) == 0) assert((a.flags & ~(uint8_t)3u) == 0u);

  fill((uint8_t *)&w, sizeof(w), 0x5Au);
  if (parley_decode_input_window(data, size, sid, &w, sig) == 0) assert(w.count >= 1u && w.payload_len <= PARLEY_MAX_WINDOW_BYTES);

  fill((uint8_t *)&s, sizeof(s), 0x5Au);
  if (parley_decode_snapshot(data, size, sid, &s, sig) == 0) assert(s.stalled <= 1u);

  fill((uint8_t *)&st, sizeof(st), 0x5Au);
  if (parley_decode_stall(data, size, &st, s1, s2) == 0) assert(st.ckpt.chunk == st.k_due);

  fill((uint8_t *)&g, sizeof(g), 0x5Au);
  if (parley_decode_session_open(data, size, &g) == 0) assert(g.num_players >= 1u && g.num_players <= PARLEY_MAX_PLAYERS);
  return 0;
}
