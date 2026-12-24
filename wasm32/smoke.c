/* SPDX-License-Identifier: Apache-2.0 */
/* Link smoke test for the wasm32 build: every public entry point is referenced so the
 * archive's internal symbols must all resolve; only the five libc functions may remain. */
#include "parley.h"
#include "parley_judge.h"
int parley_wasm32_smoke(void);
int parley_wasm32_smoke(void) {
  parley_config_t c; parley_genesis_t g; int st = 0; parley_judge_result_t r;
  for (unsigned i = 0; i < sizeof(c); i++) ((unsigned char *)&c)[i] = 0;
  for (unsigned i = 0; i < sizeof(g); i++) ((unsigned char *)&g)[i] = 0;
  for (unsigned i = 0; i < sizeof(r); i++) ((unsigned char *)&r)[i] = 0;
  int x = parley_config_validate(&c);
  x += (int)parley_channel_mem_size(&c);
  uint8_t mem[64];
  parley_channel_t *ch = parley_channel_init(mem, sizeof(mem), &c, &g, mem, NULL, NULL, &st);
  if (ch != NULL) {
    x += parley_channel_advance_tick(ch, mem, 0) + parley_channel_publish_stall(ch, 0) +
         parley_channel_push_input(ch, mem, 1) + parley_channel_send_heartbeat(ch) + parley_channel_fetch_inbox(ch);
    uint8_t to, cls, buf[8]; size_t len;
    x += parley_channel_poll_tx(ch, &to, (parley_delivery_t *)&cls, buf, sizeof(buf), &len);
    parley_event_t ev; x += parley_channel_poll_event(ch, &ev);
    parley_channel_view_t v; parley_channel_inspect(ch, &v);
    x += parley_channel_recv(ch, 0, PARLEY_DELIVERY_UNRELIABLE, buf, 1);
  }
  parley_judge_t *j = parley_judge_init(mem, sizeof(mem), &g, 2, 4, &st);
  if (j != NULL) { x += parley_judge_settle(j, NULL, &r) + parley_judge_timeout_void(j, &r); }
  x += (int)parley_judge_state_str(PARLEY_JUDGE_OPEN)[0] + (int)PARLEY_ABI_VERSION;
  return x + (int)g.num_players;
}
