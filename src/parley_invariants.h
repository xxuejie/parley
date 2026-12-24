/* SPDX-License-Identifier: Apache-2.0 */
/*
 * parley_invariants.h — C mirrors of the ParleyChannel.tla invariants (checked at runtime
 * by the DST builds). With PARLEY_CHECK_INVARIANTS defined, parley_channel.c asserts these after
 * every state-machine step through PARLEY_INVARIANT(); in production the call sites are
 * unevaluated and this TU compiles to nothing (see parley_invariants.c).
 *
 * Each predicate names the TLA+ definition it mirrors. Predicates only read state that
 * exists in production. Whole-system invariants that span several participants (the
 * Judge's settled log vs. every client's `sent`) are checked by the DST composition in
 * sim/parley_invariants_sys.c; this file holds the single-instance ones.
 */
#ifndef PARLEY_INVARIANTS_H
#define PARLEY_INVARIANTS_H

#include "parley_channel.h"

/* Init: the state right after parley_channel_init (spec Init). */
int parley_inv_init_state(const parley_channel_t *ch);

/* TypeOK (single-instance part): all fields in their domains. */
int parley_inv_type_ok(const parley_channel_t *ch);

/* Ring/bookkeeping consistency after any step. */
int parley_inv_rings_ok(const parley_channel_t *ch);

/* Step invariants (mirror the spec's implicit state constraints after any Next action):
 *   server: canon_log decided (not NONE) exactly for ticks <= server_tick;
 *           k_last[p] <= last_ckpt_chunk; stalled[p] => server_tick > T_allow(k_last[p])
 *   client: sent PRESENT exactly for ticks <= send_tick; receipted/cum_present bits only for
 *           decided ticks; k_acked's chunk covers last_ckpt_tick
 */
int parley_inv_step_ok(const parley_channel_t *ch);

#endif /* PARLEY_INVARIANTS_H */
