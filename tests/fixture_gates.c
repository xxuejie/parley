/* SPDX-License-Identifier: Apache-2.0 */
/*
 * fixture_gates.c — production-mode fixture for `make check-strip`.
 * Uses both instrumentation macros; with neither PARLEY_CHECK_INVARIANTS nor
 * PARLEY_TRACE_TLA defined, its object code must be IDENTICAL to fixture_plain.c.
 */
#include "parley_base.h"

int parley_fixture_step(int x);

int parley_fixture_step(int x) {
  PARLEY_INVARIANT(x >= 0);
  PARLEY_TRACE(&x, "FixtureStep");
  int r = x + 1;
  PARLEY_INVARIANT(r > x);
  return r;
}
