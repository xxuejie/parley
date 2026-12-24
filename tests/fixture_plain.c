/* SPDX-License-Identifier: Apache-2.0 */
/*
 * fixture_plain.c — production-mode reference for `make check-strip`.
 * Same shape as fixture_gates.c but with NO instrumentation; must compile to
 * identical .text when the gates are undefined (checked at -O0 and -O2).
 */
int parley_fixture_step(int x);

int parley_fixture_step(int x) {
  int r = x + 1;
  return r;
}
