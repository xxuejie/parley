#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# check_strip.sh — CI gate for the instrumentation macro gates.
#
# Compiles tests/fixture_gates.c (uses PARLEY_INVARIANT / PARLEY_TRACE) and
# tests/fixture_plain.c (same shape, no instrumentation) in PRODUCTION mode
# (neither PARLEY_CHECK_INVARIANTS nor PARLEY_TRACE_TLA defined), with both
# -O0 (worst case for residual code) and -O2, and requires:
#   1. no instrumentation symbol referenced in the gated object, and
#   2. byte-identical .text disassembly.
#
# Usage: scripts/check_strip.sh <CC> <CFLAGS...>
set -eu

CC=$1
shift
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

disasm() { # <obj>
  objdump -d --no-show-raw-insn -j .text "$1" | grep -v -E 'file format|: file'
}

fail=0
for opt in -O0 -O2; do
  "$CC" $opt "$@" -Isrc -c -o "$TMP/gates.o" tests/fixture_gates.c
  "$CC" $opt "$@" -c -o "$TMP/plain.o" tests/fixture_plain.c

  if nm "$TMP/gates.o" | grep -E 'parley_invariant_failed_|parley_trace_emit_'; then
    echo "FAIL [$CC $opt]: instrumentation symbol referenced in production object" >&2
    fail=1
    continue
  fi
  if ! diff <(disasm "$TMP/plain.o") <(disasm "$TMP/gates.o") > "$TMP/diff.txt"; then
    echo "FAIL [$CC $opt]: .text differs with vs. without instrumentation gates" >&2
    cat "$TMP/diff.txt" >&2
    fail=1
    continue
  fi
  echo "check-strip [$CC $opt]: OK (.text identical, no instrumentation symbols)"
done
exit "$fail"
