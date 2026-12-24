/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding <stdio.h> for the wasm32 build: referenced only by the vendored code's unreachable
 * "incomplete match" diagnostics, which the build turns into no-ops (KRML_HOST_EPRINTF). */
#ifndef PARLEY_WASM32_STDIO_H
#define PARLEY_WASM32_STDIO_H
#include <stddef.h>
typedef struct FILE FILE;
extern FILE *stderr;
int fprintf(FILE *f, const char *fmt, ...);
int printf(const char *fmt, ...); /* libsecp256k1's (never enabled) DEBUG_PRINT helpers */
#endif
