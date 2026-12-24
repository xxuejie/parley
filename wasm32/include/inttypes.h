/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding <inttypes.h> for the wasm32 build (the compiler's <stdint.h> + PRI macros). */
#ifndef PARLEY_WASM32_INTTYPES_H
#define PARLEY_WASM32_INTTYPES_H
#include <stdint.h>
#define PRId8 "d"
#define PRId16 "d"
#define PRId32 "d"
#define PRId64 "lld"
#define PRIi32 "i"
#define PRIi64 "lli"
#define PRIu8 "u"
#define PRIu16 "u"
#define PRIu32 "u"
#define PRIu64 "llu"
#define PRIx32 "x"
#define PRIx64 "llx"
#define PRIX32 "X"
#define PRIX64 "llX"
#define PRIo32 "o"
#define PRIo64 "llo"
#endif
