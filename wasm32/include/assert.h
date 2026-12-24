/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding <assert.h> for the wasm32 build: assertions are no-ops (NDEBUG semantics). */
#ifndef PARLEY_WASM32_ASSERT_H
#define PARLEY_WASM32_ASSERT_H
#define assert(x) ((void)0)
#endif
