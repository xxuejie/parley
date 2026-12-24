/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Freestanding <string.h> for the wasm32 build (no libc sysroot): the five libc functions
 * the core uses. The embedder's runtime (Emscripten, WASI, a hand-written env module)
 * provides them; `make wasm` links a smoke module that leaves exactly these as imports.
 */
#ifndef PARLEY_WASM32_STRING_H
#define PARLEY_WASM32_STRING_H
#include <stddef.h>
void *memcpy(void *dest, const void *src, size_t n);
void *memmove(void *dest, const void *src, size_t n);
void *memset(void *s, int c, size_t n);
int memcmp(const void *s1, const void *s2, size_t n);
size_t strlen(const char *s);
#endif
