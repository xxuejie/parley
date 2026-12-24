/* SPDX-License-Identifier: Apache-2.0 */
/* Freestanding <stdlib.h> for the wasm32 build: what the vendored code declares. */
#ifndef PARLEY_WASM32_STDLIB_H
#define PARLEY_WASM32_STDLIB_H
#include <stddef.h>
void abort(void);
void exit(int status);
void *malloc(size_t n);
void *calloc(size_t n, size_t size); /* unused allocation-based API of vendored code */
void free(void *p);
#endif
