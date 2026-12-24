/* SPDX-License-Identifier: Apache-2.0 */
/*
 * XKCP feature selection for parley: only the Keccak-f[1600] permutation (the sponge over it
 * lives in lib/high/Keccak/KeccakSponge.c; the permutation implementation is chosen by the
 * Makefile: plain-64bits/opt64 on 64-bit targets, plain-32bits-inplace/inplace32BI on wasm32).
 * XKCP's own build system generates an equivalent config.h.
 */
#define XKCP_has_KeccakP1600
