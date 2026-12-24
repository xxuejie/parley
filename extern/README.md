# extern/ — vendored, audited crypto primitives (never hand-rolled)

Two pinned upstream trees, never edited by hand:

- Both are **git submodules** with their commits recorded in the index, so a fresh clone needs
  `git submodule update --init --recursive` — the Makefile says exactly that if one is missing.
  `secp256k1/` pins upstream tag `v0.8.0`. To bump: `git -C extern/secp256k1 checkout <tag>` and
  `git add extern/secp256k1`. The Makefile compiles three of its translation units directly.
- `xkcp/` is a git submodule too (the Keccak Code Package: Keccak-256). Bump it the same way.

Submodule code is compiled with its own upstream-recommended flags (`CFLAGS_VENDOR` in the
Makefile: upstream warnings, not our TigerStyle `-pedantic` set). We never modify it; we gain assurance over it
through sanitizers, known-answer vectors (`tests/test_crypto.c`), and (later) ACSL stubs
for Frama-C. `src/parley_crypto.c` is the only TU that calls into it, and it includes
**no** karamel header — just six verbatim prototypes of the verified core functions.

## secp256k1/ — Bitcoin Core `libsecp256k1` v0.8.0 (MIT), git submodule
- Upstream: https://github.com/bitcoin-core/secp256k1 — tag `v0.8.0`, commit
  `6e2c8bc4ecdc6e71dbe7a368f360d8d453ce435d`, checked out in full (the other modules and the
  test/bench sources come along but are never compiled; `COPYING` is upstream's).
- Files compiled: `src/secp256k1.c` (+ its private headers), `src/precomputed_ecmult.c`,
  `src/precomputed_ecmult_gen.c`, against `include/`.
- Modules enabled: **recovery** only (`-DSECP256K1_ENABLE_MODULE_RECOVERY
  -DENABLE_MODULE_RECOVERY`).
- Build: 3 translation units with `-Iinclude -Isrc`. The runtime context is 216 bytes
  (`secp256k1_context_preallocated_size`); the large tables are static const data
  (~1 MB) in `precomputed_ecmult.c`.
- Used for: 65-byte recoverable ECDSA (`r||s||v`) over 32-byte SHA-256 digests — native
  `ecrecover`-equivalent verification, EVM-compatible.

## xkcp/ — the Keccak Code Package (Keccak Team), git submodule
- Upstream: https://github.com/XKCP/XKCP — the Keccak Team's reference *and* optimised
  implementations of Keccak, continuously maintained (AVX-2/AVX-512 lanes, ARM SHA3, ...).
  Pinned commit recorded in the index; the checkout is read-only for us.
- Files compiled: `lib/high/Keccak/KeccakSponge.c` (the incremental sponge over
  Keccak-f[1600]) and one permutation implementation, `lib/low/KeccakP-1600/plain-64bits/
  KeccakP-1600-opt64.c` natively (`plain-32bits-inplace/KeccakP-1600-inplace32BI.c` for
  `wasm32`). `vendor-config/xkcp/config.h` selects the KeccakP-1600 path (XKCP's own build
  generates an equivalent file). Licence: CC0 / public domain (see `xkcp/LICENSE`).
- Used for: **Keccak-256** everywhere a digest is taken — the domain-separated message
  digests that get signed (`Keccak-256("PARLEY/V1/" || kind || body)`), the cumulative
  commitment chain `C_p(k)`, and session/config hashes. Parameters: rate 1088 bits (136
  bytes), capacity 512, **original Keccak padding `0x01`** — Ethereum's `keccak256`, *not*
  FIPS 202 SHA3-256 (suffix `0x06`). The EVM `keccak256` precompile is the cheapest hash
  on-chain (30 + 6 gas/word vs 60 + 12 for SHA-2), so Judge, zkVM and clients all agree on it.
- Not compiled: the SHA-3/SHAKE, KangarooTwelve, TurboSHAKE, Xoodyak, Kravatte families and
  the parallel (timesN) permutations in the repository. If a second hash is ever needed it
  will be BLAKE2b/BLAKE3, not SHA-2.

## Why these
- `libsecp256k1`: constant-time, audited, used by Bitcoin Core; preallocated context (zero
  malloc); recovers the signer's pubkey from a signature (what the EVM Judge does).
- XKCP: the permutation designers' own code, the implementation Ethereum's ecosystem ports;
  original-Keccak padding available directly (verified HACL* exposes only the FIPS 202 and
  SHAKE suffixes).
