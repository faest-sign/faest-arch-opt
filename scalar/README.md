# Scalar FAEST backend for Xtensa (ESP32-S3)

The NUT-501 post-quantum half needs the VOLE-in-the-Head proof system from
`faest-arch-opt`. That library ships two architecture backends — `avx2/` and
`aarch64/` — and `#error "unsupported architecture"` otherwise. There is no
scalar fallback.

This directory is a **portable C++ fallback** that compiles for Xtensa
(ESP32-S3), plus the small change to select it.

## What is required

`faest-arch-opt` includes one implementation header per architecture for seven
areas:

| area | header | what the scalar version does |
|---|---|---|
| `block` | `block_impl.hpp` | 128/192/256-bit block load/store, xor, and, or, add32, clmul emulated via 64x64 carry-less multiply |
| `constants` | `constants_impl.hpp` | four size constants; identical to the other backends |
| `gfsmall` | `gfsmall_impl.hpp` | GF(16) inverse LUT + nibble compression, table-driven |
| `polynomials` | `polynomials_impl.hpp` | 32-bit word shift by 1 and by 8, across chunks |
| `transpose` | `transpose_impl.hpp` | 4x4 / 4x2 32-bit transposes, 2x2 64/128-bit transposes |
| `transpose_secpar` | `transpose_secpar_impl.hpp` | byte-matrix transposes for secpar blocks |
| `aes` | `aes_impl.hpp` + `aes_impl.cpp` | AES round function, key expansion, fixed-key Rijndael-CTR, AES-CTR PRG |

The last is the bulk of the work: the x86 backend leans on AES-NI
(`_mm_aesenc_si128`) and VAES. On Xtensa it must be a software AES (T-tables or
computed S-box) plus the key schedule and CTR loops.

## Status

Work in progress. The plan is to land this as a patch against the pinned
`faest-arch-opt` commit, then measure the NUT-501 prove/verify path on the
ESP32-S3.

Not audited. Not a constant-time claim. A scalar fallback is for measurement
first, and any production use would need side-channel review.
