#ifndef AES_IMPL_HPP
#define AES_IMPL_HPP

// Scalar (portable) AES / Rijndael backend for targets without AES-NI or NEON.
// Implements the same interface as avx2/aes_impl.hpp and aarch64/aes_impl.hpp.
//
// AES round / ShiftRows / SubBytes / MixColumns operate on the standard
// column-major 16-byte state layout used by AES-NI: byte 4*c+r is row r,
// column c.

#include <cassert>
#include <cstring>
#include <inttypes.h>

#include "../aes_defs.hpp"
#include "../constants.hpp"
#include "../transpose.hpp"
#include "../util.hpp"

namespace faest
{

namespace scalar_aes
{

// --- GF(2^8) helpers -------------------------------------------------------
inline uint8_t rotl8(uint8_t x, int n) { return (uint8_t)((x << n) | (x >> (8 - n))); }

// multiply by 2 in GF(2^8) modulo x^8+x^4+x^3+x+1 (0x1b)
inline uint8_t xtime(uint8_t x) { return (uint8_t)((x << 1) ^ ((x >> 7) * 0x1b)); }

inline uint8_t gf_mul(uint8_t a, uint8_t b)
{
    uint8_t p = 0;
    for (int i = 0; i < 8; ++i)
    {
        if (b & 1) p ^= a;
        a = xtime(a);
        b >>= 1;
    }
    return p;
}

inline uint8_t gf_inv(uint8_t a)
{
    if (a == 0) return 0;
    // a^254 via square-and-multiply
    uint8_t result = 1, base = a;
    uint8_t e = 254;
    while (e)
    {
        if (e & 1) result = gf_mul(result, base);
        base = gf_mul(base, base);
        e >>= 1;
    }
    return result;
}

inline uint8_t sbox_byte(uint8_t a)
{
    uint8_t t = gf_inv(a);
    uint8_t r = t;
    for (int i = 1; i < 5; ++i) r ^= rotl8(t, i);
    return (uint8_t)(r ^ 0x63);
}

inline const uint8_t* sbox_table()
{
    static uint8_t table[256];
    static bool built = false;
    if (!built)
    {
        for (int i = 0; i < 256; ++i) table[i] = sbox_byte((uint8_t)i);
        built = true;
    }
    return table;
}

inline uint8_t sbox(uint8_t a) { return sbox_table()[a]; }

// --- AES round primitives on a 16-byte state (column-major) ----------------
inline void sub_bytes(uint8_t* s)
{
    for (int i = 0; i < 16; ++i) s[i] = sbox(s[i]);
}

inline void shift_rows(uint8_t* s)
{
    // row r is shifted left by r positions: new[4*c+r] = old[4*((c+r)%4)+r]
    uint8_t t[16];
    for (int c = 0; c < 4; ++c)
        for (int r = 0; r < 4; ++r) t[4 * c + r] = s[4 * ((c + r) & 3) + r];
    memcpy(s, t, 16);
}

inline void mix_columns(uint8_t* s)
{
    for (int c = 0; c < 4; ++c)
    {
        uint8_t* col = s + 4 * c;
        uint8_t a = col[0], b = col[1], cc = col[2], d = col[3];
        uint8_t sum = a ^ b ^ cc ^ d;
        uint8_t r0 = (uint8_t)(a ^ sum ^ xtime((uint8_t)(a ^ b)));
        uint8_t r1 = (uint8_t)(b ^ sum ^ xtime((uint8_t)(b ^ cc)));
        uint8_t r2 = (uint8_t)(cc ^ sum ^ xtime((uint8_t)(cc ^ d)));
        uint8_t r3 = (uint8_t)(d ^ sum ^ xtime((uint8_t)(d ^ a)));
        col[0] = r0;
        col[1] = r1;
        col[2] = r2;
        col[3] = r3;
    }
}

// full AES "enc" round: SubBytes, ShiftRows, MixColumns, AddRoundKey
inline block128 aesenc(block128 state, block128 round_key)
{
    uint8_t s[16], k[16];
    state.store(s);
    round_key.store(k);
    sub_bytes(s);
    shift_rows(s);
    mix_columns(s);
    for (int i = 0; i < 16; ++i) s[i] ^= k[i];
    return block128::load(s);
}

// full AES "enclast" round: SubBytes, ShiftRows, AddRoundKey
inline block128 aesenclast(block128 state, block128 round_key)
{
    uint8_t s[16], k[16];
    state.store(s);
    round_key.store(k);
    sub_bytes(s);
    shift_rows(s);
    for (int i = 0; i < 16; ++i) s[i] ^= k[i];
    return block128::load(s);
}

} // namespace scalar_aes

template <secpar S, size_t num_keys, uint32_t num_blocks>
void aes_keygen_impl(aes_round_keys<S>* aeses, const block_secpar<S>* keys, block128* output);

void rijndael192_encrypt_block(const rijndael192_round_keys* __restrict__ fixed_key,
                               block192* __restrict__ block);

template <secpar S>
inline void aes_round_function(const aes_round_keys<S>* __restrict__ round_keys,
                               block128* __restrict__ block, block128* __restrict__ after_sbox,
                               size_t round)
{
    block128 state = *block;
    block128 state_after_sbox = scalar_aes::aesenclast(state, block128::set_zero());
    *after_sbox = state_after_sbox;

    if (round < AES_ROUNDS<S>)
        state = scalar_aes::aesenc(state, round_keys->keys[round]);
    else
        state = state_after_sbox ^ round_keys->keys[round];
    *block = state;
}

template <secpar S>
ALWAYS_INLINE void aes_round(const aes_round_keys<S>* aeses, block128* state, size_t num_keys,
                             size_t evals_per_key, size_t round)
{
    for (size_t i = 0; i < num_keys * evals_per_key; ++i)
    {
        if (round == 0)
            state[i] = state[i] ^ aeses[i / evals_per_key].keys[round];
        else if (round < AES_ROUNDS<S>)
            state[i] = scalar_aes::aesenc(state[i], aeses[i / evals_per_key].keys[round]);
        else
            state[i] = scalar_aes::aesenclast(state[i], aeses[i / evals_per_key].keys[round]);
    }
}

// Rijndael-256 rotate-rows-undo: swap bytes between 128-bit halves according to
// the blend mask, then permute within each half (same as the AVX2 version).
ALWAYS_INLINE void rijndael256_rotate_rows_undo_128(block128* s)
{
    static const uint8_t blend_mask[16] = {0x00, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff,
                                           0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff};
    static const uint8_t perm[16] = {0, 1, 6, 7, 4, 5, 10, 11, 8, 9, 14, 15, 12, 13, 2, 3};

    uint8_t a[16], b[16], b0[16], b1[16];
    s[0].store(a);
    s[1].store(b);

    for (int i = 0; i < 16; ++i)
    {
        // mask byte == 0xff -> take from the other vector
        b0[i] = blend_mask[i] ? b[i] : a[i];
        b1[i] = blend_mask[i] ? a[i] : b[i];
    }

    uint8_t o0[16], o1[16];
    for (int i = 0; i < 16; ++i)
    {
        o0[i] = b0[perm[i]];
        o1[i] = b1[perm[i]];
    }
    s[0] = block128::load(o0);
    s[1] = block128::load(o1);
}

ALWAYS_INLINE void rijndael256_round(const rijndael256_round_keys* round_keys, block256* state,
                                     size_t num_keys, size_t evals_per_key, size_t round)
{
    for (size_t i = 0; i < num_keys * evals_per_key; ++i)
    {
        block128 s[2], round_key[2];
        memcpy(&s[0], &state[i], sizeof(block256));
        memcpy(&round_key[0], &round_keys[i / evals_per_key].keys[round], sizeof(block256));

        if (round == 0)
        {
            s[0] = s[0] ^ round_key[0];
            s[1] = s[1] ^ round_key[1];
        }
        else if (round < AES_ROUNDS<secpar::s256>)
        {
            rijndael256_rotate_rows_undo_128(&s[0]);
            s[0] = scalar_aes::aesenc(s[0], round_key[0]);
            s[1] = scalar_aes::aesenc(s[1], round_key[1]);
        }
        else
        {
            rijndael256_rotate_rows_undo_128(&s[0]);
            s[0] = scalar_aes::aesenclast(s[0], round_key[0]);
            s[1] = scalar_aes::aesenclast(s[1], round_key[1]);
        }

        memcpy(&state[i], &s[0], sizeof(block256));
    }
}

#include "../common/aes_impl.inc"

} // namespace faest

#endif
