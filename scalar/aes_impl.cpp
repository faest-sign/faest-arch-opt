#include "aes.hpp"

#include <cassert>
#include <cstring>

#define KEYGEN_WIDTH 4

#include "../common/aes_utils.inc"

namespace faest
{

namespace scalar_aes
{

// Standard AES/Rijndael key expansion on 32-bit little-endian words.
// out has block_words * (num_rounds + 1) words.
inline void expand_key_words(uint32_t* out, const uint8_t* key, unsigned key_words,
                             unsigned block_words, unsigned num_rounds)
{
    auto load_word = [](const uint8_t* p) -> uint32_t
    {
        uint32_t w;
        memcpy(&w, p, 4);
        return w;
    };
    auto sub_word = [](uint32_t w) -> uint32_t
    {
        uint8_t b0 = sbox((uint8_t)(w & 0xff));
        uint8_t b1 = sbox((uint8_t)((w >> 8) & 0xff));
        uint8_t b2 = sbox((uint8_t)((w >> 16) & 0xff));
        uint8_t b3 = sbox((uint8_t)((w >> 24) & 0xff));
        return (uint32_t)b0 | ((uint32_t)b1 << 8) | ((uint32_t)b2 << 16) |
               ((uint32_t)b3 << 24);
    };
    auto rot_word = [](uint32_t w) -> uint32_t { return (w >> 8) | (w << 24); };

    for (unsigned k = 0; k < key_words; ++k) out[k] = load_word(&key[4 * k]);

    for (unsigned k = key_words; k < block_words * (num_rounds + 1); ++k)
    {
        uint32_t tmp = out[k - 1];
        if (k % key_words == 0)
        {
            tmp = sub_word(rot_word(tmp)) ^ aes_round_constants[(k / key_words) - 1];
        }
        if (key_words > 6 && (k % key_words) == 4)
        {
            tmp = sub_word(tmp);
        }
        out[k] = out[k - key_words] ^ tmp;
    }
}

} // namespace scalar_aes

template <secpar S>
ALWAYS_INLINE void aes_keygen_round(aes_keygen_state<S>* keygen_states, aes_round_keys<S>* aeses,
                                    size_t num_keys, size_t round)
{
    (void)keygen_states;

    // The vectorised backends generate round keys one round at a time in a
    // sliced layout. The scalar version just builds the whole schedule on the
    // first round it is asked for, reading the original key material that
    // aes_keygen_init already copied into aeses[].keys.
    constexpr size_t round_start = (S == secpar::s256) ? 2 : 1;
    if (round != round_start) return;

    constexpr unsigned key_words = secpar_to_bits(S) / 32;
    constexpr unsigned num_rounds = (unsigned)AES_ROUNDS<S>;

    for (size_t i = 0; i < num_keys; i += KEYGEN_WIDTH, aeses += KEYGEN_WIDTH)
    {
        size_t chunk_size = num_keys - i < KEYGEN_WIDTH ? num_keys - i : KEYGEN_WIDTH;
        for (size_t j = 0; j < chunk_size; ++j)
        {
            uint8_t keybytes[32];
            memset(keybytes, 0, sizeof(keybytes));
            memcpy(keybytes, &aeses[j].keys[0], secpar_to_bits(S) / 8);

            uint32_t words[4 * (14 + 1)];
            scalar_aes::expand_key_words(words, keybytes, key_words, 4, num_rounds);

            for (size_t r = 0; r <= num_rounds; ++r)
                memcpy(&aeses[j].keys[r], &words[r * 4], sizeof(block128));
        }
    }
}

// --- Rijndael-192 / Rijndael-256 key schedules and encrypt ----------------

static void expand_rijndael_words(uint32_t* words, const uint8_t* key, unsigned key_words,
                                  unsigned block_words, unsigned num_rounds)
{
    scalar_aes::expand_key_words(words, key, key_words, block_words, num_rounds);
}

void rijndael192_keygen(rijndael192_round_keys* round_keys, block192 key)
{
    round_keys->keys[0] = key;
    uint8_t keybytes[24];
    memcpy(keybytes, &key, 24);

    uint32_t words[6 * (12 + 1)];
    expand_rijndael_words(words, keybytes, 6, 6, 12);
    for (size_t r = 0; r <= 12; ++r)
        memcpy(&round_keys->keys[r], &words[r * 6], sizeof(block192));
}

void rijndael256_keygen(rijndael256_round_keys* round_keys, block256 key)
{
    round_keys->keys[0] = key;
    uint8_t keybytes[32];
    memcpy(keybytes, &key, 32);

    uint32_t words[8 * (14 + 1)];
    expand_rijndael_words(words, keybytes, 8, 8, 14);
    for (size_t r = 0; r <= 14; ++r)
        memcpy(&round_keys->keys[r], &words[r * 8], sizeof(block256));
}

static inline void cvt192_to_2x128_scalar(block128* out, const block192* in)
{
    memcpy(&out[0], &in->data[0], sizeof(block128));
    uint64_t hi = in->data[2];
    uint8_t b[16];
    memcpy(b, &hi, 8);
    memcpy(b + 8, &hi, 8);
    out[1] = block128::load(b);
}

// Scalar version of the avx2 rijndael192_rotate_rows_undo_128.
ALWAYS_INLINE void rijndael192_rotate_rows_undo_128_scalar(block128* s)
{
    static const uint8_t mask[16] = {0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0xff, 0xff,
                                     0x00, 0x00, 0x00, 0xff, 0x00, 0x00, 0x00, 0x00};
    static const uint8_t shuffle_b0[16] = {0, 1, 2, 11, 4, 5, 6, 7, 8, 9, 10, 3, 12, 13, 14, 15};
    static const uint8_t shuffle_b1[16] = {0, 1, 2, 11, 4, 5, 6, 7, 0, 1, 2, 11, 4, 5, 6, 7};

    uint8_t a[16], b[16], b0[16], b1[16];
    s[0].store(a);
    s[1].store(b);

    for (int i = 0; i < 16; ++i)
    {
        b0[i] = (mask[i] & 0x80) ? b[i] : a[i];
        b1[i] = (mask[i] & 0x80) ? a[i] : b[i];
    }

    uint8_t o0[16], o1[16];
    for (int i = 0; i < 16; ++i)
    {
        o0[i] = b0[shuffle_b0[i]];
        o1[i] = b1[shuffle_b1[i]];
    }
    s[0] = block128::load(o0);
    s[1] = block128::load(o1);
}

void rijndael192_encrypt_block(const rijndael192_round_keys* __restrict__ fixed_key,
                               block192* __restrict__ block)
{
    block192 xored_block = *block ^ fixed_key->keys[0];
    block128 state[2], round_key[2];
    cvt192_to_2x128_scalar(&state[0], &xored_block);

    for (size_t round = 1; round < RIJNDAEL_ROUNDS<secpar::s192>; ++round)
    {
        cvt192_to_2x128_scalar(&round_key[0], &fixed_key->keys[round]);
        rijndael192_rotate_rows_undo_128_scalar(&state[0]);
        state[0] = scalar_aes::aesenc(state[0], round_key[0]);
        state[1] = scalar_aes::aesenc(state[1], round_key[1]);
    }

    rijndael192_rotate_rows_undo_128_scalar(&state[0]);
    cvt192_to_2x128_scalar(&round_key[0], &fixed_key->keys[RIJNDAEL_ROUNDS<secpar::s192>]);
    state[0] = scalar_aes::aesenclast(state[0], round_key[0]);
    state[1] = scalar_aes::aesenclast(state[1], round_key[1]);

    memcpy(block, &state[0], sizeof(*block));
}

void rijndael192_round_function(const rijndael192_round_keys* __restrict__ round_keys,
                                block192* __restrict__ block, block192* __restrict__ after_sbox,
                                size_t round)
{
    block128 state[2], state_after_sbox[2], round_key[2];
    cvt192_to_2x128_scalar(&state[0], block);
    cvt192_to_2x128_scalar(&round_key[0], &round_keys->keys[round]);

    rijndael192_rotate_rows_undo_128_scalar(&state[0]);
    state_after_sbox[0] = scalar_aes::aesenclast(state[0], block128::set_zero());
    state_after_sbox[1] = scalar_aes::aesenclast(state[1], block128::set_zero());

    if (round < AES_ROUNDS<secpar::s192>)
    {
        state[0] = scalar_aes::aesenc(state[0], round_key[0]);
        state[1] = scalar_aes::aesenc(state[1], round_key[1]);
    }
    else
    {
        state[0] = state_after_sbox[0] ^ round_key[0];
        state[1] = state_after_sbox[1] ^ round_key[1];
    }

    memcpy(after_sbox, &state_after_sbox[0], sizeof(*after_sbox));
    memcpy(block, &state[0], sizeof(*block));
}

void rijndael256_round_function(const rijndael256_round_keys* __restrict__ round_keys,
                                block256* __restrict__ block, block256* __restrict__ after_sbox,
                                size_t round)
{
    block128 state[2], state_after_sbox[2], round_key[2];
    memcpy(&state[0], block, sizeof(*block));
    memcpy(&round_key[0], &round_keys->keys[round], sizeof(round_key));

    rijndael256_rotate_rows_undo_128(&state[0]);
    state_after_sbox[0] = scalar_aes::aesenclast(state[0], block128::set_zero());
    state_after_sbox[1] = scalar_aes::aesenclast(state[1], block128::set_zero());

    if (round < AES_ROUNDS<secpar::s256>)
    {
        state[0] = scalar_aes::aesenc(state[0], round_key[0]);
        state[1] = scalar_aes::aesenc(state[1], round_key[1]);
    }
    else
    {
        state[0] = state_after_sbox[0] ^ round_key[0];
        state[1] = state_after_sbox[1] ^ round_key[1];
    }

    memcpy(after_sbox, &state_after_sbox[0], sizeof(*after_sbox));
    memcpy(block, &state[0], sizeof(*block));
}

} // namespace faest
