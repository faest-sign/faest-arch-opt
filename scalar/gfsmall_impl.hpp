#ifndef GFSMALL_IMPL_HPP
#define GFSMALL_IMPL_HPP

// Scalar GF(16)-related helpers. Port of the avx2/aarch64 versions:
//   gf256_batch_compressed_gf16_inverse  -- 16-entry nibble LUT
//   compress_gf16_vector                 -- pack the low nibbles of 16 bytes into 8 bytes
//
// The LUT bytes are copied from the avx2 immediate pair
//   _mm_set_epi64x(0x020b0c0d0e030704, 0x090506080a0f0100)
// in memory order, so this table is exactly the one the SIMD backends use.

#include "block.hpp"
#include "util.hpp"

#include <cstring>

namespace faest
{

// bytes 0..15 of the avx2 lut operand, little-endian
static constexpr uint8_t kGf16InvLut[16] = {0x00, 0x01, 0x0f, 0x0a, 0x08, 0x06, 0x05, 0x09,
                                            0x04, 0x07, 0x03, 0x0e, 0x0d, 0x0c, 0x0b, 0x02};

inline block128 gf256_batch_compressed_gf16_inverse(block128 x)
{
    uint8_t in[16], out[16];
    x.store(in);
    for (int i = 0; i < 16; ++i) out[i] = kGf16InvLut[in[i] & 0x0f];
    return block128::load(out);
}

inline block128 compress_gf16_vector(block128 x)
{
    // FAEST_ASSERT that each byte only contains data in the lower nibble
    FAEST_ASSERT(x == (x & block128::set_64(0x0f0f0f0f0f0f0f0f, 0x0f0f0f0f0f0f0f0f)));

    // avx2: shuffle selects the even bytes of (x | x >> 4 within 16-bit lanes),
    // i.e. for each byte pair (b0 low, b1 high) -> (b0 | b0>>4 | b1<<4) & 0xff,
    // and zero-fills the upper 64 bits (shuffle index 0x80).
    uint8_t in[16], out[16];
    x.store(in);
    memset(out, 0, sizeof(out));
    for (int i = 0; i < 8; ++i)
        out[i] = (uint8_t)((in[2 * i] & 0x0f) | ((in[2 * i + 1] & 0x0f) << 4));

    block128 output = block128::load(out);

    // FAEST_ASSERT that the upper 64 bits are zero.
    FAEST_ASSERT(output.get_high64() == 0);
    return output;
}

} // namespace faest

#endif
