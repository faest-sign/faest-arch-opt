// Scalar implementation of the transpose_secpar helpers.
// Included from transpose_secpar.hpp for non-AVX2, non-aarch64 targets.
//
// The AVX2/aarch64 versions use zip/unpack instructions to interleave two
// block256s in 2^i-byte granularity. The scalar version does the same thing
// with explicit byte copying.

#include "../constants.hpp"
#include "../transpose.hpp"
#include "../util.hpp"

#include <cassert>
#include <cstring>

namespace faest
{

template <secpar S> constexpr size_t TRANSPOSE_BITS_COLS_SHIFT = 8;
template <> constexpr inline size_t TRANSPOSE_BITS_COLS_SHIFT<secpar::s128> = 7;

template <secpar S> constexpr size_t TRANSPOSE_BITS_COLS = (1 << TRANSPOSE_BITS_COLS_SHIFT<S>);

#define TRANSPOSE_CHUNK_SHIFT 4
#define TRANSPOSE_CHUNK_SIZE (1 << TRANSPOSE_CHUNK_SHIFT)

namespace scalar_detail
{

// zip1/zip2 of two 16-byte vectors at granularity g bytes (g in {1,2,4,8}).
static ALWAYS_INLINE void zip_bytes(const uint8_t* a, const uint8_t* b, uint8_t* out1,
                                    uint8_t* out2, size_t g)
{
    size_t chunks = 16 / g;          // chunks per 16-byte half
    size_t half = chunks / 2;        // chunks in the low half
    // AVX2 unpacklo/hi and NEON zip work independently per 128-bit lane.
    for (size_t lane = 0; lane < 2; ++lane)
    {
        const uint8_t* la = a + 16 * lane;
        const uint8_t* lb = b + 16 * lane;
        uint8_t* lo = out1 + 16 * lane;
        uint8_t* hi = out2 + 16 * lane;
        for (size_t k = 0; k < half; ++k)
        {
            memcpy(lo + 2 * k * g, la + k * g, g);
            memcpy(lo + (2 * k + 1) * g, lb + k * g, g);
            memcpy(hi + 2 * k * g, la + (k + half) * g, g);
            memcpy(hi + (2 * k + 1) * g, lb + (k + half) * g, g);
        }
    }
}

static ALWAYS_INLINE void zip_block256(const block256& x, const block256& y, block256& out0,
                                       block256& out1, size_t g)
{
    uint8_t xa[32], ya[32], o0[32], o1[32];
    memcpy(xa, x.data, 32);
    memcpy(ya, y.data, 32);
    zip_bytes(xa, ya, o0, o1, g);
    memcpy(out0.data, o0, 32);
    memcpy(out1.data, o1, 32);
}

} // namespace scalar_detail

template <secpar S>
static ALWAYS_INLINE void transposeVxN_8_chunk(block256* __restrict__ matrix,
                                               unsigned char* __restrict__ output_mat,
                                               unsigned int i_start, unsigned int i, size_t j_chunk)
{
    size_t bit = 1 << (i % TRANSPOSE_BITS_COLS_SHIFT<S>);
    j_chunk = rotate_left(j_chunk, i_start, TRANSPOSE_BITS_COLS_SHIFT<S>);

    for (size_t j_unrotated = 0; j_unrotated < TRANSPOSE_CHUNK_SIZE; ++j_unrotated)
    {
        size_t j_in_chunk = rotate_left(j_unrotated, i_start, TRANSPOSE_BITS_COLS_SHIFT<S>);

        // Iterate over all indexes with bit i cleared.
        if (j_in_chunk & bit)
            continue;

        size_t j = j_chunk + j_in_chunk;

        block256 x = matrix[j];
        block256 y = matrix[j + bit];
        block256 out[2];
        if (i == 7)
            transpose2x2_128(&out[0], x, y);
        else
            scalar_detail::zip_block256(x, y, out[0], out[1], (size_t)1 << (i - 3));

        if (i < 7)
        {
            matrix[j] = out[0];
            matrix[j + bit] = out[1];
        }
        else
        {
            // Write out the final result, after fixing up the order of the blocks.
            j = rotate_right(j, 8, TRANSPOSE_BITS_COLS_SHIFT<S>);

            // Bit reverse in positions [3, 7), matching the unpack-based versions.
            size_t reverse_mask = 0xf << (TRANSPOSE_BITS_COLS_SHIFT<S> - 5);
            size_t shift2_mask = 0xc << (TRANSPOSE_BITS_COLS_SHIFT<S> - 5);
            size_t shift1_mask = 0xa << (TRANSPOSE_BITS_COLS_SHIFT<S> - 5);
            size_t reversed = j & reverse_mask;
            reversed = ((reversed & shift2_mask) >> 2) | ((reversed << 2) & shift2_mask);
            reversed = ((reversed & shift1_mask) >> 1) | ((reversed << 1) & shift1_mask);
            j = (j & ~reverse_mask) | reversed;

            // Remove padding that was added for case 192.
            size_t used_bytes = S == secpar::s192 ? sizeof(block192) : sizeof(block256);
            memcpy(output_mat + j * used_bytes, &out[0], used_bytes);
            memcpy(output_mat + (j + TRANSPOSE_BITS_COLS<S> / 2) * used_bytes, &out[1], used_bytes);
        }
    }
}

} // namespace faest
