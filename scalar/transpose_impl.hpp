#ifndef TRANSPOSE_IMPL_HPP
#define TRANSPOSE_IMPL_HPP

// Scalar transposes, matching the avx2/aarch64 semantics:
//   transpose4x4_32   -- 4x4 matrix of 32-bit words
//   transpose4x2_32   -- 4x2 (rows) -> 2x4
//   transpose2x2_64   -- 2x2 of 64-bit words
//   transpose2x2_128  -- 2x2 of 128-bit halves (two block256 in, two block256 out)
//
// Semantics are taken from the avx2 implementation (unpacks / permutes), and the
// scalar versions below reproduce the same word movement with explicit indexing.

#include "../block.hpp"
#include "util.hpp"

#include <cstring>

namespace faest
{

ALWAYS_INLINE void transpose4x4_32(block128* output, const block128* input)
{
    // input[i] holds a_i b_i c_i d_i (4 32-bit columns),
    // output[j] = a_j b_j c_j d_j column j.
    uint32_t out[4][4];
    for (int c = 0; c < 4; ++c)
        for (int r = 0; r < 4; ++r) out[c][r] = input[r].data[c];
    for (int c = 0; c < 4; ++c) memcpy(output[c].data, out[c], sizeof(out[c]));
}

ALWAYS_INLINE void transpose4x2_32(block128* output, block128 input0, block128 input1)
{
    // avx2: shuffle_2x4xepi32(x, y, 0x88) -> [x[0], x[2], y[0], y[2]] (a0 b0 c0 d0)
    //       shuffle_2x4xepi32(x, y, 0xdd) -> [x[1], x[3], y[1], y[3]] (a1 b1 c1 d1)
    output[0].data[0] = input0.data[0];
    output[0].data[1] = input0.data[2];
    output[0].data[2] = input1.data[0];
    output[0].data[3] = input1.data[2];
    output[1].data[0] = input0.data[1];
    output[1].data[1] = input0.data[3];
    output[1].data[2] = input1.data[1];
    output[1].data[3] = input1.data[3];
}

ALWAYS_INLINE block256 transpose2x2_64(block256 input)
{
    // avx2: _mm256_permute4x64_epi64(input, 0xd8)
    // lanes as 64-bit: [a, b, c, d] -> [a, c, b, d]
    const uint64_t* in = reinterpret_cast<const uint64_t*>(input.data);
    uint64_t out[4] = {in[0], in[2], in[1], in[3]};
    block256 r;
    memcpy(r.data, out, sizeof(out));
    return r;
}

ALWAYS_INLINE void transpose2x2_128(block256* output, block256 input0, block256 input1)
{
    output[0].data[0] = input0.data[0];
    output[0].data[1] = input1.data[0];
    output[1].data[0] = input0.data[1];
    output[1].data[1] = input1.data[1];
}

} // namespace faest

#endif
