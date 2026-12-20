#ifndef POLYNOMIALS_IMPL_HPP
#define POLYNOMIALS_IMPL_HPP

// Scalar versions of the two chunked bit/byte shift helpers used by the
// Karatsuba polynomial multiplication. Equivalent to avx2/aarch64 versions:
// the whole chunks*128-bit word is shifted left by 1 bit / by 1 byte.

namespace faest
{

namespace detail
{

inline void poly_shift_left_1(clmul_block* x, size_t chunks)
{
    uint32_t carry = 0;
    for (size_t i = 0; i < chunks; ++i)
    {
        for (int lane = 0; lane < 4; ++lane)
        {
            uint32_t v = x[i].data[lane];
            x[i].data[lane] = (v << 1) | carry;
            carry = v >> 31;
        }
    }
}

inline void poly_shift_left_8(clmul_block* out, const clmul_block* in, size_t chunks)
{
    uint8_t carry = 0;
    for (size_t i = 0; i < chunks; ++i)
    {
        uint8_t inb[16], outb[16];
        memcpy(inb, in[i].data, 16);
        for (int b = 0; b < 16; ++b)
        {
            outb[b] = (b == 0) ? carry : inb[b - 1];
        }
        carry = inb[15];
        memcpy(out[i].data, outb, 16);
    }
}

} // namespace detail

} // namespace faest

#endif
