#ifndef BLOCK_IMPL_SCALAR_HPP
#define BLOCK_IMPL_SCALAR_HPP

// Portable scalar implementation of the block<128>/<192>/<256> types.
// Same surface as avx2/block_impl.hpp and aarch64/block_impl.hpp, but with no
// intrinsics: every operation is written as explicit loops over 32-bit words
// (little-endian word order, matching the SIMD backends byte for byte).

#include <cstdint>
#include <cstring>

namespace faest
{

template <std::size_t bits> struct block;

using block128 = block<128>;
using block192 = block<192>;
using block256 = block<256>;
using block384 = block<384>;
using block512 = block<512>;

namespace scalar_detail
{

// 64x64 -> 128 carry-less multiply (no hardware CLMUL on Xtensa).
inline void clmul64(uint64_t a, uint64_t b, uint64_t& lo, uint64_t& hi)
{
    uint64_t r_lo = 0, r_hi = 0;
    for (int i = 0; i < 64; ++i)
    {
        if ((b >> i) & 1) {
            r_lo ^= a << i;
            r_hi ^= (i == 0) ? 0 : (a >> (64 - i));
        }
    }
    lo = r_lo;
    hi = r_hi;
}

} // namespace scalar_detail

template <> struct block<128>
{
    uint32_t data[4];

    inline static block128 load(const void* p)
    {
        block128 out;
        memcpy(out.data, p, sizeof(out.data));
        return out;
    }
    inline void store(void* p) const { memcpy(p, data, sizeof(data)); }

    inline block128 operator^(const block128& y) const
    {
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = data[i] ^ y.data[i];
        return out;
    }
    inline block128 operator&(const block128& y) const
    {
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = data[i] & y.data[i];
        return out;
    }
    inline block128 operator|(const block128& y) const
    {
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = data[i] | y.data[i];
        return out;
    }
    inline block128 add32(const block128& y) const
    {
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = data[i] + y.data[i];
        return out;
    }
    inline static block128 set_zero()
    {
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = 0;
        return out;
    }
    inline static block128 set_all_8(uint8_t x)
    {
        uint32_t w = (uint32_t)x * 0x01010101u;
        block128 out;
        for (int i = 0; i < 4; ++i) out.data[i] = w;
        return out;
    }
    inline static block128 set_low32(uint32_t x)
    {
        block128 out = set_zero();
        out.data[0] = x;
        return out;
    }
    inline static block128 set_low32(uint32_t x, uint32_t y)
    {
        block128 out = set_zero();
        out.data[0] = x;
        out.data[1] = y;
        return out;
    }
    inline static block128 set_low_high32(uint32_t x, uint32_t y)
    {
        block128 out = set_zero();
        out.data[0] = x;
        out.data[3] = y;
        return out;
    }
    inline static block128 set_64(uint64_t x, uint64_t y)
    {
        block128 out;
        out.data[0] = (uint32_t)x;
        out.data[1] = (uint32_t)(x >> 32);
        out.data[2] = (uint32_t)y;
        out.data[3] = (uint32_t)(y >> 32);
        return out;
    }
    inline static block128 set_low64(uint64_t x) { return set_64(x, 0); }
    inline uint64_t get_low64() const
    {
        return (uint64_t)data[0] | ((uint64_t)data[1] << 32);
    }
    inline uint64_t get_high64() const
    {
        return (uint64_t)data[2] | ((uint64_t)data[3] << 32);
    }
    inline block128 zero_high64() const
    {
        block128 out = *this;
        out.data[2] = out.data[3] = 0;
        return out;
    }
    inline bool any_zeros() const
    {
        for (int i = 0; i < 16; ++i)
            if (((const uint8_t*)data)[i] == 0) return true;
        return false;
    }
    inline bool all_zeros() const
    {
        for (int i = 0; i < 4; ++i)
            if (data[i] != 0) return false;
        return true;
    }
    inline block128 byte_reverse() const
    {
        const uint8_t* in = (const uint8_t*)data;
        uint8_t out[16];
        for (int i = 0; i < 16; ++i) out[i] = in[15 - i];
        return block128::load(out);
    }

    // carry-less multiply of the low (ll), mixed (lh, hl) or high (hh) 64-bit halves
    inline static block128 clmul_ll(block128 x, block128 y)
    {
        uint64_t lo, hi;
        scalar_detail::clmul64(x.get_low64(), y.get_low64(), lo, hi);
        return block128::set_64(lo, hi);
    }
    inline static block128 clmul_lh(block128 x, block128 y)
    {
        uint64_t lo, hi;
        scalar_detail::clmul64(x.get_low64(), y.get_high64(), lo, hi);
        return block128::set_64(lo, hi);
    }
    inline static block128 clmul_hl(block128 x, block128 y)
    {
        uint64_t lo, hi;
        scalar_detail::clmul64(x.get_high64(), y.get_low64(), lo, hi);
        return block128::set_64(lo, hi);
    }
    inline static block128 clmul_hh(block128 x, block128 y)
    {
        uint64_t lo, hi;
        scalar_detail::clmul64(x.get_high64(), y.get_high64(), lo, hi);
        return block128::set_64(lo, hi);
    }

    inline block128 shift_left_64() const { return set_64(0, get_low64()); }
    inline block128 shift_right_64() const { return set_64(get_high64(), 0); }

    template <int n> inline block128 shift_left_each_16() const
    {
        uint16_t in[8], out[8];
        memcpy(in, data, sizeof(in));
        for (int i = 0; i < 8; ++i) out[i] = (uint16_t)(in[i] << n);
        block128 r;
        memcpy(r.data, out, sizeof(out));
        return r;
    }
    template <int n> inline block128 shift_right_each_16() const
    {
        uint16_t in[8], out[8];
        memcpy(in, data, sizeof(in));
        for (int i = 0; i < 8; ++i) out[i] = (uint16_t)(in[i] >> n);
        block128 r;
        memcpy(r.data, out, sizeof(out));
        return r;
    }
    // output low 64 = y high 64, output high 64 = x low 64 (see avx2 _mm_alignr_epi8(x,y,8))
    inline static block128 mix_64(block128 x, block128 y)
    {
        return set_64(y.get_high64(), x.get_low64());
    }
    inline block128 broadcast_low64() const
    {
        uint64_t x = get_low64();
        return set_64(x, x);
    }
};

#include "../common/block192_impl.inc"

inline bool block192::any_zeros() const
{
    block128 low;
    memcpy(&low, this->data, sizeof(block128));
    block128 high = block128::set_low64(this->data[2]).broadcast_low64();
    return low.any_zeros() | high.any_zeros();
}

template <> struct block<256>
{
    block128 data[2];

    inline static block256 load(const void* p)
    {
        block256 out;
        out.data[0] = block128::load(p);
        out.data[1] = block128::load(reinterpret_cast<const uint8_t*>(p) + sizeof(block128));
        return out;
    }
    inline void store(void* p) const
    {
        this->data[0].store(p);
        this->data[1].store(reinterpret_cast<uint8_t*>(p) + sizeof(block128));
    }

    inline block256 operator^(const block256& y) const
    {
        return {data[0] ^ y.data[0], data[1] ^ y.data[1]};
    }
    inline block256 operator&(const block256& y) const
    {
        return {data[0] & y.data[0], data[1] & y.data[1]};
    }
    inline block256 operator|(const block256& y) const
    {
        return {data[0] | y.data[0], data[1] | y.data[1]};
    }
    inline block256 add32(const block256& y) const
    {
        return {data[0].add32(y.data[0]), data[1].add32(y.data[1])};
    }
    inline static block256 set_zero() { return {block128::set_zero(), block128::set_zero()}; }
    inline static block256 set_all_8(uint8_t x)
    {
        return {block128::set_all_8(x), block128::set_all_8(x)};
    }
    inline static block256 set_low32(uint32_t x)
    {
        block256 out = set_zero();
        out.data[0] = block128::set_low32(x);
        return out;
    }
    inline static block256 set_low32(uint32_t x, uint32_t y)
    {
        block256 out = set_zero();
        out.data[0] = block128::set_low32(x, y);
        return out;
    }
    inline static block256 set_low_high32(uint32_t x, uint32_t y)
    {
        block256 out = set_zero();
        out.data[0] = block128::set_low32(x);
        out.data[1] = block128::set_low_high32(0, y);
        return out;
    }
    inline static block256 set_low64(uint64_t x)
    {
        block256 out = set_zero();
        out.data[0] = block128::set_low64(x);
        return out;
    }
    inline static block256 set_128(block128 x0, block128 x1) { return {x0, x1}; }
    inline static block256 block256_set_low128(block128 x)
    {
        block256 out = set_zero();
        out.data[0] = x;
        return out;
    }
    inline bool any_zeros() const { return data[0].any_zeros() | data[1].any_zeros(); }
    inline static block256 from_2_block128(block128 x, block128 y) { return {x, y}; }

    template <int n> inline block256 shift_left_each_16() const
    {
        return {data[0].template shift_left_each_16<n>(),
                data[1].template shift_left_each_16<n>()};
    }
    template <int n> inline block256 shift_right_each_16() const
    {
        return {data[0].template shift_right_each_16<n>(),
                data[1].template shift_right_each_16<n>()};
    }
};

// The avx2 backend declares these as macros over SSE/AVX shuffles; a scalar
// backend does not use them, but the macros must exist because transpose
// helpers reference them only inside arch-specific files.

using vole_block = block128;
using clmul_block = block128;

} // namespace faest

#endif
