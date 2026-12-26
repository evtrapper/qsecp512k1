/*****************************************************************************
 *
 *  verify_native_glv.hpp
 *
 *  Public GLV verification on x86-64. Use verify_dispatch.hpp.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_VERIFY_NATIVE_GLV_HPP
#define LIBQSECP512K1_VERIFY_NATIVE_GLV_HPP

#include "verify_native.hpp"
#include "product_x64.hpp"
#include <algorithm>
#include <array>
#include <cassert>
#include <cstdint>
#include <memory>
#include <immintrin.h>

#include "glv_qsecp512k1_constants.hpp"

namespace curve512::public_verify::fast_glv
{
using namespace curve512::public_verify;
using namespace qsecp512k1_glv;

static constexpr uint64_t C0 = 0x43363DULL;
static_assert(C0 == fixed_base::C && fixed_base::prime.d[1] == UINT64_MAX - 1);

static inline bool is_zero(const Field &f)
{
    return (f.d[0] | f.d[1] | f.d[2] | f.d[3] | f.d[4] | f.d[5] | f.d[6] |
            f.d[7]) == 0;
}

#if defined(CURVE512_GLV_X64)

using products::sqr_8x8_asm;
using products::mul_8x8_asm;

// All inputs here are public. A high carry or a top all-ones limb
// needs the original full-range correction. Keep it off the hot path.
inline Field finish(const Field &x, uint64_t high)
{
    if (high || x.d[7] == UINT64_MAX) [[unlikely]]
        return fixed_base::canonical(x, high);
    return x;
}

[[gnu::always_inline]] static inline Field fe_reduce16(const uint64_t (&t)[16])
{
    Field out;
    bool top_carry;
    const uint64_t *tp = t;
    asm volatile("movq 0(%[t]),  %%r8\n\t"
                 "movq 8(%[t]),  %%r9\n\t"
                 "movq 16(%[t]), %%r10\n\t"
                 "movq 24(%[t]), %%r11\n\t"
                 "movq 32(%[t]), %%r12\n\t"
                 "movq 40(%[t]), %%r13\n\t"
                 "movq 48(%[t]), %%r14\n\t"
                 "movq 56(%[t]), %%r15\n\t"
                 "movq $0x43363D, %%rdx\n\t"

                 "xorl %%eax, %%eax\n\t"
                 "mulx 64(%[t]),  %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r8\n\t"
                 "adox %%rcx, %%r9\n\t"
                 "mulx 72(%[t]),  %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r9\n\t"
                 "adox %%rcx, %%r10\n\t"
                 "mulx 80(%[t]),  %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r10\n\t"
                 "adox %%rcx, %%r11\n\t"
                 "mulx 88(%[t]),  %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r11\n\t"
                 "adox %%rcx, %%r12\n\t"
                 "mulx 96(%[t]),  %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r12\n\t"
                 "adox %%rcx, %%r13\n\t"
                 "mulx 104(%[t]), %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r13\n\t"
                 "adox %%rcx, %%r14\n\t"
                 "mulx 112(%[t]), %%rax, %%rcx\n\t"
                 "adcx %%rax, %%r14\n\t"
                 "adox %%rcx, %%r15\n\t"
                 "mulx 120(%[t]), %%rax, %%rbx\n\t"
                 "adcx %%rax, %%r15\n\t"
                 "movl $0, %%eax\n\t"
                 "adcx %%rax, %%rbx\n\t"
                 "adox %%rax, %%rbx\n\t"

                 "xorl %%ecx, %%ecx\n\t"
                 "addq 64(%[t]),  %%r9\n\t"
                 "adcq 72(%[t]),  %%r10\n\t"
                 "adcq 80(%[t]),  %%r11\n\t"
                 "adcq 88(%[t]),  %%r12\n\t"
                 "adcq 96(%[t]),  %%r13\n\t"
                 "adcq 104(%[t]), %%r14\n\t"
                 "adcq 112(%[t]), %%r15\n\t"
                 "adcq 120(%[t]), %%rbx\n\t"
                 "adcq $0, %%rcx\n\t"

                 // Compress the second fold into a three-limb correction
                 // before propagating a single carry through the output.
                 "mulx %%rbx, %%rax, %%rsi\n\t"
                 "imulq $0x43363D, %%rcx, %%rdx\n\t"
                 "addq %%rbx, %%rsi\n\t"
                 "adcq $0, %%rcx\n\t"
                 "addq %%rdx, %%rsi\n\t"
                 "adcq $0, %%rcx\n\t"
                 "addq %%rax, %%r8\n\t"
                 "adcq %%rsi, %%r9\n\t"
                 "adcq %%rcx, %%r10\n\t"
                 "adcq $0, %%r11\n\t"
                 "adcq $0, %%r12\n\t"
                 "adcq $0, %%r13\n\t"
                 "adcq $0, %%r14\n\t"
                 "adcq $0, %%r15\n\t"
                 "movq %%r8,  0(%[o])\n\t"
                 "movq %%r9,  8(%[o])\n\t"
                 "movq %%r10, 16(%[o])\n\t"
                 "movq %%r11, 24(%[o])\n\t"
                 "movq %%r12, 32(%[o])\n\t"
                 "movq %%r13, 40(%[o])\n\t"
                 "movq %%r14, 48(%[o])\n\t"
                 "movq %%r15, 56(%[o])\n\t"
                 : [c] "=@ccc"(top_carry), [t] "+S"(tp)
                 : [o] "D"(out.d)
                 : "rax", "rbx", "rcx", "rdx", "r8", "r9", "r10", "r11", "r12",
                   "r13", "r14", "r15", "cc", "memory");
    return finish(out, top_carry);
}

[[gnu::noinline]] inline Field fe_mul(const Field &a, const Field &b)
{
    uint64_t T[16];
    mul_8x8_asm(a.d, b.d, T);
    return fe_reduce16(T);
}

[[gnu::noinline]] inline Field fe_sqr(const Field &a)
{
    uint64_t T[16];
    sqr_8x8_asm(a.d, T);
    return fe_reduce16(T);
}

#else
static inline Field fe_mul(const Field &a, const Field &b)
{
    return a * b;
}

static inline Field fe_sqr(const Field &a)
{
    return curve512::fixed_base::square(a);
}
#endif

// The correction for 2^512 is 2^64+C0. Apply it with carry flags.
static inline Field plus(const Field &a, const Field &b)
{
    Field r;
    unsigned char carry = 0;
    unsigned long long u;
    for (int i = 0; i < 8; ++i)
    {
        carry = _addcarry_u64(carry, a.d[i], b.d[i], &u);
        r.d[i] = u;
    }
    const uint64_t k = carry;
    carry = _addcarry_u64(0, r.d[0], k * C0, &u);
    r.d[0] = u;
    carry = _addcarry_u64(carry, r.d[1], k, &u);
    r.d[1] = u;
    for (int i = 2; i < 8; ++i)
    {
        carry = _addcarry_u64(carry, r.d[i], 0, &u);
        r.d[i] = u;
    }
    return finish(r, carry);
}

static inline Field minus(const Field &a, const Field &b)
{
    Field r;
    unsigned char borrow = 0;
    unsigned long long u;
    for (int i = 0; i < 8; ++i)
    {
        borrow = _subborrow_u64(borrow, a.d[i], b.d[i], &u);
        r.d[i] = u;
    }
    const uint64_t k = borrow;
    borrow = _subborrow_u64(0, r.d[0], k * C0, &u);
    r.d[0] = u;
    borrow = _subborrow_u64(borrow, r.d[1], k, &u);
    r.d[1] = u;
    for (int i = 2; i < 8; ++i)
    {
        borrow = _subborrow_u64(borrow, r.d[i], 0, &u);
        r.d[i] = u;
    }
    return r;
}

template <unsigned Bits>
static inline Field scale2(const Field &a)
{
    static_assert(Bits > 0 && Bits < 4);
    Field r;
    const uint64_t k = a.d[7] >> (64 - Bits);
    unsigned long long u;
    unsigned char c = _addcarry_u64(0, a.d[0] << Bits, k * C0, &u);
    r.d[0] = u;
    for (int i = 1; i < 8; ++i)
    {
        uint64_t w = (a.d[i] << Bits) | (a.d[i - 1] >> (64 - Bits));
        c = _addcarry_u64(c, w, i == 1 ? k : 0, &u);
        r.d[i] = u;
    }
    return finish(r, c);
}

struct Aff
{
    Field x, y;
};

struct Jac
{
    Field x, y, z;
};

// Public exponent (p+1)/4. Checking y^2 afterwards rejects non-residues.
// Make x^(2^n-1) by concatenating two equal runs of one bits.
template <unsigned N>
static Field ones_power(const Field &x)
{
    if constexpr (N == 1)
        return x;
    else
    {
        Field t = ones_power<N / 2>(x), r = t;
        for (unsigned i = 0; i < N / 2; ++i)
            r = fe_sqr(r);
        r = fe_mul(r, t);
        if constexpr (N % 2)
            r = fe_mul(fe_sqr(r), x);
        return r;
    }
}

inline bool decode_affine(const unsigned char *wire, Aff &pub)
{
    if (wire[0] != 2 && wire[0] != 3)
        return false;
    Block xb{};
    std::copy_n(wire + 1, 64, xb.begin());
    const Field x = fixed_base::unpack(xb);
    if (!std::ranges::equal(fixed_base::canonical(x).d, x.d))
        return false;
    const Field rhs = plus(fe_mul(fe_sqr(x), x), Field{{7}});
    // p has 447 high one bits, bit 64 clear, and low limb 2^64-C0.
    constexpr uint64_t tail = (uint64_t(1) - C0) >> 2;
    static_assert((tail >> 21) == ((uint64_t(1) << 41) - 1));
    Field y = ones_power<447>(rhs);
    for (int i = 0; i < 42; ++i)
        y = fe_sqr(y);
    y = fe_mul(y, ones_power<41>(rhs));
    for (int i = 20; i >= 0; --i)
    {
        y = fe_sqr(y);
        if ((tail >> i) & 1)
            y = fe_mul(y, rhs);
    }
    if (!std::ranges::equal(fe_sqr(y).d, rhs.d))
        return false;
    if ((y.d[0] & 1) != (wire[0] & 1u))
        y = minus(Field{}, y);
    if ((y.d[0] & 1) != (wire[0] & 1u))
        return false;
    pub = {x, y};
    return true;
}

// For odd x, (x+p)/2 is floor(x/2) + (p+1)/2.
static inline Field half(const Field &x)
{
    Field r;
    unsigned long long u;
    unsigned char c = 0;
    const uint64_t mask = 0 - (x.d[0] & 1);
    for (int i = 0; i < 8; ++i)
    {
        const uint64_t hi = i == 7 ? 0 : x.d[i + 1] << 63;
        const uint64_t k = i == 7   ? (UINT64_MAX >> 1)
                           : i == 0 ? ((uint64_t(1) - C0) >> 1)
                                    : UINT64_MAX;
        c = _addcarry_u64(c, (x.d[i] >> 1) | hi, k & mask, &u);
        r.d[i] = u;
    }
    return r;
}

static inline Jac jac_double(const Jac &p)
{
    if (is_zero(p.z) || is_zero(p.y))
        return {};
    Field A = fe_sqr(p.x);
    Field B = fe_sqr(p.y);
    Field C = fe_sqr(B);
    // Divide the ordinary Jacobian doubling coordinates by 4, 8, 2.
    Field D = fe_mul(p.x, B);
    Field E = plus(half(A), A);
    Field F = fe_sqr(E);
    Field X3 = minus(F, scale2<1>(D));
    Field Y3 = minus(fe_mul(E, minus(D, X3)), C);
    Field Z3 = fe_mul(p.y, p.z);
    return {X3, Y3, Z3};
}

static inline Jac jac_add_affine(const Jac &p, const Aff &q,
                                 Field *rzr = nullptr)
{
    if (is_zero(p.z))
    {
        if (rzr)
            *rzr = curve512::fixed_base::one;
        return {q.x, q.y, curve512::fixed_base::one};
    }
    Field Z1Z1 = fe_sqr(p.z);
    Field U2 = fe_mul(q.x, Z1Z1);
    Field S2 = fe_mul(q.y, fe_mul(p.z, Z1Z1));
    Field H = minus(U2, p.x);
    Field R = minus(S2, p.y);
    if (is_zero(H))
    {
        if (is_zero(R))
            return jac_double(p);
        if (rzr)
            *rzr = {};
        return {};
    }
    if (rzr)
        *rzr = H;
    Field H2 = fe_sqr(H);
    Field H3 = fe_mul(H, H2);
    Field U1H2 = fe_mul(p.x, H2);
    Field X3 = minus(minus(fe_sqr(R), H3), scale2<1>(U1H2));
    Field Y3 = minus(fe_mul(R, minus(U1H2, X3)), fe_mul(p.y, H3));
    Field Z3 = fe_mul(p.z, H);
    return {X3, Y3, Z3};
}

static inline Jac jac_add(const Jac &p1, const Jac &p2)
{
    if (is_zero(p1.z))
        return p2;
    if (is_zero(p2.z))
        return p1;
    Field Z1Z1 = fe_sqr(p1.z);
    Field Z2Z2 = fe_sqr(p2.z);
    Field U1 = fe_mul(p1.x, Z2Z2);
    Field U2 = fe_mul(p2.x, Z1Z1);
    Field S1 = fe_mul(p1.y, fe_mul(p2.z, Z2Z2));
    Field S2 = fe_mul(p2.y, fe_mul(p1.z, Z1Z1));
    Field H = minus(U2, U1);
    Field R = minus(S2, S1);
    if (is_zero(H))
    {
        if (is_zero(R))
            return jac_double(p1);
        return {};
    }
    Field H2 = fe_sqr(H);
    Field H3 = fe_mul(H, H2);
    Field U1H2 = fe_mul(U1, H2);
    Field X3 = minus(minus(fe_sqr(R), H3), scale2<1>(U1H2));
    Field Y3 = minus(fe_mul(R, minus(U1H2, X3)), fe_mul(S1, H3));
    Field Z3 = fe_mul(fe_mul(p1.z, p2.z), H);
    return {X3, Y3, Z3};
}

static inline Proj jac_to_proj(const Jac &p)
{
    if (is_zero(p.z))
        return {};
    Field z2 = fe_sqr(p.z);
    return {fe_mul(p.x, p.z), p.y, fe_mul(z2, p.z)};
}

template <size_t N>
static inline void batch_jac_to_aff(const std::array<Jac, N> &in,
                                    std::array<Aff, N> &out)
{
    auto scratch = std::make_unique<std::array<Field, N>>();
    auto &prefix = *scratch;
    Field acc = curve512::fixed_base::one;
    for (size_t i = 0; i < N; ++i)
    {
        prefix[i] = acc;
        if (!is_zero(in[i].z))
            acc = fe_mul(acc, in[i].z);
    }
    Field inv = curve512::fixed_base::inverse(acc);
    for (size_t i = N; i-- > 0;)
    {
        if (is_zero(in[i].z))
        {
            out[i] = {};
            continue;
        }
        Field zi = fe_mul(inv, prefix[i]);
        inv = fe_mul(inv, in[i].z);
        Field zi2 = fe_sqr(zi);
        Field zi3 = fe_mul(zi2, zi);
        out[i] = {fe_mul(in[i].x, zi2), fe_mul(in[i].y, zi3)};
    }
}

template <unsigned Rows>
struct PublicComb
{
    static_assert(Rows == 8 || Rows == 32);
    static constexpr unsigned Blocks = 64 / Rows;
    static constexpr unsigned Count = Blocks * 256;
    std::array<Aff, Count> entries{};

    explicit PublicComb(const Aff &g0)
    {
        auto storage = std::make_unique<std::array<Jac, Count>>();
        auto &tmp = *storage;
        Jac tooth = {g0.x, g0.y, curve512::fixed_base::one};
        for (unsigned block = 0; block < Count; block += 256)
        {
            for (unsigned bit = 1; bit < 256; bit *= 2)
            {
                for (unsigned j = 0; j < bit; ++j)
                    tmp[block + bit + j] = jac_add(tmp[block + j], tooth);
                for (unsigned i = 0; i < Rows; ++i)
                    tooth = jac_double(tooth);
            }
        }
        batch_jac_to_aff(tmp, entries);
    }

    static const PublicComb &instance(const EC_GROUP *g, BN_CTX *c)
    {
        static const PublicComb tbl(
            [&]
            {
                const auto p = unpack_public(g, EC_GROUP_get0_generator(g), c);
                return Aff{p.x, p.y};
            }());
        return tbl;
    }

    inline Jac mul_generator(const Block &bytes) const
    {
        Jac r{};
        for (int row = int(Rows) - 1; row >= 0; --row)
        {
            if (row < int(Rows) - 1)
                r = jac_double(r);
            for (unsigned block = 0; block < Blocks; ++block)
            {
                unsigned slot = 0;
                for (unsigned j = 0; j < 8; ++j)
                {
                    slot |= ((bytes[Rows * block + (Rows / 8) * j + row / 8] >>
                              (row % 8)) &
                             1u)
                            << j;
                }
                if (slot)
                    r = jac_add_affine(r, entries[256 * block + slot]);
            }
        }
        return r;
    }
};

// 256 KiB shared generator table and 64 KiB per frequently used key.
#ifdef Q512_WINDOW_BITS
// Signed radix table for the fixed public generator only.
// At least one unused top bit absorbs the final carry.
struct AffineGenTable
{
    static constexpr unsigned Width = Q512_WINDOW_BITS;
    static_assert(Width >= 10 && Width <= 15);
    static constexpr unsigned Count = (512 + Width) / Width;
    static constexpr unsigned Half = 1u << (Width - 1);
    using Section = std::array<Aff, Half>;
    std::unique_ptr<Section[]> data;

    explicit AffineGenTable(const Aff &p)
        : data(std::make_unique<Section[]>(Count))
    {
        auto tmp = std::make_unique<std::array<Jac, Half>>();
        Jac base{p.x, p.y, fixed_base::one};
        for (unsigned i = 0; i < Count; i++)
        {
            (*tmp)[0] = base;
            for (unsigned j = 2; j <= Half; j++)
                (*tmp)[j - 1] = (j & 1) ? jac_add((*tmp)[j - 2], base)
                                        : jac_double((*tmp)[j / 2 - 1]);
            batch_jac_to_aff(*tmp, data[i]);
            base = jac_double((*tmp)[Half - 1]);
        }
    }

    static const AffineGenTable &instance(const EC_GROUP *g, BN_CTX *c)
    {
        static const AffineGenTable table(
            [&]
            {
                auto p = unpack_public(g, EC_GROUP_get0_generator(g), c);
                return Aff{p.x, p.y};
            }());
        return table;
    }

    inline Jac mul_generator(const Block &bytes) const
    {
        std::array<unsigned char, 68> buf{};
        std::copy(bytes.begin(), bytes.end(), buf.begin());
        const Aff *pt[Count];
        bool neg[Count];
        unsigned carry = 0;
        for (unsigned i = 0; i < Count; i++)
        {
            unsigned offset = i * Width;
            uint32_t w = 0;
            __builtin_memcpy(&w, buf.data() + offset / 8, 4);
            unsigned t = ((w >> (offset % 8)) & (2 * Half - 1)) + carry;
            carry = t > Half;
            unsigned mag = carry ? 2 * Half - t : t;
            pt[i] = mag ? &data[i][mag - 1] : nullptr;
            neg[i] = carry;
            if (mag)
            {
                __builtin_prefetch(pt[i]);
                __builtin_prefetch(&pt[i]->y);
            }
        }
        assert(!carry);
        Jac r{};
        for (unsigned i = 0; i < Count; i++)
            if (pt[i])
            {
                Aff a = *pt[i];
                if (neg[i])
                    a.y = minus(Field{}, a.y);
                r = jac_add_affine(r, a);
            }
        return r;
    }
};
#else
using AffineGenTable = PublicComb<8>;
#endif
using CachedTable = PublicComb<32>;

struct SignedLimbs
{
    bool neg = false;
    int len = 0;
    uint64_t d[12]{};

    static SignedLimbs from_hex(const char *hex)
    {
        SignedLimbs r{};
        BIGNUM *raw = nullptr;
        bool is_neg = (hex[0] == '-');
        check(BN_hex2bn(&raw, is_neg ? hex + 1 : hex) > 0 && raw != nullptr,
              "glv hex");
        Integer bn(raw, BN_free);
        r.neg = is_neg;
        int nbytes = BN_num_bytes(bn.get());
        uint8_t buf[96]{};
        check(nbytes <= 96 && BN_bn2lebinpad(bn.get(), buf, 96) == 96,
              "GLV constant size");
        r.len = std::max(1, (nbytes + 7) / 8);
        for (int i = 0; i < r.len; ++i)
        {
            uint64_t w = 0;
            for (int j = 0; j < 8; ++j)
                w |= uint64_t(buf[8 * i + j]) << (8 * j);
            r.d[i] = w;
        }
        return r;
    }
};

struct GlvFastCtx
{
    SignedLimbs v10, v11, v20, v21, g1, g2;
    Field beta_field;

    GlvFastCtx()
    {
        v10 = SignedLimbs::from_hex(V1_0_HEX);
        v11 = SignedLimbs::from_hex(V1_1_HEX);
        v20 = SignedLimbs::from_hex(V2_0_HEX);
        v21 = SignedLimbs::from_hex(V2_1_HEX);
        g1 = SignedLimbs::from_hex(G1_HEX);
        g2 = SignedLimbs::from_hex(G2_HEX);
        BIGNUM *raw = nullptr;
        check(BN_hex2bn(&raw, BETA_HEX) > 0 && raw != nullptr, "glv beta");
        Integer b(raw, BN_free);
        Block buf{};
        check(BN_bn2binpad(b.get(), buf.data(), 64) == 64, "glv beta pad");
        beta_field = curve512::fixed_base::unpack(buf);
    }

    static const GlvFastCtx &instance()
    {
        static const GlvFastCtx ctx;
        return ctx;
    }
};

static inline SignedLimbs mul_shift_round_fast(const uint64_t b[8],
                                               const SignedLimbs &g)
{
    uint64_t prod[20]{};
    for (int i = 0; i < 8; ++i)
    {
        __uint128_t carry = 0;
        for (int j = 0; j < g.len; ++j)
        {
            __uint128_t cur = (__uint128_t)b[i] * g.d[j] + prod[i + j] + carry;
            prod[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        prod[i + g.len] += (uint64_t)carry;
    }
    int half_w = (SHIFT_BITS - 1) / 64, half_b = (SHIFT_BITS - 1) % 64;
    __uint128_t c = (__uint128_t)prod[half_w] + (uint64_t(1) << half_b);
    prod[half_w] = (uint64_t)c;
    for (int i = half_w + 1; i < 20 && (c >> 64); ++i)
    {
        c = (__uint128_t)prod[i] + 1;
        prod[i] = (uint64_t)c;
    }
    int sw = SHIFT_BITS / 64, sb = SHIFT_BITS % 64;
    SignedLimbs out{};
    out.neg = g.neg;
    out.len = 6;
    for (int i = 0; i < 6; ++i)
    {
        uint64_t lo = (sw + i < 20) ? prod[sw + i] : 0;
        uint64_t hi = (sb && sw + i + 1 < 20) ? prod[sw + i + 1] : 0;
        out.d[i] = sb ? ((lo >> sb) | (hi << (64 - sb))) : lo;
    }
    while (out.len > 1 && out.d[out.len - 1] == 0)
        --out.len;
    if (out.len == 1 && out.d[0] == 0)
        out.neg = false;
    return out;
}

static inline void acc_sub_mul(uint64_t acc[10], bool &acc_neg,
                               const SignedLimbs &c, const SignedLimbs &v)
{
    uint64_t p[10]{};
    for (int i = 0; i < c.len; ++i)
    {
        __uint128_t carry = 0;
        for (int j = 0; j < v.len && i + j < 10; ++j)
        {
            __uint128_t cur = (__uint128_t)c.d[i] * v.d[j] + p[i + j] + carry;
            p[i + j] = (uint64_t)cur;
            carry = cur >> 64;
        }
        if (i + v.len < 10)
            p[i + v.len] += (uint64_t)carry;
    }
    bool term_neg = !(c.neg ^ v.neg);
    if (acc_neg == term_neg)
    {
        __uint128_t carry = 0;
        for (int i = 0; i < 10; ++i)
        {
            __uint128_t s = (__uint128_t)acc[i] + p[i] + carry;
            acc[i] = (uint64_t)s;
            carry = s >> 64;
        }
    }
    else
    {
        int cmp = 0;
        for (int i = 9; i >= 0; --i)
        {
            if (acc[i] != p[i])
            {
                cmp = (acc[i] > p[i]) ? 1 : -1;
                break;
            }
        }
        if (cmp >= 0)
        {
            uint64_t borrow = 0;
            for (int i = 0; i < 10; ++i)
            {
                __uint128_t sub = (__uint128_t)p[i] + borrow;
                borrow = (acc[i] < sub) ? 1 : 0;
                acc[i] = (uint64_t)((__uint128_t)acc[i] - sub);
            }
            if (cmp == 0)
                acc_neg = false;
        }
        else
        {
            uint64_t borrow = 0;
            for (int i = 0; i < 10; ++i)
            {
                __uint128_t sub = (__uint128_t)acc[i] + borrow;
                borrow = (p[i] < sub) ? 1 : 0;
                acc[i] = (uint64_t)((__uint128_t)p[i] - sub);
            }
            acc_neg = term_neg;
        }
    }
}

static inline int build_wnaf5_u64(const uint64_t k[5],
                                  std::array<signed char, 265> &digits)
{
    digits.fill(0);
    uint8_t buf[40]{};
    for (int i = 0; i < 5; ++i)
    {
        uint64_t w = k[i];
        for (int j = 0; j < 8; ++j)
            buf[8 * i + j] = uint8_t(w >> (8 * j));
    }
    int carry = 0, top = 0;
    for (int i = 0; i <= 264; ++i)
    {
        const int j = i / 8;
        unsigned word = j < 40 ? buf[j] : 0;
        if (j + 1 < 40)
            word |= unsigned(buf[j + 1]) << 8;
        int low = int((word >> (i % 8)) & 31u);
        int digit = 0;
        if ((low + carry) & 1)
        {
            digit = (low + carry) & 31;
            if (digit >= 16)
                digit -= 32;
            digits[i] = static_cast<signed char>(digit);
            top = i;
        }
        carry = ((low & 1) + carry - digit) / 2;
    }
    return top;
}

static inline Field build_odd_table_globalz(const Aff &P,
                                            std::array<Aff, 8> &odd1)
{
    Jac D = jac_double({P.x, P.y, curve512::fixed_base::one});
    Field zd = D.z;
    Field zd2 = fe_sqr(zd);
    Field zd3 = fe_mul(zd2, zd);

    Aff C = {D.x, D.y};
    odd1[0] = {fe_mul(P.x, zd2), fe_mul(P.y, zd3)};

    std::array<Field, 8> zr{};
    zr[0] = zd;
    Jac acc = {odd1[0].x, odd1[0].y, curve512::fixed_base::one};
    for (size_t i = 1; i < 8; ++i)
    {
        acc = jac_add_affine(acc, C, &zr[i]);
        odd1[i] = {acc.x, acc.y};
    }

    Field zs = curve512::fixed_base::one;
    for (int i = 6; i >= 0; --i)
    {
        zs = fe_mul(zs, zr[i + 1]);
        Field zs2 = fe_sqr(zs);
        Field zs3 = fe_mul(zs2, zs);
        odd1[i].x = fe_mul(odd1[i].x, zs2);
        odd1[i].y = fe_mul(odd1[i].y, zs3);
    }
    return fe_mul(acc.z, zd);
}

// Drop-in replacement for curve512::public_verify::project_unseen
[[gnu::noinline]] inline Proj project_decoded(
    const EC_GROUP *g, const BIGNUM *a, const Aff &pub_aff, const BIGNUM *b,
    BN_CTX *c, const CachedTable *cache = nullptr)
{
    Block a_le{}, b_le{};
    check(!BN_is_negative(a) && !BN_is_negative(b) &&
              BN_bn2lebinpad(a, a_le.data(), 64) == 64 &&
              BN_bn2lebinpad(b, b_le.data(), 64) == 64,
          "public verification coefficients");

    uint64_t b_limbs[8]{};
    for (int k = 0; k < 8; ++k)
    {
        uint64_t w = 0;
        for (int j = 0; j < 8; ++j)
            w |= uint64_t(b_le[8 * k + j]) << (8 * j);
        b_limbs[k] = w;
    }

    const auto &glv = GlvFastCtx::instance();
    const auto &gen_aff = AffineGenTable::instance(g, c);

    if (cache)
        return jac_to_proj(
            jac_add(cache->mul_generator(b_le), gen_aff.mul_generator(a_le)));

    SignedLimbs c1 = mul_shift_round_fast(b_limbs, glv.g1);
    SignedLimbs c2 = mul_shift_round_fast(b_limbs, glv.g2);

    uint64_t b1[10]{};
    bool b1_neg = false;
    for (int i = 0; i < 8; ++i)
        b1[i] = b_limbs[i];
    acc_sub_mul(b1, b1_neg, c1, glv.v10);
    acc_sub_mul(b1, b1_neg, c2, glv.v20);

    uint64_t b2[10]{};
    bool b2_neg = false;
    acc_sub_mul(b2, b2_neg, c1, glv.v11);
    acc_sub_mul(b2, b2_neg, c2, glv.v21);

    std::array<signed char, 265> d1{}, d2{};
    int top1 = build_wnaf5_u64(b1, d1);
    int top2 = build_wnaf5_u64(b2, d2);
    int top = std::max(top1, top2);

    std::array<Aff, 8> odd1{}, odd2{};
    Field global_z = build_odd_table_globalz(pub_aff, odd1);
    for (size_t i = 0; i < 8; ++i)
    {
        odd2[i] = {fe_mul(odd1[i].x, glv.beta_field), odd1[i].y};
    }

    Jac q{};
    for (int i = top; i >= 0; --i)
    {
        if (i < top)
            q = jac_double(q);
        if (int v1 = d1[i])
        {
            if (b1_neg)
                v1 = -v1;
            const Aff &base = odd1[unsigned((v1 > 0 ? v1 : -v1) >> 1)];
            Aff pt = (v1 > 0) ? base : Aff{base.x, minus(Field{}, base.y)};
            q = jac_add_affine(q, pt);
        }
        if (int v2 = d2[i])
        {
            if (b2_neg)
                v2 = -v2;
            const Aff &base = odd2[unsigned((v2 > 0 ? v2 : -v2) >> 1)];
            Aff pt = (v2 > 0) ? base : Aff{base.x, minus(Field{}, base.y)};
            q = jac_add_affine(q, pt);
        }
    }
    q.z = fe_mul(q.z, global_z);
    Jac g_part = gen_aff.mul_generator(a_le);
    return jac_to_proj(jac_add(q, g_part));
}

inline Proj project_unseen_fast(const EC_GROUP *g, const BIGNUM *a,
                                const EC_POINT *pub, const BIGNUM *b, BN_CTX *c)
{
    const auto p = unpack_public(g, pub, c);
    return project_decoded(g, a, Aff{p.x, p.y}, b, c);
}

} // namespace curve512::public_verify::fast_glv

#endif /* LIBQSECP512K1_VERIFY_NATIVE_GLV_HPP */
