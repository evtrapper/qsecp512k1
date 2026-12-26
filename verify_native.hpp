/*****************************************************************************
 *
 *  verify_native.hpp
 *
 *  Fixed-width arithmetic for public verification only.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_VERIFY_NATIVE_HPP
#define LIBQSECP512K1_VERIFY_NATIVE_HPP

// Variable-time operations on public verification inputs only.
#include "fixed_base.hpp"
#ifdef Q512_GMP_PUBLIC
#include <gmp.h>
#endif

namespace curve512::public_verify
{
using namespace qsecp512k1;

using fixed_base::add;
using fixed_base::Block;
using fixed_base::Field;
using fixed_base::Proj;

// Small public multipliers, with a single reduction per product.
// This helper is used only by the verifier.
template <unsigned N>
inline Field small(const Field &a)
{
    using namespace fixed_base;
    static_assert(N > 0 && N <= 63);
    Field r;
    Wide v = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        v = Wide(a.d[i]) * N + (v >> 64);
        r.d[i] = Word(v);
    }

    Word carry = fold(r, Word(v >> 64));
    return canonical(r, carry);
}

inline Proj twice(const Proj &p)
{
    // Complete homogeneous doubling for this a=0 prime-order curve.
    Field yy = fixed_base::square(p.y), yz = p.y * p.z,
          b = fixed_base::times21(fixed_base::square(p.z));
    const Field t = small<8>(yy);
    Field d = yy - small<3>(b);
    Field x = (p.x * p.y) * d;
    return {x + x, d * (yy + b) + b * t, yz * t};
}

inline Proj unpack_public(const EC_GROUP *g, const EC_POINT *q, BN_CTX *c)
{
    std::array<unsigned char, 129> v{};
    check(EC_POINT_point2oct(g, q, POINT_CONVERSION_UNCOMPRESSED, v.data(),
                             v.size(), c) == v.size(),
          "public coordinates");
    Block x{}, y{};
    std::copy_n(v.begin() + 1, 64, x.begin());
    std::copy_n(v.begin() + 65, 64, y.begin());
    return {fixed_base::unpack(x), fixed_base::unpack(y), fixed_base::one};
}

inline void output(const EC_GROUP *g, EC_POINT *out, const Proj &q, BN_CTX *c)
{
    if (std::ranges::all_of(q.z.d,
                            [](auto v)
                            {
                                return v == 0;
                            }))
    {
        check(EC_POINT_set_to_infinity(g, out) == 1, "public identity");
        return;
    }

    Field iz = fixed_base::inverse(q.z);
    Block x = fixed_base::pack(q.x * iz), y = fixed_base::pack(q.y * iz);
    std::array<unsigned char, 129> v{};
    v[0] = 4;
    std::copy(x.begin(), x.end(), v.begin() + 1);
    std::copy(y.begin(), y.end(), v.begin() + 65);
    check(EC_POINT_oct2point(g, out, v.data(), v.size(), c) == 1,
          "public result");
}

class Table
{
    std::array<Proj, 512> entries{};

public:
    typedef Block Bits;

    Table(const EC_GROUP *g, const EC_POINT *point, BN_CTX *c)
    {
        Proj tooth = unpack_public(g, point, c);
        for (unsigned block = 0; block < 512; block += 256)
        {
            for (unsigned bit = 1; bit < 256; bit *= 2)
            {
                for (unsigned j = 0; j < bit; ++j)
                {
                    entries[block + bit + j] = add(entries[block + j], tooth);
                }

                for (int i = 0; i < 32; ++i)
                {
                    tooth = twice(tooth);
                }
            }
        }
    }

    static const Table &generator_for(const EC_GROUP *g, BN_CTX *c)
    {
        static const Table gen(g, EC_GROUP_get0_generator(g), c);
        return gen;
    }

    void add_row(Proj &r, const Block &bytes, int row) const
    {
        for (unsigned block = 0; block < 2; ++block)
        {
            unsigned slot = 0;
            for (unsigned j = 0; j < 8; ++j)
            {
                slot |=
                    ((bytes[32 * block + 4 * j + row / 8] >> (row % 8)) & 1u)
                    << j;
            }

            if (slot)
            {
                r = add(r, entries[256 * block + slot]);
            }
        }
    }

    Proj project(const EC_GROUP *g, const BIGNUM *a, const BIGNUM *b,
                 BN_CTX *c) const
    {
        const auto &gen = generator_for(g, c);
        Bits left{}, right{};
        check(!BN_is_negative(a) && !BN_is_negative(b) &&
                  BN_bn2lebinpad(a, left.data(), 64) == 64 &&
                  BN_bn2lebinpad(b, right.data(), 64) == 64,
              "public coefficients");
        Proj r;
        for (int i = 31; i >= 0; --i)
        {
            if (i != 31)
            {
                r = twice(r);
            }
            gen.add_row(r, left, i);
            add_row(r, right, i);
        }

        return r;
    }

    void evaluate(const EC_GROUP *g, EC_POINT *out, const BIGNUM *a,
                  const BIGNUM *b, BN_CTX *c) const
    {
        output(g, out, project(g, a, b, c), c);
    }
};

// Public verification only, for keys with no reusable public table.
// Width-5 non-adjacent form uses just Q,3Q,...,15Q and their negatives.
// The last 32 doublings also accumulate the two generator comb blocks.
inline Proj project_unseen(const EC_GROUP *g, const BIGNUM *a,
                           const EC_POINT *pub, const BIGNUM *b, BN_CTX *c)
{
    Table::Bits left{}, right{};
    check(!BN_is_negative(a) && !BN_is_negative(b) &&
              BN_bn2lebinpad(a, left.data(), 64) == 64 &&
              BN_bn2lebinpad(b, right.data(), 64) == 64,
          "public verification coefficients");
    const auto &gen = Table::generator_for(g, c);
    std::array<signed char, 513> digits{};
    // At bit i, the signed digit removes the low five bits if odd.
    // A negative digit carries into the following bits, possibly bit 512.
    int carry = 0;
    int top = 31;
    for (int i = 0; i <= 512; ++i)
    {
        const int j = i / 8;
        unsigned word = j < 64 ? right[j] : 0;
        if (j + 1 < 64)
        {
            word |= unsigned(right[j + 1]) << 8;
        }
        int low = int((word >> (i % 8)) & 31u);
        int digit = 0;
        if ((low + carry) & 1)
        {
            digit = (low + carry) & 31;
            if (digit >= 16)
            {
                digit -= 32;
            }
            digits[i] = static_cast<signed char>(digit);
            if (i > top)
            {
                top = i;
            }
        }
        carry = ((low & 1) + carry - digit) / 2;
    }
    std::array<Proj, 16> odd{};
    odd[0] = unpack_public(g, pub, c);
    const Proj step = twice(odd[0]);
    for (unsigned j = 0; j < 16; j += 2)
    {
        if (j)
        {
            odd[j] = add(odd[j - 2], step);
        }
        odd[j + 1] = odd[j];
        odd[j + 1].y = Field{} - odd[j].y;
    }

    Proj r;
    for (int i = top; i >= 0; --i)
    {
        if (i < top)
        {
            r = twice(r);
        }

        if (i < 32)
        {
            gen.add_row(r, left, i);
        }
        const int digit = digits[i];
        if (digit)
        {
            r = add(r, odd[digit > 0 ? unsigned(digit - 1) : unsigned(-digit)]);
        }
    }

    return r;
}

inline void rotating(const EC_GROUP *g, EC_POINT *out, const BIGNUM *a,
                     const EC_POINT *pub, const BIGNUM *b, BN_CTX *c)
{
    output(g, out, project_unseen(g, a, pub, b, c), c);
}

// Only public inputs enter these comparisons. Points use X/Z, Y/Z.
inline bool finite_on_curve(const Proj &q)
{
    if (std::ranges::all_of(q.z.d,
                            [](auto v)
                            {
                                return v == 0;
                            }))
    {
        return false;
    }

    Field left = fixed_base::square(q.y) * q.z,
          right = fixed_base::square(q.x) * q.x +
                  small<7>(fixed_base::square(q.z) * q.z);
    return std::ranges::equal(left.d, right.d);
}

inline bool same_x(const Proj &q, const BIGNUM *x)
{
    Block b{};
    check(BN_bn2binpad(x, b.data(), 64) == 64, "public x encoding");
    Field scaled = fixed_base::unpack(b) * q.z;
    return std::ranges::equal(scaled.d, q.x.d);
}

inline bool matches_ecdsa(const EC_GROUP *g, const Proj &q, const BIGNUM *r)
{
    // Signature parsing checked 0 < r < n. Here n < p < 2n, so
    // x mod n == r has at most two possible coordinate representatives.
    if (!finite_on_curve(q))
    {
        return false;
    }

    if (same_x(q, r))
    {
        return true;
    }

    Integer next(BN_new(), BN_free);
    check(next && BN_add(next.get(), r, EC_GROUP_get0_order(g)) == 1,
          "ECDSA second x");
    return BN_cmp(next.get(), EC_GROUP_get0_field(g)) < 0 &&
           same_x(q, next.get());
}

// Only for public signature coefficients and public affine conversion.
inline BIGNUM *inverse_public(BIGNUM *out, const BIGNUM *x, const BIGNUM *mod,
                              BN_CTX *ctx)
{
#ifdef Q512_GMP_PUBLIC
    (void)ctx;
    Block xb{}, mb{};
    if (BN_is_negative(x) || BN_is_negative(mod) ||
        BN_bn2binpad(x, xb.data(), 64) != 64 ||
        BN_bn2binpad(mod, mb.data(), 64) != 64)
        return nullptr;
    mpz_t a, m;
    mpz_inits(a, m, nullptr);
    mpz_import(a, 64, 1, 1, 1, 0, xb.data());
    mpz_import(m, 64, 1, 1, 1, 0, mb.data());
    BIGNUM *result = nullptr;
    if (mpz_invert(a, a, m))
    {
        size_t n = 0;
        mpz_export(xb.data(), &n, 1, 1, 1, 0, a);
        result = BN_bin2bn(xb.data(), static_cast<int>(n), out);
    }
    mpz_clears(a, m, nullptr);
    return result;
#else
    return BN_mod_inverse(out, x, mod, ctx);
#endif
}

inline bool matches_schnorr(const EC_GROUP *g, const Proj &q, const BIGNUM *rx,
                            BN_CTX *c)
{
    if (!finite_on_curve(q) || !same_x(q, rx))
    {
        return false;
    }
    // Parity is defined on affine Y. Invert only after both checks.
    Block z = fixed_base::pack(q.z), y = fixed_base::pack(q.y);
    BN_CTX_start(c);
    BIGNUM *den = BN_CTX_get(c);
    BIGNUM *num = BN_CTX_get(c);
    BIGNUM *inv = BN_CTX_get(c);
    const BIGNUM *p = EC_GROUP_get0_field(g);
    bool ok = inv && BN_bin2bn(z.data(), 64, den) &&
              BN_bin2bn(y.data(), 64, num) && inverse_public(inv, den, p, c) &&
              BN_mod_mul(num, num, inv, p, c) == 1;
    const bool even = ok && !BN_is_odd(num);
    BN_CTX_end(c);
    check(ok, "public ordinate");
    return even;
}
} // namespace curve512::public_verify

#endif /* LIBQSECP512K1_VERIFY_NATIVE_HPP */
