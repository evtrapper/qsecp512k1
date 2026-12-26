/*****************************************************************************
 *
 *  verify_openssl.hpp
 *
 *  OpenSSL arithmetic for public verification only.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_VERIFY_OPENSSL_HPP
#define LIBQSECP512K1_VERIFY_OPENSSL_HPP

#include "evp_support.hpp"

// Variable-time fixed-base comb for PUBLIC signature verification only.
// Never pass a secret scalar, nonce, or private key to this code.
namespace curve512::public_verify
{
using namespace qsecp512k1;

class Table
{
    // Two 256-bit blocks. Each block has eight teeth spaced 32 bits apart.
    std::vector<Point> entries;

public:
    Table(const EC_GROUP *g, const EC_POINT *base, BN_CTX *c)
    {
        entries.reserve(512);
        Point tooth = new_point(g);
        check(EC_POINT_copy(tooth.get(), base) == 1, "copy public base");
        for (unsigned block = 0; block < 2; ++block)
        {
            entries.push_back(new_point(g));
            check(EC_POINT_set_to_infinity(g, entries.back().get()) == 1,
                  "comb zero");
            for (unsigned bit = 0; bit < 8; ++bit)
            {
                for (unsigned k = 0; k < (1u << bit); ++k)
                {
                    Point next = new_point(g);
                    check(EC_POINT_add(g, next.get(),
                                       entries[block * 256 + k].get(),
                                       tooth.get(), c) == 1,
                          "public sums");
                    entries.push_back(std::move(next));
                }

                if (block == 1 && bit == 7)
                {
                    break;
                }

                for (unsigned j = 0; j < 32; ++j)
                {
                    check(EC_POINT_dbl(g, tooth.get(), tooth.get(), c) == 1,
                          "public tooth");
                }
            }
        }
    }

    typedef std::array<unsigned char, 64> Bits;

    void add_row(const EC_GROUP *g, EC_POINT *out, const Bits &bytes,
                 unsigned row, BN_CTX *c) const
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
                check(EC_POINT_add(g, out, out,
                                   entries[256 * block + slot].get(), c) == 1,
                      "verify add");
            }
        }
    }

    static const Table &generator_for(const EC_GROUP *g, BN_CTX *c)
    {
        // Only the fixed qsecp512k1 domain enters this helper.
        static thread_local const Table generator(g, EC_GROUP_get0_generator(g),
                                                  c);
        return generator;
    }

    void evaluate(const EC_GROUP *g, EC_POINT *out, const BIGNUM *a,
                  const BIGNUM *b, BN_CTX *c) const
    {
        const auto &generator = generator_for(g, c);
        Bits left{}, right{};
        check(!BN_is_negative(a) && !BN_is_negative(b) &&
                  BN_bn2lebinpad(a, left.data(), 64) == 64 &&
                  BN_bn2lebinpad(b, right.data(), 64) == 64 &&
                  EC_POINT_set_to_infinity(g, out) == 1,
              "public coefficients");
        for (int row = 31; row >= 0; --row)
        {
            if (row != 31)
            {
                check(EC_POINT_dbl(g, out, out, c) == 1, "verify doubling");
            }
            generator.add_row(g, out, left, row, c);
            add_row(g, out, right, row, c);
        }
    }
};

// Public verification only, for keys with no reusable public table.
// Width-5 non-adjacent form uses just Q,3Q,...,15Q and their negatives.
// The last 32 doublings also accumulate the two generator comb blocks.
inline void rotating(const EC_GROUP *g, EC_POINT *out, const BIGNUM *a,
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

    Point twice = new_point(g);
    check(EC_POINT_dbl(g, twice.get(), pub, c) == 1, "public double");
    std::vector<Point> odd;
    odd.reserve(16);
    for (unsigned j = 0; j < 8; ++j)
    {
        Point q = new_point(g), neg = new_point(g);
        if (j)
        {
            check(EC_POINT_add(g, q.get(), odd[2 * j - 2].get(), twice.get(),
                               c) == 1,
                  "public odd multiple");
        }
        else
        {
            check(EC_POINT_copy(q.get(), pub) == 1, "public point copy");
        }
        check(EC_POINT_copy(neg.get(), q.get()) == 1 &&
                  EC_POINT_invert(g, neg.get(), c) == 1,
              "public odd complement");
        odd.push_back(std::move(q));
        odd.push_back(std::move(neg));
    }
    check(EC_POINT_set_to_infinity(g, out) == 1, "public equation start");
    for (int i = top; i >= 0; --i)
    {
        if (i < top)
        {
            check(EC_POINT_dbl(g, out, out, c) == 1,
                  "public equation doubling");
        }

        if (i < 32)
        {
            gen.add_row(g, out, left, unsigned(i), c);
        }
        const int digit = digits[i];
        if (digit)
        {
            const unsigned index =
                digit > 0 ? unsigned(digit - 1) : unsigned(-digit);
            check(EC_POINT_add(g, out, out, odd[index].get(), c) == 1,
                  "public equation addition");
        }
    }
}
} // namespace curve512::public_verify

#endif /* LIBQSECP512K1_VERIFY_OPENSSL_HPP */
