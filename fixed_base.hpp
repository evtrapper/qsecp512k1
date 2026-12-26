/*****************************************************************************
 *
 *  fixed_base.hpp
 *
 *  Fixed-width field arithmetic and generator multiplication.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_FIXED_BASE_HPP
#define LIBQSECP512K1_FIXED_BASE_HPP

// Internal to the qsecp512k1 implementation. No API for caller-selected nonces.
// Requires unsigned 128-bit arithmetic and little-endian limbs.
#include "evp_support.hpp"
#if defined(__x86_64__) && defined(__GNUC__) && defined(__ADX__) && \
    defined(__BMI2__) && !defined(Q512_PORTABLE_PRODUCT)
#include "product_x64.hpp"
#define Q512_FIXED_PRODUCT_X64 1
#endif

#include <openssl/rand.h>
#include <cstdint>
#include <array>
#include <bit>
#include <type_traits>
#ifdef QSECP_CT_TEST
#include <valgrind/memcheck.h>
#endif

namespace curve512::fixed_base
{
using namespace qsecp512k1;

typedef std::uint64_t Word;
typedef __uint128_t Wide;
typedef std::array<unsigned char, 64> Block;

// Prevent the optimizer from replacing masked selection with a branch.
inline Word word_mask(Word bit)
{
    Word mask = Word(0) - bit;
    __asm__ __volatile__("" : "+r"(mask));
    return mask;
}

// The checker only releases protocol outputs or one explicit operation
// status. It never releases a scalar, raw ECDH secret or nonce parity.
template <class T>
inline void publish(T &x)
{
#ifdef QSECP_CT_TEST
    VALGRIND_MAKE_MEM_DEFINED(&x, sizeof(x));
#else
    (void)x;
#endif
}

inline void require_status(Word status, const char *what)
{
    publish(status);
    check(status == 1, what);
}

struct Field
{
    Word d[8]{};
};

inline constexpr Word C = 4404797;
inline constexpr Field prime{{0 - C, ~Word(1), ~Word(0), ~Word(0), ~Word(0),
                              ~Word(0), ~Word(0), ~Word(0)}};
inline constexpr Field one{{1}};
static_assert(std::endian::native == std::endian::little);

inline Field unpack(const Block &be)
{
    Block le;
    std::reverse_copy(be.begin(), be.end(), le.begin());
    return std::bit_cast<Field>(le);
}

inline Block pack(const Field &a)
{
    Block b = std::bit_cast<Block>(a);
    std::reverse(b.begin(), b.end());
    return b;
}

// Add a single high carry using 2^512 = 2^64+C (mod p).
inline Word fold(Field &x, Word high)
{
    Wide v = Wide(high) * C + x.d[0];
    x.d[0] = Word(v);
    v = Wide(x.d[1]) + high + (v >> 64);
    x.d[1] = Word(v);
    for (unsigned i = 2; i < 8; ++i)
    {
        v = Wide(x.d[i]) + (v >> 64);
        x.d[i] = Word(v);
    }

    return Word(v >> 64);
}

// Use if the high limb is 0 or 1 and the unreduced result is below 2p.
// Carry or x >= p causes exactly one subtraction of p.
inline Field canonical(const Field &x, Word carry = 0)
{
    Field t = x;
    const Word mask = word_mask(carry | fold(t, 1));
    for (unsigned i = 0; i < 8; ++i)
    {
        t.d[i] = (x.d[i] & ~mask) | (t.d[i] & mask);
    }

    return t;
}

inline Field operator+(const Field &x, const Field &y)
{
    Field z;
    Wide u = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        u = Wide(x.d[i]) + y.d[i] + (u >> 64);
        z.d[i] = Word(u);
    }
    // The sum of two reduced inputs is below 2p.
    return canonical(z, Word(u >> 64));
}

inline Field operator-(const Field &x, const Field &y)
{
    Field z;
    Wide u = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        u = Wide(x.d[i]) - y.d[i] - (u >> 127);
        z.d[i] = Word(u);
    }

    Word mask = word_mask(Word(u >> 127));
    u = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        u = Wide(z.d[i]) + (prime.d[i] & mask) + (u >> 64);
        z.d[i] = Word(u);
    }

    return z;
}

inline Field reduce(const Word (&t)[16])
{
    // L+H*2^512 becomes L+H*(2^64+C). The high part fits two words.
    Field r;
    Wide v = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        v = Wide(t[i + 8]) * C + t[i] + (i ? t[i + 7] : 0) + (v >> 64);
        r.d[i] = Word(v);
    }

    Wide h = Wide(t[15]) + (v >> 64);
    Word a = Word(h), b = Word(h >> 64);
    v = Wide(a) * C + r.d[0];
    r.d[0] = Word(v);
    v = Wide(b) * C + a + r.d[1] + (v >> 64);
    r.d[1] = Word(v);
    v = Wide(b) + r.d[2] + (v >> 64);
    r.d[2] = Word(v);
    for (unsigned i = 3; i < 8; ++i)
    {
        v = Wide(r.d[i]) + (v >> 64);
        r.d[i] = Word(v);
    }
    // If a carry remains the low part is then below (2^64+C)^2.
    return canonical(r, Word(v >> 64));
}

inline Field operator*(const Field &x, const Field &y)
{
#ifdef Q512_FIXED_PRODUCT_X64
    Word t[16];
    products::mul_8x8_asm(x.d, y.d, t);
#else
    Word t[16]{};
    for (unsigned i = 0; i < 8; ++i)
    {
        Wide v = 0;
        for (unsigned j = 0; j < 8; ++j)
        {
            v = Wide(x.d[i]) * y.d[j] + t[i + j] + (v >> 64);
            t[i + j] = Word(v);
        }
        t[i + 8] = Word(v >> 64);
    }

#endif
    return reduce(t);
}

// Upper triangle of x*x, doubled once, then the eight diagonal products.
inline Field square(const Field &x)
{
#ifdef Q512_FIXED_PRODUCT_X64
    Word t[16];
    products::sqr_8x8_asm(x.d, t);
#else
    Word t[16]{};
    for (unsigned i = 0; i < 7; ++i)
    {
        Wide v = 0;
        for (unsigned j = i + 1; j < 8; ++j)
        {
            v = Wide(x.d[i]) * x.d[j] + t[i + j] + (v >> 64);
            t[i + j] = Word(v);
        }
        t[i + 8] = Word(v >> 64);
    }

    Word carry = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        const Wide diag = Wide(x.d[i]) * x.d[i];
        Wide lo = Wide(t[2 * i]) * 2 + Word(diag) + carry;
        Wide hi = Wide(t[2 * i + 1]) * 2 + (diag >> 64) + (lo >> 64);
        t[2 * i] = Word(lo);
        t[2 * i + 1] = Word(hi);
        carry = Word(hi >> 64);
    }

#endif
    return reduce(t);
}

inline Field times21(const Field &x)
{
    Field r;
    Wide v = 0;
    for (unsigned i = 0; i < 8; ++i)
    {
        v = Wide(x.d[i]) * 21 + (v >> 64);
        r.d[i] = Word(v);
    }
    const Word carry = fold(r, Word(v >> 64));
    return canonical(r, carry);
}

struct Proj
{
    Field x{}, y = one, z{};
};

// Complete projective addition for a=0, 3b=21 (Renes, Costello, Batina).
// X/Z,Y/Z coordinates. Same sequence for doubling and the identity.
inline Proj add(const Proj &u, const Proj &v)
{
    const Field xx = u.x * v.x, yy = u.y * v.y, zz = u.z * v.z;
    const Field xy = (u.x + u.y) * (v.x + v.y) - (xx + yy);
    const Field yz = (u.y + u.z) * (v.y + v.z) - (yy + zz);
    const Field xz = (u.x + u.z) * (v.x + v.z) - (xx + zz);
    const Field a = xx + xx + xx, b = times21(zz), d = times21(xz);
    const Field m = yy - b, p = yy + b;
    return {xy * m - yz * d, p * m + a * d, yz * p + xy * a};
}

inline Proj base()
{
    const EC_GROUP *g = support::checked_group();
    Context c(BN_CTX_new(), BN_CTX_free);
    Block x{}, y{};
    Integer gx = hex_integer(gx_hex), gy = hex_integer(gy_hex);
    check(c && BN_bn2binpad(gx.get(), x.data(), 64) == 64 &&
              BN_bn2binpad(gy.get(), y.data(), 64) == 64,
          "base encoding");
    Block test{};
    check(BN_bn2binpad(EC_GROUP_get0_field(g), test.data(), 64) == 64 &&
              test == pack(prime),
          "fixed field");
    return {unpack(x), unpack(y), one};
}

// Public, immutable generator table. 16 blocks of 32 bits, four teeth
// spaced eight bits apart. The eight rows process all 512 bits.
struct Comb
{
    std::array<std::array<Proj, 16>, 16> points{};

    Comb()
    {
        Proj tooth = base();
        for (auto &block : points)
        {
            for (unsigned bit = 1; bit < 16; bit *= 2)
            {
                for (unsigned k = 0; k < bit; ++k)
                {
                    block[k + bit] = add(block[k], tooth);
                }

                for (int j = 0; j < 8; ++j)
                {
                    tooth = add(tooth, tooth);
                }
            }
        }
    }
};

inline Proj select_point(const std::array<Proj, 16> &block, Word index)
{
    Proj t{};
    t.y = Field{};
    for (Word i = 0; i < 16; ++i)
    {
        Word mask = word_mask(((index ^ i) - 1) >> 63);
        // Read every word of every entry even under aggressive optimization.
        const volatile Proj &p = block[i];
        for (unsigned j = 0; j < 8; ++j)
        {
            t.x.d[j] |= p.x.d[j] & mask;
            t.y.d[j] |= p.y.d[j] & mask;
            t.z.d[j] |= p.z.d[j] & mask;
        }
    }

    return t;
}

struct State
{
    Block k{}, noise{};
    Proj sum{}, q{};

    ~State()
    {
        OPENSSL_cleanse(this, sizeof(*this));
    }
};

inline Proj multiply_bytes(const Block &k)
{
    static const Comb comb;
    State st;
    std::reverse_copy(k.begin(), k.end(), st.k.begin());
    check(RAND_priv_bytes(st.noise.data(), 64) == 1, "fixed-base input");
    // Random nonzero projective representation of (0:1:0).
    st.noise[0] &= 0x7f;
    st.noise[63] |= 1;
    st.sum.y = unpack(st.noise);
    for (int row = 7; row >= 0; --row)
    {
        if (row != 7)
        {
            st.sum = add(st.sum, st.sum);
        }

        for (unsigned block = 0; block < 16; ++block)
        {
            Word index = 0;
            for (unsigned j = 0; j < 4; ++j)
            {
                index |= Word((st.k[4 * block + j] >> row) & 1u) << j;
            }
            st.q = select_point(comb.points[block], index);
            st.sum = add(st.sum, st.q);
        }
    }

    return st.sum;
}

inline Field inverse(const Field &z)
{
    // Fixed public exponent p-2. A four-bit addition chain avoids any
    // value-dependent indexing and division in field normalization.
    Field powers[16]{one, z};
    for (int i = 2; i < 16; ++i)
    {
        powers[i] = powers[i - 1] * z;
    }

    Field out = one;
    constexpr Field exponent = []
    {
        Field p = prime;
        p.d[0] -= 2;
        return p;
    }();
    for (int i = 127; i >= 0; --i)
    {
        for (int j = 0; j < 4; ++j)
        {
            out = square(out);
        }
        out = out * powers[(exponent.d[i / 16] >> (4 * (i % 16))) & 15];
    }
    OPENSSL_cleanse(powers, sizeof(powers));
    return out;
}

inline std::array<unsigned char, 65> compress(Proj a)
{
    Field iz = inverse(a.z);
    Field x = a.x * iz, y = a.y * iz;
    Block xb = pack(x);
    std::array<unsigned char, 65> enc{};
    enc[0] = static_cast<unsigned char>(2 + (y.d[0] & 1));
    std::copy(xb.begin(), xb.end(), enc.begin() + 1);
    Field lhs = square(y), rhs = square(x) * x + Field{{7}};
    Word valid = Word(CRYPTO_memcmp(&lhs, &rhs, sizeof(Field)) == 0);
    OPENSSL_cleanse(&a, sizeof(a));
    OPENSSL_cleanse(&iz, sizeof(iz));
    OPENSSL_cleanse(&y, sizeof(y));
    require_status(valid, "invalid projective output");
    return enc;
}
} // namespace curve512::fixed_base
#endif
