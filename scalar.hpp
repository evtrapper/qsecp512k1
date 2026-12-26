/*****************************************************************************
 *
 *  scalar.hpp
 *
 *  Fixed-width arithmetic modulo the frozen group order. All external
 *  arrays are big endian. Internal limbs are least significant first.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_SCALAR_HPP
#define LIBQSECP512K1_SCALAR_HPP

#include "fixed_base.hpp"

namespace curve512::secret
{
using fixed_base::Word;
using fixed_base::Wide;
using fixed_base::Block;
using qsecp512k1::check;

template <class T>
struct Scratch
{
    T value{};
    Scratch() = default;
    Scratch(const Scratch &) = delete;
    Scratch &operator=(const Scratch &) = delete;

    ~Scratch()
    {
        static_assert(std::is_trivially_copyable_v<T>);
        OPENSSL_cleanse(&value, sizeof(value));
    }
};

struct Scalar
{
    Word d[8]{};
};

static_assert(sizeof(Scalar) == 64);
inline constexpr Scalar order{{0x74ea2fbb99fc376dULL, 0x802422c6d486bfb9ULL,
                               0x48fbc8b385ef3679ULL, 0x69ec6fc3772e8519ULL,
                               0xfffffffffffffffeULL, ~Word(0), ~Word(0),
                               ~Word(0)}};

// R = 2^512. R2 is R squared modulo n. N0 is -1/n modulo 2^64.
inline constexpr Scalar R2{{0x20e21284409f958fULL, 0x19c5594d1db3c16cULL,
                            0xd7c477dc3085ac95ULL, 0x01d4cbc0136dcdceULL,
                            0xda00ecf03b375fe9ULL, 0x91ca91a3dcdf831bULL,
                            0x2054f2105ae358e1ULL, 0x84220efebc38e928ULL}};
inline constexpr Word N0 = 0x2d89671a2b28959bULL;
static_assert(N0 * order.d[0] == ~Word(0));
static_assert(order.d[7] >> 63);

inline Scalar load(const Block &b)
{
    return std::bit_cast<Scalar>(fixed_base::unpack(b));
}

inline Block bytes(const Scalar &v)
{
    return fixed_base::pack(std::bit_cast<fixed_base::Field>(v));
}

inline Word nonzero(const Scalar &x)
{
    Word r = 0;
    for (Word a : x.d)
    {
        r |= a;
    }
    return (r | (0 - r)) >> 63;
}

inline Scalar choose(const Scalar &a, const Scalar &b, Word use_b)
{
    const Word mask = fixed_base::word_mask(use_b);
    Scalar r;
    for (unsigned i = 0; i != 8; ++i)
    {
        r.d[i] = a.d[i] ^ ((a.d[i] ^ b.d[i]) & mask);
    }
    return r;
}

inline Word subtract(Scalar &out, const Scalar &a, const Scalar &b)
{
    Wide v = 0;
    for (unsigned i = 0; i != 8; ++i)
    {
        v = Wide(a.d[i]) - b.d[i] - (v >> 127);
        out.d[i] = Word(v);
    }
    return Word(v >> 127);
}

inline Word valid(const Scalar &a)
{
    Scalar t;
    return nonzero(a) & subtract(t, a, order);
}

// Precondition 0 <= carry*R + a < 2n. In particular any 64-byte
// input has this property with carry = 0 since 2n > R.
inline Scalar reduce(const Scalar &a, Word carry = 0)
{
    Scalar t;
    Word borrow = subtract(t, a, order);
    return choose(a, t, carry | (borrow ^ 1));
}

inline Scalar parity(const Scalar &a, Word odd)
{
    Scalar opposite;
    subtract(opposite, order, a);
    return choose(a, opposite, odd & nonzero(a));
}

inline Scalar sum(const Scalar &a, const Scalar &b)
{
    Scalar x;
    Wide v = 0;
    for (unsigned i = 0; i != 8; ++i)
    {
        v = Wide(a.d[i]) + b.d[i] + (v >> 64);
        x.d[i] = Word(v);
    }
    return reduce(x, Word(v >> 64));
}

// Montgomery product a*b/R modulo n. Even a zero carry is propagated
// to the fixed end of the buffer. REDC output is below 2n for a,b < n.
inline Scalar mont(const Scalar &a, const Scalar &b)
{
    Scratch<std::array<Word, 17>> buffer;
    auto &t = buffer.value;
    for (unsigned i = 0; i != 8; ++i)
    {
        Wide v = 0;
        for (unsigned j = 0; j != 8; ++j)
        {
            v = Wide(a.d[i]) * b.d[j] + t[i + j] + (v >> 64);
            t[i + j] = Word(v);
        }
        t[i + 8] = Word(v >> 64);
    }
    for (unsigned i = 0; i != 8; ++i)
    {
        Word factor = t[i] * N0;
        Wide v = 0;
        for (unsigned j = 0; j != 8; ++j)
        {
            v = Wide(factor) * order.d[j] + t[i + j] + (v >> 64);
            t[i + j] = Word(v);
        }
        for (unsigned j = i + 8; j != 17; ++j)
        {
            v = Wide(t[j]) + (v >> 64);
            t[j] = Word(v);
        }
    }
    Scalar r;
    std::copy_n(t.begin() + 8, 8, r.d);
    return reduce(r, t[16]);
}

inline Scalar product(const Scalar &a, const Scalar &b)
{
    return mont(mont(a, R2), b);
}

// Fermat inversion. All table indices are nibbles of the public n-2.
inline Scalar invert(const Scalar &a)
{
    constexpr Scalar one{{1}};
    constexpr Scalar exponent = []
    {
        Scalar e = order;
        e.d[0] -= 2;
        return e;
    }();
    Scratch<std::array<Scalar, 16>> table;
    auto &v = table.value;
    v[0] = mont(one, R2);
    v[1] = mont(a, R2);
    for (unsigned i = 2; i != 16; ++i)
    {
        v[i] = mont(v[i - 1], v[1]);
    }
    Scalar r = v[0];
    for (int i = 127; i >= 0; --i)
    {
        for (unsigned k = 0; k != 4; ++k)
        {
            r = mont(r, r);
        }
        r = mont(r, v[(exponent.d[i / 16] >> (4 * (i % 16))) & 15]);
    }
    return mont(r, one);
}

// Return the first in-range candidate. No reduction bias or retry loop.
// Only a total sampling failure is reported to the caller.
inline Scalar sample(const Block &first, const Block &second)
{
    Scalar a = load(first), b = load(second);
    Word ok = valid(a);
    Scalar r = choose(b, a, ok);
    fixed_base::require_status(ok | valid(b), "no valid scalar candidate");
    return r;
}
} // namespace curve512::secret
#endif
