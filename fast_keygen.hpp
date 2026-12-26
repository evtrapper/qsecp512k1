/*****************************************************************************
 *
 *  fast_keygen.hpp
 *
 *  Fixed-width private keys. Public points use compressed SEC encoding.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_FAST_KEYGEN_HPP
#define LIBQSECP512K1_FAST_KEYGEN_HPP

#include "curve512.hpp"
#include "scalar.hpp"

namespace curve512::secret
{
using fixed_base::Proj;
using fixed_base::Field;

inline Proj select(const Proj &a, const Proj &b, Word bit)
{
    Word mask = fixed_base::word_mask(bit);
    Proj r;
    for (unsigned i = 0; i != 8; ++i)
    {
        r.x.d[i] = (a.x.d[i] & ~mask) | (b.x.d[i] & mask);
        r.y.d[i] = (a.y.d[i] & ~mask) | (b.y.d[i] & mask);
        r.z.d[i] = (a.z.d[i] & ~mask) | (b.z.d[i] & mask);
    }
    return r;
}

// The peer is public and validated before multiplication. Process every
// bit, including leading zeros. No private index or exceptional addition.
inline Proj variable(const Block &k, const Proj &point)
{
    fixed_base::State st;
    check(RAND_priv_bytes(st.noise.data(), 64) == 1, "agreement randomness");
    st.noise[0] &= 127;
    st.noise[63] |= 1;
    st.sum.y = fixed_base::unpack(st.noise);
#ifdef CURVE512_NO_TABLES
    for (Byte b : k)
    {
        for (int bit = 7; bit >= 0; --bit)
        {
            st.sum = add(st.sum, st.sum);
            st.q = add(st.sum, point);
            st.sum = select(st.sum, st.q, (b >> bit) & 1u);
        }
    }
#else
    std::array<Proj, 16> table{};
    table[1] = point;
    for (unsigned i = 2; i != 16; ++i)
    {
        table[i] = add(table[i - 1], point);
    }
    for (Byte b : k)
    {
        for (int shift : {4, 0})
        {
            for (unsigned j = 0; j != 4; ++j)
            {
                st.sum = add(st.sum, st.sum);
            }
            st.q = fixed_base::select_point(table, (b >> shift) & 15u);
            st.sum = add(st.sum, st.q);
        }
    }
#endif
    return st.sum;
}

inline PublicKey generator(const Scalar &d)
{
    Scratch<Block> k;
    k.value = bytes(d);
#ifdef CURVE512_NO_TABLES
    return fixed_base::compress(variable(k.value, fixed_base::base()));
#else
    return fixed_base::compress(fixed_base::multiply_bytes(k.value));
#endif
}

inline Proj validated_peer(const support::Bytes &wire)
{
    using namespace qsecp512k1;
    const EC_GROUP *g = support::checked_group();
    Context c(BN_CTX_new(), BN_CTX_free);
    check(bool(c), "peer context");
    Point q = read_compressed(g, wire, c.get());
    check(EC_POINT_is_on_curve(support::checked_group(), q.get(), c.get()) ==
                  1 &&
              !EC_POINT_is_at_infinity(support::checked_group(), q.get()),
          "peer point");
    std::array<Byte, 129> raw{};
    check(EC_POINT_point2oct(g, q.get(), POINT_CONVERSION_UNCOMPRESSED,
                             raw.data(), raw.size(), c.get()) == raw.size(),
          "peer point");
    Block x{}, y{};
    std::copy_n(raw.begin() + 1, 64, x.begin());
    std::copy_n(raw.begin() + 65, 64, y.begin());
    return {fixed_base::unpack(x), fixed_base::unpack(y), fixed_base::one};
}

inline void shared_x(Block &out, const Scalar &d, const Proj &peer)
{
    Scratch<Block> k;
    Scratch<PublicKey> point;
    k.value = bytes(d);
    point.value = fixed_base::compress(variable(k.value, peer));
    std::copy_n(point.value.begin() + 1, 64, out.begin());
}

inline void new_pair(Scalar &d, PublicKey &pub)
{
    Scratch<std::array<Block, 2>> random;
    for (auto &block : random.value)
    {
        check(RAND_priv_bytes(block.data(), 64) == 1, "key randomness");
    }
    d = sample(random.value[0], random.value[1]);
    pub = generator(d);
    // Recompute the negative point with a separate blinded multiplication.
    // An independent OpenSSL check is also made on the public point alone.
    Scratch<PublicKey> opposite;
    opposite.value = generator(parity(d, 1));
    opposite.value[0] ^= 1;
    fixed_base::require_status(
        Word(CRYPTO_memcmp(pub.data(), opposite.value.data(), pub.size()) == 0),
        "key pair");
    fixed_base::publish(pub);
    support::Bytes enc(pub.begin(), pub.end());
    {
        qsecp512k1::Context vc(BN_CTX_new(), BN_CTX_free);
        auto vp = qsecp512k1::read_compressed(support::checked_group(), enc,
                                              vc.get());
        check(EC_POINT_is_on_curve(support::checked_group(), vp.get(),
                                   vc.get()) == 1 &&
                  !EC_POINT_is_at_infinity(support::checked_group(), vp.get()),
              "key pair point");
    }
}
} // namespace curve512::secret

#endif
