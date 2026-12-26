/*****************************************************************************
 *
 *  fast_sign.hpp
 *
 *  Randomized ECDSA with a fixed-width private path.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_FAST_SIGN_HPP
#define LIBQSECP512K1_FAST_SIGN_HPP

#include "fast_keygen.hpp"
#include <string_view>

namespace curve512::secret
{
inline void sha512(Input data, Block &out)
{
    unsigned length = 0;
    check(EVP_Digest(data.data(), data.size(), out.data(), &length,
                     EVP_sha512(), nullptr) == 1 &&
              length == out.size(),
          "SHA-512");
}

// Two independent random inputs. Domain, candidate number, randomness,
// key and message digest all have fixed lengths. No caller nonce input.
inline Scalar nonce(const Scalar &d, const Block &digest)
{
    constexpr std::string_view label = "qsecp512k1/ECDSA-SHA512/nonce/v1";
    Scratch<std::array<Byte, label.size() + 1 + 3 * 64>> input;
    Scratch<std::array<Block, 2>> candidates;
    Scratch<Block> key;
    key.value = bytes(d);
    auto &b = input.value;
    auto start = std::copy(label.begin(), label.end(), b.begin());
    std::copy(key.value.begin(), key.value.end(), start + 65);
    std::copy(digest.begin(), digest.end(), start + 129);
    for (Byte i = 0; i != 2; ++i)
    {
        *start = i;
        check(RAND_priv_bytes(b.data() + label.size() + 1, 64) == 1,
              "signing randomness");
        sha512(b, candidates.value[i]);
    }
    return sample(candidates.value[0], candidates.value[1]);
}

// ASN.1 needs variable-length integers. Only completed public signature
// components enter this function, after all private arithmetic is over.
inline support::Bytes encode_der(const Block &r, const Block &s)
{
    using namespace qsecp512k1;
    Integer x(BN_bin2bn(r.data(), 64, nullptr), BN_free);
    Integer y(BN_bin2bn(s.data(), 64, nullptr), BN_free);
    support::Parsed sig(ECDSA_SIG_new(), ECDSA_SIG_free);
    check(x && y && sig && ECDSA_SIG_set0(sig.get(), x.get(), y.get()) == 1,
          "DER components");
    x.release();
    y.release();
    int count = i2d_ECDSA_SIG(sig.get(), nullptr);
    check(count >= 8 && count <= 137, "DER size");
    support::Bytes der(count);
    Byte *p = der.data();
    check(i2d_ECDSA_SIG(sig.get(), &p) == count, "DER encoding");
    return der;
}

inline support::Bytes sign(const Scalar &d, const PublicKey &pub, Input message)
{
    struct Work
    {
        Scalar k, inv, r, s;
        PublicKey point;
        Block x;
    };

    Scratch<Work> scratch;
    auto &w = scratch.value;
    Block digest{};
    sha512(message, digest);
    w.k = nonce(d, digest);
    w.point = generator(w.k);
    std::copy_n(w.point.begin() + 1, 64, w.x.begin());
    w.r = reduce(load(w.x));
    w.inv = invert(w.k);
    w.s = product(w.inv, sum(reduce(load(digest)), product(w.r, d)));
    fixed_base::require_status(nonzero(w.r) & nonzero(w.s),
                               "ECDSA zero component");
    Block r = bytes(w.r), s = bytes(w.s);
    fixed_base::publish(r);
    fixed_base::publish(s);
    auto der = encode_der(r, s);
    check(verify_ecdsa(pub, message, der), "ECDSA self-check");
    return der;
}
} // namespace curve512::secret
#endif
