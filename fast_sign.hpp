/*
 * fast_sign.hpp
 *
 * ECDSA signing with a fixed generator.
 */

#ifndef LIBQSECP512K1_FAST_SIGN_HPP
#define LIBQSECP512K1_FAST_SIGN_HPP

#include "fixed_base.hpp"

// The low-level signing entry point accepts our per-call inverse and r.
// If disabled at build time, use EVP_DigestSign for the entire signature.
#if !defined(OPENSSL_NO_DEPRECATED_3_0)
#define CURVE512_FAST_ECDSA 1
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
namespace curve512::fixed_base
{
typedef std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> Cleared;

inline Cleared private_bn()
{
    Cleared b(BN_secure_new(), BN_clear_free);
    check(bool(b), "private integer");
    BN_set_flags(b.get(), BN_FLG_CONSTTIME);
    return b;
}

inline std::vector<unsigned char> sign(EVP_PKEY *handle, support::View message)
{
    const EC_GROUP *g = support::checked_group();
    const BIGNUM *n = EC_GROUP_get0_order(g);
    Context c(BN_CTX_secure_new(), BN_CTX_free);
    std::unique_ptr<EC_KEY, decltype(&EC_KEY_free)> ec(EVP_PKEY_get1_EC_KEY(handle),
                                                       EC_KEY_free);
    check(ec && c && EC_KEY_get0_private_key(ec.get()), "signing key");
    Block digest{};
    unsigned length = 0;
    check(EVP_Digest(message.data(),
                     message.size(),
                     digest.data(),
                     &length,
                     EVP_sha512(),
                     nullptr) == 1 &&
              length == 64,
          "sign digest");
    Cleared k = private_bn(), kinv = private_bn();
    Integer r(BN_new(), BN_free), exponent(BN_dup(n), BN_free);
    check(r && exponent && BN_sub_word(exponent.get(), 2) == 1, "order exponent");
    for (int attempt = 0; attempt < 8; ++attempt)
    {
        // OpenSSL's randomized nonce generator binds the private key and
        // message digest. No nonce, inverse, or signature is cached.
        check(BN_generate_dsa_nonce(k.get(),
                                    n,
                                    EC_KEY_get0_private_key(ec.get()),
                                    digest.data(),
                                    digest.size(),
                                    c.get()) == 1,
              "signing randomness");
        if (BN_is_zero(k.get()))
        {
            continue;
        }
        auto point = compressed_base(k.get());
        check(BN_bin2bn(point.data() + 1, 64, r.get()) &&
                  BN_nnmod(r.get(), r.get(), n, c.get()) == 1,
              "ECDSA field coordinate");
        OPENSSL_cleanse(point.data(), point.size());
        if (BN_is_zero(r.get()))
        {
            continue;
        }
        check(BN_mod_exp_mont_consttime(kinv.get(),
                                        k.get(),
                                        exponent.get(),
                                        n,
                                        c.get(),
                                        nullptr) == 1,
              "secret nonce inverse");
        std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> s(
            ECDSA_do_sign_ex(digest.data(), 64, kinv.get(), r.get(), ec.get()),
            ECDSA_SIG_free);
        check(bool(s), "OpenSSL signing");
        const int count = i2d_ECDSA_SIG(s.get(), nullptr);
        check(count >= 8 && count <= 137, "ECDSA length");
        std::vector<unsigned char> der(count);
        unsigned char *data = der.data();
        check(i2d_ECDSA_SIG(s.get(), &data) == count, "ECDSA DER");
        return der;
    }
    throw std::runtime_error("no usable nonce");
}
} // namespace curve512::fixed_base
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
#endif

#endif /* LIBQSECP512K1_FAST_SIGN_HPP */
