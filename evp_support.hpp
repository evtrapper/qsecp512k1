/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * evp_support.hpp
 *
 * OpenSSL key import, validation and signature encoding.
 */

#ifndef LIBQSECP512K1_EVP_SUPPORT_HPP
#define LIBQSECP512K1_EVP_SUPPORT_HPP

#include "qsecp512k1.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <array>
#include <span>
#include <algorithm>

namespace curve512::support
{
using namespace qsecp512k1;

typedef std::vector<unsigned char> Bytes;
typedef std::span<const unsigned char> View;
typedef std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> Key;
typedef std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> Pctx;
typedef std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> Digest;

inline Pctx key_context(EVP_PKEY *k)
{
    Pctx c(EVP_PKEY_CTX_new_from_pkey(nullptr, k, nullptr), EVP_PKEY_CTX_free);
    check(bool(c), "key context");
    return c;
}

// One validated group and one provider parameters object per thread.
// Never expose either object to a caller that can change it.
inline const EC_GROUP *checked_group()
{
    static thread_local const Group domain = make_group();
    return domain.get();
}

// Supply the exact domain at import. No name lookup or user-supplied curve.
inline Key build_parameters()
{
    const EC_GROUP *group = checked_group();
    Context ctx(BN_CTX_new(), BN_CTX_free);
    check(bool(ctx), "BN context");
    Integer p = hex_integer(field_hex), n = hex_integer(order_hex), a = hex_integer("0"),
            b = hex_integer("7"), h = hex_integer("1");
    std::vector<unsigned char> generator =
        compressed(group, EC_GROUP_get0_generator(group), ctx.get());
    auto builder =
        std::unique_ptr<OSSL_PARAM_BLD, decltype(&OSSL_PARAM_BLD_free)>(OSSL_PARAM_BLD_new(),
                                                                        OSSL_PARAM_BLD_free);
    auto *z = builder.get();
    check(z &&
              OSSL_PARAM_BLD_push_utf8_string(z,
                                              OSSL_PKEY_PARAM_EC_FIELD_TYPE,
                                              "prime-field",
                                              0) &&
              OSSL_PARAM_BLD_push_utf8_string(z, OSSL_PKEY_PARAM_EC_ENCODING, "explicit", 0) &&
              OSSL_PARAM_BLD_push_BN(z, OSSL_PKEY_PARAM_EC_P, p.get()) &&
              OSSL_PARAM_BLD_push_BN(z, OSSL_PKEY_PARAM_EC_A, a.get()) &&
              OSSL_PARAM_BLD_push_BN(z, OSSL_PKEY_PARAM_EC_B, b.get()) &&
              OSSL_PARAM_BLD_push_BN(z, OSSL_PKEY_PARAM_EC_ORDER, n.get()) &&
              OSSL_PARAM_BLD_push_BN(z, OSSL_PKEY_PARAM_EC_COFACTOR, h.get()) &&
              OSSL_PARAM_BLD_push_octet_string(z,
                                               OSSL_PKEY_PARAM_EC_GENERATOR,
                                               generator.data(),
                                               generator.size()),
          "domain parameters");
    auto params =
        std::unique_ptr<OSSL_PARAM, decltype(&OSSL_PARAM_free)>(OSSL_PARAM_BLD_to_param(z),
                                                                OSSL_PARAM_free);
    Pctx create(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    check(create && params && EVP_PKEY_fromdata_init(create.get()) == 1, "EC provider setup");
    EVP_PKEY *raw = nullptr;
    int ok = EVP_PKEY_fromdata(create.get(), &raw, EVP_PKEY_KEY_PARAMETERS, params.get());
    Key key(raw, EVP_PKEY_free);
    check(ok == 1 && key, "provider import");
    Pctx c = key_context(key.get());
    check(EVP_PKEY_param_check(c.get()) == 1, "parameter check");

    return key;
}

inline EVP_PKEY *checked_parameters()
{
    static thread_local const Key parameters = build_parameters();
    return parameters.get();
}

inline Key import_point(const EC_POINT *q, BN_CTX *ctx)
{
    EVP_PKEY *domain = checked_parameters();
    Key key(EVP_PKEY_dup(domain), EVP_PKEY_free);
    check(bool(key), "parameter copy");
    // Transfer the validated point without decompressing it a second time.
    std::array<unsigned char, 129> affine{};
    check(EC_POINT_point2oct(checked_group(),
                             q,
                             POINT_CONVERSION_UNCOMPRESSED,
                             affine.data(),
                             affine.size(),
                             ctx) == affine.size(),
          "point export");
    check(EVP_PKEY_set1_encoded_public_key(key.get(), affine.data(), affine.size()) == 1 &&
              EVP_PKEY_parameters_eq(domain, key.get()) == 1,
          "public key import");
    Pctx c = key_context(key.get());
    check(EVP_PKEY_public_check(c.get()) == 1, "public key check");
    return key;
}

inline Key import_domain(const Bytes *public_key = nullptr)
{
    if (public_key)
    {
        Context ctx(BN_CTX_new(), BN_CTX_free);
        check(bool(ctx), "BN context");
        Point q = read_compressed(checked_group(), *public_key, ctx.get());
        return import_point(q.get(), ctx.get());
    }

    Key key(EVP_PKEY_dup(checked_parameters()), EVP_PKEY_free);
    check(bool(key), "parameter copy");
    return key;
}

inline Key fresh(EVP_PKEY *domain)
{
    Pctx c = key_context(domain);
    check(EVP_PKEY_keygen_init(c.get()) == 1, "keygen init");
    EVP_PKEY *raw = nullptr;
    int ok = EVP_PKEY_generate(c.get(), &raw);
    Key key(raw, EVP_PKEY_free);
    check(ok == 1 && key && EVP_PKEY_parameters_eq(domain, key.get()) == 1, "key generation");
    Pctx test = key_context(key.get());
    check(EVP_PKEY_pairwise_check(test.get()) == 1, "key pair check");
    return key;
}

inline Bytes public_bytes(EVP_PKEY *key)
{
    std::array<unsigned char, 129> buf{};
    size_t size = 0;
    check(EVP_PKEY_get_octet_string_param(key,
                                          OSSL_PKEY_PARAM_PUB_KEY,
                                          buf.data(),
                                          buf.size(),
                                          &size) == 1,
          "read public point");
    const EC_GROUP *g = checked_group();
    Point q = new_point(g);
    Context c(BN_CTX_new(), BN_CTX_free);
    check(c && EC_POINT_oct2point(g, q.get(), buf.data(), size, c.get()) == 1,
          "decode public point");
    return compressed(g, q.get(), c.get());
}

inline Bytes sign_sample(EVP_PKEY *key, View msg)
{
    Digest d(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(
        d &&
            EVP_DigestSignInit_ex(d.get(), nullptr, "SHA512", nullptr, nullptr, key, nullptr) ==
                1,
        "sign init");
    size_t size = 0;
    check(EVP_DigestSign(d.get(), nullptr, &size, msg.data(), msg.size()) == 1,
          "signature size");
    Bytes result(size);
    check(EVP_DigestSign(d.get(), result.data(), &size, msg.data(), msg.size()) == 1,
          "ECDSA sign");
    result.resize(size);
    return result;
}

typedef std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> Parsed;

inline bool canonical_der(View sig, Parsed *output = nullptr)
{
    if (sig.size() < 8 || sig.size() > 137)
    {
        return false;
    }
    auto *cursor = sig.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> obj(
        d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(sig.size())),
        ECDSA_SIG_free);
    if (!obj || cursor != sig.data() + sig.size())
    {
        ERR_clear_error();
        return false;
    }
    static thread_local const Integer n = hex_integer(order_hex);
    for (auto *value : {ECDSA_SIG_get0_r(obj.get()), ECDSA_SIG_get0_s(obj.get())})
    {
        if (BN_is_negative(value) || BN_is_zero(value) || BN_cmp(value, n.get()) >= 0)
        {
            return false;
        }
    }
    int len = i2d_ECDSA_SIG(obj.get(), nullptr);
    if (len != static_cast<int>(sig.size()))
    {
        return false;
    }
    std::array<unsigned char, 137> der{};
    auto *dst = der.data();
    if (i2d_ECDSA_SIG(obj.get(), &dst) != len ||
        !std::equal(sig.begin(), sig.end(), der.begin()))
    {
        return false;
    }

    if (output)
    {
        *output = std::move(obj);
    }

    return true;
}

inline bool verify_message(EVP_PKEY *pub, View msg, View sig)
{
    if (!canonical_der(sig))
    {
        return false;
    }

    Digest d(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(d && EVP_DigestVerifyInit_ex(d.get(),
                                       nullptr,
                                       "SHA512",
                                       nullptr,
                                       nullptr,
                                       pub,
                                       nullptr) == 1,
          "verify init");
    int ok = EVP_DigestVerify(d.get(), sig.data(), sig.size(), msg.data(), msg.size());
    check(ok >= 0, "verification error");
    if (!ok)
    {
        ERR_clear_error();
    }

    return ok == 1;
}
} // namespace curve512::support

#endif /* LIBQSECP512K1_EVP_SUPPORT_HPP */
