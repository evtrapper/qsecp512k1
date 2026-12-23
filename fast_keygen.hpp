/*
 * fast_keygen.hpp
 *
 * Generation and pairwise validation of temporary keys.
 */

#ifndef LIBQSECP512K1_FAST_KEYGEN_HPP
#define LIBQSECP512K1_FAST_KEYGEN_HPP

#include "fixed_base.hpp"

#include <openssl/params.h>

// Internal to the fixed-base backend. Key generation never accepts
// caller-supplied scalars, serialized keys or domain parameters.
namespace curve512::support
{
namespace keygen_impl
{
typedef std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> Scalar;

struct EncodedScalar
{
    std::array<unsigned char, 64> data{};

    ~EncodedScalar()
    {
        OPENSSL_cleanse(data.data(), data.size());
    }
};

// Only immutable public parameters are shared. Use uncompressed G to
// avoid decompressing the same generator on each EVP import.
struct Domain
{
    std::array<unsigned char, 64> p{}, n{};
    std::array<unsigned char, 129> generator{};

    Domain()
    {
        const EC_GROUP *g = checked_group();
        Context c(BN_CTX_new(), BN_CTX_free);
        check(c && BN_bn2nativepad(EC_GROUP_get0_field(g), p.data(), 64) == 64 &&
                  BN_bn2nativepad(EC_GROUP_get0_order(g), n.data(), 64) == 64 &&
                  EC_POINT_point2oct(g,
                                     EC_GROUP_get0_generator(g),
                                     POINT_CONVERSION_UNCOMPRESSED,
                                     generator.data(),
                                     generator.size(),
                                     c.get()) == generator.size(),
              "fixed key generation domain");
    }
};

inline Key import(const BIGNUM *d)
{
    static const Domain domain;
    // Each import owns its writable OpenSSL parameter buffers.
    Domain params = domain;
    unsigned char zero = 0, seven = 7, one = 1;
    char field[] = "prime-field", encoding[] = "explicit";
    std::array<unsigned char, 129> point{};
    (void)fixed_base::compressed_base(d, &point);
    EncodedScalar priv;
    check(BN_bn2nativepad(d, priv.data.data(), 64) == 64, "private key encoding");
    OSSL_PARAM input[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_FIELD_TYPE, field, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_EC_ENCODING, encoding, 0),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_P, params.p.data(), params.p.size()),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_A, &zero, 1),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_B, &seven, 1),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_COFACTOR, &one, 1),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_EC_ORDER, params.n.data(), params.n.size()),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_EC_GENERATOR,
                                          params.generator.data(),
                                          params.generator.size()),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()),
        OSSL_PARAM_construct_BN(OSSL_PKEY_PARAM_PRIV_KEY, priv.data.data(), priv.data.size()),
        OSSL_PARAM_construct_end()};
    Pctx create(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr), EVP_PKEY_CTX_free);
    check(create && EVP_PKEY_fromdata_init(create.get()) == 1, "key import setup");
    EVP_PKEY *raw = nullptr;
    int ok = EVP_PKEY_fromdata(create.get(), &raw, EVP_PKEY_KEYPAIR, input);
    Key key(raw, EVP_PKEY_free);
    check(ok == 1 && key, "keypair import");
    return key;
}

inline Key sample()
{
    const BIGNUM *n = EC_GROUP_get0_order(checked_group());
    Scalar d(BN_secure_new(), BN_clear_free);
    check(bool(d), "private allocation");
    BN_set_flags(d.get(), BN_FLG_CONSTTIME);
    do
    {
        check(BN_priv_rand_range_ex(d.get(), n, 256, nullptr) == 1,
              "key generation randomness");
    } while (BN_is_zero(d.get()));
    return import(d.get());
}
} // namespace keygen_impl

inline Key generate_fast()
{
    EVP_PKEY *domain = checked_parameters();
    Key key = keygen_impl::sample();
    check(EVP_PKEY_parameters_eq(domain, key.get()) == 1, "key generation domain");
    Pctx test = key_context(key.get());
    check(EVP_PKEY_pairwise_check(test.get()) == 1, "key pair check");
    return key;
}
} // namespace curve512::support

#endif /* LIBQSECP512K1_FAST_KEYGEN_HPP */
