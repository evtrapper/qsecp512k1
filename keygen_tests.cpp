/*****************************************************************************
 *
 *  keygen_tests.cpp
 *
 *  Compare generated keys with OpenSSL key pairs.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "fast_sign.hpp"

#include <iostream>

using namespace curve512::support;

std::array<unsigned char, 64> agree(EVP_PKEY *a, EVP_PKEY *pub)
{
    Pctx c = key_context(a);
    std::array<unsigned char, 64> out{};
    size_t n = out.size();
    check(EVP_PKEY_derive_init(c.get()) == 1 &&
              EVP_PKEY_derive_set_peer(c.get(), pub) == 1 &&
              EVP_PKEY_derive(c.get(), out.data(), &n) == 1 && n == out.size(),
          "agreement");
    return out;
}

int main()
{
    for (unsigned i = 0; i < 16; ++i)
    {
        namespace priv = curve512::secret;
        priv::Scratch<priv::Scalar> scalar;
        curve512::PublicKey pub{};
        priv::new_pair(scalar.value, pub);
        Key providerKey = fresh(checked_parameters());
        Bytes fastBytes(pub.begin(), pub.end());
        Bytes providerBytes = public_bytes(providerKey.get());
        Key fastPublic = import_domain(&fastBytes);

        priv::Scratch<priv::Block> native;
        priv::shared_x(native.value, scalar.value,
                       priv::validated_peer(providerBytes));
        auto expected = agree(providerKey.get(), fastPublic.get());
        check(CRYPTO_memcmp(native.value.data(), expected.data(), 64) == 0,
              "agreement mismatch");
        OPENSSL_cleanse(expected.data(), expected.size());
        Bytes m(i, 0x2a);
        Bytes der = priv::sign(scalar.value, pub, m);
        check(verify_message(fastPublic.get(), m, der), "private fast signing");
        auto providerDer = sign_sample(providerKey.get(), m);
        check(curve512::verify_ecdsa(providerBytes, m, providerDer),
              "provider signature");
        Key altered(EVP_PKEY_dup(providerKey.get()), EVP_PKEY_free);
        unsigned char *other = nullptr;
        size_t len = EVP_PKEY_get1_encoded_public_key(fastPublic.get(), &other);
        check(altered && len > 0 &&
                  EVP_PKEY_set1_encoded_public_key(altered.get(), other, len) ==
                      1,
              "mismatch creation");
        OPENSSL_free(other);
        check(EVP_PKEY_pairwise_check(key_context(altered.get()).get()) == 0,
              "mismatch accepted");
        ERR_clear_error();
    }
    std::cout
        << "PASS 16 agreement cross-paths, provider signatures, rejection of mismatched keypairs\n";
}
