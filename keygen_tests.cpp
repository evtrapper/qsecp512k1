/*
 * keygen_tests.cpp
 *
 * Compare generated keys with OpenSSL key pairs.
 */

#include "fast_keygen.hpp"

#include <iostream>

using namespace curve512::support;

std::array<unsigned char, 64> agree(EVP_PKEY *a, EVP_PKEY *pub)
{
    Pctx c = key_context(a);
    std::array<unsigned char, 64> out{};
    size_t n = out.size();
    check(EVP_PKEY_derive_init(c.get()) == 1 && EVP_PKEY_derive_set_peer(c.get(), pub) == 1 &&
              EVP_PKEY_derive(c.get(), out.data(), &n) == 1 && n == out.size(),
          "agreement");
    return out;
}

int main()
{
    for (unsigned i = 0; i < 16; ++i)
    {
        Key fast = generate_fast();
        Key providerKey = fresh(checked_parameters());
        Bytes fastBytes = public_bytes(fast.get());
        Bytes providerBytes = public_bytes(providerKey.get());
        Key fastPublic = import_domain(&fastBytes);
        Key providerPublic = import_domain(&providerBytes);
        check(agree(fast.get(), providerPublic.get()) ==
                  agree(providerKey.get(), fastPublic.get()),
              "agreement mismatch");
        Bytes m(i, 0x2a);
        Bytes der = sign_sample(fast.get(), m);
        check(verify_message(fastPublic.get(), m, der), "private fast signing");
        Key altered(EVP_PKEY_dup(fast.get()), EVP_PKEY_free);
        unsigned char *other = nullptr;
        size_t len = EVP_PKEY_get1_encoded_public_key(providerKey.get(), &other);
        check(altered && len > 0 &&
                  EVP_PKEY_set1_encoded_public_key(altered.get(), other, len) == 1,
              "mismatch creation");
        OPENSSL_free(other);
        check(EVP_PKEY_pairwise_check(key_context(altered.get()).get()) == 0,
              "mismatch accepted");
        ERR_clear_error();
    }
    std::cout
        << "PASS 16 agreement cross-paths, provider signatures, rejection of mismatched keypairs\n";
}
