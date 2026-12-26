/*****************************************************************************
 *
 *  PEM-test.cpp
 *
 *  Read the original v8 parameter file and verify both samples.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Public regression fixtures for libqsecp512k1 v8 only. No private-key operations.
#include "evp_support.hpp"

#include <openssl/pem.h>
#include <openssl/crypto.h>
#include <fstream>
#include <iostream>
#include <string_view>

namespace
{
using namespace curve512::support;

typedef std::unique_ptr<BIO, decltype(&BIO_free)> Bio;

Bytes read_file(const std::string &path, std::string_view expected)
{
    std::ifstream in(path, std::ios::binary | std::ios::ate);
    if (!in)
    {
        throw std::runtime_error("cannot open " + path +
                                 " in the working directory");
    }
    const auto len = static_cast<std::streamoff>(in.tellg());
    check(len > 0 && len <= 8192, "unexpected test file length");
    Bytes bytes(static_cast<size_t>(len));
    in.seekg(0);
    in.read(reinterpret_cast<char *>(bytes.data()), len);
    check(in && in.peek() == std::char_traits<char>::eof(), "read failed");
    unsigned char md[32];
    unsigned count = 0;
    check(EVP_Digest(bytes.data(), bytes.size(), md, &count, EVP_sha256(),
                     nullptr) == 1 &&
              count == 32,
          "hash");
    constexpr char hex[] = "0123456789abcdef";
    std::string actual;
    for (auto value : md)
    {
        actual += hex[value >> 4];
        actual += hex[value & 15];
    }

    if (actual != expected)
    {
        throw std::runtime_error("SHA-256 mismatch for " + path);
    }

    return bytes;
}

Bio as_bio(const Bytes &data)
{
    Bio b(BIO_new_mem_buf(data.data(), static_cast<int>(data.size())),
          BIO_free);
    check(bool(b), "BIO creation");
    return b;
}

void verify_fixture(EVP_PKEY *domain, const std::string &dir,
                    std::string_view hpk, std::string_view hmsg,
                    std::string_view hsig)
{
    auto pk = read_file(dir + "/public.pem", hpk);
    auto m = read_file(dir + "/message.txt", hmsg);
    auto s = read_file(dir + "/signature.der", hsig);
    auto b = as_bio(pk);
    Key public_key(PEM_read_bio_PUBKEY(b.get(), nullptr, nullptr, nullptr),
                   EVP_PKEY_free);
    check(public_key && EVP_PKEY_parameters_eq(public_key.get(), domain) == 1,
          "sample public key domain");
    auto ctx = key_context(public_key.get());
    check(EVP_PKEY_public_check(ctx.get()) == 1, "sample public key check");
    check(verify_message(public_key.get(), m, s), "ECDSA verification");
    m[0] ^= 1;
    check(!verify_message(public_key.get(), m, s), "accepted altered message");
    std::cout << "PASS  " << dir
              << " public key, ECDSA/SHA-512 and changed-message rejection\n";
}
} // namespace
int main()
try
{
    check(OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) == 1,
          "crypto initialization");
    std::cout << OpenSSL_version(OPENSSL_VERSION) << '\n';
    auto bytes = read_file(
        "qsecp512k1.pem",
        "ff00279b4a40378c2210bcec41f847d3984bc57d3e23b8e06998f6a16ad00174");
    std::cout << "PASS  Original v8 parameter file SHA-256\n";
    auto b = as_bio(bytes);
    Key domain(PEM_read_bio_Parameters(b.get(), nullptr), EVP_PKEY_free);
    check(domain && EVP_PKEY_is_a(domain.get(), "EC") == 1,
          "explicit EC parameter import");
    auto c = key_context(domain.get());
    check(EVP_PKEY_param_check(c.get()) == 1, "parameter check");
    check(EVP_PKEY_parameters_eq(domain.get(), checked_parameters()) == 1,
          "frozen domain comparison");
    std::cout
        << "PASS  Explicit PEM import, parameter validation and v8 domain comparison\n";
    verify_fixture(
        domain.get(), "sample",
        "1adfdab4435ba984272bc5bd223d874f1b36e12bc1a79de4e0b4e956cbb9687e",
        "cd64a6735b0a15c251d1c068a29003159e289715ba889a63681c6de4b4cfd67f",
        "9183bf218cf2d8c3aa7b63eb5f3c6915c8a5a6e953461261ba4d2baee80a757c");
    verify_fixture(
        domain.get(), "cli-sample",
        "ff601e034c2d675f2f897d151c7a6a774e81f1d90fb710259791bf72cbd8baca",
        "379b02da45eed67cea3c1831bc35043e9da28616d9491a0ccd9c4beb5db30932",
        "d1cd691c7457b41dfc055812dd3b10d43933b5a23026fe765283858fee90f83b");
    std::cout
        << "PASS  v8 file interoperability only. No SEC 1 domain approval.\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    ERR_print_errors_fp(stderr);
    return 1;
}
