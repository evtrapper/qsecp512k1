/*****************************************************************************
 *
 *  signatures.cpp
 *
 *  Command-line tests for signature files and public keys.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Public interoperability tests for qsecp512k1.
// The only signing keys are temporary OpenSSL-generated test keys.
#include "qsecp512k1.hpp"
#include "curve512.hpp"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/pem.h>
#include <array>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string_view>
#include <span>
#include <algorithm>

namespace fs = std::filesystem;
using namespace qsecp512k1;

#include "evp_support.hpp"

namespace
{
using namespace curve512::support;

Bytes read_bytes(const fs::path &path, size_t limit)
{
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f)
    {
        throw std::runtime_error("cannot open " + path.string());
    }
    auto len = static_cast<std::streamoff>(f.tellg());
    check(len >= 0 && static_cast<uintmax_t>(len) <= limit, "input size");
    Bytes data(static_cast<size_t>(len));
    f.seekg(0);
    if (len)
    {
        f.read(reinterpret_cast<char *>(data.data()), len);
    }
    check(f && f.peek() == std::char_traits<char>::eof(), "input read");
    return data;
}

void write_bytes(const fs::path &path, View data)
{
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char *>(data.data()),
            static_cast<std::streamsize>(data.size()));
    f.close();
    check(bool(f), "write output");
}

void export_public(const fs::path &folder, EVP_PKEY *pub, View msg, View sig)
{
    check(fs::create_directory(folder), "choose a new output directory");
    auto mem = std::unique_ptr<BIO, decltype(&BIO_free)>(BIO_new(BIO_s_mem()),
                                                         BIO_free);
    check(mem && PEM_write_bio_PUBKEY(mem.get(), pub) == 1, "public PEM");
    char *bytes = nullptr;
    long size = BIO_get_mem_data(mem.get(), &bytes);
    check(size > 0, "read PEM");
    write_bytes(folder / "public.pem",
                View(reinterpret_cast<unsigned char *>(bytes),
                     static_cast<size_t>(size)));
    write_bytes(folder / "public.bin", public_bytes(pub));
    write_bytes(folder / "message.txt", msg);
    write_bytes(folder / "signature.der", sig);
}

Bytes from_pem(const fs::path &path)
{
    auto data = read_bytes(path, 8192);
    check(!data.empty(), "empty PEM");
    auto bio = std::unique_ptr<BIO, decltype(&BIO_free)>(
        BIO_new_mem_buf(data.data(), static_cast<int>(data.size())), BIO_free);
    check(bool(bio), "PEM input");
    Key loaded(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr),
               EVP_PKEY_free);
    auto domain = import_domain();
    check(loaded && EVP_PKEY_is_a(loaded.get(), "EC") == 1 &&
              EVP_PKEY_parameters_eq(domain.get(), loaded.get()) == 1,
          "unexpected public key domain");
    auto c = key_context(loaded.get());
    check(EVP_PKEY_public_check(c.get()) == 1, "PEM public key validation");
    return public_bytes(loaded.get());
}

void file_check(const fs::path &pub, const fs::path &message,
                const fs::path &signature, bool pem = false)
{
    auto compressed_key = pem ? from_pem(pub) : read_bytes(pub, 65);
    auto key = import_domain(&compressed_key);
    auto msg = read_bytes(message, 16 * 1024 * 1024);
    auto sig = read_bytes(signature, 137);
    check(verify_message(key.get(), msg, sig), "signature rejected");
    std::cout << "PASS  File signature verified on the fixed domain\n";
}

void schnorr_check(const fs::path &pk, const fs::path &message,
                   const fs::path &signature, unsigned version)
{
    auto p = read_bytes(pk, 64), m = read_bytes(message, 16 * 1024 * 1024),
         sig = read_bytes(signature, 128);
    bool ok = version == 3   ? curve512::verify_schnorr_v3(p, m, sig)
              : version == 4 ? curve512::verify_schnorr_v4(p, m, sig)
                             : curve512::verify_schnorr(p, m, sig);
    check(ok, "Schnorr signature rejected");
    if (version == 5)
    {
        std::cout << "PASS  Schnorr signature on qsecp512k1\n";
    }
    else
    {
        std::cout << "PASS  Schnorr signature on v" << version << "\n";
    }
}

void schnorr_sample(const fs::path &folder)
{
    constexpr std::string_view text =
        "qsecp512k1 | Schnorr512 | public example\n";
    Bytes msg(text.begin(), text.end());
    curve512::SchnorrKey key;
    auto sig = key.sign(msg);
    check(fs::create_directory(folder), "choose a new output directory");
    write_bytes(folder / "xonly.bin", key.public_key());
    write_bytes(folder / "message.txt", msg);
    write_bytes(folder / "signature.bin", sig);
    schnorr_check(folder / "xonly.bin", folder / "message.txt",
                  folder / "signature.bin", 5);
}

void demo(const fs::path &output)
{
    auto domain = import_domain();
    auto signer = fresh(domain.get()), other = fresh(domain.get());
    auto pk = public_bytes(signer.get()), alt = public_bytes(other.get());
    auto pub = import_domain(&pk), wrong = import_domain(&alt);
    check(pk != alt && public_bytes(pub.get()) == pk &&
              EVP_PKEY_eq(pub.get(), signer.get()) == 1,
          "compressed key round trip");
    std::cout
        << "PASS  Two temporary keys, pairwise checks and 65-byte public key import\n";
    std::string_view text =
        "qsecp512k1 | ECDSA with SHA-512 | public test message\n";
    Bytes msg(text.begin(), text.end());
    auto sig = sign_sample(signer.get(), msg);
    check(verify_message(pub.get(), msg, sig), "demo signature");
    auto mutated = msg;
    mutated[0] ^= 1;
    check(!verify_message(pub.get(), mutated, sig) &&
              !verify_message(wrong.get(), msg, sig),
          "message or key test");
    auto changed = sig;
    changed.back() ^= 1;
    check(!verify_message(pub.get(), msg, changed), "changed signature");
    auto short_sig = sig;
    short_sig.pop_back();
    auto long_sig = sig;
    long_sig.push_back(0);
    Bytes zero_r{0x30, 6, 2, 1, 0, 2, 1, 1};
    for (auto &invalid : {short_sig, long_sig, zero_r, Bytes{}})
    {
        check(!verify_message(pub.get(), msg, invalid), "invalid DER accepted");
    }
    std::cout << "PASS  ECDSA with SHA-512, seven negative cases\n";
    for (size_t size : {0, 1, 63, 64, 65, 127, 128, 129, 1024, 65536})
    {
        Bytes input(size);
        for (size_t j = 0; j < size; ++j)
        {
            input[j] = static_cast<unsigned char>(j);
        }
        auto proof = sign_sample(other.get(), input);
        check(verify_message(wrong.get(), input, proof), "binary case");
    }
    std::cout << "PASS  Ten binary messages from 0 to 65536 bytes\n";
    if (!output.empty())
    {
        export_public(output, pub.get(), msg, sig);
        check(from_pem(output / "public.pem") == pk, "PEM round trip");
        file_check(output / "public.bin", output / "message.txt",
                   output / "signature.der");
        std::cout << "Wrote public test files to " << output.string() << "\n";
    }
}
} // namespace
int main(int argc, char **argv)
try
{
    if (argc == 1)
    {
        demo({});
    }
    else if (argc == 3 && std::string_view(argv[1]) == "--sample")
    {
        demo(argv[2]);
    }
    else if (argc == 5 && std::string_view(argv[1]) == "--verify")
    {
        file_check(argv[2], argv[3], argv[4]);
    }
    else if (argc == 5 && std::string_view(argv[1]) == "--verify-pem")
    {
        file_check(argv[2], argv[3], argv[4], true);
    }
    else if (argc == 3 && std::string_view(argv[1]) == "--schnorr-sample")
    {
        schnorr_sample(argv[2]);
    }
    else if (argc == 5 && std::string_view(argv[1]) == "--schnorr-verify")
    {
        schnorr_check(argv[2], argv[3], argv[4], 5);
    }
    else if (argc == 5 && std::string_view(argv[1]) == "--schnorr-verify-v3")
    {
        schnorr_check(argv[2], argv[3], argv[4], 3);
    }
    else if (argc == 5 && std::string_view(argv[1]) == "--schnorr-verify-v4")
    {
        schnorr_check(argv[2], argv[3], argv[4], 4);
    }
    else
    {
        throw std::runtime_error(
            "usage: signatures [--schnorr-sample NEW_FOLDER | --schnorr-verify[-v3|-v4] xonly.bin message signature.bin | --sample NEW_FOLDER | --verify public.bin message signature.der | --verify-pem public.pem message signature.der]");
    }

    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    ERR_print_errors_fp(stderr);
    return 1;
}
