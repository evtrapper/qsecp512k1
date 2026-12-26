/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * interop.cpp
 *
 * Exercise the public C interface across two releases.
 */

// Offline cross-release test. Supply trusted absolute paths to the two
// shared libraries. All opaque keys remain owned by the originating ABI.
// Linux: g++ -std=c++23 -O3 interop.cpp -ldl -o interop
// Windows: g++ -std=c++23 -O3 interop.cpp -o interop.exe
#include "libqsecp512k1.h"

#include <array>
#include <bit>
#include <filesystem>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace
{
void require(bool ok, const char *detail)
{
    if (!ok)
    {
        throw std::runtime_error(detail);
    }
}
#ifdef _WIN32
typedef HMODULE Module;
#else
typedef void *Module;
#endif
Module load(const char *path)
{
    const std::string full = std::filesystem::canonical(path).string();
#ifdef _WIN32
    Module handle = LoadLibraryA(full.c_str());
    if (!handle)
    {
        throw std::runtime_error(full + " load failed " + std::to_string(GetLastError()));
    }
#else
    Module handle = dlopen(full.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!handle)
    {
        throw std::runtime_error(dlerror());
    }
#endif
    return handle;
}

bool has_current_prefix(Module m)
{
#ifdef _WIN32
    return GetProcAddress(m, "qsecp512k1_version") != nullptr;
#else
    return dlsym(m, "qsecp512k1_version") != nullptr;
#endif
}

// Keep modules loaded until process shutdown for thread-local destructors.
struct Api
{
    Module module;
    bool legacy;

    template <class F>
    F symbol(const char *name) const
    {
#ifdef _WIN32
        auto p = GetProcAddress(module, name);
#else
        auto p = dlsym(module, name);
#endif
        require(p != nullptr, name);
        return std::bit_cast<F>(p);
    }

#define BIND(name)                                                            \
    decltype(&qsecp512k1_##name) name = symbol<decltype(&qsecp512k1_##name)>( \
        legacy ? "secp512k1_" #name : "qsecp512k1_" #name)
    BIND(version);
    BIND(abi_version);
    BIND(status_string);
    BIND(ecdsa_create);
    BIND(ecdsa_free);
    BIND(ecdsa_public);
    BIND(ecdsa_sign);
    BIND(ecdsa_verify);
    BIND(schnorr_create);
    BIND(schnorr_free);
    BIND(schnorr_public);
    BIND(schnorr_sign);
    BIND(schnorr_verify);
    BIND(agreement_create);
    BIND(agreement_free);
    BIND(agreement_public);
    BIND(agreement_derive);
    BIND(clear);
#undef BIND

    Api(const char *path, bool original) : module(load(path)), legacy(original && !has_current_prefix(module))
    {
        require(abi_version() == 1, "expected ABI 1");
        const char *v = version();
        require(v != nullptr, "missing release");
        std::string_view release(v);
        require(original ? (release == "7.0.0" || release == "8.0.0" || release == "8.1.0" || release == "8.1.0+glv.1")
                         : release == QSECP512K1_VERSION, "unexpected release");
        require(status_string(QSECP512K1_OK) != nullptr, "missing status string");
    }
};

template <class Key>
auto create(int (*make)(Key **), void (*destroy)(Key *))
{
    Key *raw = nullptr;
    int status = make(&raw);
    std::unique_ptr<Key, decltype(destroy)> key(raw, destroy);
    require(status == QSECP512K1_OK && key, "create key");
    return key;
}

template <size_t N>
using Bytes = std::array<unsigned char, N>;
typedef Bytes<QSECP512K1_COMPRESSED_BYTES> Point;

void signatures(const Api &signer, const Api &verifier)
{
    auto e = create(signer.ecdsa_create, signer.ecdsa_free);
    auto s = create(signer.schnorr_create, signer.schnorr_free);
    Point ep{};
    Bytes<QSECP512K1_XONLY_BYTES> sp{};
    require(signer.ecdsa_public(e.get(), ep.data(), ep.size()) == QSECP512K1_OK,
            "ECDSA public");
    require(signer.schnorr_public(s.get(), sp.data(), sp.size()) == QSECP512K1_OK,
            "Schnorr public");
    // Several messages on one key also reach the prepared-key verifier.
    for (size_t n : {0u, 1u, 3u, 64u, 65u, 127u, 128u, 4096u})
    {
        std::vector<unsigned char> m(n);
        for (size_t i = 0; i < n; ++i)
        {
            m[i] = static_cast<unsigned char>(37 * i);
        }
        Bytes<QSECP512K1_ECDSA_DER_MAX> der{};
        Bytes<QSECP512K1_SCHNORR_BYTES> signature{};
        size_t written = 0;
        const auto *msg = n ? m.data() : nullptr;
        require(signer.ecdsa_sign(e.get(), msg, n, der.data(), der.size(), &written) ==
                        QSECP512K1_OK &&
                    written >= 8 && written <= der.size(),
                "DER signing");
        require(signer.schnorr_sign(s.get(), msg, n, signature.data(), signature.size()) ==
                    QSECP512K1_OK,
                "Schnorr signing");
        auto check = [&](int expected)
        {
            const auto *data = m.empty() ? nullptr : m.data();
            require(verifier.ecdsa_verify(ep.data(),
                                          ep.size(),
                                          data,
                                          m.size(),
                                          der.data(),
                                          written) == expected,
                    "cross-release DER verification");
            require(verifier.schnorr_verify(sp.data(),
                                            sp.size(),
                                            data,
                                            m.size(),
                                            signature.data(),
                                            signature.size()) == expected,
                    "cross-release Schnorr verification");
        };
        check(QSECP512K1_OK);
        m.push_back(0);
        check(QSECP512K1_REJECTED);
        m.pop_back();
        der[written - 1] ^= 1;
        signature.back() ^= 1;
        check(QSECP512K1_REJECTED);
    }
    std::cout
        << "PASS  " << signer.version() << " to " << verifier.version()
        << " DER and Schnorr512, eight messages, altered signatures and messages rejected\n";
}

struct Secret
{
    const Api &api;
    Bytes<QSECP512K1_SHARED_BYTES> data{};

    ~Secret()
    {
        api.clear(data.data(), data.size());
    }
};

void agreement(const Api &a, const Api &b)
{
    auto ka = create(a.agreement_create, a.agreement_free);
    auto kb = create(b.agreement_create, b.agreement_free);
    Point pa{}, pb{};
    require(a.agreement_public(ka.get(), pa.data(), pa.size()) == QSECP512K1_OK &&
                b.agreement_public(kb.get(), pb.data(), pb.size()) == QSECP512K1_OK,
            "agreement public keys");
    Bytes<QSECP512K1_CONTEXT_MAX> ctx{};
    Secret x{a}, y{b}, u{a}, v{b};
    auto derive = [&](Secret &left, Secret &right)
    {
        require(a.agreement_derive(ka.get(),
                                   pb.data(),
                                   pb.size(),
                                   ctx.data(),
                                   ctx.size(),
                                   left.data.data(),
                                   left.data.size()) == QSECP512K1_OK,
                "original agreement");
        require(b.agreement_derive(kb.get(),
                                   pa.data(),
                                   pa.size(),
                                   ctx.data(),
                                   ctx.size(),
                                   right.data.data(),
                                   right.data.size()) == QSECP512K1_OK,
                "v8 agreement");
        require(left.data == right.data && left.data != Bytes<QSECP512K1_SHARED_BYTES>{},
                "shared output mismatch");
    };
    derive(x, y);
    ctx.back() = 1;
    derive(u, v);
    require(x.data != v.data && y.data != u.data, "HKDF ignored context change");
    std::cout
        << "PASS  Mixed-release ECDH and HKDF, both endpoints agree and bind the entire context\n";
}
} // namespace
int main(int argc, char **argv)
try
{
    require(argc == 3, "usage: interop <original v7 or v8 library> <libqsecp512k1 v8 library>");
    Api older(argv[1], true), newer(argv[2], false);
    require(older.module != newer.module, "two separate libraries required");
    std::cout << "PASS  Two independent modules, ABI 1 and 18 C exports each\n";
    signatures(older, newer);
    signatures(newer, older);
    agreement(older, newer);
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    return 1;
}
