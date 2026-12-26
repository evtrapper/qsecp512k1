/*****************************************************************************
 *
 *  curve512.hpp
 *
 *  C++ interface for signing, verification and key agreement.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_CURVE512_HPP
#define LIBQSECP512K1_CURVE512_HPP

// qsecp512k1 experimental primitives. Requires C++23 and OpenSSL 3.
#include <array>
#include <memory>
#include <span>
#include <vector>

namespace curve512
{
typedef unsigned char Byte;
typedef std::span<const Byte> Input;
typedef std::array<Byte, 65> PublicKey;
typedef std::array<Byte, 64> XOnly;
typedef std::array<Byte, 64> Auxiliary;
typedef std::array<Byte, 128> Signature;

namespace detail
{
struct Material;

struct Destroy
{
    void operator()(Material *) const noexcept;
};

typedef std::unique_ptr<Material, Destroy> Handle;
} // namespace detail

struct Material;

class SchnorrKey final
{
    detail::Handle key_;

public:
    SchnorrKey();
    XOnly public_key() const;

    // sign() obtains fresh 64-byte auxiliary input from OpenSSL.
    Signature sign(Input message) const;
    Signature sign_with_aux(Input message, const Auxiliary &aux) const;
};

bool verify_schnorr(Input x_only, Input message, Input signature);

// Explicit verification only. Never used as a fallback by verify_schnorr.
bool verify_schnorr_v4(Input x_only, Input message, Input signature);
bool verify_schnorr_v3(Input x_only, Input message, Input signature);

class EcdsaKey final
{
    detail::Handle key_;

public:
    EcdsaKey();
    PublicKey public_key() const;
    std::vector<Byte> sign(Input message) const;
};

bool verify_ecdsa(Input compressed, Input message, Input der);

class SharedKey final
{
    std::array<Byte, 32> buffer_{};
    friend class AgreementKey;
    SharedKey() = default;

public:
    SharedKey(const SharedKey &) = delete;
    SharedKey &operator=(const SharedKey &) = delete;
    SharedKey(SharedKey &&) noexcept;
    SharedKey &operator=(SharedKey &&) = delete;
    ~SharedKey();

    Input bytes() const noexcept
    {
        return buffer_;
    }

    bool equals(const SharedKey &) const noexcept;
};

class AgreementKey final
{
    detail::Handle key_;

public:
    AgreementKey();
    PublicKey public_key() const;

    // Throws on invalid peer or empty context. Authenticate peers separately.
    SharedKey derive(Input peer, Input context) const;
};
} // namespace curve512

#endif /* LIBQSECP512K1_CURVE512_HPP */
