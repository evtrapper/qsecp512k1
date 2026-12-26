/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * libqsecp512k1.cpp
 *
 * C entry points and exception handling.
 */

#include "libqsecp512k1.h"
#include "curve512.hpp"

#include <openssl/crypto.h>
#include <cstring>
#include <type_traits>

struct qsecp512k1_ecdsa_key
{
    curve512::EcdsaKey value;
};

struct qsecp512k1_schnorr_key
{
    curve512::SchnorrKey value;
};

struct qsecp512k1_agreement_key
{
    curve512::AgreementKey value;
};

namespace
{
static_assert(curve512::PublicKey{}.size() == QSECP512K1_COMPRESSED_BYTES);
static_assert(curve512::XOnly{}.size() == QSECP512K1_XONLY_BYTES);
static_assert(curve512::Signature{}.size() == QSECP512K1_SCHNORR_BYTES);

template <class F>
int guarded(F call) noexcept
{
    try
    {
        return call();
    }
    catch (...)
    {
        return QSECP512K1_OPERATION_FAILED;
    }
}

template <class K>
int create(K **out) noexcept
{
    static_assert(std::is_nothrow_destructible_v<K>);
    if (!out)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }
    *out = nullptr;
    return guarded(
        [&]
        {
            *out = new K;
            return QSECP512K1_OK;
        });
}

template <class K>
int export_public(const K *key, unsigned char *out, size_t cap) noexcept
{
    if (!key || !out)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (cap < decltype(key->value.public_key()){}.size())
    {
        return QSECP512K1_SHORT_BUFFER;
    }

    return guarded(
        [&]
        {
            auto data = key->value.public_key();
            std::memcpy(out, data.data(), data.size());
            return QSECP512K1_OK;
        });
}

curve512::Input message(const unsigned char *ptr, size_t size) noexcept
{
    return size ? curve512::Input(ptr, size) : curve512::Input{};
}
} // namespace

extern "C"
{
const char *qsecp512k1_version(void)
{
    return QSECP512K1_VERSION;
}

unsigned int qsecp512k1_abi_version(void)
{
    return QSECP512K1_ABI_VERSION;
}

const char *qsecp512k1_status_string(int value)
{
    switch (value)
    {
        case QSECP512K1_OK:
            return "success";
        case QSECP512K1_REJECTED:
            return "verification rejected";
        case QSECP512K1_BAD_ARGUMENT:
            return "invalid argument";
        case QSECP512K1_SHORT_BUFFER:
            return "insufficient output capacity";
        case QSECP512K1_OPERATION_FAILED:
            return "operation failed";
        default:
            return "unknown status";
    }
}

int qsecp512k1_ecdsa_create(qsecp512k1_ecdsa_key **out)
{
    return create(out);
}

int qsecp512k1_schnorr_create(qsecp512k1_schnorr_key **out)
{
    return create(out);
}

int qsecp512k1_agreement_create(qsecp512k1_agreement_key **out)
{
    return create(out);
}

void qsecp512k1_ecdsa_free(qsecp512k1_ecdsa_key *k)
{
    delete k;
}

void qsecp512k1_schnorr_free(qsecp512k1_schnorr_key *k)
{
    delete k;
}

void qsecp512k1_agreement_free(qsecp512k1_agreement_key *k)
{
    delete k;
}

int qsecp512k1_ecdsa_public(const qsecp512k1_ecdsa_key *k, unsigned char *out, size_t cap)
{
    return export_public(k, out, cap);
}

int qsecp512k1_schnorr_public(const qsecp512k1_schnorr_key *k, unsigned char *out, size_t cap)
{
    return export_public(k, out, cap);
}

int qsecp512k1_agreement_public(const qsecp512k1_agreement_key *k,
                                unsigned char *out,
                                size_t cap)
{
    return export_public(k, out, cap);
}

int qsecp512k1_ecdsa_sign(const qsecp512k1_ecdsa_key *k,
                          const unsigned char *m,
                          size_t len,
                          unsigned char *out,
                          size_t cap,
                          size_t *written)
{
    if (!written)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }
    *written = 0;
    if (!k || (!m && len) || !out)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (cap < QSECP512K1_ECDSA_DER_MAX)
    {
        return QSECP512K1_SHORT_BUFFER;
    }

    return guarded(
        [&]
        {
            auto signature = k->value.sign(message(m, len));
            if (signature.empty() || signature.size() > QSECP512K1_ECDSA_DER_MAX)
            {
                return QSECP512K1_OPERATION_FAILED;
            }
            std::memcpy(out, signature.data(), signature.size());
            *written = signature.size();
            return QSECP512K1_OK;
        });
}

int qsecp512k1_ecdsa_verify(const unsigned char *p,
                            size_t plen,
                            const unsigned char *m,
                            size_t len,
                            const unsigned char *sig,
                            size_t slen)
{
    if (!p || (!m && len) || !sig)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (plen != QSECP512K1_COMPRESSED_BYTES || slen < 8 || slen > QSECP512K1_ECDSA_DER_MAX)
    {
        return QSECP512K1_REJECTED;
    }

    return guarded(
        [&]
        {
            return curve512::verify_ecdsa({p, plen}, message(m, len), {sig, slen})
                       ? QSECP512K1_OK
                       : QSECP512K1_REJECTED;
        });
}

int qsecp512k1_schnorr_sign(const qsecp512k1_schnorr_key *k,
                            const unsigned char *m,
                            size_t len,
                            unsigned char *out,
                            size_t cap)
{
    if (!k || (!m && len) || !out)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (cap < QSECP512K1_SCHNORR_BYTES)
    {
        return QSECP512K1_SHORT_BUFFER;
    }

    return guarded(
        [&]
        {
            auto signature = k->value.sign(message(m, len));
            std::memcpy(out, signature.data(), signature.size());
            return QSECP512K1_OK;
        });
}

int qsecp512k1_schnorr_verify(const unsigned char *p,
                              size_t plen,
                              const unsigned char *m,
                              size_t len,
                              const unsigned char *sig,
                              size_t slen)
{
    if (!p || (!m && len) || !sig)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (plen != QSECP512K1_XONLY_BYTES || slen != QSECP512K1_SCHNORR_BYTES)
    {
        return QSECP512K1_REJECTED;
    }

    return guarded(
        [&]
        {
            return curve512::verify_schnorr({p, plen}, message(m, len), {sig, slen})
                       ? QSECP512K1_OK
                       : QSECP512K1_REJECTED;
        });
}

void qsecp512k1_clear(void *data, size_t size)
{
    if (data && size)
    {
        OPENSSL_cleanse(data, size);
    }
}

int qsecp512k1_agreement_derive(const qsecp512k1_agreement_key *k,
                                const unsigned char *peer,
                                size_t plen,
                                const unsigned char *context,
                                size_t length,
                                unsigned char *out,
                                size_t cap)
{
    if (!out)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    if (cap < QSECP512K1_SHARED_BYTES)
    {
        return QSECP512K1_SHORT_BUFFER;
    }
    qsecp512k1_clear(out, QSECP512K1_SHARED_BYTES);
    if (!k || !peer || plen != QSECP512K1_COMPRESSED_BYTES || !context || !length ||
        length > QSECP512K1_CONTEXT_MAX)
    {
        return QSECP512K1_BAD_ARGUMENT;
    }

    return guarded(
        [&]
        {
            auto result = k->value.derive({peer, plen}, {context, length});
            auto data = result.bytes();
            if (data.size() != QSECP512K1_SHARED_BYTES)
            {
                return QSECP512K1_OPERATION_FAILED;
            }
            std::memcpy(out, data.data(), data.size());
            return QSECP512K1_OK;
        });
}
}
