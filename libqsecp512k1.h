/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * libqsecp512k1.h
 *
 * Public C interface. Compare each status with QSECP512K1_OK.
 */

#ifndef LIBQSECP512K1_H_INCLUDED
#define LIBQSECP512K1_H_INCLUDED

/* Experimental qsecp512k1. The C interface owns all opaque keys. */
#include <stddef.h>

#if defined(_WIN32) && defined(LIBQSECP512K1_BUILD)
#define QSECP512K1_API __declspec(dllexport)
#elif defined(_WIN32) && defined(LIBQSECP512K1_SHARED)
#define QSECP512K1_API __declspec(dllimport)
#elif !defined(_WIN32) && (defined(__GNUC__) || defined(__clang__))
#define QSECP512K1_API __attribute__((visibility("default")))
#else
#define QSECP512K1_API
#endif

#ifdef __cplusplus
extern "C"
{
#endif

#define QSECP512K1_VERSION "8.1.0+epyc.2"
#define QSECP512K1_ABI_VERSION 1u
#define QSECP512K1_COMPRESSED_BYTES 65u
#define QSECP512K1_XONLY_BYTES 64u
#define QSECP512K1_ECDSA_DER_MAX 137u
#define QSECP512K1_SCHNORR_BYTES 128u
#define QSECP512K1_SHARED_BYTES 32u
#define QSECP512K1_CONTEXT_MAX 512u

/* Compare results explicitly with QSECP512K1_OK. Every other value fails. */
enum
{
    QSECP512K1_OK = 0,
    QSECP512K1_REJECTED = 1,
    QSECP512K1_BAD_ARGUMENT = 2,
    QSECP512K1_SHORT_BUFFER = 3,
    QSECP512K1_OPERATION_FAILED = 4
};

typedef struct qsecp512k1_ecdsa_key qsecp512k1_ecdsa_key;
typedef struct qsecp512k1_schnorr_key qsecp512k1_schnorr_key;
typedef struct qsecp512k1_agreement_key qsecp512k1_agreement_key;

/* String results are read-only and valid while the library is loaded. */
QSECP512K1_API const char *qsecp512k1_version(void);
QSECP512K1_API unsigned int qsecp512k1_abi_version(void);
QSECP512K1_API const char *qsecp512k1_status_string(int status);

/*
 * Supply an unused handle slot. The library sets it to NULL on failure.
 * Release each successful handle once with its matching free. NULL is safe.
 */
QSECP512K1_API int qsecp512k1_ecdsa_create(qsecp512k1_ecdsa_key **out);
QSECP512K1_API int qsecp512k1_schnorr_create(qsecp512k1_schnorr_key **out);
QSECP512K1_API int qsecp512k1_agreement_create(qsecp512k1_agreement_key **out);
QSECP512K1_API void qsecp512k1_ecdsa_free(qsecp512k1_ecdsa_key *key);
QSECP512K1_API void qsecp512k1_schnorr_free(qsecp512k1_schnorr_key *key);
QSECP512K1_API void qsecp512k1_agreement_free(qsecp512k1_agreement_key *key);

/* ECDSA and agreement export 65 compressed bytes. Schnorr exports 64 X bytes. */
QSECP512K1_API int qsecp512k1_ecdsa_public(const qsecp512k1_ecdsa_key *key,
                                           unsigned char *out,
                                           size_t capacity);
QSECP512K1_API int qsecp512k1_schnorr_public(const qsecp512k1_schnorr_key *key,
                                             unsigned char *out,
                                             size_t capacity);
QSECP512K1_API int qsecp512k1_agreement_public(const qsecp512k1_agreement_key *key,
                                               unsigned char *out,
                                               size_t capacity);

/*
 * Message bytes may include zeros. A NULL message requires message_len == 0.
 * Require capacity >= QSECP512K1_ECDSA_DER_MAX. written is zero on failure.
 */
QSECP512K1_API int qsecp512k1_ecdsa_sign(const qsecp512k1_ecdsa_key *key,
                                         const unsigned char *message,
                                         size_t message_len,
                                         unsigned char *der,
                                         size_t capacity,
                                         size_t *written);
QSECP512K1_API int qsecp512k1_ecdsa_verify(const unsigned char *public_key,
                                           size_t public_len,
                                           const unsigned char *message,
                                           size_t message_len,
                                           const unsigned char *der,
                                           size_t der_len);

/* This curve's Schnorr512 profile produces exactly 128 bytes. */
QSECP512K1_API int qsecp512k1_schnorr_sign(const qsecp512k1_schnorr_key *key,
                                           const unsigned char *message,
                                           size_t message_len,
                                           unsigned char *signature,
                                           size_t capacity);
QSECP512K1_API int qsecp512k1_schnorr_verify(const unsigned char *public_key,
                                             size_t public_len,
                                             const unsigned char *message,
                                             size_t message_len,
                                             const unsigned char *signature,
                                             size_t signature_len);

/* ECDH with HKDF-SHA512. Context length is 1..512. Writes 32 secret bytes.
   On failure the first 32 bytes are cleared if capacity permits.
   Do not overlap output and inputs. Authenticate peers separately. */
QSECP512K1_API int qsecp512k1_agreement_derive(const qsecp512k1_agreement_key *key,
                                               const unsigned char *peer,
                                               size_t peer_len,
                                               const unsigned char *context,
                                               size_t context_len,
                                               unsigned char *out,
                                               size_t capacity);
QSECP512K1_API void qsecp512k1_clear(void *buffer, size_t length);

#ifdef __cplusplus
}
#endif
#endif
