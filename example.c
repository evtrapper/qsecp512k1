/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * example.c
 *
 * Use the public C interface from a C11 application.
 */

/* A C11 consumer of the C++23 library. Only disposable test keys. */
#include "libqsecp512k1.h"

#include <stdio.h>
#include <string.h>

#define EXPECT(expression, expected)                \
    do                                              \
    {                                               \
        int rc_ = (expression);                     \
        if (rc_ != (expected))                      \
        {                                           \
            fprintf(stderr,                         \
                    "Line %d, %s returned %s\n",    \
                    __LINE__,                       \
                    #expression,                    \
                    qsecp512k1_status_string(rc_)); \
            goto cleanup;                           \
        }                                           \
    } while (0)
#define OK(expression) EXPECT(expression, QSECP512K1_OK)

int main(void)
{
    qsecp512k1_ecdsa_key *e = NULL;
    qsecp512k1_schnorr_key *s = NULL;
    qsecp512k1_agreement_key *first = NULL, *second = NULL;
    unsigned char msg[] = {0x10, 0, 0xff, 0x44};
    const unsigned char context[] = "example session";
    unsigned char p[QSECP512K1_COMPRESSED_BYTES], q[QSECP512K1_COMPRESSED_BYTES];
    unsigned char x[QSECP512K1_XONLY_BYTES], der[QSECP512K1_ECDSA_DER_MAX];
    unsigned char sig[QSECP512K1_SCHNORR_BYTES];
    unsigned char a[QSECP512K1_SHARED_BYTES], b[QSECP512K1_SHARED_BYTES];
    const unsigned char zero[QSECP512K1_SHARED_BYTES] = {0};
    size_t n = 99;
    int result = 1;

    if (qsecp512k1_abi_version() != QSECP512K1_ABI_VERSION)
    {
        goto cleanup;
    }

    if (strcmp(qsecp512k1_version(), QSECP512K1_VERSION) != 0)
    {
        goto cleanup;
    }
    printf("libqsecp512k1 %s ABI %u\n", qsecp512k1_version(), qsecp512k1_abi_version());
    EXPECT(qsecp512k1_ecdsa_create(NULL), QSECP512K1_BAD_ARGUMENT);
    OK(qsecp512k1_ecdsa_create(&e));
    OK(qsecp512k1_schnorr_create(&s));
    OK(qsecp512k1_ecdsa_public(e, p, sizeof p));
    OK(qsecp512k1_schnorr_public(s, x, sizeof x));
    EXPECT(qsecp512k1_ecdsa_sign(e, msg, sizeof msg, der, sizeof der - 1, &n),
           QSECP512K1_SHORT_BUFFER);
    if (n != 0)
    {
        goto cleanup;
    }
    EXPECT(qsecp512k1_schnorr_sign(s, NULL, 1, sig, sizeof sig), QSECP512K1_BAD_ARGUMENT);
    EXPECT(qsecp512k1_schnorr_public(s, x, sizeof x - 1), QSECP512K1_SHORT_BUFFER);
    OK(qsecp512k1_ecdsa_sign(e, msg, sizeof msg, der, sizeof der, &n));
    OK(qsecp512k1_schnorr_sign(s, msg, sizeof msg, sig, sizeof sig));
    for (int i = 0; i < 8; ++i)
    {
        OK(qsecp512k1_ecdsa_verify(p, sizeof p, msg, sizeof msg, der, n));
        OK(qsecp512k1_schnorr_verify(x, sizeof x, msg, sizeof msg, sig, sizeof sig));
    }
    msg[0] ^= 1;
    EXPECT(qsecp512k1_ecdsa_verify(p, sizeof p, msg, sizeof msg, der, n), QSECP512K1_REJECTED);
    EXPECT(qsecp512k1_schnorr_verify(x, sizeof x, msg, sizeof msg, sig, sizeof sig),
           QSECP512K1_REJECTED);
    OK(qsecp512k1_ecdsa_sign(e, NULL, 0, der, sizeof der, &n));
    OK(qsecp512k1_ecdsa_verify(p, sizeof p, NULL, 0, der, n));
    OK(qsecp512k1_schnorr_sign(s, NULL, 0, sig, sizeof sig));
    OK(qsecp512k1_schnorr_verify(x, sizeof x, NULL, 0, sig, sizeof sig));
    EXPECT(qsecp512k1_schnorr_verify(x, sizeof x, NULL, 0, sig, sizeof sig - 1),
           QSECP512K1_REJECTED);
    OK(qsecp512k1_agreement_create(&first));
    OK(qsecp512k1_agreement_create(&second));
    OK(qsecp512k1_agreement_public(first, p, sizeof p));
    OK(qsecp512k1_agreement_public(second, q, sizeof q));
    OK(qsecp512k1_agreement_derive(first,
                                   q,
                                   sizeof q,
                                   context,
                                   sizeof context - 1,
                                   a,
                                   sizeof a));
    OK(qsecp512k1_agreement_derive(second,
                                   p,
                                   sizeof p,
                                   context,
                                   sizeof context - 1,
                                   b,
                                   sizeof b));
    if (memcmp(a, b, sizeof a))
    {
        goto cleanup;
    }
    EXPECT(qsecp512k1_agreement_derive(first,
                                       p,
                                       sizeof p,
                                       context,
                                       sizeof context - 1,
                                       a,
                                       sizeof a),
           QSECP512K1_OPERATION_FAILED);
    if (memcmp(a, zero, sizeof a))
    {
        goto cleanup;
    }
    result = 0;
    puts("PASS  C ABI signatures, changed inputs, lengths, empty messages and agreement");

cleanup:
    qsecp512k1_clear(a, sizeof a);
    qsecp512k1_clear(b, sizeof b);
    qsecp512k1_agreement_free(second);
    qsecp512k1_agreement_free(first);
    qsecp512k1_schnorr_free(s);
    qsecp512k1_ecdsa_free(e);
    return result;
}
