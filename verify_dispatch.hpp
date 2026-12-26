/*****************************************************************************
 *
 *  verify_dispatch.hpp
 *
 *  Select the public verifier for the running processor.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_VERIFY_DISPATCH_HPP
#define LIBQSECP512K1_VERIFY_DISPATCH_HPP

#include "verify_native.hpp"
#if defined(__x86_64__) && defined(__GNUC__) &&                       \
    !defined(CURVE512_DISABLE_GLV) && !defined(CURVE512_NO_TABLES) && \
    !defined(CURVE512_EVP_ONLY)
#include <cpuid.h>
#define CURVE512_GLV_X64 1
#include "verify_native_glv.hpp"
#endif

namespace curve512::public_verify
{
// Only the verified public-input equation may enter the variable-time backend.
inline bool glv_enabled()
{
#ifdef CURVE512_GLV_X64
    static const bool available = []
    {
        unsigned a, b, c, d;
        return __get_cpuid_count(7, 0, &a, &b, &c, &d) && (b & bit_BMI2) != 0 &&
               (b & bit_ADX) != 0;
    }();
    return available;
#else
    return false;
#endif
}

inline Proj project_selected(const EC_GROUP *g, const BIGNUM *a,
                             const EC_POINT *pub, const BIGNUM *b, BN_CTX *c)
{
#ifdef CURVE512_GLV_X64
    if (glv_enabled())
        return fast_glv::project_unseen_fast(g, a, pub, b, c);
#endif
    return project_unseen(g, a, pub, b, c);
}
}
#endif
