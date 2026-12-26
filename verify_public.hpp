/*****************************************************************************
 *
 *  verify_public.hpp
 *
 *  Select the implementation for public verification.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#ifndef LIBQSECP512K1_VERIFY_PUBLIC_HPP
#define LIBQSECP512K1_VERIFY_PUBLIC_HPP

#if defined(__SIZEOF_INT128__) && !defined(CURVE512_EVP_ONLY) && \
    !defined(CURVE512_NO_TABLES) && defined(__BYTE_ORDER__) &&   \
    __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include "verify_dispatch.hpp"
#else
#include "verify_openssl.hpp"
#endif

#endif /* LIBQSECP512K1_VERIFY_PUBLIC_HPP */
