/*****************************************************************************
 *
 *  first_verify.cpp
 *
 *  Time the first public signature verification.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "libqsecp512k1.h"
#include <chrono>
#include <iostream>
#include <fstream>
#include <vector>
#include <iterator>
#include <stdexcept>

static std::vector<unsigned char> load(const char *name)
{
    std::ifstream f(name, std::ios::binary);
    if (!f)
        throw std::runtime_error(name);
    return {std::istreambuf_iterator<char>(f), {}};
}

int main()
{
    auto k = load("schnorr-sample/xonly.bin"),
         m = load("schnorr-sample/message.txt"),
         s = load("schnorr-sample/signature.bin");
    const auto t = std::chrono::steady_clock::now();
    const auto rc = qsecp512k1_schnorr_verify(k.data(), k.size(), m.data(),
                                              m.size(), s.data(), s.size());
    const auto dt = std::chrono::steady_clock::now() - t;
    if (rc != QSECP512K1_OK)
        return 1;
    std::cout << std::chrono::duration<double, std::milli>(dt).count() << "\n";
}
