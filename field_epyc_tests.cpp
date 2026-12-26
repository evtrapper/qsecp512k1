/*****************************************************************************
 *
 *  field_epyc_tests.cpp
 *
 *  Compare field arithmetic with GMP on public test inputs.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "verify_dispatch.hpp"
#include <gmpxx.h>
#include <iostream>
#include <random>
#include <vector>
#include <stdexcept>
namespace g = curve512::public_verify::fast_glv;
using curve512::fixed_base::Field;

template <size_t N>
mpz_class number(const uint64_t (&v)[N])
{
    mpz_class z;
    mpz_import(z.get_mpz_t(), N, -1, 8, 0, 0, v);
    return z;
}
int main()
try
{
    if (!curve512::public_verify::glv_enabled())
        throw std::runtime_error("requires BMI2 + ADX");
    const mpz_class p = (mpz_class(1) << 512) - (mpz_class(1) << 64) - 4404797;
    std::mt19937_64 rng(0x9a74512);
    auto check = [&](const Field &f, const mpz_class &want, const char *name)
    {
        if (number(f.d) != want % p)
            throw std::runtime_error(name);
    };
    std::vector<mpz_class> edge = {0, 1, 2, p - 1, p - 2, p / 2, p / 2 + 1};
    for (int k = 64; k < 512; k += 64)
        for (int d = -1; d <= 1; d++)
            edge.emplace_back((mpz_class(1) << k) + d);
    auto limbs = [](const mpz_class &z)
    {
        Field f{};
        size_t used = 0;
        mpz_export(f.d, &used, -1, 8, 0, 0, z.get_mpz_t());
        return f;
    };
    const size_t pairs = edge.size() * edge.size();
    for (size_t i = 0; i < 100000 + pairs; i++)
    {
        uint64_t t[16];
        for (auto &x : t)
            x = i == 0 ? 0 : i == 1 ? UINT64_MAX : rng();
        if (i >= 2 && i < 1026)
        {
            std::fill_n(t, 16, UINT64_MAX);
            t[(i - 2) / 64] ^= uint64_t(1) << ((i - 2) % 64);
        }
        check(g::fe_reduce16(t), number(t), "reduction");
        Field a{}, b{};
        for (auto &x : a.d)
            x = rng();
        for (auto &x : b.d)
            x = rng();
        const mpz_class x =
            i < pairs ? edge[i / edge.size()] : mpz_class(number(a.d) % p);
        const mpz_class y =
            i < pairs ? edge[i % edge.size()] : mpz_class(number(b.d) % p);
        a = limbs(x);
        b = limbs(y);
        check(g::fe_mul(a, b), x * y, "multiply");
        check(g::fe_sqr(a), x * x, "square");
        check(g::plus(a, b), x + y, "addition");
        check(g::minus(a, b), x + p - y, "subtraction");
        check(g::scale2<1>(a), x + x, "doubling");
        check(g::half(a),
              (x + (mpz_odd_p(x.get_mpz_t()) ? p : mpz_class(0))) / 2,
              "halving");
    }
    std::cout
        << "PASS GMP: " << 100000 + pairs
        << " cases each for reduction, multiply, square, addition, subtraction, doubling and halving.\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL " << e.what() << "\n";
    return 1;
}
