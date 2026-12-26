/*****************************************************************************
 *
 *  projective_tests.cpp
 *
 *  Check projective results against affine coordinates.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Differential checks of the public verification equations only.
// Every point and coefficient below is a reproducible public fixture.
#include "verify_dispatch.hpp"

#include <iostream>
#include <random>

namespace
{
using namespace qsecp512k1;

namespace v = curve512::public_verify;
namespace f = curve512::fixed_base;

struct Fixture
{
    Group domain = make_group();
    const EC_GROUP *g = domain.get();
    Context context{BN_CTX_new(), BN_CTX_free};
    BN_CTX *c = context.get();
    const BIGNUM *p = EC_GROUP_get0_field(g);
    const BIGNUM *n = EC_GROUP_get0_order(g);
    Point expected = new_point(g), actual = new_point(g);
    Integer x = hex_integer("0"), y = hex_integer("0"), r = hex_integer("0"),
            wrong = hex_integer("0");
    std::mt19937_64 rng{0x5120008};
    unsigned trials = 0, even = 0, odd = 0, second = 0, infinities = 0;

    void coefficients(BIGNUM *dst)
    {
        f::Block b{};
        for (auto &a : b)
        {
            a = static_cast<unsigned char>(rng());
        }
        check(BN_bin2bn(b.data(), 64, dst) == dst, "fixture coefficient");
    }

    void compare(const f::Proj &q)
    {
        ++trials;
        v::output(g, actual.get(), q, c);
        check(EC_POINT_cmp(g, actual.get(), expected.get(), c) == 0,
              "projected point differs from OpenSSL");
        if (EC_POINT_is_at_infinity(g, expected.get()) == 1)
        {
            ++infinities;
            check(!v::matches_ecdsa(g, q, BN_value_one()) &&
                      !v::matches_schnorr(g, q, BN_value_one(), c),
                  "infinite result accepted");
            return;
        }
        check(EC_POINT_get_affine_coordinates(g, expected.get(), x.get(),
                                              y.get(), c) == 1 &&
                  BN_nnmod(r.get(), x.get(), n, c) == 1 && !BN_is_zero(r.get()),
              "fixture coordinates");
        const bool evenY = !BN_is_odd(y.get());
        if (evenY)
        {
            ++even;
        }
        else
        {
            ++odd;
        }

        if (BN_cmp(x.get(), n) > 0)
        {
            ++second;
        }
        check(v::matches_ecdsa(g, q, r.get()), "ECDSA x modulo n");
        check(v::matches_schnorr(g, q, x.get(), c) == evenY,
              "Schnorr affine parity");
        check(BN_set_word(wrong.get(), BN_is_one(r.get()) ? 2 : 1) == 1,
              "mismatch fixture");
        check(!v::matches_ecdsa(g, q, wrong.get()) &&
                  !v::matches_schnorr(g, q, wrong.get(), c),
              "mismatched x accepted");
        if (BN_cmp(x.get(), n) > 0)
        {
            check(!v::matches_schnorr(g, q, r.get(), c),
                  "Schnorr must compare the unreduced x");
        }
    }

    void direct()
    {
        // Construct a valid point with n < x < p to exercise the second
        // coordinate representative. This test does not require a signature.
        auto coord = hex_integer("0");
        check(BN_copy(coord.get(), n) != nullptr, "fixture x initialization");
        bool found = false;
        for (unsigned i = 0; i < 64 && !found; ++i)
        {
            check(BN_add_word(coord.get(), 1) == 1 &&
                      BN_cmp(coord.get(), p) < 0,
                  "fixture x range");
            found = EC_POINT_set_compressed_coordinates(g, expected.get(),
                                                        coord.get(), 0, c) == 1;
            if (!found)
            {
                ERR_clear_error();
            }
        }
        check(found && EC_POINT_is_on_curve(g, expected.get(), c) == 1,
              "no second representative fixture");
        for (int parity = 0; parity < 2; ++parity)
        {
            if (parity)
            {
                check(EC_POINT_invert(g, expected.get(), c) == 1,
                      "fixture negation");
            }
            const auto affine = v::unpack_public(g, expected.get(), c);
            for (auto scale :
                 {f::one, f::Field{{2}}, f::Field{{19}}, f::Field{} - f::one})
            {
                f::Proj q{affine.x * scale, affine.y * scale, scale};
                compare(q);
                q.y = {}; // An invalid ordinate with unchanged X and Z.
                check(!v::matches_ecdsa(g, q, r.get()) &&
                          !v::matches_schnorr(g, q, x.get(), c),
                      "off-curve result accepted");
            }
        }
        check(second == 8 && even == 4 && odd == 4,
              "x = r + n or parity coverage");
        check(EC_POINT_set_to_infinity(g, expected.get()) == 1,
              "infinite reference");
        compare(f::Proj{});
        compare(f::Proj{f::one, f::one, {}});
    }

    void equations()
    {
        auto a = hex_integer("0"), b = hex_integer("0"), d = hex_integer("0");
        auto key = new_point(g);
        for (unsigned base = 0; base < 16; ++base)
        {
            coefficients(d.get());
            check(BN_nnmod(d.get(), d.get(), n, c) == 1 &&
                      !BN_is_zero(d.get()) &&
                      EC_POINT_mul(g, key.get(), d.get(), nullptr, nullptr,
                                   c) == 1,
                  "fixture point");
            v::Table t(g, key.get(), c);
#ifdef CURVE512_GLV_X64
            namespace glv = curve512::public_verify::fast_glv;
            std::unique_ptr<glv::CachedTable> hot;
            glv::Aff aff{};
            if (v::glv_enabled())
            {
                auto pt = v::unpack_public(g, key.get(), c);
                aff = {pt.x, pt.y};
                hot = std::make_unique<glv::CachedTable>(aff);
            }
#endif
            auto run = [&]
            {
                check(EC_POINT_mul(g, expected.get(), a.get(), key.get(),
                                   b.get(), c) == 1,
                      "OpenSSL reference");
                compare(t.project(g, a.get(), b.get(), c));
                compare(v::project_unseen(g, a.get(), key.get(), b.get(), c));
                compare(v::project_selected(g, a.get(), key.get(), b.get(), c));
#ifdef CURVE512_GLV_X64
                if (hot)
                    compare(glv::project_decoded(g, a.get(), aff, b.get(), c,
                                                 hot.get()));
#endif
            };
            BN_zero(a.get());
            BN_zero(b.get());
            run();
            check(BN_sub(a.get(), n, d.get()) == 1 && BN_one(b.get()) == 1,
                  "cancellation setup");
            run();
            check(BN_copy(a.get(), n) && BN_copy(b.get(), n) &&
                      BN_sub_word(b.get(), 1) == 1,
                  "boundary setup");
            run();
            for (unsigned i = 0; i < 16; ++i)
            {
                coefficients(a.get());
                coefficients(b.get());
                run();
            }
        }
        check(trials == (v::glv_enabled() ? 1226u : 922u) &&
                  infinities == (v::glv_enabled() ? 130u : 98u),
              "projective coverage count");
    }
};
} // namespace
int main()
try
{
    Fixture t;
    check(t.c != nullptr, "BN context");
    t.direct();
    t.equations();
    std::cout
        << "Public backend: "
        << (v::glv_enabled() ? "GLV + BMI2/ADX" : "original native") << '\n'
        << "PASS  " << t.trials
        << " projective results, "
           "both x representatives, parity, scaling, invalid ordinates and infinity\n";
    return 0;
}
catch (const std::exception &ex)
{
    std::cerr << "FAIL  " << ex.what() << '\n';
    return 1;
}
