/*****************************************************************************
 *
 *  fixed_tests.cpp
 *
 *  Check fixed-width operations against OpenSSL.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Deterministic public fixtures only. The reference uses OpenSSL BIGNUM
// and an independently constructed group that obtains G by doubling H.
#include "verify_dispatch.hpp"

#include <iostream>
#include <random>

namespace
{
using namespace qsecp512k1;

namespace f = curve512::fixed_base;
using f::Block;
using f::Field;
using f::Proj;

Block bytes(const BIGNUM *n)
{
    Block b{};
    check(BN_bn2binpad(n, b.data(), 64) == 64, "encoding");
    return b;
}

Integer num(const Block &b)
{
    Integer n(BN_bin2bn(b.data(), 64, nullptr), BN_free);
    check(bool(n), "integer");
    return n;
}

Block sample(std::mt19937_64 &rng)
{
    Block b{};
    for (auto &c : b)
    {
        c = static_cast<unsigned char>(rng());
    }

    return b;
}

void field_tests(const BIGNUM *p, BN_CTX *ctx)
{
    std::mt19937_64 rng(0x51207);
    auto t = hex_integer("0"), factor = hex_integer("15");
    check(f::pack(f::prime) == bytes(p), "wrong modulus");
    auto test = [&](const Block &a, const Block &b, bool invert)
    {
        auto x = num(a), y = num(b);
        const auto u = f::canonical(f::unpack(a)),
                   v = f::canonical(f::unpack(b));
        check(BN_nnmod(x.get(), x.get(), p, ctx) == 1 &&
                  bytes(x.get()) == f::pack(u) &&
                  BN_nnmod(y.get(), y.get(), p, ctx) == 1 &&
                  bytes(y.get()) == f::pack(v),
              "field reduction");
        check(BN_mod_add(t.get(), x.get(), y.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(u + v),
              "addition");
        check(BN_mod_sub(t.get(), x.get(), y.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(u - v),
              "subtraction");
        check(BN_mod_mul(t.get(), x.get(), y.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(u * v),
              "multiplication");
        check(BN_mod_sqr(t.get(), x.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(u * u) &&
                  bytes(t.get()) == f::pack(f::square(u)),
              "square");
        check(BN_mod_mul(t.get(), x.get(), factor.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(f::times21(u)),
              "times21");
#ifdef CURVE512_GLV_X64
        if (curve512::public_verify::glv_enabled())
        {
            namespace glv = curve512::public_verify::fast_glv;
            check(f::pack(glv::plus(u, v)) == f::pack(u + v) &&
                      f::pack(glv::minus(u, v)) == f::pack(u - v) &&
                      f::pack(glv::scale2<1>(u)) == f::pack(u + u),
                  "public add, subtract, double");
            const Field half = glv::half(u);
            check(f::pack(half + half) == f::pack(u) &&
                      f::pack(f::canonical(half)) == f::pack(half),
                  "public half");
            check(f::pack(glv::fe_mul(u, v)) == f::pack(u * v) &&
                      f::pack(glv::fe_sqr(u)) == f::pack(f::square(u)),
                  "GLV field comparison");
        }
#endif
        if (invert && !BN_is_zero(x.get()))
        {
            check(BN_mod_inverse(t.get(), x.get(), p, ctx) &&
                      bytes(t.get()) == f::pack(f::inverse(u)),
                  "inverse");
        }
    };
    std::vector<Block> edges{Block{}, bytes(p)};
    Block all{};
    all.fill(255);
    edges.push_back(all);
    for (unsigned j = 1; j <= 8; ++j)
    {
        check(BN_copy(t.get(), p) && BN_sub_word(t.get(), j), "p-j");
        edges.push_back(bytes(t.get()));
        check(BN_copy(t.get(), p) && BN_add_word(t.get(), j), "p+j");
        edges.push_back(bytes(t.get()));
    }

    for (int k = 0; k < 512; k += 64)
    {
        BN_zero(t.get());
        check(BN_set_bit(t.get(), k) == 1, "bit");
        edges.push_back(bytes(t.get()));
        check(BN_sub_word(t.get(), 1) == 1, "borrow");
        edges.push_back(bytes(t.get()));
        check(BN_add_word(t.get(), 2) == 1, "carry");
        edges.push_back(bytes(t.get()));
    }

    for (const auto &x : edges)
    {
        for (const auto &y : edges)
        {
            test(x, y, &x == &y);
        }
    }

    for (int i = 0; i < 16384; ++i)
    {
        const auto a = sample(rng), b = sample(rng);
        test(a, b, i < 128);
    }
    std::cout
        << "PASS  " << edges.size() * edges.size()
        << " boundary and 16384 deterministic random field pairs against OpenSSL BIGNUM\n";
}

void point_tests(const EC_GROUP *g, BN_CTX *ctx)
{
    auto x = hex_integer("0"), y = hex_integer("0"), t = hex_integer("0"),
         k = hex_integer("0");
    auto want = new_point(g);
    auto p = EC_GROUP_get0_field(g);
    auto n = EC_GROUP_get0_order(g);
    auto equal = [&](const Proj &a, const EC_POINT *point)
    {
        auto z = num(f::pack(a.z));
        check(BN_cmp(z.get(), p) < 0, "noncanonical Z");
        if (EC_POINT_is_at_infinity(g, point) == 1)
        {
            auto yy = num(f::pack(a.y));
            check(BN_is_zero(z.get()) && f::pack(a.x) == Block{} &&
                      !BN_is_zero(yy.get()) && BN_cmp(yy.get(), p) < 0,
                  "projective identity");
            return;
        }
        check(!BN_is_zero(z.get()) &&
                  EC_POINT_get_affine_coordinates(g, point, x.get(), y.get(),
                                                  ctx) == 1 &&
                  BN_mod_mul(t.get(), x.get(), z.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(a.x) &&
                  BN_mod_mul(t.get(), y.get(), z.get(), p, ctx) == 1 &&
                  bytes(t.get()) == f::pack(a.y),
              "projective mismatch");
    };
    const auto generator = f::base();
    auto G = EC_GROUP_get0_generator(g);
    equal(generator, G);
    equal(f::add(generator, Proj{}), G);
    equal(f::add(Proj{}, generator), G);
    check(EC_POINT_dbl(g, want.get(), G, ctx) == 1, "double");
    equal(f::add(generator, generator), want.get());
    check(EC_POINT_set_to_infinity(g, want.get()) == 1, "identity");
    equal(f::add(Proj{}, Proj{}), want.get());
    equal(f::add(generator,
                 Proj{generator.x, Field{} - generator.y, generator.z}),
          want.get());
    auto compare = [&]
    {
        check(EC_POINT_mul(g, want.get(), k.get(), nullptr, nullptr, ctx) == 1,
              "OpenSSL multiplication");
        f::Block raw{};
        check(BN_bn2binpad(k.get(), raw.data(), 64) == 64,
              "fixed test encoding");
        equal(f::multiply_bytes(raw), want.get());
        if (EC_POINT_is_at_infinity(g, want.get()) == 1)
        {
            return;
        }
        const auto ref = compressed(g, want.get(), ctx);
        const auto got = f::compress(f::multiply_bytes(raw));
        check(std::ranges::equal(ref, got), "compressed mismatch");
    };
    compare(); // zero
    check(BN_copy(k.get(), n), "order");
    compare();
    check(BN_sub_word(k.get(), 1) == 1, "n-1");
    compare();
    check(BN_add_word(k.get(), 2) == 1, "n+1");
    compare();
    Block all{};
    all.fill(255);
    k = num(all);
    compare();
    for (int bit = 0; bit < 512; ++bit)
    {
        BN_zero(k.get());
        check(BN_set_bit(k.get(), bit) == 1, "bit");
        compare();
    }
    std::mt19937_64 rng(0x7f512);
    for (int j = 0; j < 192; ++j)
    {
        k = num(sample(rng));
        compare();
    }
    std::cout
        << "PASS  Domain, identity, opposite, doubling and 709 fixed-base inputs including all 512 bit positions against OpenSSL\n";
}
} // namespace
int main()
try
{
    auto g = qsecp512k1::make_group();
    qsecp512k1::Context ctx(BN_CTX_new(), BN_CTX_free);
    qsecp512k1::check(bool(ctx), "context");
    field_tests(EC_GROUP_get0_field(g.get()), ctx.get());
    point_tests(g.get(), ctx.get());
#ifdef CURVE512_GLV_X64
    if (curve512::public_verify::glv_enabled())
    {
        namespace glv = curve512::public_verify::fast_glv;
        auto point = new_point(g.get());
        std::mt19937_64 rng(0x9509abcd);
        for (int i = 0; i < 2052; ++i)
        {
            std::array<unsigned char, 65> wire{};
            wire[0] = static_cast<unsigned char>(2 + (i & 1));
            auto x = sample(rng);
            if (i == 0 || i == 1)
                x = f::pack(f::prime);
            if (i == 2 || i == 3)
                x.fill(0xff);
            std::copy(x.begin(), x.end(), wire.begin() + 1);
            glv::Aff pub;
            bool accepted = glv::decode_affine(wire.data(), pub);
            bool reference =
                EC_POINT_oct2point(g.get(), point.get(), wire.data(),
                                   wire.size(), ctx.get()) == 1;
            check(accepted == reference, "compressed key parsing");
            if (accepted)
            {
                auto a = curve512::public_verify::unpack_public(
                    g.get(), point.get(), ctx.get());
                check(f::pack(a.x) == f::pack(pub.x) &&
                          f::pack(a.y) == f::pack(pub.y),
                      "decoded coordinates");
            }
            ERR_clear_error();
            wire[0] = 4;
            check(!glv::decode_affine(wire.data(), pub), "invalid prefix");
        }
        std::cout
            << "PASS  2052 compressed-key comparisons and 2052 invalid prefixes\n";
    }
#endif
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    return 1;
}
