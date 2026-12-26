/*****************************************************************************
 *
 *  scalar_tests.cpp
 *
 *  Compare scalar arithmetic with OpenSSL on public inputs.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "scalar.hpp"
#include <iostream>
#include <random>

int main()
{
    namespace s = curve512::secret;
    using namespace qsecp512k1;
    Context ctx(BN_CTX_new(), BN_CTX_free);
    Integer n = hex_integer(order_hex), x(BN_new(), BN_free),
            y(BN_new(), BN_free);
    Integer z(BN_new(), BN_free);
    check(ctx && x && y && z, "oracle allocation");
    auto compare = [&](const s::Scalar &a, const BIGNUM *value)
    {
        s::Block b{};
        check(BN_bn2binpad(value, b.data(), 64) == 64 && b == s::bytes(a),
              "scalar oracle");
    };
    compare(s::order, n.get());
    std::mt19937_64 random(0x512c23);
    s::Scalar one{{1}}, last{}, top{}, mid{};
    s::subtract(last, s::order, one);
    for (auto &word : top.d)
    {
        word = ~s::Word(0);
    }
    mid.d[7] = s::Word(1) << 63;
    std::array<s::Scalar, 6> edge{{{}, one, last, s::order, top, mid}};
    for (unsigned i = 0; i < 4132; ++i)
    {
        s::Scalar a{}, b{};
        for (unsigned j = 0; j != 8; ++j)
        {
            a.d[j] = random();
            b.d[j] = random();
        }
        if (i < 36)
        {
            a = edge[i / 6];
            b = edge[i % 6];
        }
        check(BN_bin2bn(s::bytes(a).data(), 64, x.get()) &&
                  BN_bin2bn(s::bytes(b).data(), 64, y.get()),
              "oracle input");
        check(s::valid(a) == unsigned(!BN_is_zero(x.get()) &&
                                      BN_cmp(x.get(), n.get()) < 0),
              "valid scalar");
        a = s::reduce(a);
        b = s::reduce(b);
        check(BN_nnmod(x.get(), x.get(), n.get(), ctx.get()) == 1, "reduce");
        compare(a, x.get());
        check(BN_mod_add(z.get(), x.get(), y.get(), n.get(), ctx.get()) == 1,
              "add");
        compare(s::sum(a, b), z.get());
        check(BN_mod_mul(z.get(), x.get(), y.get(), n.get(), ctx.get()) == 1,
              "mul");
        compare(s::product(a, b), z.get());
        check(BN_mod_sub(z.get(), n.get(), x.get(), n.get(), ctx.get()) == 1,
              "negate");
        compare(s::parity(a, 1), z.get());
        compare(s::parity(a, 0), x.get());
        if (i < 292 && !BN_is_zero(x.get()))
        {
            check(BN_mod_inverse(z.get(), x.get(), n.get(), ctx.get()) !=
                      nullptr,
                  "inverse");
            compare(s::invert(a), z.get());
        }
    }
    check(BN_sub_word(n.get(), 1) == 1, "last");
    compare(s::sample({}, s::bytes(last)), n.get());
    compare(s::sample(s::bytes(s::order), s::bytes(last)), n.get());
    compare(s::sample(s::bytes(last), s::bytes(one)), n.get());
    bool failed = false;
    try
    {
        (void)s::sample({}, s::bytes(s::order));
    }
    catch (const std::runtime_error &)
    {
        failed = true;
    }
    check(failed, "must reject two unusable candidates");
    std::cout
        << "PASS  4132 scalar pairs, inversion, parity and sampling against OpenSSL\n";
}
