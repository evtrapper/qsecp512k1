/*****************************************************************************
 *
 *  peer_tests.cpp
 *
 *  Check both multiplication schedules against OpenSSL.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "fast_keygen.hpp"
#include <iostream>

int main()
try
{
    using namespace qsecp512k1;
    namespace s = curve512::secret;
    namespace f = curve512::fixed_base;

    auto p = hex_integer(field_hex), a = hex_integer("0"), b = hex_integer("7");
    auto x = hex_integer(hx_hex), y = hex_integer(hy_hex);
    Context c(BN_CTX_new(), BN_CTX_free);
    check(bool(c), "context");
    Group bare(EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), c.get()),
               EC_GROUP_free);
    check(bool(bare), "bare group");
    auto h = new_point(bare.get()), ref = new_point(bare.get());
    check(EC_POINT_set_affine_coordinates(bare.get(), h.get(), x.get(), y.get(),
                                          c.get()) == 1,
          "half point");
    const auto point =
        s::validated_peer(compressed(bare.get(), h.get(), c.get()));
    auto test = [&](const s::Block &data)
    {
        Integer k(BN_bin2bn(data.data(), 64, nullptr), BN_free);
        check(k && EC_POINT_mul(bare.get(), ref.get(), nullptr, h.get(),
                                k.get(), c.get()) == 1,
              "oracle multiplication");
        auto q = s::variable(data, point);
        if (EC_POINT_is_at_infinity(bare.get(), ref.get()) == 1)
        {
            check(f::pack(q.z) == f::Block{}, "infinity");
            bool stopped = false;
            try
            {
                (void)f::compress(q);
            }
            catch (const std::runtime_error &)
            {
                stopped = true;
            }
            check(stopped, "reject infinity");
            return;
        }
        auto want = compressed(bare.get(), ref.get(), c.get());
        auto enc = f::compress(q);
        check(std::ranges::equal(enc, want), "peer point");
    };
    test({});
    test(s::bytes(s::order));
    s::Scalar last{};
    s::subtract(last, s::order, s::Scalar{{1}});
    test(s::bytes(last));
    auto after = s::bytes(s::order);
    ++after.back();
    test(after);
    for (unsigned j = 0; j < 512; ++j)
    {
        s::Block k{};
        k[j / 8] = static_cast<unsigned char>(1u << (j % 8));
        test(k);
    }
    for (unsigned digit = 0; digit != 16; ++digit)
    {
        s::Block k{};
        k.fill(static_cast<unsigned char>(digit * 17));
        test(k);
    }
    std::cout
        << "PASS  532 peer products, all bit positions and repeated nibbles\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    return 1;
}
