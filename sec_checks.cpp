/*****************************************************************************
 *
 *  sec_checks.cpp
 *
 *  Check the fixed v8 domain and selected SEC 1 interfaces.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// No general-purpose validator, security estimate or certification.
#include "curve512.hpp"
#include "qsecp512k1.hpp"

#include <openssl/ecdsa.h>
#include <openssl/obj_mac.h>
#include <algorithm>
#include <array>
#include <iostream>
#include <string_view>

using namespace qsecp512k1;

typedef std::vector<unsigned char> Bytes;

namespace
{
constexpr std::array<int, 5> levels{80, 112, 128, 192, 256};

constexpr int required_bits(int t)
{
    return t == 80 ? 192 : t == 256 ? 521 : 2 * t;
}

static_assert(required_bits(128) == 256 && required_bits(256) == 521);

void check_q(const EC_GROUP *bare, const BIGNUM *n, const BIGNUM *p,
             const curve512::PublicKey &pk, BN_CTX *ctx)
{
    // No declared subgroup order on this group. Check the full nQ product.
    const Bytes bytes(pk.begin(), pk.end());
    auto q = read_compressed(bare, bytes, ctx);
    auto x = hex_integer("0"), y = hex_integer("0");
    check(EC_POINT_get_affine_coordinates(bare, q.get(), x.get(), y.get(),
                                          ctx) == 1 &&
              !BN_is_negative(x.get()) && !BN_is_negative(y.get()) &&
              BN_cmp(x.get(), p) < 0 && BN_cmp(y.get(), p) < 0,
          "coordinate range");
    std::array<unsigned char, 65> expected{};
    expected[0] = static_cast<unsigned char>(2 + BN_is_odd(y.get()));
    check(BN_bn2binpad(x.get(), expected.data() + 1, 64) == 64 &&
              expected == pk,
          "point encoding");
    auto r = new_point(bare);
    check(EC_POINT_mul(bare, r.get(), nullptr, q.get(), n, ctx) == 1 &&
              EC_POINT_is_at_infinity(bare, r.get()) == 1,
          "order check");
}

void check_sig(const Bytes &sig, const BIGNUM *n)
{
    const auto *cursor = sig.data();
    std::unique_ptr<ECDSA_SIG, decltype(&ECDSA_SIG_free)> pair(
        d2i_ECDSA_SIG(nullptr, &cursor, static_cast<long>(sig.size())),
        ECDSA_SIG_free);
    check(pair && cursor == sig.data() + sig.size(), "DER parse");
    for (const auto *v :
         {ECDSA_SIG_get0_r(pair.get()), ECDSA_SIG_get0_s(pair.get())})
    {
        check(!BN_is_negative(v) && !BN_is_zero(v) && BN_cmp(v, n) < 0,
              "ECDSA range");
    }
    const int len = i2d_ECDSA_SIG(pair.get(), nullptr);
    check(len > 0 && size_t(len) == sig.size(), "DER size");
    Bytes out(sig.size());
    auto *to = out.data();
    check(i2d_ECDSA_SIG(pair.get(), &to) == len && out == sig,
          "DER round trip");
}
} // namespace
int main(int argc, char **argv)
try
{
    const bool strict =
        argc == 2 && std::string_view(argv[1]) == "--require-sec1";
    if (argc != 1 && !strict)
    {
        throw std::runtime_error("usage: sec_checks [--require-sec1]");
    }

    Context ctx(BN_CTX_new(), BN_CTX_free);
    check(bool(ctx), "context");
    auto p = hex_integer(field_hex), n = hex_integer(order_hex),
         a = hex_integer("0"), b = hex_integer("7");
    const int bits = BN_num_bits(p.get());
    std::cout << "SEC 1 v2.0 section 3.1.1.2.1 step 1\n";
    bool allowed = false;
    for (auto t : levels)
    {
        std::cout << "t=" << t << " requires " << required_bits(t)
                  << " field bits\n";
        allowed |= bits == required_bits(t);
    }
    check(bits == 512 && BN_num_bits(n.get()) == 512 && !allowed,
          "unexpected domain profile");
    std::cout << "OUTSIDE PROFILE  p has " << bits
              << " bits. No permitted t matches.\n";
    if (strict)
    {
        return 2;
    }
    auto group = make_group();
    check(EC_GROUP_get_curve_name(group.get()) == NID_undef &&
              EC_GROUP_get_asn1_flag(group.get()) ==
                  OPENSSL_EC_EXPLICIT_CURVE &&
              BN_is_one(EC_GROUP_get0_cofactor(group.get())) &&
              BN_cmp(n.get(), EC_GROUP_get0_order(group.get())) == 0,
          "explicit parameters");
    Group bare(EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), ctx.get()),
               EC_GROUP_free);
    check(bare && EC_GROUP_check_discriminant(bare.get(), ctx.get()) == 1,
          "curve discriminant");
    auto gen = compressed(group.get(), EC_GROUP_get0_generator(group.get()),
                          ctx.get());
    curve512::PublicKey G{};
    std::copy(gen.begin(), gen.end(), G.begin());
    check_q(bare.get(), n.get(), p.get(), G, ctx.get());
    G[0] ^= 1;
    check_q(bare.get(), n.get(), p.get(), G, ctx.get());
    std::cout
        << "PASS  explicit parameters, h=1, G=2H, both compressed parities and nG\n";
    for (unsigned char i = 0; i < 16; ++i)
    {
        curve512::EcdsaKey signing;
        curve512::AgreementKey agreement;
        auto pk = signing.public_key();
        check_q(bare.get(), n.get(), p.get(), pk, ctx.get());
        check_q(bare.get(), n.get(), p.get(), agreement.public_key(),
                ctx.get());
        Bytes msg{0, i, 255, 0};
        auto sig = signing.sign(msg);
        check_sig(sig, n.get());
        check(curve512::verify_ecdsa(pk, msg, sig), "verify");
        sig.push_back(0);
        check(!curve512::verify_ecdsa(pk, msg, sig), "trailing DER byte");
    }
    std::cout
        << "PASS  32 fresh public keys, field ranges, parity, compressed encoding and nQ\n"
        << "PASS  16 signatures, r/s ranges, DER, verification and trailing-byte rejection\n"
        << "RESULT  Functional checks only. Domain fails SEC 1 width. No SEC 2 designation.\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "ERROR  " << e.what() << '\n';
    return 1;
}
