/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * qsecp512k1.hpp
 *
 * Frozen curve parameters and public point conversion.
 */

#ifndef LIBQSECP512K1_QSECP512K1_HPP
#define LIBQSECP512K1_QSECP512K1_HPP

// Experimental explicit domain for public test data. No secret-key API.
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <memory>
#include <string>
#include <stdexcept>
#include <vector>

namespace qsecp512k1
{
inline constexpr char field_hex[] =
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFBCC9C3";
inline constexpr char order_hex[] =
    "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE"
    "69EC6FC3772E851948FBC8B385EF3679802422C6D486BFB974EA2FBB99FC376D";
inline constexpr char gx_hex[] =
    "E936040319711F3EFFA3ECE2262425BFEC3B666E68CB2B8DF1215B1B59E7B0B5"
    "1EFE32E6038AE61CCE3050E9CEC3C47D980E572318CF7912F75D0BAFDA7C4B8E";
inline constexpr char gy_hex[] =
    "775178E5DF139AF14C588739BD322108C0E0B400A2F8B5A2940A85B0A94EF9AB"
    "2E98B446B1BDB418388766D99CF7C58C13B017EF9A55B8AA313385138FD0B740";
inline constexpr char hy_hex[] =
    "18599790DDF47CD277312A7A74B75037F11680FA2089AC15D8DC1280CA520EE6"
    "9055FBBAA49AEA07B1700D9DFE3A04EC525CDA6C78EF3BECB08576C515FD6BEA";
inline constexpr char hx_hex[] = "3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63";
static_assert(sizeof(field_hex) == 129 && sizeof(order_hex) == 129 && sizeof(gy_hex) == 129 &&
              sizeof(gx_hex) == 129 && sizeof(hx_hex) == 43 && sizeof(hy_hex) == 129);

typedef std::unique_ptr<EC_GROUP, decltype(&EC_GROUP_free)> Group;
typedef std::unique_ptr<EC_POINT, decltype(&EC_POINT_free)> Point;
typedef std::unique_ptr<BIGNUM, decltype(&BN_free)> Integer;
typedef std::unique_ptr<BN_CTX, decltype(&BN_CTX_free)> Context;

inline void check(bool success, const char *message)
{
    if (!success)
    {
        throw std::runtime_error(message);
    }
}

inline Integer hex_integer(const std::string &s)
{
    check(!s.empty() && s.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos,
          "bad hexadecimal");
    BIGNUM *raw = nullptr;
    int len = BN_hex2bn(&raw, s.c_str());
    Integer i(raw, BN_free);
    check(i && size_t(len) == s.size(), "BN_hex2bn");
    return i;
}

inline Point new_point(const EC_GROUP *group)
{
    Point r(EC_POINT_new(group), EC_POINT_free);
    check(bool(r), "EC_POINT_new");
    return r;
}

inline Group explicit_group(const BIGNUM *p,
                            const BIGNUM *n,
                            const BIGNUM *x,
                            const BIGNUM *y,
                            BN_CTX *ctx)
{
    Integer a = hex_integer("0"), b = hex_integer("7"), h = hex_integer("1");
    Group group(EC_GROUP_new_curve_GFp(p, a.get(), b.get(), ctx), EC_GROUP_free);
    check(bool(group), "EC_GROUP_new_curve_GFp");
    Point g = new_point(group.get());
    check(EC_POINT_set_affine_coordinates(group.get(), g.get(), x, y, ctx) == 1,
          "invalid generator");
    check(EC_GROUP_set_generator(group.get(), g.get(), n, h.get()) == 1, "set generator");
    EC_GROUP_set_asn1_flag(group.get(), OPENSSL_EC_EXPLICIT_CURVE);
    return group;
}

inline Group make_group()
{
    Context ctx(BN_CTX_new(), BN_CTX_free);
    check(bool(ctx), "BN_CTX_new");
    Integer p = hex_integer(field_hex), n = hex_integer(order_hex);
    Integer a = hex_integer("0"), b = hex_integer("7"), cofactor = hex_integer("1");
    Integer x = hex_integer(hx_hex), y = hex_integer(hy_hex);
    Group group(EC_GROUP_new_curve_GFp(p.get(), a.get(), b.get(), ctx.get()), EC_GROUP_free);
    check(bool(group), "domain construction");
    Point h = new_point(group.get()), g = new_point(group.get());
    check(BN_num_bits(x.get()) == 166 && BN_cmp(y.get(), p.get()) < 0 &&
              EC_POINT_set_affine_coordinates(group.get(),
                                              h.get(),
                                              x.get(),
                                              y.get(),
                                              ctx.get()) == 1 &&
              EC_POINT_is_on_curve(group.get(), h.get(), ctx.get()) == 1,
          "half-generator");
    // Derive G from H on the bare curve before registering any order.
    check(EC_POINT_dbl(group.get(), g.get(), h.get(), ctx.get()) == 1 &&
              EC_POINT_get_affine_coordinates(group.get(),
                                              g.get(),
                                              x.get(),
                                              y.get(),
                                              ctx.get()) == 1 &&
              !BN_is_odd(y.get()) && BN_cmp(x.get(), hex_integer(gx_hex).get()) == 0 &&
              BN_cmp(y.get(), hex_integer(gy_hex).get()) == 0,
          "G = 2H mismatch");
    check(EC_GROUP_set_generator(group.get(), g.get(), n.get(), cofactor.get()) == 1,
          "set generator");
    EC_GROUP_set_asn1_flag(group.get(), OPENSSL_EC_EXPLICIT_CURVE);
    check(EC_GROUP_check(group.get(), ctx.get()) == 1, "EC_GROUP_check");
    return group;
}

inline std::vector<unsigned char> compressed(const EC_GROUP *group,
                                             const EC_POINT *p,
                                             BN_CTX *ctx)
{
    std::vector<unsigned char> bytes(65);
    check(EC_POINT_point2oct(group,
                             p,
                             POINT_CONVERSION_COMPRESSED,
                             bytes.data(),
                             bytes.size(),
                             ctx) == 65,
          "invalid point");
    return bytes;
}

inline Point read_compressed(const EC_GROUP *group,
                             const std::vector<unsigned char> &bytes,
                             BN_CTX *ctx)
{
    check(bytes.size() == 65 && (bytes[0] == 2 || bytes[0] == 3),
          "invalid compressed encoding");
    Point point = new_point(group);
    check(EC_POINT_oct2point(group, point.get(), bytes.data(), bytes.size(), ctx) == 1 &&
              EC_POINT_is_at_infinity(group, point.get()) == 0 &&
              EC_POINT_is_on_curve(group, point.get(), ctx) == 1 &&
              compressed(group, point.get(), ctx) == bytes,
          "invalid compressed point");
    return point;
}
} // namespace qsecp512k1

#endif /* LIBQSECP512K1_QSECP512K1_HPP */
