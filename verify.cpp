/*****************************************************************************
 *
 *  verify.cpp
 *
 *  Verify the parameter record and reproduce the public fixtures.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "qsecp512k1.hpp"

#include <openssl/pem.h>
#include <openssl/err.h>
#include <algorithm>
#include <compare>
#include <cstdint>
#include <iostream>
#include <sstream>
#include <fstream>
#include <optional>
#include <utility>

using namespace qsecp512k1;

namespace
{
// Public inputs only. Affine arithmetic uses checked inversions so the
// certificate proof can be reduced modulo any prime divisor of m.
Context owned_ctx(BN_CTX_new(), BN_CTX_free);
BN_CTX *ctx = owned_ctx.get();

struct Z
{
    Integer i;

    Z() : i(BN_new(), BN_free)
    {
        check(bool(i), "BN_new");
    }

    Z(unsigned long v) : Z()
    {
        check(BN_set_word(raw(), v) == 1, "BN_set_word");
    }

    explicit Z(const std::string &s) : i(hex_integer(s))
    {
    }

    Z(const Z &z) : i(BN_dup(z.raw()), BN_free)
    {
        check(bool(i), "BN_dup");
    }

    Z(Z &&) = default;

    Z &operator=(Z z)
    {
        i.swap(z.i);
        return *this;
    }

    BIGNUM *raw() const
    {
        return i.get();
    }

    std::string hex(size_t width = 0) const
    {
        char *h = BN_bn2hex(raw());
        check(h != nullptr, "BN_bn2hex");
        std::string s(h);
        OPENSSL_free(h);
        if (s.size() < width)
        {
            s.insert(0, width - s.size(), '0');
        }

        return s;
    }

    bool operator==(const Z &z) const
    {
        return BN_cmp(raw(), z.raw()) == 0;
    }

    auto operator<=>(const Z &z) const
    {
        return BN_cmp(raw(), z.raw()) <=> 0;
    }

    Z operator+(const Z &z) const
    {
        Z r;
        check(BN_add(r.raw(), raw(), z.raw()), "add");
        return r;
    }

    Z operator-(const Z &z) const
    {
        Z r;
        check(BN_sub(r.raw(), raw(), z.raw()), "sub");
        return r;
    }

    Z operator*(const Z &z) const
    {
        Z r;
        check(BN_mul(r.raw(), raw(), z.raw(), ctx), "mul");
        return r;
    }

    Z operator/(const Z &z) const
    {
        Z r;
        check(BN_div(r.raw(), nullptr, raw(), z.raw(), ctx), "div");
        return r;
    }

    Z operator%(const Z &z) const
    {
        Z r;
        check(BN_nnmod(r.raw(), raw(), z.raw(), ctx), "mod");
        return r;
    }

    Z operator<<(int shift) const
    {
        Z r;
        check(BN_lshift(r.raw(), raw(), shift), "shift");
        return r;
    }

    Z powmod(const Z &e, const Z &p) const
    {
        Z r;
        check(BN_mod_exp(r.raw(), raw(), e.raw(), p.raw(), ctx), "mod exp");
        return r;
    }

    Z inverse(const Z &p) const
    {
        Z r;
        check(BN_mod_inverse(r.raw(), raw(), p.raw(), ctx) != nullptr,
              "nonunit");
        check((r * (*this)) % p == 1, "inverse check");
        return r;
    }
};

const Z P(field_hex), N(order_hex), Y(gy_hex), top = Z(1) << 512;

struct XY
{
    Z x, y;
    bool operator==(const XY &) const = default;
};

typedef std::optional<XY> Affine;

struct Curve
{
    Z m, a, b;

    bool contains(const XY &u) const
    {
        auto &[x, y] = u;
        return x >= 0 && x < m && y >= 0 && y < m &&
               (y * y - x * x * x - a * x - b) % m == 0;
    }

    Affine add(const Affine &u, const Affine &v) const
    {
        if (!u)
        {
            return v;
        }

        if (!v)
        {
            return u;
        }
        auto &[x, y] = *u;
        auto &[s, t] = *v;
        Z slope;
        if (x == s)
        {
            if ((y + t) % m == 0)
            {
                return {};
            }
            check(y == t, "ambiguous addition");
            slope = ((Z(3) * x * x + a) * (Z(2) * y % m).inverse(m)) % m;
        }
        else
        {
            slope = ((t - y) * ((s - x) % m).inverse(m)) % m;
        }
        Z X = (slope * slope - x - s) % m;
        return XY{X, (slope * (x - X) - y) % m};
    }

    Affine mul(const Z &k, const XY &base) const
    {
        Affine r;
        for (int j = BN_num_bits(k.raw()) - 1; j >= 0; --j)
        {
            r = add(r, r);
            if (BN_is_bit_set(k.raw(), j))
            {
                r = add(r, base);
            }
        }

        return r;
    }
};

const Curve E{P, 0, 7};
const XY G{Z(gx_hex), Y}, H{Z(hx_hex), Z(hy_hex)};
constexpr char certificate[] =
#include "proof.inc"
    ;

struct Step
{
    Z m, q, a, b, x, y;
};

std::vector<Step> load_proof()
{
    std::istringstream in(certificate);
    std::string m, q, a, b, x, y;
    std::vector<Step> steps;
    while (in >> m)
    {
        check(bool(in >> q >> a >> b >> x >> y), "incomplete proof");
        steps.push_back({Z(m), Z(q), Z(a), Z(b), Z(x), Z(y)});
    }

    return steps;
}

void verify(const std::vector<Step> &steps)
{
    check(!steps.empty() && steps.front().m == P && steps.front().q == N,
          "wrong proof targets");
    auto &root = steps.front();
    check(root.a == 0 && root.b == 7 && root.x == G.x && root.y == G.y,
          "wrong root domain");
    Z known = steps.back().q;
    check(known >= 2 && BN_num_bits(known.raw()) <= 32, "terminal range");
    uint64_t v = BN_get_word(known.raw());
    for (uint64_t i = 2; i * i <= v; ++i)
    {
        check(v % i != 0, "composite terminal");
    }

    for (auto it = steps.rbegin(); it != steps.rend(); ++it)
    {
        auto &[m, q, a, b, x, y] = *it;
        check(q == known && q < m && m > 64 && (q - 1) * (q - 1) > Z(4) * m,
              "certificate link or bound");
        check(a < m && b < m && a >= 0 && b >= 0, "coefficient range");
        (Z(6) * (Z(4) * a * a * a + Z(27) * b * b) % m).inverse(m);
        Curve curve{m, a, b};
        XY base{x, y};
        check(curve.contains(base), "off-curve witness");
        check(!curve.mul(q, base), "order witness");
        known = m;
    }
    check(known == P && N < top && N > top / 2 &&
              P == top - (Z(1) << 64) - 4404797,
          "domain size");
    Z delta = N + N - P - 1;
    check(delta > 0 && delta * delta > Z(4) * P, "Hasse upper bound");
    check(Y % 2 == 0, "generator parity");
}

// Select between the two roots using the parity of the doubled point.
// The 166-bit abscissa is never incremented or otherwise adjusted.
std::optional<std::pair<XY, XY>> derive(const Z &p)
{
    Z x(hx_hex), rhs = (x * x * x + 7) % p, y = rhs.powmod((p + 1) / 4, p);
    if (y * y % p != rhs || y == 0)
    {
        return {};
    }
    const Curve curve{p, 0, 7};
    XY h{x, y};
    auto g = curve.add(h, h);
    check(g && curve.contains(*g), "doubling H");
    if (g->y % 2 == 1)
    {
        h.y = p - h.y;
        g->y = p - g->y;
    }

    return std::pair{h, *g};
}

void verify_origin()
{
    const Z wanted("3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63");
    check(H.x == wanted && H.y % 2 == 0 && BN_num_bits(H.x.raw()) == 166,
          "wrong half-generator X");
    const Z oldp = top - (Z(1) << 64) - 428393;
    check((wanted * wanted * wanted + 7).powmod((oldp - 1) / 2, oldp) ==
              oldp - 1,
          "v4 incompatibility");
    auto both = derive(P);
    check(both && both->first == H && both->second == G && E.contains(H),
          "derivation");
    check(E.add(H, H) == G && E.mul((N + 1) / 2, G) == H,
          "forward and reverse doubling");
    check(!E.mul(N, H), "nH must be infinity");
    std::cout
        << "PASS  Exact 166-bit X, v4 nonresidue, G = 2H, [(n+1)/2]G = H, nH = infinity\n";
}

// Only compare public parameters. Test both possible Y parities on each
// reference curve, since an abscissa alone does not specify a point.
void verify_family()
{
    for (int id : {NID_secp224k1, NID_secp256k1})
    {
        Group ref(EC_GROUP_new_by_curve_name(id), EC_GROUP_free);
        check(bool(ref), "missing reference curve");
        auto h = new_point(ref.get()), out = new_point(ref.get());
        int matches = 0, root = -1;
        for (int bit : {0, 1})
        {
            check(EC_POINT_set_compressed_coordinates(
                      ref.get(), h.get(), H.x.raw(), bit, ctx) == 1 &&
                      EC_POINT_is_on_curve(ref.get(), h.get(), ctx) == 1 &&
                      EC_POINT_dbl(ref.get(), out.get(), h.get(), ctx) == 1,
                  "reference half-generator");
            int cmp = EC_POINT_cmp(ref.get(), out.get(),
                                   EC_GROUP_get0_generator(ref.get()), ctx);
            check(cmp >= 0, "reference point comparison");
            if (cmp == 0)
            {
                ++matches;
                root = bit;
            }
        }
        check(matches == 1 && root == 0,
              "shared abscissa does not reproduce reference generator");
        std::cout << "PASS  "
                  << (id == NID_secp224k1 ? "secp224k1" : "secp256k1")
                  << " 2H = published G with shared Hx and "
                  << (root ? "odd" : "even") << " Hy\n";
    }
}

Z isqrt(const Z &n)
{
    if (n < 2)
    {
        return n;
    }
    Z x = Z(1) << ((BN_num_bits(n.raw()) + 1) / 2);
    for (;;)
    {
        Z y = (x + n / x) / 2;
        if (y >= x)
        {
            return x;
        }
        x = y;
    }
}

// Replay the candidate selection. The certificate above proves primality
// independently of the probabilistic screens used to select candidates.
bool screen(const Z &v)
{
    ERR_clear_error();
    int ok = BN_check_prime(v.raw(), ctx, nullptr);
    check(!ERR_peek_error() && ok >= 0, "BN_check_prime");
    return ok == 1;
}

void replay()
{
    unsigned count = 0;
    for (unsigned c = 5; c <= 4404797; c += 12)
    {
        Z p = top - (Z(1) << 64) - c;
        if (!screen(p))
        {
            continue;
        }
        ++count;
        if (Z(7).powmod((p - 1) / 2, p) != p - 1 ||
            Z(7).powmod((p - 1) / 3, p) == 1)
        {
            continue;
        }
        Z u = p, r = (p - 3).powmod((p + 1) / 4, p);
        while (r * r > p)
        {
            Z rem = u % r;
            u = r;
            r = rem;
        }
        Z s = isqrt((p - r * r) / 3);
        check(r * r + Z(3) * s * s == p, "norm representation");
        for (Z trace : {r + Z(3) * s, r - Z(3) * s})
        {
            if (trace < 0)
            {
                trace = Z(0) - trace;
            }
            Z n = p + 1 - trace;
            if (n >= top || n <= top / 2 || !screen(n))
            {
                continue;
            }
            auto points = derive(p);
            if (!points)
            {
                continue;
            }
            const auto &[h, g] = *points;
            if (Curve{p, 0, 7}.mul(n, g))
            {
                continue;
            }
            check(p == P && n == N && h == H && g == G,
                  "earlier candidate or different domain");
            std::cout << "PASS  Search replay   c = " << c << ", " << count
                      << " prime field candidates\n";
            return;
        }
    }
    throw std::runtime_error("search did not reproduce candidate");
}

template <class F>
void expect_failure(F test)
{
    try
    {
        test();
    }
    catch (const std::runtime_error &)
    {
        ERR_clear_error();
        return;
    }
    throw std::runtime_error("negative test was accepted");
}

void test_proof()
{
    auto steps = load_proof();
    verify(steps);
    std::cout << "PASS  " << steps.size()
              << " proof steps   p and n prime, #E(Fp) = n, h = 1\n";
    auto bad = steps;
    bad.back().q = 15;
    expect_failure(
        [&]
        {
            verify(bad);
        });
    bad = steps;
    bad.back().y = bad.back().y + 1;
    expect_failure(
        [&]
        {
            verify(bad);
        });
    bad = steps;
    bad.front().x = H.x;
    bad.front().y = H.y;
    expect_failure(
        [&]
        {
            verify(bad);
        });
    bad = steps;
    bad.pop_back();
    expect_failure(
        [&]
        {
            verify(bad);
        });
    bad = steps;
    bad.front().q = N - 2;
    expect_failure(
        [&]
        {
            verify(bad);
        });
    std::cout << "PASS  Five altered proofs rejected\n";
}

void crosscheck(const EC_GROUP *group, std::ostream *csv)
{
    const auto *base = EC_GROUP_get0_generator(group);
    auto point = new_point(group);
    auto a = hex_integer("0"), b = hex_integer("7");
    Group bare(EC_GROUP_new_curve_GFp(P.raw(), a.get(), b.get(), ctx),
               EC_GROUP_free);
    check(bool(bare), "bare curve");
    auto plain = new_point(bare.get()), out = new_point(bare.get());
    check(EC_POINT_set_affine_coordinates(bare.get(), plain.get(), G.x.raw(),
                                          Y.raw(), ctx) == 1,
          "bare generator");
    const Z scalars[] = {0,
                         1,
                         2,
                         3,
                         7,
                         17,
                         257,
                         65537,
                         (Z(1) << 255) + 37,
                         (Z(1) << 510) + 19,
                         N / 2,
                         (N + 1) / 2,
                         N - 2,
                         N - 1,
                         N,
                         N + 1};
    if (csv)
    {
        *csv << "scalar_hex,x_hex,y_hex,compressed_hex\n";
    }

    for (const Z &k : scalars)
    {
        auto v = E.mul(k, G);
        check(EC_POINT_mul(group, point.get(), k.raw(), nullptr, nullptr,
                           ctx) == 1,
              "generator multiplication");
        check(EC_POINT_mul(bare.get(), out.get(), nullptr, plain.get(), k.raw(),
                           ctx) == 1,
              "bare multiplication");
        check((!v) == (k == 0 || k == N), "infinity mismatch");
        if (!v)
        {
            check(EC_POINT_is_at_infinity(group, point.get()) == 1 &&
                      EC_POINT_is_at_infinity(bare.get(), out.get()) == 1,
                  "infinity");
            if (csv)
            {
                *csv << k.hex(128) << ",INF,INF,00\n";
            }
            continue;
        }
        check(E.contains(*v), "affine result");
        if (k == N - 1)
        {
            check(v->x == G.x && v->y == P - Y, "negative generator");
        }

        if (k == (N + 1) / 2)
        {
            check(*v == H, "half-generator recovery");
        }

        if (k == N + 1)
        {
            check(*v == G, "period");
        }

        for (auto [curve, result] :
             {std::pair{group, point.get()},
              std::pair{static_cast<const EC_GROUP *>(bare.get()), out.get()}})
        {
            Z x, y;
            check(EC_POINT_get_affine_coordinates(curve, result, x.raw(),
                                                  y.raw(), ctx) == 1 &&
                      x == v->x && y == v->y,
                  "coordinate mismatch");
        }
        auto buf = compressed(group, point.get(), ctx);
        auto parsed = read_compressed(group, buf, ctx);
        check(EC_POINT_cmp(group, point.get(), parsed.get(), ctx) == 0,
              "round trip");
        if (csv)
        {
            *csv << k.hex(128) << ',' << v->x.hex(128) << ',' << v->y.hex(128)
                 << ',' << (v->y % 2 == 0 ? "02" : "03") << v->x.hex(128)
                 << '\n';
        }
    }
    std::cout
        << "PASS  " << std::size(scalars)
        << " public scalar tests against OpenSSL with and without declared order\n";
    auto buf = compressed(group, base, ctx);
    Integer encoded_x(BN_bin2bn(buf.data() + 1, 64, nullptr), BN_free);
    check(buf.front() == 2 && encoded_x &&
              BN_cmp(encoded_x.get(), G.x.raw()) == 0,
          "unexpected G encoding");
    auto reject = [&](const auto &data)
    {
        expect_failure(
            [&]
            {
                read_compressed(group, data, ctx);
            });
    };
    buf[0] = 4;
    reject(buf);
    buf[0] = 2;
    std::fill(buf.begin() + 1, buf.end(), 0);
    reject(buf);
    check(BN_bn2binpad(P.raw(), buf.data() + 1, 64) == 64, "export p");
    reject(buf);
    buf.pop_back();
    reject(buf);
    reject(std::vector<unsigned char>{0});
    std::cout << "PASS  Compressed point round trips and five invalid inputs\n";
}

void write_params(const EC_GROUP *group)
{
    std::unique_ptr<BIO, decltype(&BIO_free)> file(
        BIO_new_file("qsecp512k1.pem", "wb"), BIO_free);
    int len = i2d_ECPKParameters(group, nullptr);
    check(len > 0, "DER size");
    std::vector<unsigned char> der(len);
    auto *cursor = der.data();
    check(i2d_ECPKParameters(group, &cursor) == len, "encode DER");
    check(file &&
              PEM_write_bio(file.get(), "EC PARAMETERS", "", der.data(), len) >
                  0 &&
              BIO_flush(file.get()) == 1,
          "write PEM");
    file.reset(BIO_new_file("qsecp512k1.pem", "rb"));
    check(bool(file), "read PEM");
    unsigned char *data = nullptr;
    long size = 0;
    check(PEM_bytes_read_bio(&data, &size, nullptr, "EC PARAMETERS", file.get(),
                             nullptr, nullptr) == 1,
          "decode PEM");
    const unsigned char *input = data;
    Group decoded(d2i_ECPKParameters(nullptr, &input, size), EC_GROUP_free);
    bool complete = input == data + size;
    OPENSSL_free(data);
    check(complete && size == len, "DER length");
    check(decoded && EC_GROUP_cmp(group, decoded.get(), ctx) == 0,
          "PEM mismatch");
    std::ofstream json("domain.json");
    json << "{\n  \"id\": \"qsecp512k1\",\n  \"status\": \"experimental\",\n"
         << "  \"p_hex\": \"" << P.hex() << "\",\n  \"a\": 0,\n  \"b\": 7,\n"
         << "  \"Hx_hex\": \"" << H.x.hex() << "\",\n  \"Hy_hex\": \""
         << H.y.hex(128) << "\",\n"
         << "  \"derivation\": \"G = 2H with even Gy\",\n"
         << "  \"Gx_hex\": \"" << G.x.hex(128) << "\",\n  \"Gy_hex\": \""
         << Y.hex(128) << "\",\n"
         << "  \"n_hex\": \"" << N.hex()
         << "\",\n  \"h\": 1,\n  \"trace_hex\": \"" << (P + 1 - N).hex()
         << "\"\n}\n";
    json.close();
    check(bool(json), "write JSON");
    std::cout
        << "PASS  Exported domain.json, vectors.csv and round-tripped qsecp512k1.pem\n";
}
} // namespace
int main(int argc, char **argv)
try
{
    bool search = false, save = false;
    for (int i = 1; i < argc; ++i)
    {
        std::string s = argv[i];
        if (s == "--replay")
        {
            search = true;
        }
        else if (s == "--export")
        {
            save = true;
        }
        else
        {
            throw std::runtime_error("usage: verify [--replay] [--export]");
        }
    }
    check(ctx != nullptr, "context");
    std::cout << "qsecp512k1   Experimental public parameters\n";
    test_proof();
    verify_origin();
    verify_family();
    auto group = make_group();
    std::ofstream csv;
    if (save)
    {
        csv.open("vectors.csv");
    }
    crosscheck(group.get(), save ? &csv : nullptr);
    if (save)
    {
        csv.close();
        check(bool(csv), "write CSV");
        write_params(group.get());
    }

    if (search)
    {
        replay();
    }
    std::cout << "All requested checks passed.\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    ERR_print_errors_fp(stderr);
    return 1;
}
