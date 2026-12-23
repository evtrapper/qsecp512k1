/*
 * tests.cpp
 *
 * Signature, agreement, compatibility and concurrency tests.
 */

#include "verify_public.hpp"

#include <future>
#include <random>
#include "curve512.hpp"

#include <algorithm>
#include <openssl/hmac.h>
#include <openssl/bn.h>
#include <iostream>
#include <stdexcept>
#include <string_view>
#include <type_traits>
#include <utility>

using namespace curve512;

namespace curve512::detail
{
Signature sign_scalar(const BIGNUM *, Input, const Auxiliary &);
}

namespace
{
static_assert(!std::is_copy_constructible_v<AgreementKey> &&
              !std::is_copy_constructible_v<SchnorrKey> &&
              !std::is_copy_constructible_v<EcdsaKey> &&
              !std::is_copy_constructible_v<SharedKey>);

void require(bool b, const char *s)
{
    if (!b)
    {
        throw std::runtime_error(s);
    }
}

template <class F>
void reject(F f)
{
    try
    {
        f();
    }
    catch (const std::runtime_error &)
    {
        return;
    }
    throw std::runtime_error("expected rejection");
}

XOnly hex(std::string_view s)
{
    XOnly out{};
    constexpr std::string_view digits = "0123456789abcdef";
    require(s.size() == 128, "hex length");
    for (size_t i = 0; i < 64; ++i)
    {
        auto a = digits.find(s[i * 2]), b = digits.find(s[i * 2 + 1]);
        require(a < 16 && b < 16, "hex byte");
        out[i] = static_cast<Byte>(16 * a + b);
    }

    return out;
}

std::vector<Byte> unhex(std::string_view text)
{
    require(text.size() % 2 == 0, "hex length");
    std::vector<Byte> out(text.size() / 2);
    constexpr std::string_view alphabet = "0123456789abcdef";
    for (size_t j = 0; j < out.size(); ++j)
    {
        size_t hi = alphabet.find(text[2 * j]), lo = alphabet.find(text[2 * j + 1]);
        require(hi < 16 && lo < 16, "hex alphabet");
        out[j] = static_cast<Byte>(hi * 16 + lo);
    }

    return out;
}

void known_answers()
{
    struct Row
    {
        std::string_view scalar, aux, msg, pub, sig;
    };

    constexpr Row rows[] = {
#include "schnorr512_vectors.inc"
    };
    static_assert(std::size(rows) == 12);
    for (const auto &row : rows)
    {
        auto d = hex(row.scalar), a = hex(row.aux), pk = hex(row.pub);
        auto msg = unhex(row.msg), expected = unhex(row.sig);
        std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> key(BN_bin2bn(d.data(), 64, nullptr),
                                                              BN_clear_free);
        require(bool(key), "fixture key");
        auto sig = curve512::detail::sign_scalar(key.get(), msg, a);
        require(std::ranges::equal(sig, expected), "known signature");
        require(verify_schnorr(pk, msg, expected) && !verify_schnorr_v3(pk, msg, expected) &&
                    !verify_schnorr_v4(pk, msg, expected),
                "format separation");
    }
    require(rows[0].sig == rows[1].sig && rows[2].sig == rows[3].sig,
            "opposite key normalization");
    auto sig = unhex(rows[0].sig);
    auto pub = hex(rows[0].pub);
    auto p = hex("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                 "fffffffffffffffffffffffffffffffffffffffffffffffeffffffffffbcc9c3");
    auto n = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                 "69ec6fc3772e851948fbc8b385ef3679802422c6d486bfb974ea2fbb99fc376d");
    require(!verify_schnorr(p, {}, sig), "x=p");
    std::copy(n.begin(), n.end(), sig.begin() + 64);
    require(!verify_schnorr(pub, {}, sig), "s=n");
    sig = unhex(rows[0].sig);
    std::copy(p.begin(), p.end(), sig.begin());
    require(!verify_schnorr(pub, {}, sig), "r=p");
    for (const auto &invalid : {XOnly{}, n})
    {
        std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> k(
            BN_bin2bn(invalid.data(), 64, nullptr),
            BN_clear_free);
        reject(
            [&]
            {
                curve512::detail::sign_scalar(k.get(), {}, Auxiliary{});
            });
    }

    SchnorrKey key;
    Auxiliary aux{};
    auto one = key.sign_with_aux({}, aux);
    require(one == key.sign_with_aux({}, aux), "repeatability");
    aux.back() = 1;
    auto two = key.sign_with_aux({}, aux);
    require(one != two && verify_schnorr(key.public_key(), {}, two), "auxiliary binding");
    auto fresh = key.sign({});
    require(fresh != key.sign({}) && verify_schnorr(key.public_key(), {}, fresh),
            "fresh auxiliary data");
    std::cout
        << "PASS  12 Schnorr512 vectors, parity, bounds, auxiliary inputs and version separation\n";
}

void previous()
{
    struct Row
    {
        std::string_view scalar, aux, msg, pub, sig;
    };

    constexpr Row old[] = {
#include "reference/v4_vectors.inc"
    };
    static_assert(std::size(old) == 12);
    for (const auto &row : old)
    {
        auto pk = hex(row.pub);
        auto msg = unhex(row.msg), sig = unhex(row.sig);
        require(verify_schnorr_v4(pk, msg, sig), "v4 compatibility");
        require(!verify_schnorr(pk, msg, sig) && !verify_schnorr_v3(pk, msg, sig),
                "v4 isolation");
    }
    std::cout << "PASS  All 12 archived v4 signatures verified only in v4 mode\n";
}

void fixed()
{
    // Public algebra check with P=R=G and s=1+e. No signing nonce input.
    XOnly pk{};
    pk.back() = 1;
    Signature proof{};
    proof[63] = 1;
    auto response = hex("4e533ab5838391fda7bc0a78695e859a209f362a2d43c9c4bdde5a89559763cf"
                        "3c30ff830bc54aa652dedb3c084b0a2f33b069f50e72bac9d1ded4af93a5437c");
    std::copy(response.begin(), response.end(), proof.begin() + 64);
    constexpr std::string_view text = "curve512 test";
    Input msg(reinterpret_cast<const Byte *>(text.data()), text.size());
    require(verify_schnorr_v3(pk, msg, proof) && !verify_schnorr_v4(pk, msg, proof) &&
                !verify_schnorr(pk, msg, proof),
            "legacy separation");
    auto n = hex("fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
                 "7b177b2b4749122572292dee30b0c9d7c4f6f17902c6f0c95fbaab508736a03b");
    std::copy(n.begin(), n.end(), proof.begin() + 64);
    require(!verify_schnorr_v3(pk, msg, proof), "s=n");
    std::fill(proof.begin() + 64, proof.end(), 0);
    require(!verify_schnorr_v3(pk, msg, proof), "s=0");
    std::cout << "PASS  Legacy v3 Schnorr vector and scalar bounds\n";
}

void signing()
{
    SchnorrKey sk, alternate;
    EcdsaKey ek;
    auto pk = sk.public_key();
    auto ec = ek.public_key();
    for (size_t size : {0, 1, 63, 64, 65, 127, 128, 129, 1024, 65536})
    {
        std::vector<Byte> msg(size);
        for (size_t i = 0; i < size; ++i)
        {
            msg[i] = static_cast<Byte>(i);
        }
        auto s = sk.sign(msg);
        auto d = ek.sign(msg);
        require(verify_schnorr(pk, msg, s) && verify_ecdsa(ec, msg, d), "round trip");
        require(!verify_schnorr(alternate.public_key(), msg, s), "wrong public key");
        msg.push_back(42);
        require(!verify_schnorr(pk, msg, s) && !verify_ecdsa(ec, msg, d), "message mismatch");
        msg.pop_back();
        s[23] ^= 1;
        require(!verify_schnorr(pk, msg, s), "R mismatch");
        s[23] ^= 1;
        s.back() ^= 1;
        require(!verify_schnorr(pk, msg, s), "s mismatch");
    }
    auto s = sk.sign({});
    require(!verify_schnorr(pk, {}, Input(s).first(127)) &&
                !verify_schnorr(Input(pk).first(63), {}, s),
            "length");
    XOnly invalid{};
    invalid.fill(255);
    require(!verify_schnorr(invalid, {}, s), "invalid public x");
    std::copy(invalid.begin(), invalid.end(), s.begin());
    require(!verify_schnorr(pk, {}, s), "invalid nonce x");
    auto moved = std::move(sk);
    reject(
        [&]
        {
            sk.sign({});
        });
    require(verify_schnorr(pk, {}, moved.sign({})), "move");
    std::cout
        << "PASS  Schnorr and ECDSA binary cases, altered messages, keys, signatures and lengths\n";
}

XOnly hmac(Input key, Input bytes)
{
    unsigned len = 0;
    XOnly out{};
    require(HMAC(EVP_sha512(),
                 key.data(),
                 static_cast<int>(key.size()),
                 bytes.data(),
                 bytes.size(),
                 out.data(),
                 &len) &&
                len == 64,
            "HMAC reference");
    return out;
}

void reference_agreement()
{
    // Public fixture only. For peer G the ECDH X coordinate equals the
    // local public X. Independently form HKDF extract and expand via HMAC.
    AgreementKey local;
    PublicKey gen{};
    gen[0] = 2;
    auto gx = hex(
        "e936040319711f3effa3ece2262425bfec3b666e68cb2b8df1215b1b59e7b0b51efe32e6038ae61cce3050e9cec3c47d980e572318cf7912f75d0bafda7c4b8e");
    std::copy(gx.begin(), gx.end(), gen.begin() + 1);
    std::array<Byte, 3> context{11, 0, 22};
    auto result = local.derive(gen, context);
    auto point = local.public_key();
    constexpr std::string_view salt = "secp512k1-v5/ECDH-HKDF-SHA512/v1";
    auto prk = hmac(Input(reinterpret_cast<const Byte *>(salt.data()), salt.size()),
                    Input(point).subspan(1));
    std::array<Byte, 134> info{};
    std::copy(std::min(gen, point).begin(), std::min(gen, point).end(), info.begin());
    std::copy(std::max(gen, point).begin(), std::max(gen, point).end(), info.begin() + 65);
    std::copy(context.begin(), context.end(), info.begin() + 130);
    info.back() = 1;
    auto expected = hmac(prk, info);
    require(std::ranges::equal(result.bytes(), Input(expected).first(32)),
            "reference agreement");
    std::cout << "PASS  Public generator fixture and independent HMAC expansion\n";
}

void agreement()
{
    std::array<Byte, 4> label{0, 1, 2, 3};
    for (int trial = 0; trial < 8; ++trial)
    {
        AgreementKey first, second, third;
        auto p = first.public_key(), q = second.public_key();
        auto a = first.derive(q, label), b = second.derive(p, label);
        require(a.equals(b) && a.bytes().size() == 32, "agreement");
        require(!a.equals(first.derive(third.public_key(), label)), "third key");
        label[0] ^= 1;
        require(!a.equals(first.derive(q, label)), "context");
        reject(
            [&]
            {
                first.derive(p, label);
            });
        reject(
            [&]
            {
                first.derive(q, {});
            });
        reject(
            [&]
            {
                first.derive(q, std::array<Byte, 513>{});
            });
        reject(
            [&]
            {
                first.derive(Input(q).first(64), label);
            });
        q.fill(0);
        q[0] = 2;
        reject(
            [&]
            {
                first.derive(q, label);
            });
        q.fill(255);
        q[0] = 3;
        reject(
            [&]
            {
                first.derive(q, label);
            });
        auto moved = std::move(b);
        require(moved.equals(a), "shared output move");
        require(std::ranges::all_of(b.bytes(),
                                    [](Byte v)
                                    {
                                        return v == 0;
                                    }),
                "moved buffer");
    }
    std::cout
        << "PASS  Eight ECDH trials, peer and context binding, invalid inputs and moves\n";
}
} // namespace

void public_math()
{
    using namespace qsecp512k1;
    auto *g = support::checked_group();
    Context ctx(BN_CTX_new(), BN_CTX_free);
    auto *c = ctx.get();
    auto q = new_point(g), want = new_point(g), got = new_point(g);
    auto a = hex_integer("D9512"), b = hex_integer("1");
    require(c && EC_POINT_mul(g, q.get(), a.get(), nullptr, nullptr, c) == 1, "base fixture");
    public_verify::Table table(g, q.get(), c);
    auto compare = [&]
    {
        table.evaluate(g, got.get(), a.get(), b.get(), c);
        require(EC_POINT_mul(g, want.get(), a.get(), q.get(), b.get(), c) == 1 &&
                    EC_POINT_cmp(g, want.get(), got.get(), c) == 0,
                "public table equation");
        public_verify::rotating(g, got.get(), a.get(), q.get(), b.get(), c);
        require(EC_POINT_cmp(g, want.get(), got.get(), c) == 0, "rotating public equation");
    };
    auto *n = EC_GROUP_get0_order(g);
    require(BN_sub(a.get(), n, a.get()) == 1, "opposite point");
    compare();
    require(EC_POINT_is_at_infinity(g, got.get()) == 1, "cancellation");
    BN_zero(a.get());
    BN_zero(b.get());
    compare();
    require(BN_copy(a.get(), n) && BN_copy(b.get(), n) && BN_sub_word(b.get(), 1), "order");
    compare();
    for (int j = 0; j < 512; ++j)
    {
        BN_zero(a.get());
        BN_zero(b.get());
        require(BN_set_bit(a.get(), j) && BN_set_bit(b.get(), 511 - j), "basis");
        compare();
    }
    std::array<Byte, 64> buf{};
    std::mt19937 engine(512);
    for (int j = 0; j < 64; ++j)
    {
        for (auto *v : {a.get(), b.get()})
        {
            for (auto &octet : buf)
            {
                octet = static_cast<Byte>(engine());
            }

            if (!j)
            {
                buf.fill(255);
            }
            require(BN_bin2bn(buf.data(), 64, v) != nullptr, "full width");
        }
        compare();
    }
    std::cout
        << "PASS  579 equations each for repeated and rotating verification against EC_POINT_mul\n";
}

void rotating_signatures()
{
    // Exercise the OpenSSL EVP signer directly, independently of the library signer.
    auto provider_sign = [](EVP_PKEY *key, Input m)
    {
        support::Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        require(ctx && EVP_DigestSignInit_ex(ctx.get(),
                                             nullptr,
                                             "SHA512",
                                             nullptr,
                                             nullptr,
                                             key,
                                             nullptr) == 1,
                "EVP test signer init");
        size_t n = 0;
        require(EVP_DigestSign(ctx.get(), nullptr, &n, m.data(), m.size()) == 1 && n > 0 &&
                    n <= 137,
                "EVP test signer length");
        support::Bytes der(n);
        require(EVP_DigestSign(ctx.get(), der.data(), &n, m.data(), m.size()) == 1,
                "EVP test signer");
        der.resize(n);
        return der;
    };

    struct Case
    {
        PublicKey ours{}, provider{};
        XOnly schnorr{};
        support::Bytes message, first, second, external;
        Signature sig{};
    };

    std::array<Case, 32> cases{};
    for (size_t i = 0; i < cases.size(); ++i)
    {
        auto &t = cases[i];
        t.message.resize(i + 1 == cases.size() ? 1024u * 1024u : i * 37u);
        for (size_t j = 0; j < t.message.size(); ++j)
        {
            t.message[j] = static_cast<Byte>(i * 31 + j);
        }

        EcdsaKey local;
        t.ours = local.public_key();
        t.first = local.sign(t.message);
        t.second = local.sign(t.message);
        require(t.first != t.second, "fresh ECDSA signatures");
        support::Bytes wire(t.ours.begin(), t.ours.end());
        auto imported = support::import_domain(&wire);
        require(support::verify_message(imported.get(), t.message, t.first) &&
                    support::verify_message(imported.get(), t.message, t.second),
                "EVP checks both signatures");
        auto other = support::fresh(support::checked_parameters());
        auto compressed = support::public_bytes(other.get());
        require(compressed.size() == t.provider.size(), "EVP point length");
        std::copy(compressed.begin(), compressed.end(), t.provider.begin());
        t.external = provider_sign(other.get(), t.message);
        SchnorrKey signer;
        t.schnorr = signer.public_key();
        t.sig = signer.sign(t.message);
    }
    auto check_case = [](const Case &t)
    {
        require(verify_ecdsa(t.ours, t.message, t.first) &&
                    verify_ecdsa(t.provider, t.message, t.external) &&
                    verify_ecdsa(t.ours, t.message, t.second) &&
                    verify_schnorr(t.schnorr, t.message, t.sig),
                "rotating signature check");
    };
    auto warm_first = [&]
    {
        const auto &t = cases.front();
        for (int j = 0; j < 6; ++j)
        {
            require(verify_ecdsa(t.ours, t.message, t.first) &&
                        verify_schnorr(t.schnorr, t.message, t.sig),
                    "first key across rotation");
        }
    };
    warm_first();
    for (size_t i = 0; i < cases.size(); ++i)
    {
        const auto &t = cases[i];
        const auto &next = cases[(i + 1) % cases.size()];
        check_case(t);
        require(!verify_ecdsa(next.ours, t.message, t.first) &&
                    !verify_schnorr(next.schnorr, t.message, t.sig),
                "wrong rotating key");
        auto m = t.message;
        m.push_back(0);
        require(!verify_ecdsa(t.ours, m, t.first) && !verify_ecdsa(t.provider, m, t.external) &&
                    !verify_schnorr(t.schnorr, m, t.sig),
                "rotating message rejection");
        auto bad = t.first;
        bad.back() ^= 1;
        auto sig = t.sig;
        sig.back() ^= 1;
        require(!verify_ecdsa(t.ours, t.message, bad) &&
                    !verify_schnorr(t.schnorr, t.message, sig),
                "rotating signature rejection");
        auto point = t.ours;
        point[0] = 4;
        require(!verify_ecdsa(point, t.message, t.first), "bad point prefix");
        point.fill(255);
        point[0] = 2;
        require(!verify_ecdsa(point, t.message, t.first) &&
                    !verify_ecdsa(Input(t.ours).first(64), t.message, t.first),
                "bad point encoding");
        bad = t.external;
        bad.push_back(0);
        require(!verify_ecdsa(t.provider, t.message, bad) &&
                    !verify_ecdsa(t.ours, t.message, Input(t.first).first(t.first.size() - 1)),
                "bad DER length");
    }
    warm_first();
    std::cout
        << "PASS  32 rotating key sets, 64 fresh ECDSA signatures verified by EVP, 32 EVP signatures, empty to 1 MiB\n";
}

void warm()
{
    EcdsaKey e, other;
    SchnorrKey s, alt;
    auto ep = e.public_key();
    auto pk = s.public_key();
    support::Bytes wire(ep.begin(), ep.end());
    auto ref = support::import_domain(&wire);
    for (int i = 0; i < 24; ++i)
    {
        std::vector<Byte> m(i * 13, static_cast<Byte>(i));
        auto der = e.sign(m);
        auto sig = s.sign(m);
        auto agree = [&](bool expected)
        {
            require(support::verify_message(ref.get(), m, der) == expected &&
                        verify_ecdsa(ep, m, der) == expected,
                    "provider agreement");
            require(verify_schnorr(pk, m, sig) == expected, "repeated Schnorr");
        };
        agree(true);
        m.push_back(7);
        agree(false);
        m.pop_back();
        der.back() ^= 1;
        sig.back() ^= 1;
        agree(false);
        der.back() ^= 1;
        sig.back() ^= 1;
        if (i == 12)
        {
            require(!verify_ecdsa(other.public_key(), m, der) &&
                        !verify_schnorr(alt.public_key(), m, sig),
                    "switch key");
            auto flipped = ep;
            flipped[0] ^= 1;
            require(!verify_ecdsa(flipped, m, der), "compressed parity");
            agree(true);
        }
    }

    AgreementKey a, b, c;
    std::array<Byte, 2> label{19, 5};
    auto x = a.derive(b.public_key(), label), y = c.derive(b.public_key(), label);
    require(!x.equals(y) && y.equals(b.derive(c.public_key(), label)) &&
                x.equals(b.derive(a.public_key(), label)),
            "local key binding");
}

void concurrency()
{
    std::array<std::future<void>, 4> threads;
    for (auto &t : threads)
    {
        t = std::async(std::launch::async, warm);
    }

    for (auto &t : threads)
    {
        t.get();
    }
    std::cout
        << "PASS  Four simultaneous workers, repeated and changed keys, altered messages and responses, EVP agreement\n";
}
int main()
try
{
    fixed();
    previous();
    known_answers();
    signing();
    reference_agreement();
    agreement();
    public_math();
    rotating_signatures();
    concurrency();
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    return 1;
}
