/*
 * curve512.cpp
 *
 * Key management, signature processing and key agreement.
 */

#include "curve512.hpp"
#include "evp_support.hpp"

#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <initializer_list>
#include <string_view>
#include <utility>
#include "verify_public.hpp"

#include <list>
#if defined(__SIZEOF_INT128__) && !defined(CURVE512_EVP_ONLY) && \
    !defined(CURVE512_NO_TABLES) && defined(__BYTE_ORDER__) &&   \
    __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#include "fast_sign.hpp"
#include "fast_keygen.hpp"
#define CURVE512_FIXED_BASE 1
#endif
namespace curve512
{
using namespace support;
using namespace qsecp512k1;

void detail::Destroy::operator()(EVP_PKEY *k) const noexcept
{
    EVP_PKEY_free(k);
}

namespace
{
typedef std::unique_ptr<BIGNUM, decltype(&BN_clear_free)> Secret;

Secret scalar(EVP_PKEY *key)
{
    BIGNUM *raw = nullptr;
    int ok = EVP_PKEY_get_bn_param(key, OSSL_PKEY_PARAM_PRIV_KEY, &raw);
    Secret result(raw, BN_clear_free);
    check(ok == 1 && result, "key scalar unavailable");
    BN_set_flags(result.get(), BN_FLG_CONSTTIME);
    return result;
}

detail::Handle generate()
{
#ifdef CURVE512_FIXED_BASE
    Key k = generate_fast();
#else
    Key k = fresh(checked_parameters());
#endif
    return detail::Handle(k.release());
}

PublicKey encode(EVP_PKEY *k)
{
    check(k != nullptr, "moved key");
    Bytes b = public_bytes(k);
    PublicKey out{};
    check(b.size() == out.size(), "public length");
    std::copy(b.begin(), b.end(), out.begin());
    return out;
}

Integer legacy_challenge(Input r, Input x, Input msg, const BIGNUM *n, BN_CTX *ctx)
{
    constexpr std::string_view tag = "EVTRAPPER-secp512k1-v1/Schnorr-SHA512/v1/challenge";
    Digest d(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    XOnly hash{};
    unsigned length = 0;
    check(d && EVP_DigestInit_ex(d.get(), EVP_sha512(), nullptr) == 1 &&
              EVP_DigestUpdate(d.get(), tag.data(), tag.size()) == 1 &&
              EVP_DigestUpdate(d.get(), r.data(), r.size()) == 1 &&
              EVP_DigestUpdate(d.get(), x.data(), x.size()) == 1 &&
              EVP_DigestUpdate(d.get(), msg.data(), msg.size()) == 1 &&
              EVP_DigestFinal_ex(d.get(), hash.data(), &length) == 1 && length == 64,
          "challenge digest");
    Integer e(BN_bin2bn(hash.data(), 64, nullptr), BN_free);
    check(e && BN_nnmod(e.get(), e.get(), n, ctx) == 1, "challenge reduction");
    return e;
}

Point decode(const EC_GROUP *group, Input b, BN_CTX *ctx)
{
    Point p = new_point(group);
    if (b.size() != 65 || (b[0] != 2 && b[0] != 3))
    {
        return Point(nullptr, EC_POINT_free);
    }

    if (EC_POINT_oct2point(group, p.get(), b.data(), b.size(), ctx) != 1 ||
        EC_POINT_is_at_infinity(group, p.get()) != 0 ||
        EC_POINT_is_on_curve(group, p.get(), ctx) != 1 ||
        !std::ranges::equal(compressed(group, p.get(), ctx), b))
    {
        ERR_clear_error();
        return Point(nullptr, EC_POINT_free);
    }

    return p;
}

// Bounded per-thread LRU. Only public key material is retained. Every
// call still hashes its input and evaluates the signature equation.
struct Verifier
{
    PublicKey encoded{};
    Point point{nullptr, EC_POINT_free};
    Key provider{nullptr, EVP_PKEY_free};
    unsigned hits = 0;
    std::unique_ptr<public_verify::Table> table;

    bool record(bool ok)
    {
        if (ok && hits < 4)
        {
            ++hits;
        }

        return ok;
    }
#ifdef CURVE512_FIXED_BASE
    fixed_base::Proj project(const BIGNUM *a, const BIGNUM *b, BN_CTX *c) const
    {
        const EC_GROUP *g = checked_group();
        return table ? table->project(g, a, b, c)
                     : public_verify::project_unseen(g, a, point.get(), b, c);
    }
#endif
    void equation(EC_POINT *dest, const BIGNUM *a, const BIGNUM *b, BN_CTX *c) const
    {
        const EC_GROUP *g = checked_group();
#ifdef CURVE512_NO_TABLES
        check(EC_POINT_mul(g, dest, a, point.get(), b, c) == 1, "verification equation");
#else
        if (table)
        {
            table->evaluate(g, dest, a, b, c);
        }
        else
        {
            public_verify::rotating(g, dest, a, point.get(), b, c);
        }
#endif
    }
};

struct PublicKeys
{
    std::list<Verifier> keys;

    Verifier *get(Input wire, BN_CTX *c, bool ecdsa = false)
    {
        const EC_GROUP *g = checked_group();
        for (std::list<Verifier>::iterator i = keys.begin(); i != keys.end(); ++i)
        {
            if (!std::ranges::equal(wire, i->encoded))
            {
                continue;
            }
            keys.splice(keys.begin(), keys, i);
#ifndef CURVE512_NO_TABLES
            if (i->hits == 4 && !i->table)
            {
                i->table = std::make_unique<public_verify::Table>(g, i->point.get(), c);
            }
#endif
            return &*i;
        }

        Point point = decode(g, wire, c);
        if (!point)
        {
            return nullptr;
        }

        Verifier next;
        if (ecdsa)
        {
            next.provider = import_point(point.get(), c);
        }
        next.point = std::move(point);
        std::copy(wire.begin(), wire.end(), next.encoded.begin());
        keys.push_front(std::move(next));
        if (keys.size() > 24)
        {
            keys.pop_back();
        }

        return &keys.front();
    }
};

struct RawSecret
{
    XOnly data{};

    ~RawSecret()
    {
        OPENSSL_cleanse(data.data(), data.size());
    }
};
} // namespace

namespace
{
constexpr std::string_view aux_tag = "secp512k1-v5/Schnorr512/v1/aux";
constexpr std::string_view nonce_tag = "secp512k1-v5/Schnorr512/v1/nonce";
constexpr std::string_view challenge_tag = "secp512k1-v5/Schnorr512/v1/challenge";

void tagged_hash(XOnly &result, std::string_view label, std::initializer_list<Input> fields)
{
    XOnly tag{};
    unsigned int count = 0;
    Digest ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    check(
        ctx &&
            EVP_Digest(label.data(), label.size(), tag.data(), &count, EVP_sha512(), nullptr) ==
                1 &&
            count == 64 && EVP_DigestInit_ex(ctx.get(), EVP_sha512(), nullptr) == 1,
        "tag hash");
    for (int i = 0; i < 2; ++i)
    {
        check(EVP_DigestUpdate(ctx.get(), tag.data(), 64) == 1, "tag prefix");
    }

    for (auto bytes : fields)
    {
        if (!bytes.empty())
        {
            check(EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) == 1, "hash bytes");
        }
    }
    check(EVP_DigestFinal_ex(ctx.get(), result.data(), &count) == 1 && count == 64,
          "tagged digest");
}

Integer challenge(Input r,
                  Input pk,
                  Input message,
                  const BIGNUM *order,
                  BN_CTX *ctx,
                  bool v4 = false)
{
    XOnly digest{};
    tagged_hash(digest,
                v4 ? "EVTRAPPER-secp512k1-v1/Schnorr512/v1/challenge" : challenge_tag,
                {r, pk, message});
    Integer e(BN_bin2bn(digest.data(), 64, nullptr), BN_free);
    check(e && BN_nnmod(e.get(), e.get(), order, ctx) == 1, "challenge reduction");
    return e;
}

Secret secure_bn()
{
    Secret r(BN_secure_new(), BN_clear_free);
    check(bool(r), "scalar allocation");
    BN_set_flags(r.get(), BN_FLG_CONSTTIME);
    return r;
}

// Select v or n-v across all 64 bytes. This does not certify constant-time
// behavior of the provider or of the surrounding big-number operations.
XOnly normalize(BIGNUM *v, const EC_GROUP *group, BN_CTX *ctx, const PublicKey *known = nullptr)
{
    PublicKey enc{};
    if (known)
    {
        enc = *known;
    }
    else
    {
#ifdef CURVE512_FIXED_BASE
        enc = fixed_base::compressed_base(v);
        (void)ctx;
#else
        std::unique_ptr<EC_POINT, decltype(&EC_POINT_clear_free)> q(EC_POINT_new(group),
                                                                    EC_POINT_clear_free);
        check(q && EC_POINT_mul(group, q.get(), v, nullptr, nullptr, ctx) == 1, "scalar point");
        check(EC_POINT_point2oct(group,
                                 q.get(),
                                 POINT_CONVERSION_COMPRESSED,
                                 enc.data(),
                                 enc.size(),
                                 ctx) == enc.size(),
              "normalize point");
#endif
    }

    Secret opposite = secure_bn();
    RawSecret a, b;
    check(BN_sub(opposite.get(), EC_GROUP_get0_order(group), v) == 1 &&
              BN_bn2binpad(v, a.data.data(), 64) == 64 &&
              BN_bn2binpad(opposite.get(), b.data.data(), 64) == 64,
          "parity inputs");
    const unsigned mask = 0u - static_cast<unsigned>(enc[0] & 1u);
    for (size_t i = 0; i < 64; ++i)
    {
        a.data[i] = static_cast<Byte>((a.data[i] & ~mask) | (b.data[i] & mask));
    }
    check(BN_bin2bn(a.data.data(), 64, v) != nullptr, "parity correction");
    XOnly x{};
    std::copy(enc.begin() + 1, enc.end(), x.begin());
    OPENSSL_cleanse(enc.data(), enc.size());
    return x;
}
} // namespace

namespace detail
{
// Internal path shared by generated keys and the published test fixtures.
static Signature sign_impl(const BIGNUM *input,
                           Input msg,
                           const Auxiliary &aux,
                           const PublicKey *pubkey)
{
    const EC_GROUP *g = checked_group();
    const BIGNUM *n = EC_GROUP_get0_order(g);
    Context ctx(BN_CTX_secure_new(), BN_CTX_free);
    check(ctx && input && !BN_is_negative(input) && !BN_is_zero(input) && BN_cmp(input, n) < 0,
          "scalar range");
    Secret d = secure_bn(), k = secure_bn(), s = secure_bn();
    check(BN_copy(d.get(), input) != nullptr, "copy key");
    XOnly pub = normalize(d.get(), g, ctx.get(), pubkey);
    RawSecret t, mask, random;
    check(BN_bn2binpad(d.get(), t.data.data(), 64) == 64, "secret encoding");
    tagged_hash(mask.data, aux_tag, {aux});
    for (size_t i = 0; i < 64; ++i)
    {
        t.data[i] ^= mask.data[i];
    }
    tagged_hash(random.data, nonce_tag, {t.data, pub, msg});
    check(BN_bin2bn(random.data.data(), 64, k.get()) &&
              BN_nnmod(k.get(), k.get(), n, ctx.get()) == 1 && !BN_is_zero(k.get()),
          "invalid nonce");
    XOnly rx = normalize(k.get(), g, ctx.get());
    Integer e = challenge(rx, pub, msg, n, ctx.get());
    check(BN_mod_mul(s.get(), e.get(), d.get(), n, ctx.get()) == 1 &&
              BN_mod_add(s.get(), s.get(), k.get(), n, ctx.get()) == 1,
          "response");
    Signature out{};
    std::copy(rx.begin(), rx.end(), out.begin());
    check(BN_bn2binpad(s.get(), out.data() + 64, 64) == 64, "response bytes");
    check(verify_schnorr(pub, msg, out), "signature self-check");
    return out;
}

Signature sign_scalar(const BIGNUM *input, Input msg, const Auxiliary &aux)
{
    return sign_impl(input, msg, aux, nullptr);
}
} // namespace detail

SchnorrKey::SchnorrKey() : key_(generate())
{
}

XOnly SchnorrKey::public_key() const
{
    PublicKey b = encode(key_.get());
    XOnly x{};
    std::copy(b.begin() + 1, b.end(), x.begin());
    return x;
}

Signature SchnorrKey::sign(Input msg) const
{
    RawSecret aux;
    check(RAND_priv_bytes(aux.data.data(), 64) == 1, "auxiliary randomness");
    return sign_with_aux(msg, aux.data);
}

Signature SchnorrKey::sign_with_aux(Input msg, const Auxiliary &aux) const
{
    check(bool(key_), "moved key");
    Secret priv = scalar(key_.get());
    // The provider independently checked this key pair at generation.
    const PublicKey pub = encode(key_.get());
    return detail::sign_impl(priv.get(), msg, aux, &pub);
}

// Explicit read-only compatibility. No legacy signing or automatic fallback.
namespace
{
enum class Profile
{
    v3,
    v4,
    current
};

Group previous_group(BN_CTX *ctx)
{
    Integer p = hex_integer(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFF97697");
    Integer n = hex_integer(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE7B177B2B4749122572292DEE30B0C9D7C4F6F17902C6F0C95FBAAB508736A03B");
    Integer x = hex_integer("1");
    Integer y = hex_integer(
        "2AB0C41E4E9CCFC97EEF333C277B35E87296E6115CD442066DFA2B110D9C45A2E12D38B9F7FA572246D983E7DF2F21DFE6FE7B7085A6CEC4223E653D4BEB9EDC");
    Group g = explicit_group(p.get(), n.get(), x.get(), y.get(), ctx);
    check(EC_GROUP_check(g.get(), ctx) == 1, "v3/v4 group");
    return g;
}
} // namespace

static bool verify_impl(Input pk, Input msg, Input sig, Profile version)
{
    const bool legacy = version == Profile::v3;
    if (pk.size() != 64 || sig.size() != 128)
    {
        return false;
    }

    Context c(BN_CTX_new(), BN_CTX_free);
    check(bool(c), "verification context");
    const EC_GROUP *g = checked_group();
    if (version != Profile::current)
    {
        static thread_local const Group old = previous_group(c.get());
        g = old.get();
    }
    const BIGNUM *n = EC_GROUP_get0_order(g);
    PublicKey b{};
    b[0] = 2;
    std::copy(pk.begin(), pk.end(), b.begin() + 1);
    static thread_local PublicKeys keys;
    Verifier *current = nullptr;
    Point previous(nullptr, EC_POINT_free);
    if (version == Profile::current)
    {
        current = keys.get(b, c.get());
        if (!current)
        {
            return false;
        }
    }
    else
    {
        previous = decode(g, b, c.get());
        if (!previous)
        {
            return false;
        }
    }

    Integer s(BN_bin2bn(sig.data() + 64, 64, nullptr), BN_free);
    check(bool(s), "response allocation");
    if ((legacy && BN_is_zero(s.get())) || BN_cmp(s.get(), n) >= 0)
    {
        return false;
    }

    Integer rx(BN_bin2bn(sig.data(), 64, nullptr), BN_free);
    check(bool(rx), "signature x");
    if (BN_cmp(rx.get(), EC_GROUP_get0_field(g)) >= 0)
    {
        return false;
    }

    Integer e = legacy ? legacy_challenge(sig.first(64), pk, msg, n, c.get())
                       : challenge(sig.first(64), pk, msg, n, c.get(), version == Profile::v4);
    if (legacy && BN_is_zero(e.get()))
    {
        return false;
    }
    check(BN_sub(e.get(), n, e.get()) == 1, "negative challenge");
#ifdef CURVE512_FIXED_BASE
    if (current)
    {
        const fixed_base::Proj result = current->project(s.get(), e.get(), c.get());
        return current->record(public_verify::matches_schnorr(g, result, rx.get(), c.get()));
    }
#endif
    Point r = new_point(g);
    if (current)
    {
        current->equation(r.get(), s.get(), e.get(), c.get());
    }
    else
    {
        check(EC_POINT_mul(g, r.get(), s.get(), previous.get(), e.get(), c.get()) == 1,
              "legacy Schnorr");
    }

    if (EC_POINT_is_at_infinity(g, r.get()) != 0)
    {
        return false;
    }
    std::vector<unsigned char> enc = compressed(g, r.get(), c.get());
    bool ok = enc[0] == 2 && std::equal(enc.begin() + 1, enc.end(), sig.begin());
    return current ? current->record(ok) : ok;
}

bool verify_schnorr(Input pk, Input msg, Input sig)
{
    return verify_impl(pk, msg, sig, Profile::current);
}

bool verify_schnorr_v4(Input pk, Input msg, Input sig)
{
    return verify_impl(pk, msg, sig, Profile::v4);
}

bool verify_schnorr_v3(Input pk, Input msg, Input sig)
{
    return verify_impl(pk, msg, sig, Profile::v3);
}

EcdsaKey::EcdsaKey() : key_(generate())
{
}

PublicKey EcdsaKey::public_key() const
{
    return encode(key_.get());
}

Bytes EcdsaKey::sign(Input m) const
{
    check(bool(key_), "moved key");
#ifdef CURVE512_FAST_ECDSA
    return fixed_base::sign(key_.get(), m);
#else
    return sign_sample(key_.get(), m);
#endif
}

bool verify_ecdsa(Input b, Input m, Input sig)
{
    Parsed value(nullptr, ECDSA_SIG_free);
    if (b.size() != 65 || !canonical_der(sig, &value))
    {
        return false;
    }
    const EC_GROUP *group = checked_group();
    Context c(BN_CTX_new(), BN_CTX_free);
    check(bool(c), "context");
    static thread_local PublicKeys keys;
    Verifier *key = keys.get(b, c.get(), true);
    if (!key)
    {
        return false;
    }
#ifdef CURVE512_NO_TABLES
    return verify_message(key->provider.get(), m, sig);
#endif
    // Strict DER and 0 < r,s < n checked above. SHA-512 and n have equal width.
    const BIGNUM *n = EC_GROUP_get0_order(group);
    const BIGNUM *r = ECDSA_SIG_get0_r(value.get());
    XOnly digest{};
    unsigned length = 0;
    check(EVP_Digest(m.data(), m.size(), digest.data(), &length, EVP_sha512(), nullptr) == 1 &&
              length == 64,
          "message hash");
    Integer z(BN_bin2bn(digest.data(), 64, nullptr), BN_free), u(BN_new(), BN_free);
    Integer w(BN_mod_inverse(nullptr, ECDSA_SIG_get0_s(value.get()), n, c.get()), BN_free);
    check(z && u && w && BN_mod_mul(z.get(), z.get(), w.get(), n, c.get()) == 1 &&
              BN_mod_mul(u.get(), r, w.get(), n, c.get()) == 1,
          "ECDSA coefficients");
#ifdef CURVE512_FIXED_BASE
    const fixed_base::Proj result = key->project(z.get(), u.get(), c.get());
    return key->record(public_verify::matches_ecdsa(group, result, r));
#else
    Point q = new_point(group);
    key->equation(q.get(), z.get(), u.get(), c.get());
    if (EC_POINT_is_at_infinity(group, q.get()) != 0)
    {
        return false;
    }
    check(EC_POINT_get_affine_coordinates(group, q.get(), z.get(), nullptr, c.get()) == 1 &&
              BN_nnmod(z.get(), z.get(), n, c.get()) == 1,
          "ECDSA result");
    return key->record(BN_cmp(z.get(), r) == 0);
#endif
}

SharedKey::SharedKey(SharedKey &&x) noexcept : buffer_(x.buffer_)
{
    OPENSSL_cleanse(x.buffer_.data(), x.buffer_.size());
}

SharedKey::~SharedKey()
{
    OPENSSL_cleanse(buffer_.data(), buffer_.size());
}

bool SharedKey::equals(const SharedKey &b) const noexcept
{
    return CRYPTO_memcmp(buffer_.data(), b.buffer_.data(), buffer_.size()) == 0;
}

AgreementKey::AgreementKey() : key_(generate())
{
}

PublicKey AgreementKey::public_key() const
{
    return encode(key_.get());
}

SharedKey AgreementKey::derive(Input peer, Input context) const
{
    check(peer.size() == 65 && !context.empty() && context.size() <= 512,
          "peer length or context");
    PublicKey me = public_key();
    Bytes other(peer.begin(), peer.end());
    check(!std::ranges::equal(me, other), "self agreement");

    // Cache the last validated public peer only. Every derive still uses
    // this local private key, a new derive context and the supplied label.
    struct Peer
    {
        Bytes encoding;
        Key key{nullptr, EVP_PKEY_free};
    };

    static thread_local Peer last;
    if (last.encoding != other)
    {
        Key next = import_domain(&other);
        last.encoding = other;
        last.key = std::move(next);
    }
    Key &pub = last.key;
    Pctx work = key_context(key_.get());
    RawSecret raw;
    size_t len = raw.data.size();
    check(EVP_PKEY_derive_init(work.get()) == 1 &&
              EVP_PKEY_derive_set_peer(work.get(), pub.get()) == 1 &&
              EVP_PKEY_derive(work.get(), raw.data.data(), &len) == 1 && len == 64,
          "ECDH");
    constexpr std::string_view label = "secp512k1-v5/ECDH-HKDF-SHA512/v1";
    PublicKey remote{};
    std::copy(other.begin(), other.end(), remote.begin());
    if (remote < me)
    {
        std::swap(remote, me);
    }

    Bytes info;
    info.reserve(130 + context.size());
    info.insert(info.end(), me.begin(), me.end());
    info.insert(info.end(), remote.begin(), remote.end());
    info.insert(info.end(), context.begin(), context.end());
    Pctx hk(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    SharedKey out;
    size_t size = out.buffer_.size();
    check(hk && EVP_PKEY_derive_init(hk.get()) == 1 &&
              EVP_PKEY_CTX_set_hkdf_md(hk.get(), EVP_sha512()) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_salt(hk.get(),
                                          reinterpret_cast<const Byte *>(label.data()),
                                          static_cast<int>(label.size())) == 1 &&
              EVP_PKEY_CTX_set1_hkdf_key(hk.get(), raw.data.data(), 64) == 1 &&
              EVP_PKEY_CTX_add1_hkdf_info(hk.get(),
                                          info.data(),
                                          static_cast<int>(info.size())) == 1 &&
              EVP_PKEY_derive(hk.get(), out.buffer_.data(), &size) == 1 && size == 32,
          "HKDF");
    return out;
}
} // namespace curve512
