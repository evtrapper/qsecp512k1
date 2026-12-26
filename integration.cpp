/*
 * qsecp512k1
 * Copyright (c) 2026 MORFMOD INC
 * SPDX-License-Identifier: MIT
 */

/*
 * integration.cpp
 *
 * Offline wallet and node transaction tests.
 */

// Offline wallet/node integration fixture. Wire format and test units are
// local to this executable. The application uses only the library's C ABI.
#include "libqsecp512k1.h"

#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <array>
#include <compare>
#include <cstdint>
#include <future>
#include <iostream>
#include <map>
#include <memory>
#include <set>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace
{
typedef unsigned char Byte;
typedef std::vector<Byte> Bytes;
typedef std::span<const Byte> View;
typedef std::array<Byte, 32> Hash;
typedef std::uint64_t Amount;

constexpr Byte der = 1, schnorr = 2;
constexpr Amount max_total = 1000000000, fee = 100;
constexpr std::array<Byte, 6> prefix{'L', '5', '1', '2', 1, 0};

struct Ref
{
    Hash id;
    Byte index;
    auto operator<=>(const Ref &) const = default;
};

struct Lock
{
    Byte scheme;
    Hash owner;
    bool operator==(const Lock &) const = default;
};

struct Coin
{
    Amount value;
    Lock lock;
    bool operator==(const Coin &) const = default;
};

struct Witness
{
    Bytes pub, sig;
};

struct Tx
{
    std::vector<Ref> inputs;
    std::vector<Coin> outputs;
    std::vector<Witness> witnesses;
};

typedef std::map<Ref, Coin> State;

enum class Result
{
    accepted,
    format,
    missing,
    duplicate,
    amount,
    owner,
    signature,
    collision
};

void require(bool ok, const char *what)
{
    if (!ok)
    {
        throw std::runtime_error(what);
    }
}

void api(int rc)
{
    require(rc == QSECP512K1_OK, qsecp512k1_status_string(rc));
}

void insist(bool ok, Result why = Result::format)
{
    if (!ok)
    {
        throw why;
    }
}

Hash sha(View data)
{
    Hash h{};
    unsigned n = 0;
    require(EVP_Digest(data.data(), data.size(), h.data(), &n, EVP_sha256(), nullptr) == 1 &&
                n == h.size(),
            "hash failed");
    return h;
}

void append(Bytes &b, View v)
{
    for (auto c : v)
    {
        b.push_back(c);
    }
}

void put(Bytes &b, Amount n)
{
    for (int i = 0; i < 8; ++i)
    {
        b.push_back(static_cast<Byte>(n));
        n >>= 8;
    }
}

void put(Bytes &b, const Coin &out)
{
    put(b, out.value);
    b.push_back(out.lock.scheme);
    append(b, out.lock.owner);
}

Hash owner(Byte scheme, View pub)
{
    Bytes data{'K', 'E', 'Y', scheme};
    append(data, pub);
    return sha(data);
}

Bytes body(const Tx &tx)
{
    Bytes b;
    append(b, prefix);
    b.push_back(static_cast<Byte>(tx.inputs.size()));
    for (const Ref &ref : tx.inputs)
    {
        append(b, ref.id);
        b.push_back(ref.index);
    }
    b.push_back(static_cast<Byte>(tx.outputs.size()));
    for (const Coin &out : tx.outputs)
    {
        put(b, out);
    }

    return b;
}

Hash txid(const Tx &tx)
{
    return sha(sha(body(tx)));
}

Bytes message(const Tx &tx, const State &state, std::size_t which)
{
    Bytes b{'S', 'I', 'G', 1};
    append(b, body(tx));
    for (const Ref &ref : tx.inputs)
    {
        put(b, state.at(ref));
    }
    b.push_back(static_cast<Byte>(which));
    return b;
}

Bytes wire(const Tx &tx)
{
    Bytes b = body(tx);
    for (const Witness &w : tx.witnesses)
    {
        for (const auto *field : {&w.pub, &w.sig})
        {
            require(field->size() < 256, "fixture field size");
            b.push_back(static_cast<Byte>(field->size()));
            append(b, *field);
        }
    }

    return b;
}

struct Reader
{
    View left;

    Byte u8()
    {
        insist(!left.empty());
        Byte n = left.front();
        left = left.subspan(1);
        return n;
    }

    Amount amount()
    {
        Amount n = 0;
        for (int i = 0; i < 8; ++i)
        {
            n |= Amount(u8()) << (8 * i);
        }

        return n;
    }

    Hash hash()
    {
        Hash h{};
        for (auto &c : h)
        {
            c = u8();
        }

        return h;
    }

    Bytes field()
    {
        Byte n = u8();
        insist(n <= left.size());
        Bytes b;
        append(b, left.first(n));
        left = left.subspan(n);
        return b;
    }
};

Tx parse(View data)
{
    insist(data.size() <= 4096);
    Reader r{data};
    Tx tx;
    for (auto c : prefix)
    {
        insist(r.u8() == c);
    }

    Byte ni = r.u8();
    insist(ni >= 1 && ni <= 8);
    for (unsigned i = 0; i < ni; ++i)
    {
        tx.inputs.push_back({r.hash(), r.u8()});
    }

    Byte no = r.u8();
    insist(no >= 1 && no <= 8);
    for (unsigned i = 0; i < no; ++i)
    {
        Amount v = r.amount();
        Byte kind = r.u8();
        insist(kind == der || kind == schnorr);
        tx.outputs.push_back({v, {kind, r.hash()}});
    }

    for (unsigned i = 0; i < ni; ++i)
    {
        tx.witnesses.push_back({r.field(), r.field()});
    }
    insist(r.left.empty());
    return tx;
}

template <auto Create, auto Free, class Key>
struct Handle
{
    std::unique_ptr<Key, decltype(Free)> key{nullptr, Free};

    Handle()
    {
        Key *p = nullptr;
        api(Create(&p));
        key.reset(p);
        require(p != nullptr, "null key");
    }

    const Key *get() const
    {
        return key.get();
    }
};

struct Wallet
{
    Handle<qsecp512k1_ecdsa_create, qsecp512k1_ecdsa_free, qsecp512k1_ecdsa_key> e;
    Handle<qsecp512k1_schnorr_create, qsecp512k1_schnorr_free, qsecp512k1_schnorr_key> s;
    Handle<qsecp512k1_agreement_create, qsecp512k1_agreement_free, qsecp512k1_agreement_key> a;
    Bytes ep = Bytes(65), sp = Bytes(64), ap = Bytes(65);

    Wallet()
    {
        api(qsecp512k1_ecdsa_public(e.get(), ep.data(), ep.size()));
        api(qsecp512k1_schnorr_public(s.get(), sp.data(), sp.size()));
        api(qsecp512k1_agreement_public(a.get(), ap.data(), ap.size()));
    }

    Lock lock(Byte kind) const
    {
        return {kind, owner(kind, kind == der ? ep : sp)};
    }

    void sign(Tx &tx, const State &view) const
    {
        tx.witnesses.clear();
        for (std::size_t i = 0; i < tx.inputs.size(); ++i)
        {
            const Byte kind = view.at(tx.inputs[i]).lock.scheme;
            const Bytes m = message(tx, view, i);
            if (kind == der)
            {
                Bytes sig(QSECP512K1_ECDSA_DER_MAX);
                std::size_t n = 0;
                api(qsecp512k1_ecdsa_sign(e.get(),
                                          m.data(),
                                          m.size(),
                                          sig.data(),
                                          sig.size(),
                                          &n));
                sig.resize(n);
                tx.witnesses.push_back({ep, std::move(sig)});
            }
            else
            {
                Bytes sig(QSECP512K1_SCHNORR_BYTES);
                api(qsecp512k1_schnorr_sign(s.get(),
                                            m.data(),
                                            m.size(),
                                            sig.data(),
                                            sig.size()));
                tx.witnesses.push_back({sp, std::move(sig)});
            }
        }
    }
};

void add_value(Amount &total, Amount value)
{
    insist(value > 0 && value <= max_total - total, Result::amount);
    total += value;
}

Result accept(State &state, View data)
{
    try
    {
        Tx tx = parse(data);
        std::set<Ref> seen;
        Amount in = 0, out = 0;
        for (const Ref &ref : tx.inputs)
        {
            insist(seen.insert(ref).second, Result::duplicate);
            insist(state.contains(ref), Result::missing);
            add_value(in, state.at(ref).value);
        }

        for (const auto &coin : tx.outputs)
        {
            add_value(out, coin.value);
        }
        insist(in >= out && in - out == fee, Result::amount);
        for (std::size_t i = 0; i < tx.inputs.size(); ++i)
        {
            const auto &lock = state.at(tx.inputs[i]).lock;
            const auto &w = tx.witnesses[i];
            bool e = lock.scheme == der;
            insist(w.pub.size() == (e ? 65u : 64u));
            insist(e ? (w.sig.size() >= 8 && w.sig.size() <= QSECP512K1_ECDSA_DER_MAX)
                     : w.sig.size() == QSECP512K1_SCHNORR_BYTES);
            insist(owner(lock.scheme, w.pub) == lock.owner, Result::owner);
            Bytes m = message(tx, state, i);
            auto verify = e ? qsecp512k1_ecdsa_verify : qsecp512k1_schnorr_verify;
            int rc = verify(w.pub.data(),
                            w.pub.size(),
                            m.data(),
                            m.size(),
                            w.sig.data(),
                            w.sig.size());
            require(rc == QSECP512K1_OK || rc == QSECP512K1_REJECTED,
                    "unexpected provider error");
            insist(rc == QSECP512K1_OK, Result::signature);
        }
        const Hash id = txid(tx);
        State next = state;
        for (const Ref &ref : tx.inputs)
        {
            next.erase(ref);
        }

        for (std::size_t i = 0; i < tx.outputs.size(); ++i)
        {
            Ref ref{id, static_cast<Byte>(i)};
            insist(!state.contains(ref) && next.emplace(ref, tx.outputs[i]).second,
                   Result::collision);
        }
        state.swap(next);
        return Result::accepted;
    }
    catch (Result reason)
    {
        return reason;
    }
}

// The verifier receives only serialized bytes and a node-side UTXO view.
// The thread joins before the caller reads or mutates the state.
Result submit(State &state, Bytes data)
{
    return std::async(std::launch::async,
                      [&state, packet = std::move(data)]
                      {
                          return accept(state, packet);
                      })
        .get();
}

unsigned rejected = 0;

void reject(State &state, const Bytes &packet, Result reason)
{
    State before = state;
    require(submit(state, packet) == reason, "unexpected rejection status");
    require(before == state, "rejected transaction mutated UTXO set");
    ++rejected;
}

struct Secret
{
    std::array<Byte, 32> data{};

    ~Secret()
    {
        qsecp512k1_clear(data.data(), data.size());
    }
};

void check_context(const Wallet &from, const Wallet &to, Hash id)
{
    auto derive = [](const Wallet &local, const Wallet &peer, const Hash &context, Secret &out)
    {
        api(qsecp512k1_agreement_derive(local.a.get(),
                                        peer.ap.data(),
                                        peer.ap.size(),
                                        context.data(),
                                        context.size(),
                                        out.data.data(),
                                        out.data.size()));
    };
    Secret first, second, other;
    derive(from, to, id, first);
    derive(to, from, id, second);
    id[0] ^= 1;
    derive(to, from, id, other);
    require(CRYPTO_memcmp(first.data.data(), second.data.data(), 32) == 0 &&
                CRYPTO_memcmp(first.data.data(), other.data.data(), 32) != 0,
            "agreement context mismatch");
}

void negatives(State &state, const Tx &good, const Wallet &wrong)
{
    Bytes packet = wire(good);
    packet.push_back(0);
    reject(state, packet, Result::format);
    packet = wire(good);
    packet.pop_back();
    reject(state, packet, Result::format);
    packet = wire(good);
    packet[0] ^= 1;
    reject(state, packet, Result::format);
    packet = wire(good);
    packet[prefix.size()] = 9;
    reject(state, packet, Result::format);
    auto alter = [&](auto change, Result reason)
    {
        auto tx = good;
        change(tx);
        reject(state, wire(tx), reason);
    };
    alter(
        [](Tx &t)
        {
            t.inputs[1] = t.inputs[0];
        },
        Result::duplicate);
    alter(
        [](Tx &t)
        {
            t.inputs[0].index = 99;
        },
        Result::missing);
    alter(
        [](Tx &t)
        {
            ++t.outputs[0].value;
        },
        Result::amount);
    alter(
        [](Tx &t)
        {
            --t.outputs[1].value;
        },
        Result::amount);
    alter(
        [](Tx &t)
        {
            t.outputs[0].value = ~Amount(0);
        },
        Result::amount);
    alter(
        [](Tx &t)
        {
            t.outputs[1].value = 0;
        },
        Result::amount);
    alter(
        [](Tx &t)
        {
            t.outputs[0].lock.scheme = 33;
        },
        Result::format);
    alter(
        [](Tx &t)
        {
            t.outputs[0].lock.owner[0] ^= 1;
        },
        Result::signature);
    alter(
        [](Tx &t)
        {
            ++t.outputs[0].value;
            --t.outputs[1].value;
        },
        Result::signature);
    alter(
        [](Tx &t)
        {
            t.witnesses[1].sig.pop_back();
        },
        Result::format);
    alter(
        [](Tx &t)
        {
            t.witnesses[0].pub.pop_back();
        },
        Result::format);
    alter(
        [](Tx &t)
        {
            t.witnesses[0].sig.back() ^= 1;
        },
        Result::signature);
    alter(
        [](Tx &t)
        {
            t.witnesses[1].sig.back() ^= 1;
        },
        Result::signature);
    alter(
        [&](Tx &t)
        {
            wrong.sign(t, state);
        },
        Result::owner);
    State alternate = state;
    ++alternate.at(good.inputs[0]).value;
    --alternate.at(good.inputs[1]).value;
    reject(alternate, wire(good), Result::signature);
    State collision = state;
    collision.emplace(Ref{txid(good), 0}, good.outputs.front());
    reject(collision, wire(good), Result::collision);
}
} // namespace

int main()
try
{
    require(qsecp512k1_abi_version() == QSECP512K1_ABI_VERSION, "ABI mismatch");
    require(std::string_view(qsecp512k1_version()) == QSECP512K1_VERSION, "release mismatch");
    Wallet west, east;
    const auto seed = sha(Bytes{'L', '5', '1', '2', '-', 's', 'e', 'e', 'd'});
    State state{{Ref{seed, 0}, {60000, west.lock(der)}},
                {Ref{seed, 1}, {40000, west.lock(schnorr)}}};
    auto spend =
        [&](Hash previous, const Wallet &from, const Wallet &to, Amount total, bool test)
    {
        Tx tx{{Ref{previous, 0}, Ref{previous, 1}},
              {{total / 2, to.lock(der)}, {total - total / 2, to.lock(schnorr)}},
              {}};
        from.sign(tx, state);
        Bytes packet = wire(tx);
        require(wire(parse(packet)) == packet, "transaction round trip");
        if (test)
        {
            negatives(state, tx, to);
        }
        const Hash id = txid(tx);
        require(submit(state, packet) == Result::accepted, "valid spend rejected");
        State expected{{Ref{id, 0}, tx.outputs[0]}, {Ref{id, 1}, tx.outputs[1]}};
        require(expected == state, "wrong UTXO transition");
        reject(state, packet, Result::missing);
        check_context(from, to, id);
        return id;
    };
    auto first = spend(seed, west, east, 99900, true);
    spend(first, east, west, 99800, false);
    require(rejected == 22, "rejection coverage");
    std::cout
        << "PASS  libqsecp512k1 " << qsecp512k1_version()
        << " offline C ABI wallet/node round trip\n"
        << "PASS  Two serialized spends, four signatures, two exact UTXO commits and 200 fixture units in fees\n"
        << "PASS  " << rejected
        << " rejected packets with unchanged state, including two replays\n"
        << "PASS  Two transaction-bound ECDH/HKDF checks and changed-context rejections\n";
    return 0;
}
catch (const std::exception &ex)
{
    std::cerr << "FAIL  " << ex.what() << '\n';
    return 1;
}
catch (...)
{
    std::cerr << "FAIL  fixture encoding or validation\n";
    return 1;
}
