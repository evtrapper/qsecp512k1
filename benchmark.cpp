/*****************************************************************************
 *
 *  benchmark.cpp
 *
 *  Measure key generation, signatures and agreement.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "curve512.hpp"

#include <algorithm>
#include <chrono>
#include <fstream>
#include <iomanip>
#include <future>
#include <iostream>
#include <stdexcept>
#include <set>
#include <vector>

using namespace curve512;

namespace
{
typedef std::chrono::steady_clock Clock;

std::ofstream raw;
constexpr int wideCount = 129, warmups = 12;

struct NoCheck
{
    void operator()(int) const
    {
    }
};

template <int runs = 101, class F, class Validate = NoCheck>
void bench(const char *name, F call, Validate validate = {})
{
    static_assert(runs % 2 == 1);
    for (int j = 0; j < warmups; ++j)
    {
        const int i = runs == wideCount ? wideCount + j : j;
        call(i);
        validate(i);
    }
    std::vector<double> times;
    times.reserve(runs);
    double total = 0;
    for (int j = 0; j < runs; ++j)
    {
        Clock::time_point start = Clock::now();
        call(j);
        double us =
            std::chrono::duration<double, std::micro>(Clock::now() - start)
                .count();
        validate(
            j); // API check of every signing result outside the timed interval.
        times.push_back(us);
        total += us;
        if (raw.is_open())
        {
            raw << name << ',' << j << ',' << us << '\n';
        }
    }
    std::sort(times.begin(), times.end());
    std::cout << name << ',' << runs << ',' << times[runs / 2] << ','
              << times[(95 * runs + 99) / 100 - 1] << ',' << runs * 1e6 / total
              << '\n';
}

void check(bool valid)
{
    if (!valid)
    {
        throw std::runtime_error("benchmark correctness check");
    }
}

typedef std::array<Byte, 64> Msg;

struct Row
{
    Msg msg{};
    EcdsaKey e;
    SchnorrKey s;
    AgreementKey peer;
    PublicKey ep = e.public_key(), remote = peer.public_key();
    XOnly sp = s.public_key();
    std::vector<Byte> same, rot;
    Signature sameSig, rotSig;
    SharedKey agree, rotate;

    static Msg input(int i)
    {
        Msg m{};
        for (unsigned j = 0; j < m.size(); ++j)
        {
            m[j] = static_cast<Byte>(i + j * 17);
        }

        return m;
    }

    Row(int i, EcdsaKey &fixed, SchnorrKey &signer, AgreementKey &other,
        AgreementKey &local)
        : msg(input(i)), same(fixed.sign(msg)), rot(e.sign(msg)),
          sameSig(signer.sign(msg)), rotSig(s.sign(msg)),
          agree(other.derive(local.public_key(), msg)),
          rotate(peer.derive(local.public_key(), msg))
    {
    }
};

struct PublicRow
{
    Msg msg;
    PublicKey ep;
    XOnly sp;
    std::vector<Byte> der;
    Signature sig;

    explicit PublicRow(int i) : msg(Row::input(i))
    {
        EcdsaKey e;
        SchnorrKey s;
        ep = e.public_key();
        sp = s.public_key();
        der = e.sign(msg);
        sig = s.sign(msg);
    }
};

std::vector<PublicRow> publicRows()
{
    std::vector<PublicRow> keys;
    keys.reserve(wideCount + warmups);
    std::set<PublicKey> eKeys;
    std::set<XOnly> sKeys;
    for (int i = 0; i < wideCount + warmups; ++i)
    {
        const auto &t = keys.emplace_back(i);
        check(eKeys.insert(t.ep).second && sKeys.insert(t.sp).second);
    }

    return keys;
}

void wideVerification()
{
    // Prepare and join first so signing self-checks never seed the timing
    // thread's verifier cache. Warm-ups use twelve further distinct keys.
    const auto keys = std::async(std::launch::async, publicRows).get();
    bench<wideCount>("ecdsa_verify_rotate129",
                     [&](int i)
                     {
                         const auto &t = keys[i];
                         check(verify_ecdsa(t.ep, t.msg, t.der));
                     });
    bench<wideCount>("schnorr_verify_rotate129",
                     [&](int i)
                     {
                         const auto &t = keys[i];
                         check(verify_schnorr(t.sp, t.msg, t.sig));
                     });
}
} // namespace
int main(int argc, char **argv)
try
{
    if (argc == 2)
    {
        raw.open(argv[1]);
        check(raw.good());
        raw << "operation,index,us\n" << std::fixed << std::setprecision(3);
    }

    EcdsaKey e;
    SchnorrKey s;
    AgreementKey first, second;
    auto ep = e.public_key();
    auto sp = s.public_key();
    auto peer = second.public_key();
    std::vector<Row> rows;
    rows.reserve(16);
    for (int i = 0; i < 16; ++i)
    {
        rows.emplace_back(i, e, s, second, first);
    }
    auto row = [&](int j) -> Row &
    {
        return rows[j % 16];
    };
    std::cout << std::fixed << std::setprecision(3)
              << "operation,samples,median_us,p95_us,operations_per_second\n";
    bench("ecdsa_keygen",
          [](int)
          {
              EcdsaKey k;
          });
    bench("ecdsa_public",
          [&](int)
          {
              check(e.public_key() == ep);
          });
    bench(
        "ecdsa_sign",
        [&](int i)
        {
            auto &t = row(i);
            t.same = e.sign(t.msg);
        },
        [&](int i)
        {
            auto &t = row(i);
            check(verify_ecdsa(ep, t.msg, t.same));
        });
    bench(
        "ecdsa_sign_rotate",
        [&](int i)
        {
            auto &t = row(i);
            t.rot = t.e.sign(t.msg);
        },
        [&](int i)
        {
            auto &t = row(i);
            check(verify_ecdsa(t.ep, t.msg, t.rot));
        });
    bench("ecdsa_verify_repeat",
          [&](int i)
          {
              auto &t = row(i);
              check(verify_ecdsa(ep, t.msg, t.same));
          });
    // Prime all 16 rotating keys explicitly in both releases. The large
    // rotation below separately measures entirely unfamiliar keys.
    for (int cycle = 0; cycle < 5; ++cycle)
    {
        for (auto &t : rows)
        {
            check(verify_ecdsa(t.ep, t.msg, t.rot));
        }
    }
    bench("ecdsa_verify_rotate",
          [&](int i)
          {
              auto &t = row(i);
              check(verify_ecdsa(t.ep, t.msg, t.rot));
          });
    bench("schnorr_keygen",
          [](int)
          {
              SchnorrKey k;
          });
    bench("schnorr_public",
          [&](int)
          {
              check(s.public_key() == sp);
          });
    bench(
        "schnorr_sign_selfcheck",
        [&](int i)
        {
            auto &t = row(i);
            t.sameSig = s.sign(t.msg);
        },
        [&](int i)
        {
            auto &t = row(i);
            check(verify_schnorr(sp, t.msg, t.sameSig));
        });
    bench("schnorr_verify_repeat",
          [&](int i)
          {
              auto &t = row(i);
              check(verify_schnorr(sp, t.msg, t.sameSig));
          });
    // Prime all 16 rotating keys explicitly in both releases. The large
    // rotation below separately measures entirely unfamiliar keys.
    for (int cycle = 0; cycle < 5; ++cycle)
    {
        for (auto &t : rows)
        {
            check(verify_schnorr(t.sp, t.msg, t.rotSig));
        }
    }
    bench("schnorr_verify_rotate",
          [&](int i)
          {
              auto &t = row(i);
              check(verify_schnorr(t.sp, t.msg, t.rotSig));
          });
    bench(
        "schnorr_sign_rotate",
        [&](int i)
        {
            auto &t = row(i);
            t.rotSig = t.s.sign(t.msg);
        },
        [&](int i)
        {
            auto &t = row(i);
            check(verify_schnorr(t.sp, t.msg, t.rotSig));
        });
    bench("agreement_keygen",
          [](int)
          {
              AgreementKey k;
          });
    bench("ecdh_hkdf_repeat",
          [&](int i)
          {
              auto &t = row(i);
              check(t.agree.equals(first.derive(peer, t.msg)));
          });
    bench("ecdh_hkdf_rotate",
          [&](int i)
          {
              auto &t = row(i);
              check(t.rotate.equals(first.derive(t.remote, t.msg)));
          });
    wideVerification();
    if (raw.is_open())
    {
        raw.close();
        check(!raw.fail());
    }

    return 0;
}
catch (const std::exception &e)
{
    std::cerr << e.what() << '\n';
    return 1;
}
