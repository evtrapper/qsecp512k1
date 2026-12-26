/*****************************************************************************
 *
 *  ct_tests.cpp
 *
 *  Instrumented test binary only. Mark private RNG results as secret at the
 *  link boundary. Never link the test wrappers into the library.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include "curve512.hpp"
#include "libqsecp512k1.h"
#include "scalar.hpp"
#include <iostream>

#ifndef QSECP_CT_TEST
#error Use test-ct.sh
#endif

namespace
{
unsigned calls;
unsigned fail_at;
}

extern "C" int __real_RAND_priv_bytes(unsigned char *, int);

extern "C" int __wrap_RAND_priv_bytes(unsigned char *p, int n)
{
    ++calls;
    if (calls == fail_at)
    {
        return 0;
    }
    int ok = __real_RAND_priv_bytes(p, n);
    if (ok == 1)
    {
        VALGRIND_MAKE_MEM_UNDEFINED(p, n);
    }
    return ok;
}

int main()
{
    using namespace curve512;
    using qsecp512k1::check;
    check(RUNNING_ON_VALGRIND != 0, "requires Memcheck");
    // Ensure that the runtime honors definedness marking.
    Byte marker = 0;
    Byte bits = 0;
    VALGRIND_MAKE_MEM_UNDEFINED(&marker, 1);
    check(VALGRIND_GET_VBITS(&marker, &bits, 1) == 1 && bits == 255,
          "missing labels");
    VALGRIND_MAKE_MEM_DEFINED(&marker, 1);

    for (unsigned i = 0; i != 3; ++i)
    {
        secret::Block first{}, second{};
        first = i == 0 ? first : secret::bytes(secret::order);
        if (i == 2)
        {
            --first.back();
        }
        second.back() = 1;
        VALGRIND_MAKE_MEM_UNDEFINED(first.data(), first.size());
        VALGRIND_MAKE_MEM_UNDEFINED(second.data(), second.size());
        auto k = secret::sample(first, second);
        auto inv = secret::invert(k);
        auto v = secret::product(k, inv);
        fixed_base::require_status(secret::nonzero(v), "scalar calculation");
    }
    for (unsigned count : {0u, 1u, 128u, 1024u})
    {
        unsigned before = calls;
        std::vector<Byte> msg(count, 0x37);
        EcdsaKey e;
        SchnorrKey s;
        AgreementKey a, b;
        auto der = e.sign(msg);
        check(verify_ecdsa(e.public_key(), msg, der), "ECDSA");
        auto sig = s.sign(msg);
        check(verify_schnorr(s.public_key(), msg, sig), "Schnorr");
        Auxiliary aux{};
        VALGRIND_MAKE_MEM_UNDEFINED(aux.data(), aux.size());
        auto fixed = s.sign_with_aux(msg, aux);
        check(verify_schnorr(s.public_key(), msg, fixed), "Schnorr aux");
        const Byte context[] = {1, 2, 3};
        auto x = a.derive(b.public_key(), context);
        auto y = b.derive(a.public_key(), context);
        Byte flags[32]{};
        check(VALGRIND_GET_VBITS(x.bytes().data(), flags, sizeof(flags)) == 1,
              "shared output labels");
        for (Byte flag : flags)
        {
            check(flag == 255, "lost shared-secret marking");
        }
        auto match = x.equals(y);
        fixed_base::publish(match);
        check(match && calls - before >= 16,
              "agreement or missing RNG wrapper");
    }
    std::cout << "PASS  Private inputs marked, derived bytes still marked\n";

    // A failed RNG call must never produce a usable result. These
    // wrappers are local to the standalone checker, including its ABI.
    qsecp512k1_ecdsa_key *e = nullptr;
    qsecp512k1_schnorr_key *s = nullptr;
    qsecp512k1_agreement_key *a = nullptr;
    check(qsecp512k1_ecdsa_create(&e) == 0 &&
              qsecp512k1_schnorr_create(&s) == 0 &&
              qsecp512k1_agreement_create(&a) == 0,
          "create test handles");
    auto peer = AgreementKey().public_key();
    const Byte context[] = {1};
    Byte out[QSECP512K1_ECDSA_DER_MAX]{};
    for (unsigned offset = 1; offset <= 4; ++offset)
    {
        qsecp512k1_ecdsa_key *missing = nullptr;
        fail_at = calls + offset;
        check(qsecp512k1_ecdsa_create(&missing) ==
                      QSECP512K1_OPERATION_FAILED &&
                  !missing,
              "key generation failure");
    }
    for (unsigned offset = 1; offset <= 3; ++offset)
    {
        size_t written = 1;
        fail_at = calls + offset;
        check(qsecp512k1_ecdsa_sign(e, nullptr, 0, out, sizeof(out),
                                    &written) == QSECP512K1_OPERATION_FAILED &&
                  written == 0,
              "ECDSA RNG failure");
    }
    for (unsigned offset = 1; offset <= 2; ++offset)
    {
        fail_at = calls + offset;
        check(qsecp512k1_schnorr_sign(s, nullptr, 0, out, sizeof(out)) ==
                  QSECP512K1_OPERATION_FAILED,
              "Schnorr RNG failure");
    }
    std::fill_n(out, 32, 255);
    fail_at = calls + 1;
    check(qsecp512k1_agreement_derive(a, peer.data(), peer.size(), context, 1,
                                      out, sizeof(out)) ==
              QSECP512K1_OPERATION_FAILED,
          "agreement RNG failure");
    for (unsigned i = 0; i != 32; ++i)
    {
        check(out[i] == 0, "agreement output clearing");
    }
    qsecp512k1_ecdsa_free(e);
    qsecp512k1_schnorr_free(s);
    qsecp512k1_agreement_free(a);
    std::cout << "PASS  Ten injected RNG failures and C ABI failure handling\n";
}
