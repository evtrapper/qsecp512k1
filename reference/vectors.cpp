/*****************************************************************************
 *
 *  vectors.cpp
 *
 *  Regenerate the published Schnorr512 test vectors.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

// Independent public test-vector generator for Schnorr512 v1.
// Uses GMP affine arithmetic and one-shot SHA-512. Public fixtures only.
#include <gmpxx.h>
#include <openssl/sha.h>
#include <iostream>
#include <stdexcept>
#include <string>

typedef mpz_class Z;
typedef std::string B;

const Z p = (Z(1) << 512) - (Z(1) << 64) - 4404797;
const Z n(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe69ec6fc3772e851948fbc8b385ef3679802422c6d486bfb974ea2fbb99fc376d",
    16);

struct Point
{
    Z x = 0, y = 0;
    bool infinity = true;
};

Z mod(Z a)
{
    return (a % p + p) % p;
}

Point add(Point a, Point b)
{
    if (a.infinity)
    {
        return b;
    }

    if (b.infinity)
    {
        return a;
    }
    Z num = b.y - a.y, den = b.x - a.x, inv;
    if (a.x == b.x)
    {
        if (mod(a.y + b.y) == 0)
        {
            return {};
        }
        num = 3 * a.x * a.x;
        den = 2 * a.y;
    }

    if (!mpz_invert(inv.get_mpz_t(), den.get_mpz_t(), p.get_mpz_t()))
    {
        throw std::runtime_error("inverse");
    }
    Z t = mod(num * inv), x = mod(t * t - a.x - b.x);
    return {x, mod(t * (a.x - x) - a.y), false};
}

// Reconstruct H and G without including the library constants or using OpenSSL EC.
Point derive()
{
    const Z x("3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63", 16);
    Z rhs = mod(x * x * x + 7), e = (p + 1) / 4, y;
    mpz_powm(y.get_mpz_t(), rhs.get_mpz_t(), e.get_mpz_t(), p.get_mpz_t());
    if (mod(y * y) != rhs)
    {
        throw std::runtime_error("half-generator lift");
    }

    Point h{x, y, false}, g = add(h, h);
    if (g.infinity)
    {
        throw std::runtime_error("infinite generator");
    }

    if (g.y % 2 != 0)
    {
        h.y = p - h.y;
        g = add(h, h);
    }

    return g;
}

const Point G = derive();

Point mul(Z a)
{
    Point sum, g = G;
    while (a > 0)
    {
        if (a % 2 == 1)
        {
            sum = add(sum, g);
        }
        a >>= 1;
        g = add(g, g);
    }

    return sum;
}

B bytes(Z v)
{
    B out(64, 0);
    for (int j = 63; j >= 0; --j)
    {
        out[j] = static_cast<char>(v.get_ui() & 255);
        v >>= 8;
    }

    return out;
}

B hex(const B &b)
{
    B h;
    const char *d = "0123456789abcdef";
    for (unsigned char c : b)
    {
        h += d[c >> 4];
        h += d[c & 15];
    }

    return h;
}

B sha(const B &b)
{
    unsigned char out[64];
    if (!SHA512(reinterpret_cast<const unsigned char *>(b.data()), b.size(),
                out))
    {
        throw std::runtime_error("SHA512");
    }

    return B(reinterpret_cast<char *>(out), 64);
}

B tagged(const B &name, const B &b)
{
    B t = sha("secp512k1-v5/Schnorr512/v1/" + name);
    return sha(t + t + b);
}

void emit(Z d, B aux, B msg)
{
    auto P = mul(d);
    B original = bytes(d);
    if (P.y % 2 == 1)
    {
        d = n - d;
    }
    B mask = tagged("aux", aux), t = bytes(d);
    for (int i = 0; i < 64; ++i)
    {
        t[i] ^= mask[i];
    }
    B pk = bytes(P.x);
    Z k = Z(hex(tagged("nonce", t + pk + msg)), 16) % n;
    if (k == 0)
    {
        throw std::runtime_error("zero nonce");
    }
    auto R = mul(k);
    if (R.y % 2 == 1)
    {
        k = n - k;
    }
    B r = bytes(R.x);
    Z e = Z(hex(tagged("challenge", r + pk + msg)), 16) % n;
    B sig = r + bytes((k + e * d) % n);
    std::cout << "{\"" << hex(original) << "\",\"" << hex(aux) << "\",\""
              << hex(msg) << "\",\"" << hex(pk) << "\",\"" << hex(sig)
              << "\"}, // P parity " << P.y % 2 << ", R parity " << R.y % 2
              << "\n";
}

int main()
{
    emit(1, B(64, 0), "");
    emit(n - 1, B(64, 0), "");
    emit(2, B(64, 'a'), "curve512 test");
    emit(n - 2, B(64, 'a'), "curve512 test");
    for (int i = 0; i < 8; ++i)
    {
        B m(i == 7 ? 257 : 61 + i, 0), aux(64, 0);
        for (size_t j = 0; j < m.size(); ++j)
        {
            m[j] = static_cast<char>(j * 11 + i);
        }

        for (int j = 0; j < 64; ++j)
        {
            aux[j] = static_cast<char>(j + 31 * i);
        }
        emit(3 + i, aux, m);
    }
}
