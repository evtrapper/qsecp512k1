/*****************************************************************************
 *
 *  check.cpp
 *
 *  Standalone verifier for the public domain certificates.
 *
 *  Copyright (c) 2026 MORFMOD INC
 *  SPDX-License-Identifier: MIT
 *
 ****************************************************************************/

#include <array>
#include <bit>
#include <compare>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace
{
void require(bool ok, const char *why)
{
    if (!ok)
    {
        throw std::runtime_error(why);
    }
}

typedef std::uint32_t Word;
typedef std::uint64_t Wide;

// Inputs have at most 512 bits. The largest temporary is a squared
// 513-bit quantity. Keep two spare limbs and check every upper bound.
struct Natural
{
    static constexpr unsigned count = 34;
    std::array<Word, count> v{};

    Natural(Word a = 0)
    {
        v[0] = a;
    }

    unsigned size() const
    {
        unsigned i = count;
        while (i && !v[i - 1])
        {
            --i;
        }
        return i;
    }

    unsigned bits() const
    {
        unsigned n = size();
        return n ? 32 * (n - 1) + std::bit_width(v[n - 1]) : 0;
    }

    bool bit(unsigned i) const
    {
        return ((v.at(i / 32) >> (i % 32)) & 1) != 0;
    }

    bool operator==(const Natural &) const = default;

    std::strong_ordering operator<=>(const Natural &b) const
    {
        for (unsigned i = count; i > 0; --i)
        {
            if (v[i - 1] != b.v[i - 1])
            {
                return v[i - 1] <=> b.v[i - 1];
            }
        }
        return std::strong_ordering::equal;
    }

    Natural operator+(const Natural &b) const
    {
        Natural r;
        Wide c = 0;
        for (unsigned i = 0; i < count; ++i)
        {
            c += Wide(v[i]) + b.v[i];
            r.v[i] = Word(c);
            c >>= 32;
        }
        require(!c, "addition overflow");
        return r;
    }

    Natural operator-(const Natural &b) const
    {
        Natural r;
        Wide borrow = 0;
        for (unsigned i = 0; i < count; ++i)
        {
            Wide sub = Wide(b.v[i]) + borrow;
            r.v[i] = Word(Wide(v[i]) - sub);
            borrow = v[i] < sub;
        }
        require(!borrow, "negative difference");
        return r;
    }

    Natural operator*(const Natural &b) const
    {
        Natural r;
        unsigned s = size(), t = b.size();
        require(s + t <= count, "product overflow");
        for (unsigned i = 0; i < s; ++i)
        {
            Wide carry = 0;
            for (unsigned j = 0; j < t; ++j)
            {
                Wide w = Wide(v[i]) * b.v[j] + r.v[i + j] + carry;
                r.v[i + j] = Word(w);
                carry = w >> 32;
            }
            r.v[i + t] = Word(carry);
        }
        return r;
    }

    Natural operator%(const Natural &m) const
    {
        // Binary long division. At each iteration the remainder before
        // doubling is less than m, so one subtraction suffices.
        const unsigned n = m.size();
        require(n && n < count, "invalid modulus");
        if (*this < m)
        {
            return *this;
        }
        Natural r;
        for (unsigned i = bits(); i > 0; --i)
        {
            Word carry = bit(i - 1);
            for (unsigned j = 0; j <= n; ++j)
            {
                Word top = r.v[j] >> 31;
                r.v[j] = (r.v[j] << 1) | carry;
                carry = top;
            }
            if (r >= m)
            {
                r = r - m;
            }
        }
        return r;
    }
};

Natural hex(const std::string &s)
{
    require(!s.empty() && s.size() <= 128, "hex field width");
    Natural x;
    for (unsigned i = 0; i < s.size(); ++i)
    {
        char ch = s[s.size() - 1 - i];
        require(('0' <= ch && ch <= '9') || ('A' <= ch && ch <= 'F'),
                "hex digit");
        Word digit = ch <= '9' ? ch - '0' : ch - 'A' + 10;
        x.v[i / 8] |= digit << (4 * (i % 8));
    }
    return x;
}

bool unit(Natural a, Natural b)
{
    while (b != 0)
    {
        Natural t = a % b;
        a = b;
        b = t;
    }
    return a == 1;
}

struct Row
{
    Natural m, q, a, b, x, y;
};

struct Point
{
    Natural x, y, z;
};

// All operands of diff are canonical residues.
Natural diff(const Natural &a, const Natural &b, const Natural &m)
{
    return a < b ? m - (b - a) : a - b;
}

Point twice(const Point &p, const Row &r)
{
    const Natural &m = r.m;
    Natural yy = p.y * p.y % m;
    Natural zz = p.z * p.z % m;
    Natural s = (Natural(4) * p.x * yy) % m;
    Natural t = (Natural(3) * p.x * p.x + r.a * (zz * zz % m)) % m;
    Natural x = diff(t * t % m, (s + s) % m, m);
    Natural y = diff(t * diff(s, x, m) % m, Natural(8) * yy * yy % m, m);
    return {x, y, Natural(2) * p.y * p.z % m};
}

Point plus_base(const Point &p, const Row &r)
{
    const Natural &m = r.m;
    Natural zz = p.z * p.z % m;
    Natural h = diff(r.x * zz % m, p.x, m);
    Natural t = diff((r.y * p.z % m) * zz % m, p.y, m);
    Natural hh = h * h % m;
    Natural w = h * hh % m;
    Natural v = p.x * hh % m;
    Natural x = diff(t * t % m, (w + v + v) % m, m);
    Natural y = diff(t * diff(v, x, m) % m, p.y * w % m, m);
    return {x, y, p.z * h % m};
}

void on_curve(const Row &r)
{
    require(r.x < r.m && r.y < r.m && r.a < r.m && r.b < r.m,
            "coordinate range");
    Natural rhs = ((r.x * r.x % r.m + r.a) % r.m * r.x + r.b) % r.m;
    require(r.y * r.y % r.m == rhs, "point equation");
}

void check_row(const Row &r, const Natural &known_prime)
{
    const Natural &m = r.m;
    require(r.q == known_prime && m > 64 && r.q < m, "chain link");
    Natural k = r.q - 1;
    require(k * k > Natural(4) * m, "size inequality");
    on_curve(r);
    Natural a3 = (r.a * r.a % m) * r.a % m;
    Natural b2 = r.b * r.b % m;
    require(unit(Natural(6) * (Natural(4) * a3 + Natural(27) * b2), m),
            "singular");

    // Prove (q - 1)Q = -Q. Every denominator is a factor of the final
    // Z, so one gcd check rules out exceptional intermediate operations.
    Point p{r.x, r.y, 1};
    for (unsigned i = k.bits() - 1; i > 0; --i)
    {
        p = twice(p, r);
        if (k.bit(i - 1))
        {
            p = plus_base(p, r);
        }
    }
    require(unit(p.z, m), "nonunit Z");
    Natural zz = p.z * p.z % m;
    require(p.x == r.x * zz % m && (p.y + (r.y * zz % m) * p.z) % m == 0,
            "order identity");
}

std::string read_file(const std::string &name)
{
    std::ifstream in(name, std::ios::binary);
    require(bool(in), "missing file, run from the qsecp512k1 directory");
    std::string data;
    char c;
    while (in.get(c))
    {
        require(data.size() < 16384, "oversized input");
        data += c;
    }
    require(in.eof() && !in.bad(), "read failure");
    return data;
}

std::vector<Row> parse(const std::string &data, unsigned count)
{
    std::istringstream input(data);
    std::vector<Row> rows;
    std::string line;
    while (std::getline(input, line))
    {
        std::istringstream stream(line);
        std::string m, q, a, b, x, y, extra;
        require(bool(stream >> m >> q >> a >> b >> x >> y) &&
                    !(stream >> extra),
                "six hexadecimal integers required per row");
        rows.push_back({hex(m), hex(q), hex(a), hex(b), hex(x), hex(y)});
    }
    require(rows.size() == count, "wrong row count");
    return rows;
}

void prove(const std::vector<Row> &rows, const Natural &target)
{
    const Natural &leaf = rows.back().q;
    require(leaf >= 2 && leaf.bits() <= 32, "trial division range");
    Wide v = leaf.v[0];
    for (Wide i = 2; i * i <= v; ++i)
    {
        require(v % i != 0, "composite terminal");
    }
    Natural known = leaf;
    for (unsigned i = unsigned(rows.size()); i > 0; --i)
    {
        check_row(rows[i - 1], known);
        known = rows[i - 1].m;
    }
    require(known == target, "wrong certified integer");
}

// Bind the two proofs to the exact public v8 domain, independently of
// the library headers. Any revision to this record needs a new review.
constexpr char domain[] = R"json(
{
  "id": "qsecp512k1",
  "status": "experimental",
  "p_hex": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFFFFFFBCC9C3",
  "a": 0,
  "b": 7,
  "Hx_hex": "3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63",
  "Hy_hex": "18599790DDF47CD277312A7A74B75037F11680FA2089AC15D8DC1280CA520EE69055FBBAA49AEA07B1700D9DFE3A04EC525CDA6C78EF3BECB08576C515FD6BEA",
  "derivation": "G = 2H with even Gy",
  "Gx_hex": "E936040319711F3EFFA3ECE2262425BFEC3B666E68CB2B8DF1215B1B59E7B0B51EFE32E6038AE61CCE3050E9CEC3C47D980E572318CF7912F75D0BAFDA7C4B8E",
  "Gy_hex": "775178E5DF139AF14C588739BD322108C0E0B400A2F8B5A2940A85B0A94EF9AB2E98B446B1BDB418388766D99CF7C58C13B017EF9A55B8AA313385138FD0B740",
  "n_hex": "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFE69EC6FC3772E851948FBC8B385EF3679802422C6D486BFB974EA2FBB99FC376D",
  "h": 1,
  "trace_hex": "019613903C88D17AE6B704374C7A10C9867FDBDD392B7940458B15D04465C09257"
}
)json";

Natural field(const std::string &key)
{
    std::string record(domain);
    std::string prefix = "\"" + key + "\": \"";
    size_t pos = record.find(prefix);
    require(pos != std::string::npos, "domain field");
    pos += prefix.size();
    return hex(record.substr(pos, record.find('"', pos) - pos));
}

void check_domain(const Row &root)
{
    Natural p = field("p_hex"), n = field("n_hex");
    require(p.bits() == 512 && n.bits() == 512 && root.m == p && root.q == n,
            "domain targets");
    Natural top, offset;
    top.v[16] = 1;
    offset.v[2] = 1;
    require(p == top - offset - 4404797, "field formula");
    require(root.a == 0 && root.b == 7 && root.x == field("Gx_hex") &&
                root.y == field("Gy_hex") && !root.y.bit(0),
            "generator binding");
    Row h{p, n, 0, 7, field("Hx_hex"), field("Hy_hex")};
    on_curve(h);
    require(h.x.bits() == 166 && !h.y.bit(0), "half generator");
    Point g = twice({h.x, h.y, 1}, h);
    Natural zz = g.z * g.z % p;
    require(unit(g.z, p) && g.x == root.x * zz % p &&
                g.y == (root.y * zz % p) * g.z % p,
            "G = 2H");
    Natural t = field("trace_hex");
    require(n + t == p + 1 && t * t <= Natural(4) * p, "trace");
    require(n + n > p + 1, "Hasse gap sign");
    Natural gap = n + n - (p + 1);
    require(gap * gap > Natural(4) * p, "Hasse gap");
}
} // namespace

int main(int argc, char **argv)
try
{
    if (argc == 3)
    {
        std::string kind = argv[1];
        require(kind == "--p" || kind == "--n", "use --p FILE or --n FILE");
        bool field_prime = kind == "--p";
        std::vector<Row> proof =
            parse(read_file(argv[2]), field_prime ? 14 : 13);
        prove(proof, field(field_prime ? "p_hex" : "n_hex"));
        if (field_prime)
        {
            check_domain(proof.front());
        }
        std::cout << "PASS  " << kind.substr(2) << " prime, " << proof.size()
                  << " rows\n";
        return 0;
    }
    require(argc == 1, "usage: check [--p FILE | --n FILE]");
    require(read_file("domain.json") == domain + 1, "domain.json changed");
    std::string p = read_file("certificates/p.cert");
    std::string n = read_file("certificates/n.cert");
    require(read_file("proof.inc") == "R\"proof(\n" + p + ")proof\"\n",
            "proof.inc mismatch");
    require(p.substr(p.find('\n') + 1) == n, "certificate suffix mismatch");
    std::vector<Row> rows = parse(p, 14);
    prove(parse(n, 13), field("n_hex"));
    std::cout << "PASS  n prime, 13 rows\n";
    prove(rows, field("p_hex"));
    std::cout << "PASS  p prime, 14 rows\n";
    check_domain(rows.front());
    std::cout << "PASS  G = 2H, order(G) = #E(Fp) = n, cofactor 1\n";
    return 0;
}
catch (const std::exception &e)
{
    std::cerr << "FAIL  " << e.what() << '\n';
    return 1;
}
