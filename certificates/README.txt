qsecp512k1 by MORFMOD
Primality and group order
=========================

Run all commands from the extracted qsecp512k1 directory. The default
checker accepts the frozen domain exactly as shipped, including line
endings. No network, private keys or new curve search are required.

1. C++23 verifier

On Windows with MSYS2 UCRT64 GCC installed, open PowerShell and run

    .\check-certificates.cmd

On Linux with GCC, run

    g++ -std=c++23 -O2 certificates/check.cpp -o check
    ./check
    bash certificates/reject.sh ./check

The checker returns zero on success. The shell test requires eight
invalid certificates to fail with an explicit diagnostic. Both tests
also run in test-linux.sh. The standalone checker processes public
integers only. It requires neither OpenSSL nor GMP.

To check a single proof against its expected integer, run

    ./check --p certificates/p.cert
    ./check --n certificates/n.cert

The p proof includes the n proof. The default invocation checks both
and compares them with proof.inc and the frozen domain.json. The
original verifier in verify.cpp independently uses affine point
arithmetic and OpenSSL. Run its --replay mode for the candidate search.

2. Native certificate format

p.cert holds 14 rows. n.cert holds the last 13 rows from p.cert.
Each row consists of six unsigned uppercase hexadecimal integers

    m q a b x y

Q = (x,y) is a finite point on y^2 = x^3 + ax + b modulo m. In every
nonterminal row q equals the next m. The last q is F2848AB, proved
prime by trial division. Read upward. Each prime q and the point
identity certify m using the strict inequality (q-1)^2 > 4m.
Proof.txt explains reduction modulo prime divisors and the Hasse
argument that establishes the exact cardinality. These proofs require
no factorization of p-1 or n-1.

3. Independent ECPP certificates

Using PARI/GP 2.17.2, run

    gp -qf certificates/verify.gp

p.pari and n.pari each hold a decimal integer vector produced by
primecert, with 25 steps. The program checks the intended targets,
calls primecertisvalid on each vector, verifies H and G, and recomputes
the curve cardinality with ellcard. A new run of primecert on either
integer can produce a different valid witness set.

4. Formal replay

Use Linux or WSL with Bash, Git, curl and the official Lean 4.36.0
distribution including Lake and leanchecker. From the source root run

    bash lean/replay.sh

The first online run uses Lake to fetch Mathlib at the v4.36.0 commit
fc4f59e577feb1a4956671bc04ac18aaaf8cd842 and its dependencies. Allow
several gigabytes for the toolchain and package cache. To reuse an
existing compiled Mathlib checkout at this revision, set the variable
QSECP_MATHLIB_PATH to its absolute colon-separated LEAN_PATH before
running the script. For example, in Bash with MATHLIB_DIR set, run

    export QSECP_MATHLIB_PATH="$(cd "$MATHLIB_DIR" && lake env printenv LEAN_PATH)"
    bash lean/replay.sh

The script compiles all seven local modules from source in a fresh
temporary directory, replays each with leanchecker and checks the
axiom list. Replay.txt records a successful run. The final theorem
uses only propext, Classical.choice and Quot.sound. No geometric
assumption remains. Proof.txt gives the proof in sections 5 and 6.

5. Records

manifest.json stores large decimal integers as strings, plus proof
lengths and SHA-256 digests. SHA256SUMS.txt in the project root covers
all other packaged files. Verify it on Linux with

    sha256sum --quiet -c SHA256SUMS.txt

The PDF embeds the four certificate files, domain.json and all seven
Lean modules. The same files are available directly in this archive. These records concern
the mathematics of the domain. They provide no publisher signature,
security audit or standards approval.
