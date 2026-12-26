qsecp512k1 by MORFMOD INC
=========================

libqsecp512k1 8.1.0+epyc.2  |  C++23  |  C ABI 1  |  x86-64

This source distribution implements an experimental elliptic curve
over a 512-bit prime field. It supports ECDSA with SHA-512, Schnorr512
signatures and ECDH with HKDF-SHA-512. The C interface exposes opaque
key handles. Start with example.c, libqsecp512k1.h and Library.txt.

Use disposable test keys only. Keep funds and production secrets out
of this implementation. The project has no independent security audit
or end-to-end constant-time certification. The Lean proof covers the
mathematical domain. Its scope excludes the implementation, signature
protocols and security strength.

License
-------
Copyright (c) 2026 MORFMOD INC
This distribution is licensed under the MIT License. See LICENSE for
the full permission notice and warranty disclaimer.

Quick start
-----------
Extract the whole directory and run commands from its root. This is a
source package. The build scripts compile the library and its own tests.
The optional Lean replay may download dependencies.

Windows x64

Install MSYS2 UCRT64 GCC with C++23 support, OpenSSL 3 with explicit
EC parameters and GMP. Set UCRT64 if installed outside C:\msys64\ucrt64.
Open PowerShell and choose one command for the target computer.

    .\verify-windows.cmd       # Default x86-64-v3 build
    .\Run-5950X.cmd            # AMD Ryzen 9 5950X / Zen 3
    .\Run-EPYC.cmd             # AMD EPYC 9V74 / Zen 4

For baseline x86-64, set $env:GENERIC = '1' before running
.\verify-windows.cmd. The two CPU-specific launchers select their own
target. Each command builds the static library, DLL and test programs
in build and writes local timings to benchmark-windows.csv. To repeat
the tests after a successful build, run .\run-windows.cmd.

Linux x86-64

Install GCC with C++23 support, GNU binutils, Bash, coreutils, GMP
with C++ headers and OpenSSL 3 with explicit EC parameters. Include
the development headers and command-line tools. Check the files first.

    sha256sum --quiet -c SHA256SUMS.txt

Choose one test command. A successful run ends with "All tests passed."

    GENERIC=1 bash test-linux.sh             # Baseline x86-64
    TARGET_CPU=znver3 bash test-linux.sh     # Zen 3
    bash test-linux.sh                       # Zen 4 default

The test script uses a temporary build directory. To keep the library
and examples, run the following commands. Use the same CPU selection
as above on the build command. This example uses the generic build.

    GENERIC=1 bash build-linux.sh
    bash check-release.sh build-linux

Additional checks
-----------------
Set REGENERATE_VECTORS=1 when running test-linux.sh to compare the
published Schnorr512 vectors against the GMP reference generator.
To test the provider profile and regenerate the public parameters in
a temporary directory, run

    GENERIC=1 PROVIDER=1 bash check-profile.sh

Two standalone tools are available after a default Zen 4 build.
Run these commands from the project root. The first compares field
operations with GMP. The second reports the elapsed milliseconds for
the first Schnorr512 verification in a fresh process.

    (
        source ./backend-flags.sh
        g++ -std=c++23 -O3 -funroll-loops "${backend_flags[@]}" \
            field_epyc_tests.cpp -lgmpxx -lgmp -lcrypto -o build-linux/field-tests
        ./build-linux/field-tests
        g++ -std=c++23 -O3 first_verify.cpp build-linux/libqsecp512k1.a \
            -pthread -lcrypto -lgmp -o build-linux/first_verify
        ./build-linux/first_verify
    )

For the optional sanitizer matrix on Zen 4, run bash run-matrix.sh.
For optional secret-data checks, install Valgrind with development
headers and matching debug symbols for the system C library. Run
GENERIC=1 bash test-ct.sh on baseline x86-64. On Zen 4 also run
bash test-ct.sh, which selects the x86-64-v3 + ADX test profile.
These builds contain test instrumentation. Keep ct_tests.cpp out of
applications.

For cross-release tests, set PREVIOUS_LIBRARY to the absolute path of
a trusted, compatible shared library before running test-linux.sh or
verify-windows.cmd. Integration.txt lists the accepted versions and
describes the offline wallet and node simulation.

Primality certificates
----------------------
Both 512-bit primes, the generator, the full group order and the
cofactor can be checked using C++23 alone. From this directory run

    .\check-certificates.cmd

on Windows with MSYS2 UCRT64 GCC. On Linux run

    g++ -std=c++23 -O2 certificates/check.cpp -o check
    ./check

See Proof.txt for the mathematical argument. The certificates directory
contains the research note, the original witness chain as plain data,
two additional PARI/GP ECPP proofs and verification instructions.
Theorem Frozen512.verified in lean/Verified.lean has no hypotheses.
It proves both primes, nonsingularity, the doubling identity, order,
cardinality, cofactor, generation, unique half and the trace bound.
For a fresh Lean 4.36.0 and Mathlib replay, use Bash on Linux or WSL.

    bash lean/replay.sh

See certificates/README.txt for setup and lean/Replay.txt for results.
The theorem concerns the mathematical domain. The C++ implementation
and the signature protocols are outside the theorem.

Scope
-----
Use disposable test keys. The default x86-64 implementation uses fixed
widths for key generation, ECDSA, Schnorr512 and ECDH scalar operations.
Read Audit.txt for the reviewed code, test boundaries and limitations.
Public verification, DER length and public point parsing may vary with
public inputs. The Schnorr512 format is incompatible with BIP340.

PROVIDER=1 delegates ECDSA and ECDH to OpenSSL EVP and disables tables.
Schnorr512 still uses local fixed-width math with a table-free schedule.
This compatibility profile is outside the secret-data test results.
Both profiles require little-endian GCC with unsigned 128-bit integers.

The 512-bit field falls outside the SEC 1 v2.0 field-size profile.
The strict SEC check therefore returns 2. The test scripts check this
expected result. The project makes no claim of SEC 2 designation.

The C ABI and release string come from libqsecp512k1.h. Audit.txt and
Results.txt describe the earlier 8.1.0 builds. The certificate manifest
retains the 8.1.0 identifier and the Lean project retains its 8.0.0
identifier. These describe the unchanged domain proof. See Format.txt
for the wire formats and protocol labels.

Test data
---------
domain.json and qsecp512k1.pem describe the public curve. The PEM files
under the sample and reference directories contain public keys. The
binary fixtures are public points and signatures. All scalars embedded
in test vectors are published examples. Never reuse them as private keys.

The legacy test messages and protocol labels retain their original bytes
for interoperability. SHA256SUMS.txt covers every other packaged file.
It is a consistency check. The archive carries no publisher signature.
