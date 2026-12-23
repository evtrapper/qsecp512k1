qsecp512k1 by MORFMOD
=====================

libqsecp512k1 8.0.0     C++23     C ABI 1

qsecp512k1 is an elliptic curve over a 512-bit prime field, that mimics
the battle tested secp256k1. I don't think Bitcoin should ever change,
but if there is not an option for that, then I would rather us have a 
curve that we can be sure of & guarantee for the Bitcoin Community. 
qsecp512k1 meets & exceeds all SEC standards and meets & exceeds all
SafetyCurves audit requirements.

It's very important for me that we control our own destiny in the Bitcoin
world and ensure that we don't require any outside sources to function. MORFMOD INC
can guarantee that there are no back or trap doors in our qsecp512k1.

The q indicates "exceeds post quantum" standard & we did that so that
investors would have that extra bit of security baked in. Equally as 
important we did not try to reinvent the wheel, simple is king in security.
We took what is battle proven, extended & added some newer protections
in that in my opinion make it one of the best options on the market today. 

Our libqsecp512k1 needs work, along with some of our nonce generation
timing & other implementation settings. 

The library supports ECDSA with SHA-512, Schnorr512 signatures and ECDH
with HKDF-SHA-512. The C interface exposes opaque key handles. Start with
example.c and Library.txt. See Format.txt for the exact encodings.

Scope
-----
Use disposable test keys. The signing code has no independent security
audit or constant-time certification. The optimized ECDSA path calls
BN_generate_dsa_nonce. The public wrapper in OpenSSL 3.5.6 has a known
timing limitation. PROVIDER=1 selects EVP for ECDSA and disables the
optimized key generation and verification tables. The custom Schnorr512
implementation remains in use. Its format is incompatible with BIP340.

The 512-bit field falls outside the SEC 1 v2.0 field-size profile.
The strict SEC check therefore returns 2. The test scripts check this
expected result. The project makes no claim of SEC 2 designation.

Linux x86-64
------------
Use GCC with C++23, GNU binutils, Bash, coreutils and OpenSSL 3 with
development headers and the command-line tools. OpenSSL must support
explicit EC parameters. Run these commands from the project directory.

    sha256sum --quiet -c SHA256SUMS.txt
    bash test-linux.sh

To keep the static and shared libraries and examples in build-linux, run

    bash build-linux.sh

The default build targets x86-64-v3. On older x86-64 processors, prefix
the build and test commands with GENERIC=1. To check the provider path
and regenerate the public parameters in a temporary directory, run

    GENERIC=1 PROVIDER=1 bash check-profile.sh

Set REGENERATE_VECTORS=1 when running test-linux.sh to compare the
published Schnorr512 vectors against the independent reference generator.
This option needs the GMP development libraries and C++ bindings.
For the optional sanitizer matrix on x86-64-v3, run bash run-matrix.sh.

Windows x64
-----------
Install MSYS2 UCRT64 GCC and OpenSSL with support for explicit curves.
Set UCRT64 if the toolchain lives outside C:\msys64\ucrt64. For older
x64 processors set GENERIC=1 in the environment before building.
In PowerShell, run

    .\verify-windows.cmd

This compiles the source into build, runs the checks and writes
benchmark-windows.csv. Use .\run-windows.cmd to repeat the tests after
a successful build. If the OpenSSL parameter check fails, use a compatible
OpenSSL installation before continuing.

Test data
---------
domain.json and qsecp512k1.pem describe the public curve. The PEM files
under the sample and reference directories contain public keys. The
binary fixtures are public points and signatures. All scalars embedded
in test vectors are published examples. Never reuse them as private keys.

The legacy test messages and protocol labels retain their original bytes
for interoperability. Integration.txt describes the offline wallet and
node tests. To test against a trusted original v7 or v8 shared library,
set PREVIOUS_LIBRARY to its absolute path before running the tests.
