#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
D=$(mktemp -d)
trap 'rm -rf -- "$D"' EXIT
export ASAN_OPTIONS=detect_leaks=${LEAK_CHECK:-0}:halt_on_error=1:quarantine_size_mb=16:thread_local_quarantine_size_kb=128:malloc_context_size=10 UBSAN_OPTIONS=halt_on_error=1
echo "C++23 ASan + UBSan  $ASAN_OPTIONS"
flags=(--param=ggc-min-expand=10 --param=ggc-min-heapsize=16384 -O1 -pthread -g0 -std=c++23 -fno-omit-frame-pointer -fsanitize=address,undefined -no-pie)
source ./backend-flags.sh
flags+=("${backend_flags[@]}")
g++ "${flags[@]}" -E -dM curve512.cpp > "$D/macros"
grep "^#define CURVE512_" "$D/macros"
if [[ "${PROVIDER:-0}" == 1 ]]; then
    grep -q "^#define CURVE512_EVP_ONLY " "$D/macros"
    grep -q "^#define CURVE512_NO_TABLES " "$D/macros"
    if grep -Eq "^#define CURVE512_(FAST_ECDSA|FIXED_BASE) " "$D/macros"; then exit 1; fi
else
    grep -q "^#define CURVE512_FIXED_BASE " "$D/macros"
    grep -q "^#define CURVE512_FAST_ECDSA " "$D/macros"
fi
g++ "${flags[@]}" -c curve512.cpp -o "$D/san.o"
for app in tests verify signatures benchmark fixed_tests projective_tests scalar_tests keygen_tests; do
    g++ "${flags[@]}" "$app.cpp" "$D/san.o" -lcrypto "${public_libs[@]}" -o "$D/san-$app"
done
gcc -std=c11 -O1 -fsanitize=address,undefined -c example.c -o "$D/c.o"
g++ "${flags[@]}" libqsecp512k1.cpp "$D/c.o" "$D/san.o" -lcrypto "${public_libs[@]}" -o "$D/c-example"
"$D/c-example"
g++ "${flags[@]}" libqsecp512k1.cpp integration.cpp "$D/san.o" -lcrypto "${public_libs[@]}" -o "$D/san-integration"
"$D/san-integration"
"$D/san-fixed_tests"
"$D/san-projective_tests"
"$D/san-scalar_tests"
"$D/san-keygen_tests"
"$D/san-tests"
"$D/san-verify" --replay
"$D/san-signatures" --sample "$D/san-demo"
"$D/san-signatures" --verify-pem cli-sample/public.pem cli-sample/message.txt cli-sample/signature.der
"$D/san-benchmark"
"$D/san-signatures" --schnorr-sample "$D/aux-sample"
"$D/san-signatures" --schnorr-verify schnorr-sample/xonly.bin schnorr-sample/message.txt schnorr-sample/signature.bin
