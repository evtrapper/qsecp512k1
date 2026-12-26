#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
out=$(realpath -m "${1:-build-linux}")
mkdir -p "$out"
opt=(-O3 -funroll-loops -Wall -Wextra -Wpedantic -Werror -pthread)
source ./backend-flags.sh
opt+=("${backend_flags[@]}")
cxx=(g++ -std=c++23 -fPIC -fvisibility=hidden "${opt[@]}")
"${cxx[@]}" -c curve512.cpp -o "$out/core.o"
"${cxx[@]}" -c libqsecp512k1.cpp -o "$out/api.o"
ar rcs "$out/libqsecp512k1.a" "$out/core.o" "$out/api.o"
g++ -shared -pthread -Wl,-z,defs,-soname,libqsecp512k1.so.1,--version-script=libqsecp512k1.map \
  "$out/core.o" "$out/api.o" -lcrypto "${public_libs[@]}" -o "$out/libqsecp512k1.so.1"
ln -sfn libqsecp512k1.so.1 "$out/libqsecp512k1.so"
gcc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -c example.c -o "$out/example.o"
gcc "$out/example.o" -L"$out" -lqsecp512k1 -Wl,-rpath,'$ORIGIN' -o "$out/example"
g++ "$out/example.o" "$out/libqsecp512k1.a" -pthread -lcrypto "${public_libs[@]}" -o "$out/example-static"
"$out/example"
"$out/example-static"
nm -D --defined-only "$out/libqsecp512k1.so.1" | awk '$2=="T"{print $3}' |sort > "$out/exports.txt"
test "$(grep -c '^qsecp512k1_' "$out/exports.txt")" = 18
"${cxx[@]}" -c integration.cpp -o "$out/tx.o"
g++ -pthread "$out/tx.o" -L"$out" -lqsecp512k1 -lcrypto "${public_libs[@]}" -Wl,-rpath,'$ORIGIN' -o "$out/integration"
g++ -pthread "$out/tx.o" "$out/libqsecp512k1.a" -lcrypto "${public_libs[@]}" -o "$out/integration-static"
"$out/integration"
"$out/integration-static"
"${cxx[@]}" interop.cpp -ldl -o "$out/interop"
if [[ -n "${PREVIOUS_LIBRARY:-}" ]]; then
    "$out/interop" "$(realpath "$PREVIOUS_LIBRARY")" "$out/libqsecp512k1.so.1"
fi
for app in sec_checks PEM-test tests signatures verify benchmark fixed_tests projective_tests scalar_tests keygen_tests; do
    echo "Compiling $app.cpp"
    "${cxx[@]}" --param=ggc-min-expand=12 --param=ggc-min-heapsize=16384 "$app.cpp" "$out/libqsecp512k1.a" -lcrypto "${public_libs[@]}" -o "$out/$app"
done
echo 'PASS  Static library, shared object, 18 C exports and both C11 consumers'
