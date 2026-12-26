#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
source ./backend-flags.sh
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
sha256sum -c frozen.sha256
cxx=(g++ -std=c++23 -O1 -pthread -Wall -Wextra -Wpedantic -Werror "${backend_flags[@]}")
"${cxx[@]}" sec_checks.cpp curve512.cpp -lcrypto "${public_libs[@]}" -o "$d/check"
if (( $# )); then "$d/check" "$@"; exit 0; fi
"$d/check"
rc=0
"$d/check" --require-sec1 > "$d/strict.txt" || rc=$?
test "$rc" -eq 2
echo "PASS  strict mode refused this domain with exit 2"
"${cxx[@]}" verify.cpp -lcrypto "${public_libs[@]}" -o "$d/verify"
(cd "$d" && ./verify --export)
for f in domain.json vectors.csv qsecp512k1.pem; do cmp "$f" "$d/$f"; done
echo 'PASS  domain description, PEM and vectors reproduce byte for byte'
openssl ecparam -in qsecp512k1.pem -check -noout
for dir in sample cli-sample; do
    openssl dgst -sha512 -verify "$dir/public.pem" -signature "$dir/signature.der" "$dir/message.txt"
done
