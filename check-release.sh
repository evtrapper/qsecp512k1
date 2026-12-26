#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

# Check the uninstrumented default Linux library and its public ABI.
set -euo pipefail
cd "$(dirname "$0")"
out=$(realpath "${1:-build-linux}")
so="$out/libqsecp512k1.so.1"
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
sha256sum -c --quiet frozen.sha256
LC_ALL=C nm -D --defined-only "$so" | awk '$2=="T" {sub(/@.*/,"",$3);print $3}' |
    LC_ALL=C sort >"$work/exports"
grep -oE 'qsecp512k1_[a-z_]+\(' libqsecp512k1.h | tr -d '(' |
    LC_ALL=C sort -u >"$work/header"
test "$(wc -l < "$work/exports")" = 18
cmp "$work/exports" "$work/header"
nm -D -u "$so" | awk '{print $NF}' | cut -d@ -f1 >"$work/imports"
grep -qx RAND_priv_bytes "$work/imports"
if grep -Ex 'BN_generate_dsa_nonce|ECDSA_do_sign.*|EVP_DigestSign.*|EVP_PKEY_get_bn_param|EVP_PKEY_get1_EC_KEY|EC_KEY_.*|BN_priv_rand.*|__wrap_.*' "$work/imports"; then
    echo "Unexpected dependency for the default private backend" >&2
    exit 1
fi
nm -C "$so" >"$work/names"
grep -Fq 'curve512::secret::' "$work/names"
if grep -E '(__wrap_RAND_priv_bytes|__real_RAND_priv_bytes|ct_tests.cpp)' "$work/names"; then
    echo "Test instrumentation present" >&2
    exit 1
fi
echo 'PASS  Frozen hashes, 18 public C exports and default dependency checks'
for mode in native tablefree; do
    flags=()
    if [[ "$mode" == tablefree ]]; then flags+=(-DCURVE512_NO_TABLES); fi
    g++ -std=c++23 -Wall -Wextra -Wpedantic -Werror -O3 -funroll-loops \
        "${flags[@]}" peer_tests.cpp -lcrypto -o "$work/$mode"
    "$work/$mode"
done
