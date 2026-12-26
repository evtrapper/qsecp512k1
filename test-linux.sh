#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
sha256sum -c --quiet SHA256SUMS.txt
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
flags=(-Werror -O3 -std=c++23 -Wall -Wextra -Wpedantic)
g++ -std=c++23 -O2 -Wall -Wextra -Wpedantic -Werror certificates/check.cpp -o "$work/check-certificates"
"$work/check-certificates"
bash certificates/reject.sh "$work/check-certificates"
bash build-linux.sh "$work"
"$work/sec_checks"
rc=0
"$work/sec_checks" --require-sec1 > "$work/strict.txt" || rc=$?
test "$rc" = 2
echo "PASS  Strict SEC domain check correctly rejected 512-bit field width"
"$work/PEM-test"
"$work/fixed_tests"
"$work/projective_tests"
"$work/scalar_tests"
"$work/keygen_tests"
"$work/verify" --replay
mkdir "$work/replay"
(cd "$work/replay" && "$work/verify" --export)
for f in domain.json vectors.csv qsecp512k1.pem; do cmp "$f" "$work/replay/$f"; done
echo 'PASS  Exported domain, vectors and PEM match shipped files'
openssl ecparam -in qsecp512k1.pem -check -noout
"$work/signatures"
"$work/signatures" --sample "$work/fresh"
for d in sample cli-sample "$work/fresh"; do
    "$work/signatures" --verify-pem "$d/public.pem" "$d/message.txt" "$d/signature.der"
    openssl dgst -sha512 -verify "$d/public.pem" -signature "$d/signature.der" "$d/message.txt"
    if [[ -f "$d/public.bin" ]]; then
        "$work/signatures" --verify "$d/public.bin" "$d/message.txt" "$d/signature.der"
    fi
done
if "$work/signatures" --verify sample/public.bin cli-sample/message.txt sample/signature.der 2>"$work/negative.log"; then
    echo 'Unexpected acceptance of mismatched message' >&2
    exit 1
fi
grep -q 'signature rejected' "$work/negative.log"
echo 'PASS  Mismatched file rejected'
"$work/signatures" --schnorr-sample "$work/new-schnorr"
"$work/signatures" --schnorr-verify schnorr-sample/xonly.bin schnorr-sample/message.txt schnorr-sample/signature.bin
if "$work/signatures" --schnorr-verify-v3 schnorr-sample/xonly.bin schnorr-sample/message.txt schnorr-sample/signature.bin 2>"$work/version.log"; then
    echo 'Unexpected format acceptance' >&2
    exit 1
fi
grep -q 'Schnorr signature rejected' "$work/version.log"
# v4 used the original field and order. No implicit legacy mode is allowed.
legacy=(reference/legacy/xonly.bin reference/legacy/message.txt reference/legacy/signature.bin)
current=(schnorr-sample/xonly.bin schnorr-sample/message.txt schnorr-sample/signature.bin)
"$work/signatures" --schnorr-verify-v4 "${legacy[@]}"
if "$work/signatures" --schnorr-verify "${legacy[@]}" 2>"$work/v4.err"; then exit 1; fi
grep -q 'Schnorr signature rejected' "$work/v4.err"
if "$work/signatures" --schnorr-verify-v4 "${current[@]}" 2>"$work/current.err"; then exit 1; fi
grep -q 'Schnorr signature rejected' "$work/current.err"
if "$work/signatures" --verify-pem reference/legacy/v4-public.pem sample/message.txt sample/signature.der 2>"$work/dom.err"; then exit 1; fi
grep -q 'unexpected public key domain' "$work/dom.err"
echo 'PASS  Explicit v4 verification, mutual rejection and old PEM domain rejection'
if [[ "${REGENERATE_VECTORS:-0}" == 1 ]]; then
    g++ "${flags[@]}" reference/vectors.cpp -lgmpxx -lgmp -lcrypto -o "$work/reference"
    "$work/reference" > "$work/reference.inc"
    cmp schnorr512_vectors.inc "$work/reference.inc"
    echo 'PASS  GMP reference output matches all published vectors'
fi
"$work/tests"
"$work/benchmark"
if [[ -n "${SAVE_BINARIES:-}" ]]; then
    mkdir -p "$SAVE_BINARIES"
    cp -L "$work"/{libqsecp512k1.a,libqsecp512k1.so,libqsecp512k1.so.1,example,example-static,interop,integration,integration-static,exports.txt} "$SAVE_BINARIES/"
fi
echo 'All tests passed.' 
