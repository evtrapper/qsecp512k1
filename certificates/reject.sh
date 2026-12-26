#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")/.."
checker=$(realpath "${1:?Supply the path to the standalone verifier}")
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
reject()
{
    local why=$1
    shift
    local status=0
    "$checker" "$@" >"$tmp/check.txt" 2>&1 || status=$?
    test "$status" = 1 && grep -q '^FAIL  ' "$tmp/check.txt" || {
        echo "Unexpected result for $why" >&2
        cat "$tmp/check.txt" >&2
        exit 1
    }
    echo "PASS  Rejected $why"
}
sed '$d' certificates/p.cert > "$tmp/bad"
reject "missing step" --p "$tmp/bad"
sed '1s/^./-/' certificates/n.cert > "$tmp/bad"
reject "negative target" --n "$tmp/bad"
sed '$s/ F2848AB / F /' certificates/n.cert > "$tmp/bad"
reject "composite terminal integer" --n "$tmp/bad"
sed '$s/ [^ ]*$/ 0/' certificates/p.cert > "$tmp/bad"
reject "changed ordinate" --p "$tmp/bad"
sed '$s/ F2848AB .*/ F2848AB 0 0 0 0/' certificates/p.cert > "$tmp/bad"
reject "singular auxiliary curve" --p "$tmp/bad"
sed '$s/ F2848AB / 7 /' certificates/n.cert > "$tmp/bad"
reject "insufficient order bound" --n "$tmp/bad"
sed '$s/$/ 1/' certificates/p.cert > "$tmp/bad"
reject "extra column" --p "$tmp/bad"
sed '13s/ 2ACA409D34E751 / 2ACA409D34E753 /' certificates/p.cert > "$tmp/bad"
reject "broken chain" --p "$tmp/bad"
