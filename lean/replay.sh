#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
lean --version | grep -F 'version 4.36.0,'
if [[ -z "${QSECP_MATHLIB_PATH:-}" ]]; then
    # Use the revision pinned in lakefile.toml. Fetch the imported modules only.
    if [[ ! -f lake-manifest.json ]]; then
        MATHLIB_NO_CACHE_ON_UPDATE=1 lake update
    fi
    lake exe cache get Mathlib.AlgebraicGeometry.EllipticCurve.Affine.Point \
      Mathlib.FieldTheory.Finite.Basic Mathlib.GroupTheory.Perm.Cycle.Type \
      Mathlib.Tactic.LinearCombination Mathlib.Tactic.Linarith
    QSECP_MATHLIB_PATH=$(lake env printenv LEAN_PATH)
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
modules=(Domain Geometry Jacobian Reduction Cube Exact Verified)
for m in "${modules[@]}"; do cp "$m.lean" "$work/"; done
cp lean-toolchain "$work/"
cd "$work"
export LEAN_PATH="$work:$QSECP_MATHLIB_PATH"
for m in "${modules[@]}"; do
    lean -j2 -s 65536 -DwarningAsError=true -o "$m.olean" "$m.lean" | tee "$m.txt"
    leanchecker --verbose "$m"
    echo "PASS  kernel replay $m"
done
for thm in mainPrimes cardinality cofactor uniqueHalf verified; do
    grep -Fxq "'Frozen512.$thm' depends on axioms: [propext, Classical.choice, Quot.sound]" Verified.txt
done
echo "PASS  Frozen512.verified with the three standard Lean axioms"
