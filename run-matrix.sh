#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
for g in 0 1; do
    for p in 0 1; do
        GENERIC=$g PROVIDER=$p bash test-sanitized.sh
        echo "PASS  sanitizer suite GENERIC=$g PROVIDER=$p"
    done
done
