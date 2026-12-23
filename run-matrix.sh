#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
for g in 0 1; do
    for p in 0 1; do
        GENERIC=$g PROVIDER=$p bash test-sanitized.sh
        echo "PASS  sanitizer suite GENERIC=$g PROVIDER=$p"
    done
done
