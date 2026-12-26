#!/usr/bin/env bash
# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

set -euo pipefail
cd "$(dirname "$0")"
if [[ "${PROVIDER:-0}" != 0 ]]; then
    echo "This test covers the fixed-width backend only." >&2
    exit 2
fi
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export TARGET_CPU=memcheck
source ./backend-flags.sh
flags=(-std=c++23 -O3 -funroll-loops -fPIC -fvisibility=hidden -pthread -Wall -Wextra
       -Werror -Wpedantic -DQSECP_CT_TEST "${backend_flags[@]}")
g++ "${flags[@]}" curve512.cpp libqsecp512k1.cpp ct_tests.cpp -lcrypto \
    -Wl,--wrap=RAND_priv_bytes -o "$work/ct"
valgrind --tool=memcheck --error-exitcode=97 --leak-check=full \
    --errors-for-leak-kinds=definite,indirect --undef-value-errors=yes "$work/ct"
