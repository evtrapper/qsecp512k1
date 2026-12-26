# qsecp512k1
# Copyright (c) 2026 MORFMOD INC
# SPDX-License-Identifier: MIT

# Default to the AMD EPYC 9V74 ISA for this package.
case "${GENERIC:-0}:${PROVIDER:-0}" in 0:0|1:0|0:1|1:1) ;; *) echo 'Expected 0 or 1 for GENERIC and PROVIDER' >&2; exit 2;; esac
backend_flags=()
public_libs=()
if [[ "${GENERIC:-0}" != 1 ]]; then
    case "${TARGET_CPU:-znver4}" in
        znver4) backend_flags+=(-march=znver4 -mtune=znver4 -mprefer-vector-width=256)
             if [[ "${PROVIDER:-0}" == 0 ]]; then
                 backend_flags+=(-DQ512_GMP_PUBLIC -DQ512_WINDOW_BITS=13)
                 public_libs+=(-lgmp)
             fi;;
        znver3) backend_flags+=(-march=znver3 -mtune=znver3);;
        memcheck) backend_flags+=(-march=x86-64-v3 -madx -mtune=znver4);;
        *) echo "Unsupported TARGET_CPU" >&2; exit 2;;
    esac
fi
if [[ "${PROVIDER:-0}" == 1 ]]; then backend_flags+=(-DCURVE512_NO_TABLES -DCURVE512_EVP_ONLY); fi
printf 'GENERIC=%s PROVIDER=%s flags=%s\n' "${GENERIC:-0}" "${PROVIDER:-0}" "${backend_flags[*]}"
