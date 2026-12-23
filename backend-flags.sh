# Sourced by both builds. Match the original v8 release defaults.
case "${GENERIC:-0}:${PROVIDER:-0}" in 0:0|1:0|0:1|1:1) ;; *) echo 'Expected 0 or 1 for GENERIC and PROVIDER' >&2; exit 2;; esac
backend_flags=()
if [[ "${GENERIC:-0}" != 1 ]]; then backend_flags+=(-march=x86-64-v3 -mtune=znver3); fi
if [[ "${PROVIDER:-0}" == 1 ]]; then backend_flags+=(-DCURVE512_NO_TABLES -DCURVE512_EVP_ONLY); fi
printf 'GENERIC=%s PROVIDER=%s flags=%s\n' "${GENERIC:-0}" "${PROVIDER:-0}" "${backend_flags[*]}"
