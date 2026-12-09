#!/usr/bin/env bash
# Fails if any of the given x86_64 binaries (.so, .a, .dll) contain instructions beyond the baseline
# x86-64 ISA (AVX/AVX2, BMI1/BMI2, MOVBE, ADX...), which would crash with SIGILL on older CPUs.
# This guards against build machines whose compiler defaults to a newer ISA level (e.g. x86-64-v3).
set -euo pipefail

[[ $# -eq 0 ]] && echo "usage: $0 <binary>..." && exit 1

# VEX-encoded instructions (AVX and later) are all prefixed with 'v' and use %xmm/%ymm/%zmm registers.
# tzcnt is not listed: compilers emit it for __builtin_ctz on baseline targets as 'rep bsf', which
# objdump decodes as tzcnt but older CPUs execute as bsf.
FORBIDDEN='^(v[a-z0-9]+|rorx|mulx|shlx|shrx|sarx|andn|bextr|blsi|blsmsk|blsr|bzhi|pdep|pext|movbe|lzcnt|adcx|adox)$'

status=0
for bin in "$@"; do
  if [[ ! -f "$bin" ]]; then
    echo "ERROR: $bin not found"
    status=1
    continue
  fi
  found=$(objdump -d --no-show-raw-insn "$bin" | awk -F'\t' 'NF >= 2 { split($2, a, " "); print a[1] }' | grep -E "$FORBIDDEN" | sort | uniq -c || true)
  if [[ -n "$found" ]]; then
    echo "ERROR: $bin contains instructions beyond the x86-64 baseline:"
    echo "$found"
    status=1
  else
    echo "OK: $bin only uses baseline x86-64 instructions"
  fi
done
exit $status
