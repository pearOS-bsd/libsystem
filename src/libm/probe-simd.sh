#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: black-box probe of Apple's _simd_orient/incircle/insphere exports, plus lldb's disassembly of each (of the loaded image in a running process).
#   sh src/libm/probe-simd.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT"
cc -arch x86_64 -w -O0 -o "$OUT/probe_simd" "$S/probe-simd.c"
"$OUT/probe_simd" | tee "$OUT/probe.txt"
for n in __simd_orient_pf2 __simd_orient_vf2 __simd_orient_pf3 __simd_orient_vf3 __simd_incircle_pf2 __simd_insphere_pf3 __simd_orient_pd2 __simd_orient_ph2; do
	echo "=== $n"; lldb -b -o "b main" -o run -o "disassemble -n $n -c 120" -o kill -- "$OUT/probe_simd" 2>&1 | grep -E "^\s+0x|libsystem_m.dylib\`" | head -150 || true
done | tee "$OUT/disasm.txt"
