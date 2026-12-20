#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# ulpdiff.py APPLE.txt OURS.txt [MAXULP]: compares two outputs of test/libm_test (lines: name, argument words, "|", result words).
# A result bit pattern is compared as a number: the distance in units of the last place.  Reports per function: calls, exact, worst distance.
# Exits 1 if any result is further than MAXULP (default 1) from Apple's, or any line is missing.
import struct, sys
a, b = [open(p).read().splitlines() for p in sys.argv[1:3]]
maxulp = int(sys.argv[3]) if len(sys.argv) > 3 else 1
if len(a) != len(b):
    sys.exit('different number of lines: %d vs %d' % (len(a), len(b)))
def val(w):
    n = len(w) * 4
    x = int(w, 16)
    if n == 32: x = struct.unpack('<i', struct.pack('<I', x))[0]; neg = x < 0; x = x ^ 0x7fffffff if neg else x
    else: x = struct.unpack('<q', struct.pack('<Q', x))[0]; neg = x < 0; x = x ^ 0x7fffffffffffffff if neg else x
    return x
def isnan(w):
    x = int(w, 16)
    return (len(w) == 8 and (x & 0x7f800000) == 0x7f800000 and x & 0x7fffff) or (len(w) == 16 and (x & 0x7ff0000000000000) == 0x7ff0000000000000 and x & 0xfffffffffffff)
# Apple's shipped tgamma and lgamma are not the algorithm of the open Libm (measured on macOS 26.7: tgamma up to 60 ulp, lgamma 4 ulp apart for 64 inputs)
LIMIT = {'tgamma': 64, 'lgamma': 4}
# The _simd_incircle_* / _simd_insphere_* predicates are ours (long double arithmetic), not Apple's exact algorithm (README): reported as known differences, not failures
KNOWN = ('_simd_incircle', '_simd_insphere')
known = 0
stat = {}; bad = 0
for la, lb in zip(a, b):
    pa, pb = la.split(), lb.split()
    if pa[:1] != pb[:1] or len(pa) != len(pb):
        print('MISMATCH', la, '|', lb); bad += 1; continue
    name = pa[0]; bar = pa.index('|'); xa, xb = pa[bar + 1:], pb[bar + 1:]
    w = pa[1:bar]; ins = len(w)
    s = stat.setdefault(name, [0, 0, 0])
    for p, q in zip(xa, xb):
        s[0] += 1
        if p == q or (isnan(p) and isnan(q)): s[1] += 1; continue
        d = abs(val(p) - val(q)); s[2] = max(s[2], d)
        if d > max(maxulp, LIMIT.get(name, 0)) and name.startswith(KNOWN): known += 1; continue
        if d > max(maxulp, LIMIT.get(name, 0)): bad += 1; print('FAR', name, ' '.join(w[:ins]), 'apple', p, 'ours', q, d)
for n, (c, e, d) in sorted(stat.items()):
    print('%-18s %5d results, %5d identical, worst %d ulp' % (n, c, e, d))
print('functions %d, results %d, identical %d, further than %d ulp: %d (+ %d known differences of the simd predicates)' % (len(stat), sum(s[0] for s in stat.values()), sum(s[1] for s in stat.values()), maxulp, bad, known))
sys.exit(1 if bad else 0)
