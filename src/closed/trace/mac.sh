#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# macOS: build our libsystem_trace and compare it with Apple's: the same test program loads one, then the other.
#   sh src/closed/trace/mac.sh OUT
R=$(cd "$(dirname "$0")/../../.." && pwd); mkdir -p "$1"; O=$(cd "$1" && pwd); cd "$R" || exit 1
CFLAGS="-arch x86_64 -O1 -g -w"
clang $CFLAGS -dynamiclib -fblocks -Isrc/closed/trace -install_name /usr/lib/system/libsystem_trace.dylib -undefined dynamic_lookup -Wl,-not_for_dyld_shared_cache -L"$(xcrun --show-sdk-path)/usr/lib/system" -lobjc \
	-Wl,-exported_symbols_list,exports/libsystem_trace.exp -o "$O/libsystem_trace.dylib" src/closed/trace/*.c src/closed/trace/*.m || exit 1
n=$(nm -gUj "$O/libsystem_trace.dylib" | sort -u | comm -12 - exports/libsystem_trace.exp | wc -l | tr -d ' ')
echo "exports: $n of $(wc -l < exports/libsystem_trace.exp | tr -d ' ')"
clang $CFLAGS -fblocks -Wl,-export_dynamic -o "$O/trace_test" test/trace_test.c || exit 1
cd "$O" || exit 1
fail=0
for s in formats packs enablement hooks activities signposts helpers rtlog backtrace misc; do
	TRACE_TEST_DEBUG=1 ./trace_test /usr/lib/system/libsystem_trace.dylib $s > a_$s.txt 2> a_$s.err; a=$?
	./trace_test "$O/libsystem_trace.dylib" $s > o_$s.txt 2> o_$s.err; o=$?
	# addresses and image ids differ between runs
	sed -i '' -E 's/[0-9A-F]{8}-[0-9A-F-]{27} \+0x[0-9a-f]+/FRAME/' a_$s.txt o_$s.txt
	if diff a_$s.txt o_$s.txt > d_$s.txt; then echo "== $s: same $(wc -l < a_$s.txt | tr -d ' ') lines (exit $a $o)"; else echo "== $s: DIFFERENT (exit $a $o)"; cat d_$s.txt; fail=1; fi
done
exit $fail
