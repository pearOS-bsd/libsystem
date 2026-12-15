#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# On a Mac: run the test with Apple's libiconv, then the same binary with ours in its place (DYLD_LIBRARY_PATH), and compare.
#   sh src/libiconv/test/run.sh OUT	(OUT: the tree of src/libiconv/build.sh)
T=$(cd "$(dirname "$0")" && pwd); OUT=$(cd "${1:?usage: $0 OUT}" && pwd) || exit 1
W=$(mktemp -d "${TMPDIR:-/tmp}/iconvtest.XXXXXX") || exit 1
cc -w -o "$W/t" "$T/iconv_test.c" -liconv -lcharset || exit 1
"$W/t" > "$W/apple.txt" 2> "$W/apple.err" || { echo "Apple's run failed"; exit 1; }
st=0
DYLD_LIBRARY_PATH="$OUT/usr/lib" PATH_I18NMODULE="$OUT/usr/lib/i18n" DYLD_PRINT_LIBRARIES=1 "$W/t" > "$W/ours.txt" 2> "$W/ours.err" || { echo "our run failed ($?)"; st=1; }
# proof that ours answered
grep -E 'from |libiconv|libcharset|/i18n/' "$W/ours.err" | sed 's/^dyld\[[0-9]*\]: <[^>]*> //' | sort -u
grep -q "iconv_open from $OUT/usr/lib/libiconv.2.dylib" "$W/ours.err" || { echo "FAIL: our libiconv was not loaded"; st=1; }
grep -q "locale_charset from $OUT/usr/lib/libcharset.1.dylib" "$W/ours.err" || { echo "FAIL: our libcharset was not loaded"; st=1; }
grep -q "$OUT/usr/lib/i18n/libUTF8.dylib" "$W/ours.err" || { echo "FAIL: our modules were not loaded"; st=1; }
echo "lines: $(wc -l < "$W/apple.txt" | tr -d ' '), differing: $(diff "$W/apple.txt" "$W/ours.txt" | grep -c '^<')"
diff "$W/apple.txt" "$W/ours.txt" | head -40
cmp -s "$W/apple.txt" "$W/ours.txt" || st=1
# the alias file path of libcharset
printf '# c\nUS-ASCII  MYSET\n* OTHER\nx y\n' > "$W/charset.alias"
for d in "$W" "" /nonexistent; do
	a=$(CHARSETALIASDIR=$d "$W/t" 2>/dev/null | grep ^locale_charset)
	b=$(CHARSETALIASDIR=$d DYLD_LIBRARY_PATH="$OUT/usr/lib" PATH_I18NMODULE="$OUT/usr/lib/i18n" "$W/t" 2>/dev/null | grep ^locale_charset)
	[ "$a" = "$b" ] || { echo "FAIL: CHARSETALIASDIR='$d'"; echo "$a"; echo "$b"; st=1; }
done
# every export of Apple's library is there (on a macOS with the SDK's .tbd the list in exports/ is the reference)
for l in libiconv.2 libcharset.1; do
	nm -gUj "$OUT/usr/lib/$l.dylib" | sort > "$W/have"
	m=$(grep -v -e '^_locale_charset$' -e '^_libcharset_set_relocation_prefix$' "$T/../../../exports/$l.exp" | sort | comm -23 - "$W/have")
	[ $l = libcharset.1 ] && m=$(sort "$T/../../../exports/$l.exp" | comm -23 - "$W/have")
	[ -z "$m" ] || { echo "FAIL: $l misses: $m"; st=1; }
done
rm -rf "$W"
[ $st = 0 ] && echo PASS
exit $st
