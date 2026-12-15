#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# libiconv.2.dylib, libcharset.1.dylib and the i18n modules (usr/lib/i18n/lib*.dylib) under Apple's install names, from Apple's
# open libiconv (upstream/libiconv, BSD licensed files) and our libcharset.c.
#   sh src/libiconv/build.sh OUT
# On a Mac: nothing else is needed.  Elsewhere: CC="clang --target=x86_64-apple-macosx14.0 -isysroot SDK" LDFLAGS=-fuse-ld=...
# The data (/usr/share/i18n) is the Mac's or FreeBSD's own: both use the citrus format.
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); U=$R/upstream/libiconv; OUT=${1:?usage: $0 OUT}
CC=${CC:-cc}; B=$OUT/obj-iconv
mkdir -p "$B" "$OUT/usr/lib/i18n"
# the three paths are in the private paths.h of Apple's Libc, not in the SDK
CF="-Os -fno-common -w -I$S/include -I$U/citrus -D_PATH_ESDB=\"/usr/share/i18n/esdb\" -D_PATH_CSMAPPER=\"/usr/share/i18n/csmapper\" -D_PATH_I18NMODULE=\"/usr/lib/i18n\""
M="-DBUILDING_LIBICONV -DBUILDING_DLL -DENABLE_RELOCATABLE -DIN_LIBRARY -DNO_XMALLOC -DPIC -Drelocate=libiconv_relocate -Dset_relocation_prefix=libiconv_set_relocation_prefix"

$CC $CF -dynamiclib -install_name /usr/lib/libcharset.1.dylib -compatibility_version 1 -current_version 1 \
	-Wl,-exported_symbols_list,$R/exports/libcharset.1.exp -o "$OUT/usr/lib/libcharset.1.dylib" "$S/libcharset.c" $LDFLAGS

objs=
for f in __iconv_get_list __iconv_free_list __iconv bsd_iconv citrus_bcs_strtol citrus_bcs_strtoul citrus_bcs citrus_csmapper \
	citrus_db citrus_db_factory citrus_db_hash citrus_esdb citrus_hash citrus_iconv citrus_lookup_factory citrus_lookup \
	citrus_mapper citrus_memstream citrus_mmap citrus_module citrus_none citrus_pivot_factory citrus_prop citrus_stdenc \
	iconv_canonicalize iconv_close iconv_compat iconv_open_into iconv_open iconv_set_relocation_prefix iconvctl iconvlist iconv; do
	$CC $CF $M -c "$U/citrus/$f.c" -o "$B/$f.o"
	objs="$objs $B/$f.o"
done
# the two libcharset names of the list come from the re-export
grep -v -e '^_locale_charset$' -e '^_libcharset_set_relocation_prefix$' "$R/exports/libiconv.2.exp" > "$B/libiconv.exp"
$CC -dynamiclib -install_name /usr/lib/libiconv.2.dylib -compatibility_version 7 -current_version 7 \
	-Wl,-exported_symbols_list,"$B/libiconv.exp" -Wl,-reexport_library,"$OUT/usr/lib/libcharset.1.dylib" \
	-o "$OUT/usr/lib/libiconv.2.dylib" $objs $LDFLAGS

mod() {	# name directory source
	$CC $CF -I"$U/libiconv_modules/$2" -I"$U/libiconv_modules/UTF8" -dynamiclib -install_name /usr/lib/i18n/lib$1.dylib -compatibility_version 1 -current_version 1 \
		-o "$OUT/usr/lib/i18n/lib$1.dylib" "$U/libiconv_modules/$2/$3.c" "$OUT/usr/lib/libiconv.2.dylib" $LDFLAGS
}
for n in BIG5 DECHanyu DECKanji EUC EUCTW GBK2K HZ ISO2022 JOHAB MSKanji UES UTF1632 UTF7 UTF8 UTF8MAC VIQR ZW \
	iconv_none iconv_std mapper_646 mapper_none mapper_serial mapper_std mapper_zone; do
	f=citrus_$(echo "$n" | tr 'A-Z' 'a-z')
	mod "$n" "$n" "$f"
done
# Apple ships mapper_parallel as a second build of the serial mapper
mod mapper_parallel mapper_serial citrus_mapper_serial
rm -rf "$B"
echo "built $OUT/usr/lib/libiconv.2.dylib, libcharset.1.dylib, $(ls "$OUT/usr/lib/i18n" | wc -l | tr -d ' ') modules"
