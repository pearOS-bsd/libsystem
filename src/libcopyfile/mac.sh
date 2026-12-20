#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause (our script; copyfile is Apple open source, APSL-2.0, cloned at build time and not kept in this repository)
# On a Mac: libcopyfile built from Apple's open source as /usr/lib/system/libcopyfile.dylib, then test/copyfile_test.c with Apple's and with ours in its place
# (DYLD_LIBRARY_PATH): the same program, the same files, the outputs are compared.  Checks the exports against Apple's list and that dyld really loaded ours.
#   sh src/libcopyfile/mac.sh OUT
set -e
S=$(cd "$(dirname "$0")" && pwd); R=$(cd "$S/../.." && pwd); OUT=${1:?usage: $0 OUT}; mkdir -p "$OUT/usr/lib/system"; OUT=$(cd "$OUT" && pwd)
W=$OUT/work; mkdir -p "$W"
[ -d "$W/copyfile" ] || git clone -q --depth 1 https://github.com/apple-oss-distributions/copyfile "$W/copyfile"
L=$OUT/usr/lib/system/libcopyfile.dylib
# private headers that the public SDK lacks: xnu's <sys/fsctl.h> (read at build time, not kept), and the one libxpc call copyfile makes
mkdir -p "$W/inc/System/sys" "$W/inc/xpc"
[ -f "$W/inc/System/sys/fsctl.h" ] || curl -fsSL -o "$W/inc/System/sys/fsctl.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/fsctl.h
[ -f "$W/inc/System/sys/content_protection.h" ] || curl -fsSL -o "$W/inc/System/sys/content_protection.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/content_protection.h
sed -i '' 's/^#ifdef PRIVATE/#if 1/' "$W/inc/System/sys/content_protection.h"
mkdir -p "$W/inc/Kernel/sys"; [ -f "$W/inc/Kernel/sys/decmpfs.h" ] || curl -fsSL -o "$W/inc/Kernel/sys/decmpfs.h" https://raw.githubusercontent.com/apple-oss-distributions/xnu/main/bsd/sys/decmpfs.h
# quarantine.h is not in the public SDK of the runners: declarations of libquarantine's calls as copyfile.c uses them (the library itself is part of libSystem).
# Values written from the behaviour (flag bit, buffer size); only the test files of this script are quarantined with them.
printf '#include <stdint.h>\n#include <stddef.h>\ntypedef struct _qtn_file *qtn_file_t;\n#define QTN_SERIALIZED_DATA_MAX 4096\n#define QTN_FLAG_DO_NOT_TRANSLOCATE 0x0100\n#define qtn_xattr_name \"com.apple.quarantine\"\nqtn_file_t qtn_file_alloc(void);\nvoid qtn_file_free(qtn_file_t);\nqtn_file_t qtn_file_clone(const qtn_file_t);\nint qtn_file_init_with_fd(qtn_file_t, int);\nint qtn_file_init_with_path(qtn_file_t, const char *);\nint qtn_file_init_with_data(qtn_file_t, const void *, size_t);\nint qtn_file_apply_to_fd(qtn_file_t, int);\nint qtn_file_to_data(const qtn_file_t, char *, size_t *);\nuint32_t qtn_file_get_flags(qtn_file_t);\nint qtn_file_set_flags(qtn_file_t, uint32_t);\nconst char *qtn_error(int);\n' > "$W/inc/quarantine.h"
printf '#include <stdbool.h>\nbool _xpc_runtime_is_app_sandboxed(void);\n' > "$W/inc/xpc/private.h"
cc -arch x86_64 -O2 -w -I"$W/copyfile" -I"$W/inc" -include sys/types.h -dynamiclib -undefined dynamic_lookup -install_name /usr/local/lib/libcopyfile.dylib -compatibility_version 1 -current_version 223 \
	-o "$L" "$W/copyfile/copyfile.c" "$W/copyfile/xattr_flags.c" 2> "$OUT/build.err" || { head -30 "$OUT/build.err"; exit 1; }
install_name_tool -id /usr/lib/system/libcopyfile.dylib "$L"
codesign -f -s - "$L"
nm -gUj "$L" | sort -u > "$OUT/have"
missing=$(sort -u "$R/exports/libcopyfile.exp" | comm -23 - "$OUT/have" | tr '\n' ' ')
echo "exports missing: ${missing:-none}"
cc -arch x86_64 -w -o "$OUT/copyfile_test" "$R/test/copyfile_test.c"
"$OUT/copyfile_test" who | tee "$OUT/who-apple.txt"
DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/copyfile_test" who | tee "$OUT/who-ours.txt"
grep -q "copyfile from $L" "$OUT/who-ours.txt" || { echo "FAIL: our libcopyfile was not loaded"; exit 1; }
rm -rf "$OUT/t1" "$OUT/t2"; mkdir "$OUT/t1" "$OUT/t2"
(cd "$OUT/t1" && "$OUT/copyfile_test") > "$OUT/apple.txt" 2>&1 || true
(cd "$OUT/t2" && DYLD_LIBRARY_PATH="$OUT/usr/lib/system" "$OUT/copyfile_test") > "$OUT/ours.txt" 2>&1 || { echo "ours failed after $(wc -l < "$OUT/ours.txt") lines"; tail -5 "$OUT/ours.txt"; }
cat "$OUT/ours.txt"
diff "$OUT/apple.txt" "$OUT/ours.txt" && echo "identical: $(wc -l < "$OUT/ours.txt" | tr -d ' ') lines"
[ -z "$missing" ] || exit 1
echo PASS
