#!/bin/sh
# SPDX-License-Identifier: BSD-2-Clause
# The Scheme that the compiler loads, as C strings:  sh gen-scm.sh OUTDIR  (OUTDIR/sbpl_scm.h)
D=$(cd "$(dirname "$0")" && pwd)
emit() {	# name file
	printf 'static const char %s[] = {\n' "$1"
	od -An -v -tu1 "$2" | sed 's/[0-9][0-9]*/&,/g'
	printf '0 };\n'
}
{ emit init_scm "$D/../../../upstream/tinyscheme/init.scm"; emit sbpl_scm "$D/sbpl.scm"; } > "$1/sbpl_scm.h"
