#!/bin/sh
# mktbd.sh INSTALL_NAME [SYMBOL]: print a text stub (.tbd) for a system library that is only in the dyld cache.
# With no SYMBOL the symbols are the exports reported by `dyld_info -exports` of the running system; with a SYMBOL only that one.
# BSD-2-Clause, pearOS.
lib=$1; only=$2
if [ -n "$only" ]; then syms=$only
else syms=$(dyld_info -exports "$lib" 2>/dev/null | awk '$1 ~ /^0x/ && $2 ~ /^_/ {print $2}' | tr '\n' ' '); fi
t='[ arm64-macos, arm64e-macos, x86_64-macos ]'
echo '--- !tapi-tbd'
echo 'tbd-version: 4'
echo "targets: $t"
echo "install-name: '$lib'"
echo 'exports:'
echo "  - targets: $t"
echo '    symbols: [' $(for s in $syms; do printf "%s, " "$s"; done | sed 's/, $//') ']'
echo '...'
