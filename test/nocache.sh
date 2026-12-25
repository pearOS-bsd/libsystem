# SPDX-License-Identifier: BSD-2-Clause
# Sourced by the FreeBSD tests.  A chroot does not hide the Mac's dyld cache: with kern.darwinator.use_cache=1 dyld takes Apple's libraries from it, so
# a test of ours is only a test with use_cache=0.  The sysctls are global, so the tests never change them; they refuse to run or to succeed otherwise.
DWARFDUMP=${DWARFDUMP:-/usr/local/llvm21/bin/llvm-dwarfdump}

nocache_require() {
	c=$(sysctl -n kern.darwinator.use_cache 2>/dev/null); d=$(sysctl -n kern.darwinator.dyld 2>/dev/null)
	[ "$c" = 0 ] && [ "$d" = 1 ] && return 0
	echo "INVALID: kern.darwinator.use_cache=$c dyld=$d, this test needs use_cache=0 dyld=1 (set them on a machine of your own)" >&2
	return 1
}

# loaded_ours ROOT LOG: LOG is what DYLD_PRINT_LIBRARIES wrote.  Every image dyld loaded must be the file under ROOT, by its LC_UUID.
loaded_ours() {
	_n=0; _bad=0
	while read -r tag uuid path rest; do
		case $tag in dyld\[*) ;; *) continue ;; esac
		case $uuid in \<*-*\>) ;; *) continue ;; esac
		uuid=${uuid#<}; uuid=${uuid%>}; _n=$((_n + 1))
		_have=$($DWARFDUMP --uuid "$1$path" 2>/dev/null | awk '{ print $2; exit }')
		[ "$_have" = "$uuid" ] || { echo "INVALID: $path loaded with UUID $uuid, the file in $1 has ${_have:-none}"; _bad=1; }
	done < "$2"
	[ $_n -gt 0 ] || { echo "INVALID: no list of loaded libraries in $2"; return 1; }
	[ $_bad = 0 ] && echo "loaded: $_n images, each the file of $1 (LC_UUID)"
	return $_bad
}
