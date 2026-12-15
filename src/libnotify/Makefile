# Apple's Libnotify client library (upstream/Libnotify: libnotify.c notify_client.c table.c + the MIG client of
# notify_ipc.defs), built as a private-path dylib on macOS and compared with the system's libsystem_notify.
# Private headers the SDK lacks are replaced by the shims in shim/ (written from the declarations the code uses).
UP      = ../../upstream/Libnotify
OUT    ?= out
CC     ?= clang
ARCH   ?= $(shell uname -m)
CFLAGS ?= -O2 -g -Wno-everything -DTARGET_OS_OSX=1 -include stddef.h -include stdbool.h -include stdatomic.h
SRC     = $(UP)/libnotify.c $(UP)/notify_client.c $(UP)/table.c

# Private headers the SDK may lack: an empty stand-in is generated for each one that is not found, so that the
# compiler reports what is really missing (undeclared names) instead of stopping at the first include.
PRIVATE_HDRS = os/lock_private.h os/variant_private.h os/reason_private.h os/log_simple_private.h os/crashlog_private.h \
  os/collections.h os/atomic_private.h os/alloc_once_private.h bootstrap_priv.h dispatch/private.h \
  mach-o/dyld_priv.h _simple.h mach/mach_sync_ipc.h sys/fileport.h os/assumes.h os/base_private.h

gen: Makefile
	mkdir -p $(OUT)/gen
	for h in $(PRIVATE_HDRS); do \
	  if ! echo "#include <$$h>" | $(CC) -arch $(ARCH) -E -x c -Ishim - >/dev/null 2>&1; then \
	    mkdir -p $(OUT)/gen/$$(dirname $$h); echo "/* empty stand-in: $$h is not in the SDK */" > $(OUT)/gen/$$h; echo "stand-in: $$h"; fi; done

# os/collections*.h (libsystem_collections) come from our copy of Apple's Libc sources; notify_probes.h from the .d file.
COLL = ../../upstream/Libc/collections
gen2: gen
	mkdir -p $(OUT)/gen/os
	cp $(COLL)/PublicHeader/*.h $(OUT)/gen/os/
	dtrace -h -s $(UP)/notify_probes.d -o $(OUT)/gen/notify_probes.h

mig: gen2
	mkdir -p $(OUT)/mig
	cd $(OUT)/mig && xcrun mig -arch $(ARCH) -I$(CURDIR)/shim -I$(CURDIR)/$(OUT)/gen -user notify_ipcUser.c -header notify_ipc.h -server /dev/null -sheader /dev/null $(CURDIR)/$(UP)/notify_ipc.defs 2>&1 | head -20

check: mig
	@for f in $(SRC) $(OUT)/mig/notify_ipcUser.c; do echo "== $$f"; \
	  $(CC) $(CFLAGS) -arch $(ARCH) -fsyntax-only -ferror-limit=0 -Ishim -I$(OUT)/gen -I$(UP) -I$(OUT)/mig $$f 2>&1 | grep -E "error" | sed 's/.*error: //' | sort | uniq -c | sort -rn | head -40; done

test: check
.PHONY: gen gen2 mig check test
