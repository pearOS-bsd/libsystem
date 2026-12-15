# Apple's Libnotify client library (upstream/Libnotify: libnotify.c notify_client.c table.c + the MIG client of
# notify_ipc.defs), built unmodified as a private-path dylib on macOS and compared with the system's libsystem_notify.
# Private headers the SDK lacks are replaced by the shims in shim/ (written from the declarations the code uses).
UP      = ../../upstream/Libnotify
OUT    ?= out
CC     ?= clang
ARCH   ?= $(shell uname -m)
CFLAGS ?= -O2 -g -Wno-everything -DTARGET_OS_OSX=1
SRC     = $(UP)/libnotify.c $(UP)/notify_client.c $(UP)/table.c

$(OUT)/mig/notify_ipcUser.c: $(UP)/notify_ipc.defs
	mkdir -p $(OUT)/mig
	cd $(OUT)/mig && xcrun mig -arch $(ARCH) -user notify_ipcUser.c -header notify_ipc.h -server /dev/null -sheader /dev/null $(CURDIR)/$(UP)/notify_ipc.defs

check: $(OUT)/mig/notify_ipcUser.c
	@for f in $(SRC) $(OUT)/mig/notify_ipcUser.c; do echo "== $$f"; \
	  $(CC) $(CFLAGS) -arch $(ARCH) -fsyntax-only -ferror-limit=0 -Ishim -I$(UP) -I$(OUT)/mig $$f 2>&1 | grep -E "error" | sed 's/.*error: //' | sort | uniq -c | sort -rn | head -40; done

test: check
.PHONY: check test
