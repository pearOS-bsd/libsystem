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

# the full build: sources + MIG client stubs + the collections of Libc, linked against the system's libSystem
MIGDIR = $(OUT)/mig
# Apple builds with every symbol private except the public interface; the export list is the one of the running system.
$(OUT)/exports.list: | $(OUT)
	dyld_info -exports /usr/lib/system/libsystem_notify.dylib | awk '$$1 ~ /^0x/ {print $$2}' > $@

$(OUT)/libnotify_pear.dylib: mig $(OUT)/exports.list
	cd $(MIGDIR) && xcrun mig -arch $(ARCH) -I$(CURDIR)/shim -I$(CURDIR)/$(OUT)/gen -user notify_old_ipcUser.c -header notify_old_ipc.h -server /dev/null -sheader /dev/null $(CURDIR)/$(UP)/notify_old_ipc.defs 2>&1 | head
	$(CC) $(CFLAGS) -fvisibility=hidden -arch $(ARCH) -Ishim -I$(OUT)/gen -I$(UP) -I$(MIGDIR) -I$(COLL)/Source -dynamiclib -install_name @rpath/libnotify_pear.dylib -o $@ \
	  $(SRC) $(MIGDIR)/notify_ipcUser.c $(MIGDIR)/notify_old_ipcUser.c $(COLL)/Source/collections_set.c $(COLL)/Source/collections_map.c \
	  -Wl,-undefined,dynamic_lookup -Wl,-exported_symbols_list,$(OUT)/exports.list

$(OUT)/notify_compat: test/notify_compat.c | $(OUT)
	$(CC) -O0 -g -Wno-everything -arch $(ARCH) -o $@ test/notify_compat.c

$(OUT):
	mkdir -p $(OUT)

$(OUT)/resolve: test/resolve.c | $(OUT)
	$(CC) -O0 -arch $(ARCH) -o $@ test/resolve.c

# which undefined symbols of our dylib the running system cannot supply (flat lookup would fail at dlopen)
missing: $(OUT)/libnotify_pear.dylib $(OUT)/resolve
	nm -u $(OUT)/libnotify_pear.dylib | awk '{print $$NF}' | sed 's/^_//' | $(OUT)/resolve

# export tables: the system's libsystem_notify against ours (Apple's project builds with GCC_SYMBOLS_PRIVATE_EXTERN = YES)
exports: $(OUT)/libnotify_pear.dylib
	dyld_info -exports /usr/lib/system/libsystem_notify.dylib | awk '$$1 ~ /^0x/ {print $$2}' | sort > $(OUT)/notify.system.exp
	dyld_info -exports $(OUT)/libnotify_pear.dylib | awk '$$1 ~ /^0x/ {print $$2}' | sort > $(OUT)/notify.pear.exp
	@echo "libsystem_notify: system exports $$(wc -l < $(OUT)/notify.system.exp), ours $$(wc -l < $(OUT)/notify.pear.exp), common $$(comm -12 $(OUT)/notify.system.exp $(OUT)/notify.pear.exp | wc -l)"
	@echo "  only in the system's:"; comm -23 $(OUT)/notify.system.exp $(OUT)/notify.pear.exp | sed 's/^/    /'
	@echo "  only in ours:"; comm -13 $(OUT)/notify.system.exp $(OUT)/notify.pear.exp | sed 's/^/    /'

test: check $(OUT)/libnotify_pear.dylib $(OUT)/notify_compat missing exports
	cd $(OUT) && ./notify_compat system > system.txt 2> system.err; echo "system rc=$$?"
	cd $(OUT) && ./notify_compat pear > pear.txt 2> pear.err; echo "pear rc=$$?"
	cd $(OUT) && ./notify_compat pear cross > cross.txt 2> cross.err; echo "cross rc=$$?"
	@cat $(OUT)/system.err $(OUT)/pear.err $(OUT)/cross.err
	@grep -h "^LIB " $(OUT)/system.txt $(OUT)/pear.txt
	@grep -v '^LIB ' $(OUT)/system.txt > $(OUT)/system.cmp; grep -v '^LIB ' $(OUT)/pear.txt > $(OUT)/pear.cmp
	@wc -l $(OUT)/system.cmp
	@sed -n '/== cross/,$$p' $(OUT)/cross.txt
	diff -u $(OUT)/system.cmp $(OUT)/pear.cmp && echo "libnotify: identical behaviour"

.PHONY: gen gen2 mig check missing exports test

# ---- DYLD_INSERT_LIBRARIES: ours in place of the system's in real programs (notifyutil is a platform binary: needs SIP off) ----
RENAME_N = notify_cancel notify_check notify_dump_status notify_get_event notify_get_state notify_is_valid_token notify_monitor_file notify_peek \
  notify_post notify_register_check notify_register_dispatch notify_register_file_descriptor notify_register_mach_port notify_register_plain \
  notify_register_signal notify_resume notify_resume_pid notify_set_options notify_set_state notify_simple_post notify_suspend notify_suspend_pid _notify_fork_child
IP_DEFS = $(foreach n,$(RENAME_N),-D$(n)=pear_$(n))
IP_SRC = $(SRC) $(OUT)/mig/notify_ipcUser.c $(OUT)/mig/notify_old_ipcUser.c $(COLL)/Source/collections_set.c $(COLL)/Source/collections_map.c

$(OUT)/libpear_notify_interpose.dylib: $(OUT)/libnotify_pear.dylib test/interpose.c
	mkdir -p $(OUT)/ip
	sed 's/^_/_pear_/' $(OUT)/exports.list > $(OUT)/ip.exports
	for f in $(IP_SRC); do \
	  $(CC) $(CFLAGS) -fvisibility=hidden -arch $(ARCH) -Ishim -I$(OUT)/gen -I$(UP) -I$(OUT)/mig -I$(COLL)/Source $(IP_DEFS) -c $$f -o $(OUT)/ip/$$(basename $$f .c).o || exit 1; done
	$(CC) -O2 -arch $(ARCH) -c test/interpose.c -o $(OUT)/ip/zz_interpose.o
	$(CC) -arch $(ARCH) -dynamiclib -install_name @rpath/libpear_notify_interpose.dylib -o $@ $(OUT)/ip/*.o -Wl,-undefined,dynamic_lookup \
	  -Wl,-exported_symbols_list,$(OUT)/ip.exports

interpose-test: $(OUT)/libpear_notify_interpose.dylib
	sh test/interpose-run.sh $(OUT)

.PHONY: interpose-test
