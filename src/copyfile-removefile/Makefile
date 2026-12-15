# Build Apple's open source libcopyfile and libremovefile (upstream/copyfile, upstream/removefile,
# APSL-2.0, unmodified) as private-path dylibs on macOS, and compare them with the system's copies.
# Needs a macOS host with the Apple SDK (headers are used at build time only, never stored here).
# Ours are NOT installed over /usr/lib/system: the test loads both by path and diffs the behaviour.
UP      = ../../upstream
OUT    ?= out
CC     ?= clang
CFLAGS ?= -O2 -g -Wno-everything -ftrivial-auto-var-init=uninitialized
ARCH   ?= $(shell uname -m)

RM_SRC = removefile.c removefile_random.c removefile_rename_unlink.c removefile_sunlink.c removefile_tree_walker.c
CF_SRC = copyfile.c xattr_flags.c

all: $(OUT)/libremovefile_pear.dylib $(OUT)/libcopyfile_pear.dylib $(OUT)/compat $(OUT)/libpear_interpose.dylib $(OUT)/rmtool $(OUT)/cptool

$(OUT):
	mkdir -p $(OUT)

$(OUT)/libremovefile_pear.dylib: $(addprefix $(UP)/removefile/,$(RM_SRC)) | $(OUT)
	$(CC) $(CFLAGS) -arch $(ARCH) -D__DARWIN_NON_CANCELABLE=1 -Ishim -I$(UP)/removefile -dynamiclib \
	  -install_name @rpath/libremovefile_pear.dylib -o $@ $(addprefix $(UP)/removefile/,$(RM_SRC))

# Link stubs written from what the running macOS exports (nothing of Apple's is stored here): libquarantine and the
# one private libxpc call are not in the public SDK.  The install names are the real ones, so dyld binds ours to the
# system's libquarantine / libxpc exactly as Apple's copyfile is bound.
$(OUT)/stubs/libquarantine.tbd $(OUT)/stubs/libxpcpriv.tbd: | $(OUT)
	mkdir -p $(OUT)/stubs
	sh tools/mktbd.sh /usr/lib/system/libquarantine.dylib '' > $(OUT)/stubs/libquarantine.tbd
	sh tools/mktbd.sh /usr/lib/system/libxpc.dylib __xpc_runtime_is_app_sandboxed > $(OUT)/stubs/libxpcpriv.tbd

$(OUT)/libcopyfile_pear.dylib: $(addprefix $(UP)/copyfile/,$(CF_SRC)) $(OUT)/stubs/libquarantine.tbd | $(OUT)
	$(CC) $(CFLAGS) -arch $(ARCH) -include stdbool.h -D__DARWIN_NOW_CANCELABLE=1 -Ishim -I$(UP)/copyfile -dynamiclib -L$(OUT)/stubs -lquarantine -lxpcpriv \
	  -install_name @rpath/libcopyfile_pear.dylib -o $@ $(addprefix $(UP)/copyfile/,$(CF_SRC))

$(OUT)/compat: test/compat.c | $(OUT)
	$(CC) -O0 -g -Wno-everything -arch $(ARCH) -o $@ test/compat.c

# One dylib for DYLD_INSERT_LIBRARIES: our copyfile + removefile with every entry point renamed pear_<name>, plus the
# interpose table (test/interpose.c).  Run on a Mac where SIP is off: see `make interpose-test`.
RENAME = copyfile fcopyfile copyfile_state_alloc copyfile_state_free copyfile_state_get copyfile_state_set removefile removefileat removefile_state_alloc removefile_state_free removefile_state_get removefile_state_set removefile_cancel
INTERPOSE_DEFS = $(foreach n,$(RENAME),-D$(n)=pear_$(n))
# (the renamed sources and the unrenamed interpose table are separate compilation units)
$(OUT)/libpear_interpose.dylib: $(addprefix $(UP)/copyfile/,$(CF_SRC)) $(addprefix $(UP)/removefile/,$(RM_SRC)) test/interpose.c $(OUT)/stubs/libquarantine.tbd | $(OUT)
	mkdir -p $(OUT)/ip
	for f in $(addprefix $(UP)/copyfile/,$(CF_SRC)) $(addprefix $(UP)/removefile/,$(RM_SRC)); do \
	  $(CC) $(CFLAGS) -arch $(ARCH) -include stdbool.h -D__DARWIN_NOW_CANCELABLE=1 -Ishim -I$(UP)/copyfile -I$(UP)/removefile $(INTERPOSE_DEFS) \
	    -c $$f -o $(OUT)/ip/$$(basename $$f .c).o || exit 1; done
	$(CC) $(CFLAGS) -arch $(ARCH) -Ishim -c test/interpose.c -o $(OUT)/ip/interpose.o
	$(CC) -arch $(ARCH) -dynamiclib -L$(OUT)/stubs -lquarantine -lxpcpriv -install_name @rpath/libpear_interpose.dylib -o $@ $(OUT)/ip/*.o

$(OUT)/rmtool: test/rmtool.c | $(OUT)
	$(CC) -O0 -g -Wno-everything -arch $(ARCH) -o $@ test/rmtool.c

# Same program, two libraries: "system" loads /usr/lib/system, "pear" loads ours by path.
test: all
	cd $(OUT) && ./compat system > system.txt 2> system.err; echo "system rc=$$?"
	cd $(OUT) && ./compat pear   > pear.txt   2> pear.err;   echo "pear rc=$$?"
	@cat $(OUT)/system.err $(OUT)/pear.err
	@grep -h "^LIB " $(OUT)/system.txt $(OUT)/pear.txt
	@grep -v '^LIB ' $(OUT)/system.txt > $(OUT)/system.cmp
	@grep -v '^LIB ' $(OUT)/pear.txt   > $(OUT)/pear.cmp
	@wc -l $(OUT)/system.cmp
	diff -u $(OUT)/system.cmp $(OUT)/pear.cmp && echo "compat: identical behaviour"

clean:
	rm -rf $(OUT)
# Export tables: what the system library exports and ours does not (and the reverse).
exports: all
	@for l in copyfile removefile; do \
	  dyld_info -exports /usr/lib/system/lib$$l.dylib | awk '$$1 ~ /^0x/ {print $$2}' | sort > $(OUT)/$$l.system.exp; \
	  dyld_info -exports $(OUT)/lib$${l}_pear.dylib   | awk '$$1 ~ /^0x/ {print $$2}' | sort > $(OUT)/$$l.pear.exp; \
	  echo "lib$$l: system exports $$(wc -l < $(OUT)/$$l.system.exp), ours $$(wc -l < $(OUT)/$$l.pear.exp), common $$(comm -12 $(OUT)/$$l.system.exp $(OUT)/$$l.pear.exp | wc -l)"; \
	  echo "  only in the system's:"; comm -23 $(OUT)/$$l.system.exp $(OUT)/$$l.pear.exp | sed 's/^/    /'; \
	  echo "  only in ours:"; comm -13 $(OUT)/$$l.system.exp $(OUT)/$$l.pear.exp | sed 's/^/    /'; \
	done

.PHONY: all test exports interpose-test clean

$(OUT)/cptool: test/cptool.c | $(OUT)
	$(CC) -O0 -g -Wno-everything -arch $(ARCH) -o $@ test/cptool.c

# The same tools run with the system libraries, then with DYLD_INSERT_LIBRARIES sending every call to ours; the log
# of the interposer proves whose code ran.  Works for any non-platform program with SIP on; with SIP off (the Mac VM)
# it also works for /bin/cp.
interpose-test: all $(OUT)/cptool
	mkdir -p $(OUT)/it/a/sub && echo data > $(OUT)/it/a/sub/f && cp -R $(OUT)/it/a $(OUT)/it/a2
	cd $(OUT) && ./cptool it/a it/b_system && ./rmtool -r it/a2
	cd $(OUT) && PEAR_INTERPOSE_LOG=$$PWD/interpose.log DYLD_INSERT_LIBRARIES=$$PWD/libpear_interpose.dylib ./cptool it/a it/b_pear
	mkdir -p $(OUT)/it/c && echo x > $(OUT)/it/c/f
	cd $(OUT) && PEAR_INTERPOSE_LOG=$$PWD/interpose.log DYLD_INSERT_LIBRARIES=$$PWD/libpear_interpose.dylib ./rmtool -r it/c
	cat $(OUT)/interpose.log
	grep -q "copyfile -> ours" $(OUT)/interpose.log && grep -q "removefile -> ours" $(OUT)/interpose.log && echo "interposed: ours ran"
	diff -r $(OUT)/it/b_system $(OUT)/it/b_pear && test ! -e $(OUT)/it/c && echo "interposed copy identical, interposed remove done"
