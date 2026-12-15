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

all: $(OUT)/libremovefile_pear.dylib $(OUT)/libcopyfile_pear.dylib $(OUT)/compat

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

.PHONY: all test exports clean
