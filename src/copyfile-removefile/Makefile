# Build Apple's open source libcopyfile and libremovefile (upstream/copyfile, upstream/removefile,
# APSL-2.0, unmodified) as private-path dylibs on macOS, and compare them with the system's copies.
# Needs a macOS host with the Apple SDK (headers are used at build time only, never stored here).
# libquarantine and one libxpc call are not in the public SDK: resolved at load time (dynamic_lookup).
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

$(OUT)/libcopyfile_pear.dylib: $(addprefix $(UP)/copyfile/,$(CF_SRC)) | $(OUT)
	$(CC) $(CFLAGS) -arch $(ARCH) -include stdbool.h -D__DARWIN_NOW_CANCELABLE=1 -Ishim -I$(UP)/copyfile -dynamiclib -Wl,-undefined,dynamic_lookup \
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
.PHONY: all test clean
