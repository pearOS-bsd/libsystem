/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The parts of libdyld added from dyld's open sources: Mach-O file calls (mach-o/utils.h), another process's images (the old
 * dyld_process_info SPI and the snapshots) and the shared cache iteration.  Prints only what does not depend on the machine's
 * addresses, so that Apple's library on a Mac and ours in the full root can be compared.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/loader.h>
#include <mach-o/dyld_images.h>

#define SYM(ret, name, ...) ret (*name)(__VA_ARGS__) = (ret (*)(__VA_ARGS__))dlsym(RTLD_DEFAULT, #name); \
	if (!name) { printf("no %s\n", #name); return 1; }

static const char *
base(const char *p)
{
	const char *s = p ? strrchr(p, '/') : NULL;
	return s ? s + 1 : p ? p : "(null)";
}

int
main(int argc, char **argv)
{
	SYM(const char *, macho_arch_name_for_cpu_type, int, int)
	SYM(int, macho_cpu_type_for_arch_name, const char *, int *, int *)
	SYM(const char *, macho_arch_name_for_mach_header, const struct mach_header *)
	SYM(int, macho_for_each_slice, const char *, void (^)(const struct mach_header *, uint64_t, size_t, bool *))
	SYM(int, macho_best_slice, const char *, void (^)(const struct mach_header *, uint64_t, size_t))
	SYM(const char *, macho_dylib_install_name, const struct mach_header *, size_t)
	SYM(int, macho_for_each_dependent_dylib, const struct mach_header *, size_t, void (^)(const char *, const char *, bool *))
	SYM(int, macho_for_each_exported_symbol, const struct mach_header *, size_t, void (^)(const char *, const char *, bool *))
	SYM(int, macho_for_each_imported_symbol, const struct mach_header *, size_t, void (^)(const char *, const char *, bool, bool *))
	SYM(int, macho_for_each_defined_rpath, const struct mach_header *, size_t, void (^)(const char *, bool *))
	SYM(bool, macho_source_version, const struct mach_header *, uint64_t *)
	SYM(void, macho_for_each_runnable_arch_name, void (^)(const char *, bool *))

	static const char *const archs[] = { "x86_64", "x86_64h", "arm64", "arm64e", "i386", "armv7k", "nope" };
	for (unsigned i = 0; i < sizeof archs / sizeof *archs; i++) {
		int t = 0, s = 0;
		int ok = macho_cpu_type_for_arch_name(archs[i], &t, &s);
		const char *n = ok ? macho_arch_name_for_cpu_type(t, s) : NULL;
		printf("arch %s: %d %d %d %s\n", archs[i], ok != 0, t, s, n ? n : "(null)");
	}
	__block int count = 0;
	macho_for_each_runnable_arch_name(^(const char *n, bool *stop) { if (count++ < 2) printf("runnable %s\n", n); });

	/* this program's own file */
	const char *self = argv[0];
	printf("slices of nothing: %d\n", macho_for_each_slice("/nonexistent", NULL));
	printf("slices of a text file: %d\n", macho_for_each_slice("/etc/hosts", NULL));
	int e = macho_for_each_slice(self, ^(const struct mach_header *mh, uint64_t off, size_t len, bool *stop) {
		uint64_t v = 0;
		printf("slice %s type %u offset %llu\n", macho_arch_name_for_mach_header(mh), mh->filetype, off);
		printf("install name %s\n", macho_dylib_install_name(mh, len) ? "yes" : "none");
		macho_for_each_dependent_dylib(mh, len, ^(const char *p, const char *kind, bool *st) { printf("dependent %s %s\n", p, kind); });
		macho_for_each_exported_symbol(mh, len, ^(const char *n, const char *a, bool *st) { printf("export %s %s\n", n, a); });
		__block int imports = 0, seen = 0;
		macho_for_each_imported_symbol(mh, len, ^(const char *n, const char *lib, bool weak, bool *st) {
			imports++;
			if (!strcmp(n, "_dlsym")) { printf("import %s from %s weak %d\n", n, base(lib), weak); seen = 1; }
		});
		printf("imports some: %d, dlsym %d\n", imports > 3, seen);
		macho_for_each_defined_rpath(mh, len, ^(const char *p, bool *st) { printf("rpath %s\n", p); });
		bool has = macho_source_version(mh, &v);
		printf("source version %d %llu\n", has, v);
	});
	printf("for_each_slice %d\n", e);
	printf("best slice %d\n", macho_best_slice(self, ^(const struct mach_header *mh, uint64_t off, size_t len) {
		printf("best %s\n", macho_arch_name_for_mach_header(mh));
	}));

	/* the images of this process, asked as of another one */
	SYM(void *, _dyld_process_info_create, task_t, uint64_t, kern_return_t *)
	SYM(void, _dyld_process_info_release, void *)
	SYM(void, _dyld_process_info_get_state, void *, void *)
	SYM(unsigned, _dyld_process_info_get_platform, void *)
	SYM(void, _dyld_process_info_for_each_image, void *, void (^)(uint64_t, const uuid_t, const char *))
	SYM(void, _dyld_process_info_for_each_segment, void *, uint64_t, void (^)(uint64_t, uint64_t, const char *))
	kern_return_t kr = -1;
	void *info = _dyld_process_info_create(mach_task_self(), 0, &kr);
	printf("process info %d %d\n", info != NULL, kr);
	if (info) {
		struct { uint64_t timestamp; uint32_t imageCount, initialImageCount; uint8_t dyldState; } st;
		memset(&st, 0, sizeof st);
		_dyld_process_info_get_state(info, &st);
		printf("state %u, more than 3 images %d, platform %u\n", st.dyldState, st.imageCount > 3, _dyld_process_info_get_platform(info));
		__block int found = 0;
		_dyld_process_info_for_each_image(info, ^(uint64_t at, const uuid_t uuid, const char *path) {
			if (!strcmp(base(path), "libdyld.dylib") || !strcmp(base(path), base(self))) {
				found++;
				__block int text = 0;
				_dyld_process_info_for_each_segment(info, at, ^(uint64_t a, uint64_t size, const char *name) { text += !strcmp(name, "__TEXT"); });
				printf("image %s, __TEXT %d\n", base(path), text);
			}
		});
		printf("found %d\n", found);
		_dyld_process_info_release(info);
	}

	SYM(void *, dyld_process_create_for_current_task, void)
	SYM(void *, dyld_process_snapshot_create_for_process, void *, kern_return_t *)
	SYM(void, dyld_process_snapshot_for_each_image, void *, void (^)(void *))
	SYM(void *, dyld_process_snapshot_get_shared_cache, void *)
	SYM(const char *, dyld_image_get_installname, void *)
	SYM(bool, dyld_image_for_each_segment_info, void *, void (^)(const char *, uint64_t, uint64_t, int))
	SYM(bool, dyld_image_copy_uuid, void *, uuid_t *)
	SYM(void, dyld_process_snapshot_dispose, void *)
	SYM(void, dyld_process_dispose, void *)
	void *proc = dyld_process_create_for_current_task();
	kr = -1;
	void *snap = proc ? dyld_process_snapshot_create_for_process(proc, &kr) : NULL;
	printf("snapshot %d %d %d\n", proc != NULL, snap != NULL, kr);
	if (snap) {
		__block int n = 0;
		dyld_process_snapshot_for_each_image(snap, ^(void *image) {
			const char *name = dyld_image_get_installname(image);
			if (name && !strcmp(base(name), "libdyld.dylib")) {
				uuid_t u;
				__block int text = 0;
				dyld_image_for_each_segment_info(image, ^(const char *s, uint64_t a, uint64_t size, int prot) { if (!strcmp(s, "__TEXT")) text = prot; });
				printf("snapshot image %s uuid %d __TEXT prot %d\n", base(name), dyld_image_copy_uuid(image, &u), text);
				n++;
			}
		});
		printf("libdyld seen %d\n", n);
		dyld_process_snapshot_dispose(snap);
	}
	if (proc)
		dyld_process_dispose(proc);
	return 0;
}
