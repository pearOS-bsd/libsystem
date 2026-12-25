/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libkxld through dlsym, so that the same program runs against Apple's and ours:
 *   kxld_test all LIBRARY        (test/closed.sh kxld records Apple's lines; the two kexts it links, test/kxld_kext.c, lie next to the program)
 */
#include <dlfcn.h>
#include <fcntl.h>
#include <libgen.h>
#include <mach/mach.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct dependency {
	unsigned char *kext;
	unsigned long kext_size;
	char *kext_name;
	unsigned char *interface;
	unsigned long interface_size;
	char *interface_name;
	int is_direct_dependency;
};

static void *lib;

static void *
sym(const char *name)
{
	void *p = dlsym(lib, name);
	if (p == NULL) {
		printf("missing %s\n", name);
		exit(1);
	}
	return p;
}

#define LINK_AT	0x10000000ULL
static size_t linked_size;

/* kxld asks where the kext will live; with no flag it builds the object in memory of its own */
static uint64_t
allocate(size_t size, int *flags, void *ud)
{
	(void)ud;
	linked_size = size;
	*flags = 0;
	return LINK_AT;
}

static void
logger(int sys, int level, const char *format, va_list ap, void *ud)
{
	(void)ud;
	if (level > 2)
		return;
	printf("log %d %d ", sys, level);
	vprintf(format, ap);
	printf("\n");
}

static unsigned char *
load(const char *dir, const char *name, unsigned long *size)
{
	char path[1024];
	struct stat st;

	snprintf(path, sizeof(path), "%s/%s", dir, name);
	int fd = open(path, O_RDONLY);
	if (fd < 0 || fstat(fd, &st) != 0) {
		printf("cannot read %s\n", name);
		exit(1);
	}
	unsigned char *p = malloc(st.st_size);
	if (read(fd, p, st.st_size) != st.st_size)
		exit(1);
	close(fd);
	*size = st.st_size;
	return p;
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	if (argc != 3 || (lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL)) == NULL) {
		printf("cannot load %s\n", argc > 2 ? argv[2] : "(no library)");
		return 2;
	}
	int (*create)(void **, void *, void *, int, int, int, unsigned long) = sym("kxld_create_context");
	void (*destroy)(void *) = sym("kxld_destroy_context");
	int (*link)(void *, unsigned char *, unsigned long, const char *, void *, struct dependency *, unsigned, unsigned char **, uint64_t *) = sym("kxld_link_file");
	int (*copyright)(const char *) = sym("kxld_validate_copyright_string");
	void (*set_page)(unsigned long long) = sym("kxld_set_cross_link_page_size");
	unsigned long long (*page)(void) = sym("kxld_get_effective_page_size");
	unsigned long long (*round_page_safe)(unsigned long long) = sym("kxld_round_page_cross_safe");
	sym("kxld_link_split_file");

	static const char *const texts[] = { "Copyright \xc2\xa9 2008 Apple Inc. All rights reserved.", "Copyright \xc2\xa9 2004-2012 Apple Inc. All rights reserved.",
	    "Copyright (c) 2008 Apple Inc.", "1.0, Copyright \xc2\xa9 2009 Apple Inc. All rights reserved.", "Apple Computer, Inc.", "Copyright Pear", "",
	    "Copyright \xc2\xa9 2008 Apple Inc.", "Portions Copyright \xc2\xa9 1999-2000 Apple Computer, Inc. All rights reserved. More" };
	for (size_t i = 0; i < sizeof(texts) / sizeof(texts[0]); i++)
		printf("copyright %zu %d\n", i, copyright(texts[i]) != 0);
	printf("globals %d %d %u %u %d\n", *(int *)sym("isSplitKext"), *(int *)sym("isOldInterface"), *(unsigned *)sym("kaslr_offsets_count"),
	    *(unsigned *)sym("kaslr_offsets_index"), *(void **)sym("kaslr_offsets") != NULL);
	static const unsigned long long values[] = { 0, 1, 4095, 4096, 4097, 16385, 0xffffffffULL, 0xffffff8000000001ULL };
	static const unsigned long long sizes[] = { 0x1000, 0x4000, 0 };
	for (int s = 0; s < 3; s++) {
		set_page(sizes[s]);
		printf("page %llx:", page());
		for (size_t i = 0; i < sizeof(values) / sizeof(values[0]); i++)
			printf(" %llx", round_page_safe(values[i]));
		printf("\n");
	}

	char dir[1024];
	snprintf(dir, sizeof(dir), "%s", argv[0]);
	snprintf(dir, sizeof(dir), "%s", dirname(dir));
	unsigned long dep_size, kext_size;
	unsigned char *dep = load(dir, "kxld_dep.kext", &dep_size), *kext = load(dir, "kxld_test.kext", &kext_size);
	struct dependency d = { dep, dep_size, "org.pearos.dep", NULL, 0, NULL, 1 };

	/* round 0: links; 1: a symbol no dependency has; 2: a cut file; 3: not a Mach-O; 4: links again with the same context */
	void *context = NULL;
	int r = create(&context, (void *)allocate, (void *)logger, 0, CPU_TYPE_X86_64, CPU_SUBTYPE_X86_64_ALL, 0x1000);
	printf("create %d %d\n", r, context != NULL);
	for (int round = 0; round < 5; round++) {
		unsigned long n = kext_size, dn = dep_size;
		unsigned char *file = malloc(n), *dfile = malloc(dn), *out = NULL;
		uint64_t kmod = 0;

		memcpy(file, kext, n);
		memcpy(dfile, dep, dn);
		d.kext = dfile;
		if (round == 1) {	/* rename what the dependency offers */
			for (unsigned long i = 0; i + 14 < dn; i++)
				if (memcmp(dfile + i, "pear_dep_value", 14) == 0)
					dfile[i] = 'q';
		}
		if (round == 2)
			n = 100;
		if (round == 3)
			memset(file, 0x5a, 32);
		linked_size = 0;
		r = link(context, file, n, "org.pearos.test", NULL, &d, 1, &out, &kmod);
		uint64_t h = 14695981039346656037ULL;
		for (size_t i = 0; r == 0 && out != NULL && i < linked_size; i++)
			h = (h ^ out[i]) * 1099511628211ULL;
		printf("link %d %d size %zu kmod %llx bytes %016llx\n", round, r, linked_size, (unsigned long long)kmod,
		    (unsigned long long)(r == 0 ? h : 0));
		free(file);
		free(dfile);
	}
	destroy(context);
	printf("done\n");
	return 0;
}
