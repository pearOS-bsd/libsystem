/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_networkextension through dlsym, so that the same program runs against Apple's and ours:
 *   networkextension_test SECTION LIBRARY        (test/closed.sh networkextension compares the lines)
 */
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
#define F(ret, name, ...)	ret (*name)(__VA_ARGS__) = sym("ne_" #name)

static uint64_t
fnv(const void *p, size_t n)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < n; i++)
		h = (h ^ ((const unsigned char *)p)[i]) * 1099511628211ULL;
	return h;
}

static unsigned seed = 1;
static unsigned
rnd(unsigned n)
{
	seed = seed * 1103515245 + 12345;
	return (seed >> 16) % n;
}

static void
random_key(char *k)
{
	static const char *parts[] = { "a", "b", "ab", "com", ".", "apple", "app", "x", "-", "/", "net" };
	int n = 1 + rnd(5);
	k[0] = 0;
	for (int i = 0; i < n; i++)
		strcat(k, parts[rnd(11)]);
}

static void
trie(void)
{
	F(bool, trie_init, void *, size_t, size_t, size_t, int, double, size_t);
	F(uint16_t, trie_insert, void *, const char *, size_t, const void *, size_t, int);
	F(uint16_t, trie_search, void *, const char *, size_t, const char **, size_t *, int, int, int, int *,
	    bool (*)(const char *, size_t));
	F(bool, trie_save_to_file, void *);
	F(bool, trie_init_from_file, void *, int, double *);
	F(void, trie_free, void *);
	F(bool, trie_has_high_ascii, const char *, int);
	uint64_t t[14], u[14];

	printf("high %d %d %d\n", trie_has_high_ascii("abc", 3), trie_has_high_ascii("a\xc3", 2),
	    trie_has_high_ascii("a\xc3", 1));
	/* limits */
	size_t lim[][3] = { { 0, 1, 1 }, { 1, 0, 1 }, { 1, 1, 0 }, { 1, 1, 65536 }, { 6000, 1, 100 }, { 70000, 1, 1 },
	    { 2, 3, 40 } };
	for (int i = 0; i < 7; i++) {
		memset(t, 0x55, sizeof(t));
		bool ok = trie_init(t, lim[i][0], lim[i][1], lim[i][2], -1, 0, 0);
		printf("limit %d %d %llx\n", i, ok, ok ? fnv((char *)t + 0x30, 0x2a) : 0);
		if (ok)
			trie_free(t);
	}
	for (int round = 0; round < 300; round++) {
		int reversed = round & 1, partial = (round >> 1) & 1, file = round % 7 == 0;
		int fd = file ? open("/tmp/ne_trie_test", O_RDWR | O_CREAT | O_TRUNC, 0600) : -1;
		int pre = 2 + rnd(30), leaf = 2 + rnd(30), bytes = 40 + rnd(400), extra = round % 5 == 0 && !file ? 16 : 0;
		if (!trie_init(t, pre, leaf, bytes, fd, 1.5 + round, extra)) {
			printf("init failed\n");
			continue;
		}
		printf("round %d r%d p%d pre %d leaf %d bytes %d\n", round, reversed, partial, pre, leaf, bytes);
		int count = rnd(30);
		for (int i = 0; i < count; i++) {
			char k[64], v[16];
			random_key(k);
			int vl = rnd(4) ? 0 : (int)rnd(10);
			memset(v, 'A' + i % 26, sizeof(v));
			if (rnd(40) == 0)
				k[rnd(strlen(k))] = (char)(rnd(2) ? 0xc3 : 0x11);
			unsigned r = trie_insert(t, k, strlen(k), vl ? v : NULL, vl, reversed);
			printf(" insert %d %x\n", i, r);
		}
		/* the whole table: counters, nodes, maps, bytes */
		uint16_t *c = (uint16_t *)((char *)t + 0x30);
		char *nodes = (char *)t[2];
		size_t n = t[9] + t[10] + t[11];
		printf(" counters %u %u %u %u %u %u %u size %llu %llu %llu %llu\n", c[0], c[1], c[2], c[3], c[4], c[5],
		    c[6], (unsigned long long)t[8], (unsigned long long)t[9], (unsigned long long)t[10],
		    (unsigned long long)t[11]);
		printf(" table %llx nodes %llx\n", fnv(nodes, n), fnv(nodes, t[9]));
		for (int i = 0; i < 40; i++) {
			char k[64] = { 0 };
			random_key(k);
			if (rnd(20) == 0)
				k[rnd(strlen(k))] = (char)0xc3;
			const char *d = NULL;
			size_t dl = 999;
			int high = 0;
			int delim = rnd(2) ? '.' : '/';
			unsigned r = trie_search(t, k, strlen(k), &d, &dl, reversed, partial, delim, &high, NULL);
			printf(" search %s %x %d %zd %llx\n", k, r, high, (ssize_t)dl,
			    d != NULL && dl < 64 ? fnv(d, dl) : 0);
		}
		if (file) {
			printf(" save %d\n", trie_save_to_file(t));
			trie_free(t);
			double stamp = 0;
			bool ok = trie_init_from_file(u, fd, &stamp);
			printf(" load %d %g %llx\n", ok, stamp, ok ? fnv((char *)u + 0x30, 0x40 - 0x30 + 0x20) : 0);
			if (ok) {
				for (int i = 0; i < 10; i++) {
					char k[64];
					random_key(k);
					printf(" search %s %x\n", k, trie_search(u, k, strlen(k), NULL, NULL, reversed,
					    partial, '.', NULL, NULL));
				}
				trie_free(u);
			}
			close(fd);
			unlink("/tmp/ne_trie_test");
		} else {
			printf(" save %d\n", trie_save_to_file(t));
			trie_free(t);
		}
		printf(" freed %llx %llx\n", (unsigned long long)t[1], (unsigned long long)t[5]);
	}
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc < 3 || (lib = dlopen(argv[2], RTLD_NOW | RTLD_LOCAL)) == NULL) {
		printf("%s\n", argc < 3 ? "usage: networkextension_test SECTION LIBRARY" : dlerror());
		return 2;
	}
	static const struct {
		const char *name;
		void (*run)(void);
	} sections[] = { { "trie", trie } };
	for (size_t i = 0; i < sizeof(sections) / sizeof(sections[0]); i++)
		if (strcmp(argv[1], "all") == 0 || strcmp(argv[1], sections[i].name) == 0)
			sections[i].run();
	return 0;
}
