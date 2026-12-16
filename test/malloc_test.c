/* SPDX-License-Identifier: BSD-2-Clause
 * libsystem_malloc: the same program with Apple's library and with ours (src/libmalloc/mac.sh); every line must be the same ("who": which image holds malloc). */
#include <dlfcn.h>
#include <malloc/malloc.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; void *(*volatile f)(size_t) = malloc; if (dladdr((void *)f, &d)) printf("malloc from %s\n", d.dli_fname); return 0; }
	static const size_t sizes[] = { 1, 8, 15, 16, 17, 31, 32, 33, 48, 64, 100, 112, 128, 200, 256, 500, 512, 1000, 1008, 1024, 2000, 4096, 5000, 8192, 15000, 32768, 100000, 600000, 1000000, 5000000 };
	for (unsigned i = 0; i < sizeof sizes / sizeof *sizes; i++) {
		void *p = malloc(sizes[i]);
		printf("malloc %zu: size=%zu good=%zu aligned16=%d\n", sizes[i], malloc_size(p), malloc_good_size(sizes[i]), ((uintptr_t)p & 15) == 0);
		free(p);
	}
	for (unsigned i = 0; i < 8; i++) { size_t n = (size_t)1 << (4 + i * 2); void *p; int r = posix_memalign(&p, n, 100); printf("posix_memalign %zu: r=%d aligned=%d size=%zu\n", n, r, r == 0 && ((uintptr_t)p & (n - 1)) == 0, r == 0 ? malloc_size(p) : 0); if (r == 0) free(p); }
	void *v = valloc(1000); printf("valloc: page aligned=%d size=%zu\n", ((uintptr_t)v & 4095) == 0, malloc_size(v)); free(v);
	unsigned char *c = calloc(1000, 3); int z = 1; for (int i = 0; i < 3000; i++) z &= c[i] == 0; printf("calloc zeroed=%d size=%zu\n", z, malloc_size(c)); free(c);
	char *r = malloc(10); strcpy(r, "123456789"); for (size_t n = 20; n <= 20000; n *= 10) { r = realloc(r, n); printf("realloc %zu: kept=%d size=%zu\n", n, !strncmp(r, "123456789", 9), malloc_size(r)); } free(r);
	printf("realloc(NULL): %d\n", (r = realloc(NULL, 5)) != NULL); free(r);
	printf("malloc(0): %d size=%zu\n", (r = malloc(0)) != NULL, r ? malloc_size(r) : 0); free(r);
	printf("malloc huge: %d\n", malloc((size_t)-1 / 2) == NULL);
	malloc_zone_t *z0 = malloc_default_zone(); printf("default zone: %s\n", malloc_get_zone_name(z0));
	void *zp = malloc_zone_malloc(z0, 77); printf("zone: size=%zu owner=%d\n", malloc_zone_from_ptr(zp) ? malloc_size(zp) : 0, malloc_zone_from_ptr(zp) == z0); free(zp);
	malloc_zone_t *nz = malloc_create_zone(0, 0); malloc_set_zone_name(nz, "pear zone"); void *np = malloc_zone_calloc(nz, 10, 10);
	printf("created zone: %s size=%zu owner=%d\n", malloc_get_zone_name(nz), malloc_size(np), malloc_zone_from_ptr(np) == nz); malloc_zone_free(nz, np); malloc_destroy_zone(nz);
	printf("size of non-heap: %zu\n", malloc_size(&argc));
	/* a randomised pattern: only the checksum of what was stored may be printed */
	uint64_t s = 88172645463325252ull, sum = 0; void *slot[256]; size_t len[256]; memset(slot, 0, sizeof slot);
	for (int i = 0; i < 20000; i++) {
		s ^= s << 13; s ^= s >> 7; s ^= s << 17; int k = s & 255; size_t n = 1 + (s >> 8) % ((s >> 40) % 7 == 0 ? 70000 : 600);
		if (slot[k]) { unsigned char *q = slot[k]; for (size_t j = 0; j < len[k]; j += 31) sum += q[j]; free(slot[k]); slot[k] = 0; }
		else { unsigned char *q = malloc(n); if (!q) return 1; for (size_t j = 0; j < n; j++) q[j] = (unsigned char)(j + k); slot[k] = q; len[k] = n; }
	}
	for (int k = 0; k < 256; k++) free(slot[k]);
	printf("pattern checksum: %llu\n", (unsigned long long)sum);
	return 0;
}
