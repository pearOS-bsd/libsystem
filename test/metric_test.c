/* SPDX-License-Identifier: BSD-2-Clause
 * The metrics of libsystem_trace (SPI, signatures as Apple's libswiftos calls them), printed from the objects' memory.
 *   metric_test /path/to/libsystem_trace.dylib
 * The same output is expected with Apple's library and with ours. */
#include <dlfcn.h>
#include <os/log.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void *create_fn(void *group, const char *label, void *dims, uint8_t type, uint8_t level, uint8_t bins,
    uint32_t interval, uint8_t flags);

struct entry { uint8_t type; uint64_t value; };
static void *(*label_create)(const void *, size_t, struct entry, ...);
static create_fn *create_i, *create_u, *create_d;
static void *(*dims_create)(uint8_t);
static bool (*dims_add)(void *, const char *, const char *);
static void *(*group_create)(const char *, const char *, void *);
static void (*set_unit)(void *, uint8_t), (*set_scale)(void *, int8_t), (*reset)(void *, const void *);
static void (*op_i)(void *, uint8_t, int64_t, const void *);
static void (*op_u)(void *, uint8_t, uint64_t, const void *);
static void (*op_d)(void *, uint8_t, double, const void *);
extern void os_release(void *);

static void hex(const char *what, const void *p, size_t n)
{
	printf("  %s[%zu]", what, n);
	for (size_t i = 0; i < n; i++) printf("%s%02x", i % 8 ? "" : " ", ((const uint8_t *)p)[i]);
	printf("\n");
}

static void label_dump(const char *what, const uint8_t *l)
{
	hex(what, *(void *const *)(l + 0x10), *(const uint64_t *)(l + 0x18));
}

static void dump(const char *name, const uint8_t *m)
{
	printf("%s\n", name);
	unsigned level = m[0x2a], bins = m[0x2d];
	size_t data = level == 0 ? 8 : level == 1 ? 48 : level == 2 ? 88 : 0;
	hex("meta", m + 0x28, 16);
	hex("data", m + 0x38, data);
	if (bins) hex("bins", m + 0x38 + data, bins * 8);
	label_dump("label", *(const uint8_t *const *)(m + 0x18));
	const uint8_t *d = *(const uint8_t *const *)(m + 0x20);
	if (d) {
		printf("  dims %u of %u\n", d[0x11], d[0x10]);
		for (unsigned i = 0; i < d[0x11]; i++) label_dump("dim", ((const uint8_t *const *)*(void *const *)(d + 0x18))[i]);
	}
}

static void *sym(void *h, const char *n)
{
	void *p = dlsym(h, n);
	if (!p) { fprintf(stderr, "missing %s\n", n); exit(1); }
	return p;
}

int main(int argc, char **argv)
{
	/* the process sets up its trace state with the system's library before a second one is loaded */
	os_log(os_log_create("org.pearos.test", "setup"), "metric test");
	void *h = dlopen(argc > 1 ? argv[1] : "/usr/lib/system/libsystem_trace.dylib", RTLD_NOW | RTLD_LOCAL);
	if (!h) { fprintf(stderr, "%s\n", dlerror()); return 1; }
	setvbuf(stdout, NULL, _IONBF, 0);
	create_i = sym(h, "_os_metric_int64_create_impl");
	create_u = sym(h, "_os_metric_uint64_create_impl");
	create_d = sym(h, "_os_metric_double_create_impl");
	dims_create = sym(h, "os_metric_dimensions_create");
	dims_add = sym(h, "os_metric_dimensions_add");
	group_create = sym(h, "os_metric_group_create");
	set_unit = sym(h, "_os_metric_set_unit_impl");
	set_scale = sym(h, "_os_metric_set_scale_impl");
	reset = sym(h, "_os_metric_reset_impl");
	op_i = sym(h, "_os_metric_int64_op_impl");
	op_u = sym(h, "_os_metric_uint64_op_impl");
	op_d = sym(h, "_os_metric_double_op_impl");

	label_create = sym(h, "_os_metric_label_create_impl");
	static const char fixed[] = "a static string";
	struct entry st = { 1, (uintptr_t)fixed }, dyn = { 0, (uintptr_t)"dynamic" };
	const uint8_t *l = label_create(&__dso_handle, 3, st, dyn, dyn);
	label_dump("label offsets", l);
	hex("label strings", *(void *const *)(l + 0x20), *(const uint64_t *)(l + 0x28));
	os_release((void *)l);
	l = label_create(&__dso_handle, 1, dyn);
	printf("  no static: full %d length %llu\n", *(void *const *)(l + 0x20) != NULL, (unsigned long long)*(const uint64_t *)(l + 0x28));
	os_release((void *)l);
	static char big[5000];
	memset(big, 'z', sizeof big - 1);
	struct entry long_one = { 0, (uintptr_t)big };
	printf("  too long %d\n", label_create(&__dso_handle, 1, long_one) == NULL);

	void *gd = dims_create(2);
	int a = dims_add(gd, "k", "v"), b = dims_add(gd, "key2", "value two"), c = dims_add(gd, "x", "y");
	printf("dims_add %d %d %d\n", a, b, c);
	void *g = group_create("org.pearos.test", "metrics", gd);
	void *own = dims_create(1);
	dims_add(own, "a", "b");

	static const int64_t iv[] = { 5, -3, 12, 0, 700 };
	static const uint64_t uv[] = { 5, 3, 12, 0, 700 };
	static const double dv[] = { 0.5, -3.25, 12, 1, 700.75 };
	for (unsigned level = 0; level < 3; level++)
		for (unsigned binned = 0; binned < 3; binned++) {
			uint8_t bins = binned ? 8 : 0;
			uint32_t interval = binned == 2 ? 4 : 0;
			uint8_t type = level;	/* counter, gauge, histogram */
			char name[64];
			void *mi = create_i(g, "int.metric", NULL, type, level, bins, interval, 0);
			void *mu = create_u(g, "uint.metric", own, type, level, bins, interval, 1);
			void *md = create_d(g, "double.metric", NULL, type, level, bins, interval, 3);
			set_unit(mi, 2);
			set_scale(mu, -3);
			for (int step = 0; step < 6; step++) {
				uint8_t op = step < 2 ? 0 : step == 2 ? 1 : step == 3 ? 2 : 0;
				if (step == 5) {
					reset(mi, &__dso_handle);
					reset(mu, &__dso_handle);
					reset(md, &__dso_handle);
				} else {
					op_i(mi, op, iv[step], &__dso_handle);
					op_u(mu, op, uv[step], &__dso_handle);
					op_d(md, op, dv[step], &__dso_handle);
				}
				snprintf(name, sizeof name, "int level %u bins %d step %d", level, binned, step);
				dump(name, mi);
				snprintf(name, sizeof name, "uint level %u bins %d step %d", level, binned, step);
				dump(name, mu);
				snprintf(name, sizeof name, "double level %u bins %d step %d", level, binned, step);
				dump(name, md);
			}
			os_release(mi);
			os_release(mu);
			os_release(md);
		}
	os_release(own);
	os_release(g);
	os_release(gd);
	printf("done\n");
	return 0;
}
