/* SPDX-License-Identifier: BSD-2-Clause */
/* test/closed.sh: libsystem_symptoms of argv[2] (argv[1] is "symptoms", as for test/closed_test.c) */
#include <dispatch/dispatch.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <xpc/xpc.h>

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

/* libsystem_symptoms: this program is the daemon (test/symptoms_interpose.c sends the library's connections here) and
 * prints every byte the library sends, the clock and the unused ends of the names apart */
static dispatch_semaphore_t sym_got;
static xpc_connection_t sym_peer;
static const char *sym_managed_mode;
static uint64_t sym_managed_code;

static void
symptom_message(const unsigned char *d, size_t n)
{
	unsigned char *b = malloc(n);
	memcpy(b, d, n);
	printf("message %zu:", n);
	for (size_t o = 0; o + 4 <= n;) {
		unsigned type = b[o] | b[o + 1] << 8, len = b[o + 2] | b[o + 3] << 8;
		unsigned char *v = b + o + 4;
		printf(" [%u %u]", type, len);
		if (type == 1) { o += 4; continue; }
		if (o + 4 + len > n) { printf(" short"); break; }
		if (type == 2) memset(v + 8, 0, 8);
		if (type == 3 || type == 7) {
			unsigned at = type == 3 ? 4 : 16;
			for (unsigned i = at + strnlen((char *)v + at, 32); i < at + 32; i++) v[i] = 0;
		}
		for (unsigned i = 0; i < len; i++) printf("%02x", v[i]);
		o += 4 + len;
	}
	printf("\n");
	free(b);
}

static xpc_endpoint_t
symptom_listener(int managed)
{
	dispatch_queue_t q = dispatch_queue_create("daemon", NULL);
	xpc_connection_t listener = xpc_connection_create(NULL, q);
	xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
		xpc_connection_t c = (xpc_connection_t)peer;
		xpc_connection_set_event_handler(c, ^(xpc_object_t m) {
			if (xpc_get_type(m) != XPC_TYPE_DICTIONARY) return;
			if (!managed) {
				size_t n = 0;
				const void *d = xpc_dictionary_get_data(m, "payload", &n);
				sym_peer = c;
				symptom_message(d, n);
			} else {
				const unsigned char *u = xpc_dictionary_get_uuid(m, "uuid");
				printf("managed request type %llu seqno %llu howmany %llu uuid %02x%02x keys %zu\n",
				    xpc_dictionary_get_uint64(m, "type"), xpc_dictionary_get_uint64(m, "seqno"),
				    xpc_dictionary_get_uint64(m, "howmany"), u[0], u[15], xpc_dictionary_get_count(m));
				xpc_object_t r = xpc_dictionary_create_reply(m);
				if (!strcmp(sym_managed_mode, "error")) xpc_dictionary_set_uint64(r, "error", 42);
				if (!strncmp(sym_managed_mode, "events", 6)) {
					xpc_object_t a = xpc_array_create(NULL, 0);
					for (int i = 0; i < atoi(sym_managed_mode + 6); i++) {
						xpc_object_t e = xpc_dictionary_create(NULL, NULL, 0);
						xpc_dictionary_set_uint64(e, "reason_code", sym_managed_code);
						xpc_array_append_value(a, e);
					}
					xpc_dictionary_set_value(r, "event_data", a);
				}
				xpc_connection_send_message(c, r);
			}
			dispatch_semaphore_signal(sym_got);
		});
		xpc_connection_resume(c);
	});
	xpc_connection_resume(listener);
	return xpc_endpoint_create(listener);
}

static void
expect(void)
{
	if (dispatch_semaphore_wait(sym_got, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC))) printf("nothing\n");
}

static void
nothing(void)
{
	if (!dispatch_semaphore_wait(sym_got, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC / 2))) printf("unexpected\n");
}

static void
tell(const void *bytes, size_t n)
{
	xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
	xpc_dictionary_set_data(d, "payload", bytes, n);
	xpc_connection_send_message(sym_peer, d);
	xpc_release(d);
}

static void
symptoms(void)
{
	xpc_endpoint_t *peers = dlsym(RTLD_DEFAULT, "pear_symptoms_peer");
	if (!peers) { printf("symptoms: run with DYLD_INSERT_LIBRARIES of test/symptoms_interpose.c\n"); exit(1); }
	sym_got = dispatch_semaphore_create(0);
	peers[0] = symptom_listener(0);
	peers[1] = symptom_listener(1);

	void *(*init)(unsigned, const char *) = sym("symptom_framework_init");
	void (*set_version)(void *, int) = sym("symptom_framework_set_version");
	void *(*new)(void *, unsigned) = sym("symptom_new");
	int (*qual)(void *, uint64_t, unsigned) = sym("symptom_set_qualifier");
	int (*more)(void *, unsigned, size_t, const void *) = sym("symptom_set_additional_qualifier");
	int (*send)(void *) = sym("symptom_send");
	int (*now)(void *) = sym("symptom_send_immediate");

	void *r = init(5, "pear-test");
	printf("init %d same %d big id %d long name %d\n", r != NULL, init(5, "pear-test") == r, init(256, "x") != NULL,
	    init(1, ({ char *l = calloc(1, 1100); memset(l, 'n', 1025); l; })) != NULL);
	printf("null %d %d %d %d\n", new(NULL, 1) != NULL, new(r, 0x100000) != NULL, send(NULL), now(NULL));
	void *s = new(r, 0x11);
	printf("qualifier %d %d %d %d\n", qual(s, 0x1122334455667788ull, 0), qual(s, 7, 7), qual(s, 1, 8), qual(NULL, 1, 1));
	printf("more %d %d %d %d\n", more(s, 3, 5, "abcde"), more(s, 4, 0, NULL), more(s, 9, 20000, NULL), more(NULL, 1, 0, NULL));
	int count = 0;
	void *many = new(r, 0x12);
	while (count < 100 && more(many, count, 4, "wxyz") == 0) count++;
	printf("at most %d more\n", count);
	void *large = new(r, 0x12);
	printf("large %d %d %d\n", more(large, 1, 9984, NULL), more(large, 1, 9981, NULL), more(large, 2, 0, NULL));
	sleep(1);

	printf("-- first: %d\n", send(s));
	expect();				/* connects and says that something waits */
	s = new(r, 0x11); qual(s, 2, 1); send(s);
	s = new(r, 0x22); send(s);
	nothing();				/* said once */
	unsigned char read1[] = { 1,0, 16,0, 11,0, 12,0, 0,0,0,0, 0,0,0,0, 77,0,0,0 };
	printf("-- read\n");
	tell(read1, sizeof(read1));
	expect();
	printf("-- after the read\n");
	s = new(r, 0x33); send(s);
	expect();
	tell(read1, sizeof(read1));
	expect();

	printf("-- filters\n");
	unsigned char filters[] = { 1,0, 36,0, 12,0, 32,0,
	    0,0,0,0, 0x44,0,0x50,0, 3,0, 4,0, 0,0,0,0,
	    0,0,0,0, 0,0,0,0, 1,0, 0,0, 0,0,0,0 };
	tell(filters, sizeof(filters));
	usleep(300000);
	s = new(r, 0x55); send(s);		/* the default now drops everything */
	nothing();
	for (int i = 0; i < 6; i++) { s = new(r, 0x44); qual(s, i, 0); send(s); if (i == 2) expect(); }
	nothing();
	tell(read1, sizeof(read1));
	expect();				/* the last four */

	printf("-- immediate\n");
	s = new(r, 0x44); qual(s, 99, 0); now(s);
	expect();

	printf("-- filter again: what waits is judged again\n");
	unsigned char allow[] = { 1,0, 20,0, 12,0, 16,0, 0,0,0,0, 0,0,0,0, 1,0, 9,0, 0,0,0,0 };
	tell(allow, sizeof(allow));
	usleep(300000);
	for (int i = 0; i < 3; i++) { s = new(r, 0x66); qual(s, i, 0); send(s); }
	expect();
	unsigned char one[] = { 1,0, 20,0, 12,0, 16,0, 0,0,0,0, 0,0,0,0, 1,0, 1,0, 0,0,0,0 };
	tell(one, sizeof(one));
	nothing();
	tell(read1, sizeof(read1));
	expect();

	printf("-- age\n");
	unsigned char age[] = { 1,0, 20,0, 12,0, 16,0, 0,0,0,0, 0,0,0,0, 1,0, 9,0, 1,0,0,0 };
	tell(age, sizeof(age));
	usleep(300000);
	s = new(r, 0x77); qual(s, 1, 0); send(s);
	expect();
	sleep(3);
	s = new(r, 0x77); qual(s, 2, 0); send(s);
	nothing();
	tell(read1, sizeof(read1));
	expect();

	printf("-- the connection goes away\n");
	tell(allow, sizeof(allow));
	usleep(300000);
	xpc_connection_cancel(sym_peer);
	usleep(500000);
	s = new(r, 0x88); send(s);
	expect();
	tell(read1, sizeof(read1));
	expect();

	printf("-- version 2\n");
	void *r2 = init(6, "pear-test-two-with-a-very-long-name-indeed");
	set_version(r2, 3);
	set_version(r2, 2);
	s = new(r2, 1); qual(s, 5, 2); send(s);
	expect();
	s = new(r2, 1); send(s);
	nothing();				/* not acknowledged */
	unsigned char ack[] = { 1,0, 8,0, 41,0, 4,0, 9,0,0,0 };
	tell(ack, sizeof(ack));			/* a wrong serial */
	nothing();
	ack[8] = 1;
	tell(ack, sizeof(ack));
	expect();
	ack[8] = 2;
	tell(ack, sizeof(ack));
	nothing();

	printf("-- fallback\n");
	bool (*black)(void *, const char *) = sym("_symptoms_is_daemon_fallback_blacklisted");
	int (*initial)(void *, void *, void *, uint64_t *) = sym("_symptoms_daemon_fallback_initial_disposition");
	bool (*later)(void *, void *, const unsigned char *, dispatch_queue_t, void (^)(int, uint64_t, uint64_t)) =
	    sym("_symptoms_daemon_fallback_subseq_disposition");
	setprogname("mediaserverd");
	printf("blacklisted %d %d %d\n", black(NULL, NULL), black(NULL, "COM.apple.mobilesafari"), black(NULL, "com.apple.x"));
	setprogname("com.apple.webkit.networking.thing");
	uint64_t bytes = 1;
	int d = initial(NULL, NULL, NULL, &bytes);
	printf("initial %d %llx", d, bytes);
	printf(" %d", initial(NULL, NULL, NULL, NULL));
	printf(" %d\n", initial(NULL, NULL, NULL, &bytes));
	dispatch_queue_t q = dispatch_queue_create("answers", NULL);
	dispatch_semaphore_t done = dispatch_semaphore_create(0);
	unsigned char uuid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	printf("arguments %d %d\n", later(NULL, NULL, uuid, NULL, ^(int a, uint64_t b, uint64_t c) { (void)a; (void)b; (void)c; }),
	    later(NULL, NULL, uuid, q, NULL));
	const struct { const char *mode; uint64_t code; } cases[] = { { "error", 0 }, { "none", 0 }, { "events0", 0 },
	    { "events2", 1 }, { "events1", UINT64_MAX }, { "events1", 0 }, { "events1", 5 }, { "events1", 0x1000001 },
	    { "events1", 0x7000000 } };
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		sym_managed_mode = cases[i].mode;
		sym_managed_code = cases[i].code;
		printf("%s %llx -> %d\n", cases[i].mode, cases[i].code, later(NULL, NULL, uuid, q,
		    ^(int a, uint64_t b, uint64_t c) {
			printf("disposition %d bytes %llx error %llu\n", a, b, c);
			dispatch_semaphore_signal(done);
		}));
		expect();
		if (dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC))) printf("no answer\n");
	}
}

int
main(int argc, char **argv)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	if (argc != 3 || (lib = dlopen(argv[2], RTLD_NOW)) == NULL) {
		printf("%s\n", argc == 3 ? dlerror() : "symptoms_test symptoms LIBRARY");
		return 1;
	}
	symptoms();
	return 0;
}
