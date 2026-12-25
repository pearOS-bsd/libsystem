/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_eligibility, written from the behaviour of the library of macOS 26.7.2: the answers are read from the plists that eligibilityd keeps
 * (os_eligibility/eligibility.plist, eligibilityd/eligibility.plist and the precise location allow list), every change goes to com.apple.eligibilityd as
 * an XPC dictionary with "eligibility_message_type".
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pear_closed.h"
#include "domains.h"

#define PUBLIC_PLIST	"//private/var/db/os_eligibility/eligibility.plist"
#define PRIVATE_PLIST	"//private/var/db/eligibilityd/eligibility.plist"
#define ALLOW_PLIST	"//private/var/db/eligibilityd/eligibility_allowlists.plist"
#define NDOMAINS	(sizeof(domains) / sizeof(domains[0]))

extern const struct _xpc_type_s _xpc_type_error;
xpc_object_t xpc_retain(xpc_object_t);
void xpc_dictionary_set_int64(xpc_object_t, const char *, int64_t);
xpc_object_t xpc_dictionary_get_dictionary(xpc_object_t, const char *);
bool xpc_dictionary_apply(xpc_object_t, bool (^)(const char *, xpc_object_t));
void xpc_array_append_value(xpc_object_t, xpc_object_t);
xpc_object_t xpc_string_create(const char *);
xpc_object_t xpc_create_from_plist(const void *, size_t);
xpc_object_t xpc_connection_create_mach_service(const char *, void *, uint64_t);
void xpc_connection_set_event_handler(xpc_object_t, void (^)(xpc_object_t));
void xpc_connection_activate(xpc_object_t);
xpc_object_t xpc_connection_send_message_with_reply_sync(xpc_object_t, xpc_object_t);

static const struct domain *
by_number(uint64_t n)
{
	for (size_t i = 0; i < NDOMAINS; i++)
		if (domains[i].number == n)
			return &domains[i];
	return NULL;
}

uint64_t
os_eligibility_domain_for_name(const char *name)
{
	for (size_t i = 0; name != NULL && i < NDOMAINS; i++)
		if (strcmp(domains[i].name, name) == 0)
			return domains[i].number;
	return 0;
}

const char *
os_eligibility_get_domain_notification_name(uint64_t domain)
{
	const struct domain *d = by_number(domain);

	return d != NULL ? d->note : NULL;
}

/* a plist file whose top is a dictionary: 0, an errno, or -1 when it is something else */
static int
load(const char *path, xpc_object_t *out)
{
	struct stat st;
	int fd = open(path, O_RDONLY | 0x20000000 /* O_NOFOLLOW_ANY */), r = 0;
	void *p;

	if (fd < 0)
		return errno;
	if (fstat(fd, &st) != 0)
		r = errno;
	else if (st.st_size > INT_MAX)
		r = EFBIG;
	else if ((p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE | MAP_NOCACHE, fd, 0)) == MAP_FAILED)
		r = errno;
	else {
		xpc_object_t o = xpc_create_from_plist(p, (size_t)st.st_size);

		if (o == NULL)
			r = -1;
		else if (xpc_get_type(o) != &_xpc_type_dictionary) {
			xpc_release(o);
			r = -1;
		} else
			*out = o;
		munmap(p, (size_t)st.st_size);
	}
	close(fd);
	return r;
}

/* type 0: os_eligibility/eligibility.plist, 1: eligibilityd/eligibility.plist */
int
load_eligibility_answers(uint64_t type, xpc_object_t *out)
{
	if (type > 1)
		return EINVAL;
	return load(type == 0 ? PUBLIC_PLIST : PRIVATE_PLIST, out);
}

/* A file that cannot be read is not an error here: the answer is 1 (unknown), *source is left alone and the inputs are reported. */
int
os_eligibility_get_domain_answer(uint64_t domain, uint64_t *answer, uint64_t *source, xpc_object_t *status, xpc_object_t *context)
{
	const struct domain *d = domain != 0 ? by_number(domain) : NULL;
	xpc_object_t top = NULL, e, st = NULL;
	int64_t a = 1, s = 0;
	int r = 0;

	if (d == NULL)
		r = EINVAL;
	else if (load(d->private_file ? PRIVATE_PLIST : PUBLIC_PLIST, &top) == 0) {
		if ((e = xpc_dictionary_get_dictionary(top, d->name)) == NULL)
			r = -1;
		else if ((a = xpc_dictionary_get_int64(e, "os_eligibility_answer_t")) < 0 ||
		    (source != NULL && (s = xpc_dictionary_get_int64(e, "os_eligibility_answer_source_t")) < 0))
			r = EDOM;
		else {
			if (source != NULL)
				*source = (uint64_t)s;
			if ((st = xpc_dictionary_get_value(e, "status")) != NULL) {
				st = xpc_retain(st);
				xpc_object_t c = xpc_dictionary_get_dictionary(e, "context");
				if (context != NULL && c != NULL)
					*context = xpc_retain(c);
			}
		}
	}
	if (answer != NULL)
		*answer = (uint64_t)a;
	if (status == NULL) {
		if (st != NULL)
			xpc_release(st);
	} else {
		if (st == NULL && s != 2) {	/* 2: a forced answer has no inputs */
			st = xpc_dictionary_create(NULL, NULL, 0);
			for (unsigned i = 0; d != NULL && i < sizeof(input_name) / sizeof(input_name[0]); i++)
				if (d->inputs & (1u << i))
					xpc_dictionary_set_int64(st, input_name[i], 1);
		}
		*status = st;
	}
	if (top != NULL)
		xpc_release(top);
	return r;
}

static int
append_answers(const char *path, xpc_object_t into)
{
	xpc_object_t top = NULL;
	__block int bad = 0;
	int r = load(path, &top);

	if (r != 0)
		return r;
	xpc_dictionary_apply(top, ^bool(const char *name, xpc_object_t e) {
		int64_t a = xpc_dictionary_get_int64(e, "os_eligibility_answer_t");
		if (a < 0) {
			bad = EDOM;
			return false;
		}
		xpc_dictionary_set_uint64(into, name, (uint64_t)a);
		return true;
	});
	xpc_release(top);
	return bad;
}

int
os_eligibility_get_all_domain_answers(xpc_object_t *out)
{
	xpc_object_t all = xpc_dictionary_create(NULL, NULL, 0);
	int r = append_answers(PUBLIC_PLIST, all);

	if (r == 0)
		r = append_answers(PRIVATE_PLIST, all);
	if (r == 0 && out != NULL)
		*out = all;
	else
		xpc_release(all);
	return r;
}

xpc_object_t
os_eligibility_precise_locations(void)
{
	static const char *const builtin[] = { "CA-AB", "CA-NB", "CA-NS", "US-AS", "US-GU", "US-LA", "US-MP", "US-PR", "US-TX", "US-UM", "US-UT", "US-VI" };
	xpc_object_t top = NULL, a = NULL;

	if (load(ALLOW_PLIST, &top) == 0) {
		if ((a = xpc_dictionary_get_value(top, "Precise Locations")) != NULL)
			xpc_retain(a);
		xpc_release(top);
	}
	if (a == NULL) {
		a = xpc_array_create(NULL, 0);
		for (unsigned i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++) {
			xpc_object_t s = xpc_string_create(builtin[i]);
			xpc_array_append_value(a, s);
			xpc_release(s);
		}
	}
	return a;
}

const char *
os_eligibility_get_error_description(uint32_t error)
{
	static const char *const text[] = {
		NULL,
		"The specified eligibility input type is not supported or recognized",
		"Forcing eligibility answers is not supported on this device",
		"The specified eligibility domain is invalid or not recognized",
		"The provided context data is malformed",
		"The provided input status is not settable",
		"The specified input status is invalid",
		"The specified answer type is invalid",
		"The specified domain set is invalid or not recognized",
		"The specified directory path is invalid or inaccessible",
		"Failed to initialize the input with the provided data",
		"Connection reset by peer",
	};

	if (error < 12)
		return text[error];
	return error < 16 ? "An internal error occured while processing the eligibility request" : "Unknown Error Number";
}

/* The reply of eligibilityd carries "errorNum"; no daemon is error 54. */
static int
ask(uint64_t type, xpc_object_t m, xpc_object_t *reply)
{
	xpc_object_t c = xpc_connection_create_mach_service("com.apple.eligibilityd", NULL, 0), a;
	int r = -1;

	xpc_dictionary_set_uint64(m, "eligibility_message_type", type);
	xpc_connection_set_event_handler(c, ^(xpc_object_t event) { (void)event; });
	xpc_connection_activate(c);
	a = xpc_connection_send_message_with_reply_sync(c, m);
	if (a == NULL || xpc_get_type(a) == &_xpc_type_error)
		r = 54;
	else if (xpc_get_type(a) == &_xpc_type_dictionary)
		r = (int)xpc_dictionary_get_int64(a, "errorNum");
	xpc_release(c);
	xpc_release(m);
	if (a != NULL) {
		if (reply != NULL && r == 0)
			*reply = a;
		else
			xpc_release(a);
	}
	return r;
}

static xpc_object_t
message(void)
{
	return xpc_dictionary_create(NULL, NULL, 0);
}

int
os_eligibility_set_input(uint64_t input, xpc_object_t value, uint64_t status)
{
	xpc_object_t m = message();

	xpc_dictionary_set_uint64(m, "input", input);
	if (value != NULL)
		xpc_dictionary_set_value(m, "value", value);
	xpc_dictionary_set_uint64(m, "status", status);
	return ask(1, m, NULL);
}

int
os_eligibility_reset_domain(uint64_t domain)
{
	xpc_object_t m = message();

	xpc_dictionary_set_uint64(m, "domain", domain);
	return ask(2, m, NULL);
}

static int
force(uint64_t type, const char *key, uint64_t what, uint64_t answer, xpc_object_t context)
{
	xpc_object_t m = message();

	xpc_dictionary_set_uint64(m, key, what);
	xpc_dictionary_set_uint64(m, "answer", answer);
	if (context != NULL)
		xpc_dictionary_set_value(m, "context", context);
	return ask(type, m, NULL);
}

int
os_eligibility_force_domain_answer(uint64_t domain, uint64_t answer, xpc_object_t context)
{
	return force(3, "domain", domain, answer, context);
}

int
os_eligibility_force_domain_set_answers(uint64_t set, uint64_t answer, xpc_object_t context)
{
	return force(6, "domainSet", set, answer, context);
}

int
os_eligibility_reset_all_domains(void)
{
	return ask(5, message(), NULL);
}

/* ask for a dictionary under key; *out keeps a reference */
static int
ask_dictionary(uint64_t type, const char *key, xpc_object_t *out, bool clear)
{
	xpc_object_t reply = NULL, d;
	int r;

	if (out == NULL)
		return EINVAL;
	if ((r = ask(type, message(), &reply)) == 0) {
		d = xpc_dictionary_get_dictionary(reply, key);
		if (d != NULL)
			*out = xpc_retain(d);
		else if (clear)
			*out = NULL;
	}
	if (reply != NULL)
		xpc_release(reply);
	return r;
}

int
os_eligibility_get_internal_state(xpc_object_t *out)
{
	return ask_dictionary(4, "internalStateDictionary", out, true);
}

int
os_eligibility_get_state_dump(xpc_object_t *out)
{
	return ask_dictionary(7, "stateDumpDictionary", out, false);
}

int
os_eligibility_diff_mobile_asset(xpc_object_t *out)
{
	return ask_dictionary(11, "mobileAssetDiffDictionary", out, false);
}

int
os_eligibility_dump_sysdiagnose_data_to_dir(const char *dir)
{
	if (dir == NULL)
		return EINVAL;
	xpc_object_t m = message();

	xpc_dictionary_set_string(m, "dirPath", dir);
	return ask(8, m, NULL);
}

int
os_eligibility_set_test_mode(bool enabled)
{
	xpc_object_t m = message();

	xpc_dictionary_set_bool(m, "enabled", enabled);
	return ask(9, m, NULL);
}

int
os_eligibility_fetch_newest_policies(void)
{
	return ask(10, message(), NULL) == 0 ? 0 : ENOMEM;
}
