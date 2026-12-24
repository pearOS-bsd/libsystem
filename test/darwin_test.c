/* SPDX-License-Identifier: BSD-2-Clause */
/* libsystem_darwin: the same program with Apple's library and with ours; the outputs are compared.  Calls are declared here (the headers are private). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <errno.h>
#include <fcntl.h>
#include <unistd.h>
#include <dlfcn.h>
#include <limits.h>
#include <sysexits.h>

extern bool os_variant_has_internal_content(const char *), os_variant_has_internal_diagnostics(const char *), os_variant_has_internal_ui(const char *),
	os_variant_allows_internal_security_policies(const char *), os_variant_has_factory_content(const char *), os_variant_is_darwinos(const char *),
	os_variant_is_recovery(const char *), os_variant_is_basesystem(const char *), os_variant_uses_ephemeral_storage(const char *), os_variant_allows_security_research(const char *);
extern bool os_variant_check(const char *, const char *);
extern char *os_variant_copy_description(const char *);
extern const char *symerror_np(int), *symexit_np(int), *strexit_np(int), *strerror_np(int);
extern uint32_t os_simple_hash(const void *, size_t);
extern uint32_t os_simple_hash_string(const char *);
extern uint64_t os_simple_hash_with_seed(const void *, size_t, uint64_t);
extern void *memdup2_np(const void *, size_t);
extern size_t zsnprintf_np(char *, size_t, const char *, ...);
extern int realpath_np(int, char *);
extern int dup_np(int);
extern bool os_parse_boot_arg_int(const char *, int64_t *);
extern bool os_parse_boot_arg_string(const char *, char *, size_t);

static const char *q(const char *p) { return p ? p : "(null)"; }

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	Dl_info i;
	if (getenv("WHO") && dladdr((void *)symerror_np, &i)) printf("from %s\n", i.dli_fname);
	const char *s = "com.pearos.test";
	printf("variant %d %d %d %d %d %d %d %d %d %d\n", os_variant_has_internal_content(s), os_variant_has_internal_diagnostics(s), os_variant_has_internal_ui(s),
	    os_variant_allows_internal_security_policies(s), os_variant_has_factory_content(s), os_variant_is_darwinos(s), os_variant_is_recovery(s),
	    os_variant_is_basesystem(s), os_variant_uses_ephemeral_storage(s), os_variant_allows_security_research(s));
	const char *checks[] = { "HasInternalContent", "IsDarwinOS", "IsRecovery", "nothing" };
	for (int k = 0; k < 4; k++) printf("check %s %d\n", checks[k], os_variant_check(s, checks[k]));
	char *d = os_variant_copy_description(s); printf("description %s\n", d ? d : "(null)");
	for (int e = 0; e <= 108; e++) printf("err %d %s %s\n", e, q(symerror_np(e)), q(strerror_np(e)));
	for (int e = 0; e <= 80; e++) printf("exit %d %s %s\n", e, q(symexit_np(e)), q(strexit_np(e)));
	printf("hash %u %u %u %llu\n", os_simple_hash("abc", 3), os_simple_hash_string(""), os_simple_hash_string("the quick brown fox jumps over the lazy dog"),
	    (unsigned long long)os_simple_hash_with_seed("abcdefghijklmnop", 16, 7));
	char *m = memdup2_np("xyz", 4); printf("memdup %s\n", m);
	char z[8]; size_t n = zsnprintf_np(z, sizeof z, "%s", "0123456789"); printf("zsnprintf %zu %s\n", n, z);
	char rp[PATH_MAX] = ""; int dfd = open("/usr/lib", O_RDONLY), re = realpath_np(dfd, rp); printf("realpath %d %s\n", re, rp);
	int fd = open("/dev/null", O_RDONLY), fd2 = dup_np(fd); printf("dup %d\n", fd2 > fd);
	int64_t v = 0; char b[64] = ""; printf("bootarg %d %d\n", os_parse_boot_arg_int("pear_no_such_arg", &v), os_parse_boot_arg_string("pear_no_such_arg", b, sizeof b));
	return 0;
}
