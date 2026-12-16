/* SPDX-License-Identifier: BSD-2-Clause
 * libsystem_info: the same program with Apple's library and with ours (src/libinfo/mac.sh); every line must be the same.  "who" says which image holds getpwnam. */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <grp.h>
#include <membership.h>
#include <netdb.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include <uuid/uuid.h>

static void pw(const char *tag, struct passwd *p)
{
	if (!p) { printf("%s: none\n", tag); return; }
	printf("%s: %s uid=%d gid=%d dir=%s shell=%s gecos=%s class=%s\n", tag, p->pw_name, p->pw_uid, p->pw_gid, p->pw_dir, p->pw_shell, p->pw_gecos, p->pw_class);
}
static void gr(const char *tag, struct group *g)
{
	if (!g) { printf("%s: none\n", tag); return; }
	printf("%s: %s gid=%d members=", tag, g->gr_name, g->gr_gid);
	for (char **m = g->gr_mem; m && *m; m++) printf("%s,", *m);
	printf("\n");
}
static int cmp(const void *a, const void *b) { return strcmp(*(char **)a, *(char **)b); }

int main(int argc, char **argv)
{
	if (argc > 1 && !strcmp(argv[1], "who")) { Dl_info d; if (dladdr((void *)getpwnam, &d)) printf("getpwnam from %s\n", d.dli_fname); return 0; }
	pw("getpwnam root", getpwnam("root"));
	pw("getpwnam daemon", getpwnam("daemon"));
	pw("getpwnam nobody", getpwnam("nobody"));
	pw("getpwnam nonexistent", getpwnam("pear-no-such-user"));
	pw("getpwuid 0", getpwuid(0));
	pw("getpwuid 1", getpwuid(1));
	pw("getpwuid 4000000", getpwuid(4000000));
	pw("getpwuid self", getpwuid(getuid()));
	gr("getgrnam wheel", getgrnam("wheel"));
	gr("getgrnam admin", getgrnam("admin"));
	gr("getgrnam staff", getgrnam("staff"));
	gr("getgrgid 0", getgrgid(0));
	gr("getgrgid 20", getgrgid(20));
	gr("getgrnam nonexistent", getgrnam("pear-no-such-group"));
	int groups[64]; int n = 64; int r = getgrouplist("root", 0, groups, &n);
	printf("getgrouplist root: r=%d n=%d", r, n); for (int i = 0; i < n; i++) printf(" %d", groups[i]); printf("\n");
	uuid_t u; char s[64];
	for (int id = 0; id < 3; id++) { int rc = mbr_uid_to_uuid(id * 250, u); uuid_unparse_upper(u, s); printf("mbr_uid_to_uuid %d: rc=%d %s\n", id * 250, rc, rc ? "-" : s); }
	for (int id = 0; id < 3; id++) { int rc = mbr_gid_to_uuid(id * 10, u); uuid_unparse_upper(u, s); printf("mbr_gid_to_uuid %d: rc=%d %s\n", id * 10, rc, rc ? "-" : s); }
	mbr_uid_to_uuid(0, u); id_t id; int type; int rc = mbr_uuid_to_id(u, &id, &type); printf("mbr_uuid_to_id root: rc=%d id=%d type=%d\n", rc, (int)id, type);
	uuid_t uu, ug; mbr_uid_to_uuid(0, uu); mbr_gid_to_uuid(0, ug); int ism = 0;
	rc = mbr_check_membership(uu, ug, &ism); printf("mbr_check_membership root wheel: rc=%d member=%d\n", rc, ism);
	mbr_gid_to_uuid(20, ug); rc = mbr_check_membership(uu, ug, &ism); printf("mbr_check_membership root staff: rc=%d member=%d\n", rc, ism);
	rc = mbr_user_name_to_uuid("root", u); uuid_unparse_upper(u, s); printf("mbr_user_name_to_uuid root: rc=%d %s\n", rc, rc ? "-" : s);
	struct addrinfo hint = { .ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM }, *ai = NULL, *p;
	rc = getaddrinfo("localhost", "80", &hint, &ai); printf("getaddrinfo localhost: rc=%d\n", rc);
	char *lines[16]; int nl = 0;
	for (p = ai; p && nl < 16; p = p->ai_next) { char h[64]; getnameinfo(p->ai_addr, p->ai_addrlen, h, sizeof h, NULL, 0, NI_NUMERICHOST); char b[96]; snprintf(b, sizeof b, "  family=%d %s", p->ai_family, h); lines[nl++] = strdup(b); }
	qsort(lines, nl, sizeof *lines, cmp); for (int i = 0; i < nl; i++) puts(lines[i]);
	struct hostent *he = gethostbyname("localhost"); printf("gethostbyname localhost: %s\n", he ? he->h_name : "none");
	struct servent *se = getservbyname("http", "tcp"); printf("getservbyname http: %s\n", se ? (se->s_port == htons(80) ? "80" : "other") : "none");
	struct protoent *pe = getprotobyname("tcp"); printf("getprotobyname tcp: %d\n", pe ? pe->p_proto : -1);
	return 0;
}
