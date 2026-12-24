/* SPDX-License-Identifier: BSD-2-Clause */
/* libsystem_coreservices: every directory and domain mask of sysdir(3) and NSSearchPath, and the dirhelper calls; Apple's output against ours. */
#include <stdio.h>
#include <stdlib.h>
#include <limits.h>
#include <unistd.h>
#include <dlfcn.h>
#include <NSSystemDirectories.h>
#include <sysdir.h>
extern sysdir_search_path_enumeration_state sysdir_start_search_path_enumeration_private(unsigned int, unsigned int);
extern char *_dirhelper(int, char *, size_t), *__user_local_dirname(uid_t, int, char *, size_t);
int main(void)
{
	Dl_info i;
	setvbuf(stdout, NULL, _IONBF, 0);
	if (getenv("WHO") && dladdr((void *)sysdir_start_search_path_enumeration, &i)) printf("from %s\n", i.dli_fname);
	static const unsigned masks[] = { 0, 1, 2, 4, 8, 10, 15, 0xffff };
	if (getenv("ROOT_TEST")) setenv("NEXT_ROOT", "/X", 1);
	for (unsigned dir = 0; dir <= 112; dir++) for (int m = 0; m < 8; m++) for (int priv = 0; priv < 2; priv++) {
		char p[PATH_MAX];
		unsigned s = priv ? sysdir_start_search_path_enumeration_private(dir, masks[m]) : sysdir_start_search_path_enumeration(dir, masks[m]);
		if (!s) continue;
		printf("%s %u %u:", priv ? "priv" : "pub", dir, masks[m]);
		for (int n = 0; n < 40 && (s = sysdir_get_next_search_path_enumeration(s, p)); n++) printf(" [%s]", p);
		printf("\n");
	}
	for (int w = 0; w <= 2; w++) {
		char p[PATH_MAX] = "", q[PATH_MAX] = "";
		char *r = _dirhelper(w, p, sizeof p), *u = __user_local_dirname(getuid(), w, q, sizeof q);
		printf("dirhelper %d %s | %s\n", w, r ? p : "(null)", u ? q : "(null)");
	}
	char t[PATH_MAX];
	for (int n = 65536; n <= 65538; n++) printf("confstr %d %zu %s\n", n, confstr(n, t, sizeof t), t);
	return 0;
}
