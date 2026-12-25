/* SPDX-License-Identifier: BSD-2-Clause */
/* libsystem_asl: the same program on macOS and in the full root must print the same lines */
#include <asl.h>
#include <syslog.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(void)
{
	asl_object_t m = asl_new(ASL_TYPE_MSG), q = asl_new(ASL_TYPE_QUERY), l = asl_new(ASL_TYPE_LIST), r;
	asl_set(m, "Sender", "pear"); asl_set(m, ASL_KEY_MSG, "hello"); asl_set(m, "Z", "1");
	printf("get %s %s %zu\n", asl_get(m, "Sender"), asl_get(m, "Message"), asl_count(m));
	asl_set_query(q, "Sender", "pear", ASL_QUERY_OP_EQUAL);
	asl_append(l, m);
	r = asl_match(l, q, NULL, 0, 0, 0, ASL_MATCH_DIRECTION_FORWARD);
	printf("match %zu\n", r ? asl_count(r) : 0);
	const char *k; for (int i = 0; (k = asl_key(m, i)); i++) printf("key %s\n", k);
	asl_unset(m, "Z"); printf("count %zu z %p\n", asl_count(m), (void *)asl_get(m, "Z"));
	asl_object_t c = asl_open("pear", "com.pear", ASL_OPT_NO_DELAY);
	printf("open %d filter %d\n", c != NULL, asl_set_filter(c, ASL_FILTER_MASK_UPTO(ASL_LEVEL_ERR)));
	printf("log %d\n", asl_log(c, m, ASL_LEVEL_NOTICE, "n %d", 5));
	asl_close(c);
	openlog("pear", LOG_PID, LOG_USER); printf("mask %x\n", setlogmask(LOG_UPTO(LOG_ERR))); printf("mask %x\n", setlogmask(0)); syslog(LOG_ERR, "x %m"); closelog();
	if (fork() == 0) _exit(0);
	printf("done\n");
	return 0;
}
