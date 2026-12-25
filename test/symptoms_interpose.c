/* SPDX-License-Identifier: BSD-2-Clause */
/* DYLD_INSERT_LIBRARIES for test/closed_test.c symptoms: when the program has set pear_symptoms_peer, connections to the
 * two usymptomsd services go to that anonymous listener, so that the program plays the daemon. */
#include <string.h>
#include <xpc/xpc.h>

__attribute__((visibility("default"))) xpc_endpoint_t pear_symptoms_peer[2];	/* reports, managed events */

static xpc_connection_t
create(const char *name, dispatch_queue_t queue, uint64_t flags)
{
	for (int i = 0; i < 2; i++)
		if (pear_symptoms_peer[i] != NULL &&
		    strcmp(name, i == 0 ? "com.apple.usymptomsd" : "com.apple.symptoms.symptomsd.managed_events") == 0)
			return xpc_connection_create_from_endpoint(pear_symptoms_peer[i]);
	return xpc_connection_create_mach_service(name, queue, flags);
}

__attribute__((used, section("__DATA,__interpose"))) static const struct { const void *with, *what; } interpose[] = {
	{ (const void *)create, (const void *)xpc_connection_create_mach_service },
};
