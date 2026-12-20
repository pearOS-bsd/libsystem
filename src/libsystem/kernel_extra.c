/*
 * SPDX-License-Identifier: BSD-2-Clause
 * What libsystem_kernel of macOS 26.7.2 exports and Apple's open source libsyscall does not have: the work interval instance calls and the
 * version data.  Written from a disassembly of the 26.7.2 library (x86_64 slice): see docs/development/NO-MAC-ROADMAP.md, "libsystem_kernel
 * gap".  The calls on the kernel side are __work_interval_ctl operations 6 (start), 7 (update) and 8 (finish), the argument is the whole
 * 0x60 byte instance.  darwinator answers 0 to them (src/mach_ipc.c: no deadline scheduling), so an instance never gets an id
 * (wi_instance_id stays 0, which Apple's own test accepts "for devices running legacy CLPC").
 */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/types.h>
#include <sys/work_interval.h>
#include <mach/mach.h>
#include "_libkernel_init.h"

extern _libkernel_functions_t _libkernel_functions;

#define WI_OP_INSTANCE_START	6
#define WI_OP_INSTANCE_UPDATE	7
#define WI_OP_INSTANCE_FINISH	8

/* struct work_interval of wrappers/work_interval.c */
struct work_interval {
	uint64_t thread_id;
	uint64_t work_interval_id;
	uint32_t create_flags;
	mach_port_t wi_port;
};

struct work_interval_data {
	uint32_t wid_external_wakeups;
	uint32_t wid_total_wakeups;
	uint64_t wid_user_time_mach;
	uint64_t wid_system_time_mach;
	uint64_t wid_cycles;
	uint64_t wid_instructions;
};

struct work_interval_instance {
	uint64_t wi_interval_id;
	uint64_t wi_instance_id;
	uint64_t wi_start;
	uint64_t wi_finish;
	uint64_t wi_deadline;
	uint64_t wi_complexity;
	uint32_t wi_create_flags;
	uint32_t wi_pad;
	struct work_interval_data wi_data;
};

_Static_assert(sizeof(struct work_interval_instance) == 0x60, "the kernel takes 0x60 bytes");
_Static_assert(sizeof(struct work_interval_data) == 0x28, "telemetry data is 0x28 bytes");

work_interval_instance_t
work_interval_instance_alloc(work_interval_t handle)
{
	struct work_interval *h = (struct work_interval *)handle;
	struct work_interval_instance *i = _libkernel_functions->malloc(sizeof(*i));

	if (i == NULL)
		return NULL;
	memset((char *)i + 8, 0, sizeof(*i) - 8);
	i->wi_create_flags = h->create_flags;
	i->wi_interval_id = h->work_interval_id;
	return (work_interval_instance_t)i;
}

void
work_interval_instance_free(work_interval_instance_t instance)
{
	if (_libkernel_functions->free)
		_libkernel_functions->free(instance);
}

void
work_interval_instance_clear(work_interval_instance_t instance)
{
	struct work_interval_instance *i = (struct work_interval_instance *)instance;

	memset(&i->wi_instance_id, 0, 0x28);	/* instance id, start, finish, deadline, complexity */
}

void work_interval_instance_set_start(work_interval_instance_t i, uint64_t v) { ((struct work_interval_instance *)i)->wi_start = v; }
void work_interval_instance_set_deadline(work_interval_instance_t i, uint64_t v) { ((struct work_interval_instance *)i)->wi_deadline = v; }
void work_interval_instance_set_finish(work_interval_instance_t i, uint64_t v) { ((struct work_interval_instance *)i)->wi_finish = v; }
void work_interval_instance_set_complexity(work_interval_instance_t i, uint64_t v) { ((struct work_interval_instance *)i)->wi_complexity = v; }

uint64_t work_interval_instance_get_id(work_interval_instance_t i) { return ((struct work_interval_instance *)i)->wi_instance_id; }

/* the getters answer 0 until the kernel has given the instance an id */
uint64_t work_interval_instance_get_start(work_interval_instance_t i) { struct work_interval_instance *p = (void *)i; return p->wi_instance_id ? p->wi_start : 0; }
uint64_t work_interval_instance_get_deadline(work_interval_instance_t i) { struct work_interval_instance *p = (void *)i; return p->wi_instance_id ? p->wi_deadline : 0; }
uint64_t work_interval_instance_get_finish(work_interval_instance_t i) { struct work_interval_instance *p = (void *)i; return p->wi_instance_id ? p->wi_finish : 0; }
uint64_t work_interval_instance_get_complexity(work_interval_instance_t i) { struct work_interval_instance *p = (void *)i; return p->wi_instance_id ? p->wi_complexity : 0; }

void
work_interval_instance_get_telemetry_data(work_interval_instance_t instance, work_interval_data_t data, size_t len)
{
	struct work_interval_instance *i = (struct work_interval_instance *)instance;

	memmove(data, &i->wi_data, len < sizeof(i->wi_data) ? len : sizeof(i->wi_data));
}

int
work_interval_instance_start(work_interval_instance_t instance)
{
	struct work_interval_instance *i = (struct work_interval_instance *)instance;

	if (i == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (i->wi_create_flags & WORK_INTERVAL_FLAG_IGNORED)
		return 0;
	return __work_interval_ctl(WI_OP_INSTANCE_START, i->wi_interval_id, i, sizeof(*i));
}

int
work_interval_instance_update(work_interval_instance_t instance)
{
	struct work_interval_instance *i = (struct work_interval_instance *)instance;

	if (i == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (i->wi_instance_id == 0 || (i->wi_create_flags & WORK_INTERVAL_FLAG_IGNORED))
		return 0;
	return __work_interval_ctl(WI_OP_INSTANCE_UPDATE, i->wi_interval_id, i, sizeof(*i));
}

int
work_interval_instance_finish(work_interval_instance_t instance)
{
	struct work_interval_instance *i = (struct work_interval_instance *)instance;
	int ret;

	if (i == NULL) {
		errno = EINVAL;
		return -1;
	}
	if (i->wi_instance_id == 0 || (i->wi_create_flags & WORK_INTERVAL_FLAG_IGNORED))
		return 0;
	ret = __work_interval_ctl(WI_OP_INSTANCE_FINISH, i->wi_interval_id, i, sizeof(*i));
	memset(&i->wi_start, 0, 0x20);	/* start, finish, deadline, complexity */
	return ret;
}

/* The version of the project the library is built from (what `what` finds), as the 26.7.2 library has it: a string and a double, exported
 * with three leading underscores in C (four in the symbol table). */
const char __kernelVersionString_data[] __asm__("____kernelVersionString") = "@(#)PROGRAM:kernel  PROJECT:Libsyscall-12377.161.15.701.48\n";
const double __kernelVersionNumber_data __asm__("____kernelVersionNumber") = 12377.161;
