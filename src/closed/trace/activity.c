// SPDX-License-Identifier: BSD-2-Clause
// Activities: an os_activity_t is a voucher (libdispatch keeps the ids); this file builds the tracepoints around them.
#include <errno.h>
#include <pthread.h>
#include <unistd.h>
#include <Block.h>
#include <dispatch/dispatch.h>
#include <mach/mach_time.h>
#include "private.h"

typedef void *os_activity_t;
struct os_activity_scope_state_s { uint64_t opaque[2]; };

// OS_ACTIVITY_NONE and OS_ACTIVITY_CURRENT are the addresses of these two
EXPORT char _os_activity_none[0x18], _os_activity_current[0x18];
#define NONE ((void *)_os_activity_none)
#define CURRENT ((void *)_os_activity_current)

// location of a call site in a tracepoint: 4 or 6 bytes of program counter
static size_t put_location(uint8_t *out, const void *dso, const void *ret, uint16_t *flags)
{
	uint32_t pc; uint16_t hi;
	code_location(dso, ret, flags, &pc, &hi);
	memcpy(out, &pc, 4);
	if (*flags & PC_LARGE_OFFSET) { memcpy(out + 4, &hi, 2); return 6; }
	return 4;
}

static voucher_t create(void *dso, const char *desc, os_activity_t parent, uint32_t flags, const void *ret)
{
	voucher_t base = VOUCHER_CURRENT;
	if (flags & 2 /* IF_NONE_PRESENT */) {
		if (flags & 1) CLIENT_CRASH("Invalid flags passed");
		if (parent != CURRENT) CLIENT_CRASH("Parent must be OS_ACTIVITY_CURRENT when OS_ACTIVITY_FLAG_NONE_PRESENT is used");
		if (voucher_get_activity_id(VOUCHER_CURRENT, NULL)) return voucher_copy();
	}
	if ((flags & 1 /* DETACHED */) || parent == NONE) base = VOUCHER_NONE;
	else if (parent != CURRENT) base = parent;
	trace_init_once();
	if (!logd_possible() || g_client_type == 2) return base == VOUCHER_CURRENT ? voucher_copy() : base ? os_retain(base) : NULL;
	uint8_t pub[16]; uint16_t fl;
	size_t n = put_location(pub, dso, ret, &fl);
	uint64_t ftid = FTID(NS_ACTIVITY, 1 /* create */, fl, desc ? string_offset(dso, desc) : 0);
	voucher_t v = voucher_activity_create_with_data_2(&ftid, base, flags, pub, n, 0);
	if (v && stream_possible()) {
		struct stream_message m = { .type = 0x201, .trace_id = ftid, .stamp = mach_continuous_time(), .activity = voucher_get_activity_id(v, NULL),
			.dso = dso, .ret = ret, .format_offset = desc ? string_offset(dso, desc) : 0, .format = desc };
		stream_send(&m);
	}
	return v;
}

EXPORT voucher_t _os_activity_create(void *dso, const char *desc, os_activity_t parent, uint32_t flags)
{
	return create(dso, desc, parent, flags, __builtin_return_address(0));
}

EXPORT void os_activity_scope_enter(os_activity_t a, struct os_activity_scope_state_s *state)
{
	if (a == CURRENT) CLIENT_CRASH("OS_ACTIVITY_CURRENT passed");
	voucher_t v = a == NONE ? NULL : os_retain(a);
	state->opaque[0] = voucher_get_activity_id(v, NULL);
	state->opaque[1] = (uintptr_t)voucher_adopt(v);
}

EXPORT void os_activity_scope_leave(struct os_activity_scope_state_s *state)
{
	uint64_t now = voucher_get_activity_id(VOUCHER_CURRENT, NULL);
	voucher_t old;
	if (now && now != state->opaque[0]) {
		fprintf(stderr, "Bug in Client: unexpected activity on thread during scope_leave, this will become a hard failure\n");
		old = (voucher_t)(uintptr_t)state->opaque[1];
	} else
		old = voucher_adopt((voucher_t)(uintptr_t)state->opaque[1]);
	if (old) os_release(old);
	state->opaque[0] = state->opaque[1] = 0;
}

EXPORT void os_activity_apply_f(os_activity_t a, void *context, void (*fn)(void *))
{
	if (a == CURRENT) CLIENT_CRASH("OS_ACTIVITY_CURRENT passed");
	voucher_t v = a == NONE ? NULL : os_retain(a);
	voucher_t old = voucher_adopt(v);
	fn(context);
	voucher_t mine = voucher_adopt(old);
	if (mine) os_release(mine);
}
static void call_block(void *b) { ((void (^)(void))b)(); }
EXPORT void os_activity_apply(os_activity_t a, void (^block)(void)) { os_activity_apply_f(a, (void *)block, call_block); }

EXPORT void _os_activity_initiate_f(void *dso, const char *desc, uint32_t flags, void *context, void (*fn)(void *))
{
	voucher_t v = create(dso, desc, CURRENT, flags, __builtin_return_address(0));
	voucher_t old = voucher_adopt(v);
	fn(context);
	voucher_t mine = voucher_adopt(old);
	if (mine) os_release(mine);
}
EXPORT void _os_activity_initiate(void *dso, const char *desc, uint32_t flags, void (^block)(void))
{
	voucher_t v = create(dso, desc, CURRENT, flags, __builtin_return_address(0));
	voucher_t old = voucher_adopt(v);
	block();
	voucher_t mine = voucher_adopt(old);
	if (mine) os_release(mine);
}

// the old interface: macOS's does nothing and hands out no token
EXPORT uint64_t _os_activity_start(void *dso, const char *desc, uint32_t flags) { (void)dso; (void)desc; (void)flags; return 0; }
EXPORT void os_activity_end(uint64_t token) { (void)token; }

EXPORT uint64_t os_activity_get_identifier(os_activity_t a, uint64_t *parent)
{
	voucher_t v = a == NONE ? NULL : a == CURRENT ? VOUCHER_CURRENT : a;
	uint64_t id = voucher_get_activity_id(v, parent);
	if (parent) *parent &= 0x00ffffffffffffffull;
	return id & 0x00ffffffffffffffull;
}

// fills up to *count ids, current first
EXPORT uint32_t os_activity_get_active(uint64_t *ids, uint32_t *count)
{
	if (*count == 0) return 0;
	uint32_t n;
	if (*count == 1) {
		ids[0] = voucher_get_activity_id(VOUCHER_CURRENT, NULL);
		n = ids[0] != 0;
	} else {
		ids[0] = voucher_get_activity_id(VOUCHER_CURRENT, ids + 1);
		n = ids[0] ? (ids[1] ? 2 : 1) : 0;
	}
	return *count = n;
}

EXPORT void _os_activity_label_useraction(void *dso, const char *name)
{
	trace_init_once();
	if (!logd_possible()) return;
	uint8_t pub[16]; uint16_t fl;
	size_t n = put_location(pub, dso, __builtin_return_address(0), &fl);
	struct iovec iov = { pub, n };
	voucher_activity_trace_v_2(STREAM_PERSIST, FTID(NS_ACTIVITY, 3 /* useraction */, fl, name ? string_offset(dso, name) : 0), mach_continuous_time(), &iov, n, 0, 0);
}

EXPORT void _os_activity_set_breadcrumb(void *dso, const char *name) { _os_activity_label_useraction(dso, name); }

// Apple's are empty on macOS too
EXPORT int os_activity_diagnostic_for_pid(pid_t p, int f, void *b) { (void)p; (void)f; (void)b; return 0; }
EXPORT void os_activity_iterate_processes(void *b) { (void)b; }
EXPORT void os_activity_iterate_activities(void *p, void *b) { (void)p; (void)b; }
EXPORT void os_activity_iterate_breadcrumbs(void *p, void *b) { (void)p; (void)b; }
EXPORT void os_activity_iterate_messages(void *p, void *b) { (void)p; (void)b; }
EXPORT void *os_activity_for_thread(void *p, uint64_t t) { (void)p; (void)t; return NULL; }
EXPORT void *os_activity_for_task_thread(mach_port_t t, uint64_t id) { (void)t; (void)id; return NULL; }
EXPORT void *os_activity_messages_for_thread(void *p, void *a, uint64_t t) { (void)p; (void)a; (void)t; return NULL; }
