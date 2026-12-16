/*
 * SPDX-License-Identifier: BSD-2-Clause
 * os_activity: tracing scopes of libsystem_trace.  There is no libsystem_trace here: an activity is nothing, its scope does nothing.
 */
#pragma once
typedef void *os_activity_t;
#define OS_ACTIVITY_CURRENT ((os_activity_t)0)
#define OS_ACTIVITY_FLAG_DEFAULT 0
static inline os_activity_t os_activity_create(const char *d, os_activity_t p, int f) { (void)d; (void)p; (void)f; return 0; }
#define os_activity_scope(a) ((void)(a))
