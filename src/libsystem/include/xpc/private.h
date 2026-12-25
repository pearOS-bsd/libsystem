/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The private XPC calls that Libinfo uses (the pipe API: opendirectoryd, mDNSResponder's neighbours), declared for pearOS from what the
 * callers do and from libxpc's behaviour on a Mac (flags observed: xpc_pipe_create(name, 0xa)).  No Apple header is used.  The symbols bind
 * at run time to the libxpc of the system.
 */
#pragma once
#include <stdbool.h>
#include <xpc/xpc.h>
#include <stdio.h>
#include <sys/param.h>
#include <sys/mman.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
#define XPC_PIPE_PRIVILEGED 0x2
#define XPC_PIPE_USE_SYNC_IPC_OVERRIDE 0x4	/* 6 with PRIVILEGED: the flags Apple's libsystem_asl passes (26.7.2) */
#define XPC_PIPE_PROPAGATE_QOS 0x8

xpc_pipe_t xpc_pipe_create(const char *name, uint64_t flags);
int xpc_pipe_routine(xpc_pipe_t pipe, xpc_object_t message, xpc_object_t *reply);
void xpc_pipe_invalidate(xpc_pipe_t pipe);
void xpc_pipe_close(xpc_pipe_t pipe);
xpc_object_t xpc_create_from_plist(const void *data, size_t size);
void xpc_dictionary_get_audit_token(xpc_object_t xdict, audit_token_t *token);
/* The one private libxpc call that libcopyfile uses (Apple's <xpc/private.h> is not public). */
bool _xpc_runtime_is_app_sandboxed(void);
/* the private calls of libxpc that Libnotify uses; Apple's header is not open (names as Apple's exports, signatures from the calls) */
#include "xpc.h"
typedef xpc_object_t xpc_event_publisher_t;
typedef char event_name_t[128];
int xpc_event_publisher_fire_noboost(xpc_event_publisher_t, uint64_t token, xpc_object_t descriptor);
xpc_object_t xpc_copy_entitlement_for_token(const char *key, void *audit_token);
int xpc_get_service_identifier_for_token(uint64_t token, char *name);
