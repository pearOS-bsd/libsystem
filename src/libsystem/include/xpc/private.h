/*
 * SPDX-License-Identifier: BSD-2-Clause
 * The private XPC calls that Libinfo uses (the pipe API: opendirectoryd, mDNSResponder's neighbours), declared for pearOS from what the
 * callers do and from libxpc's behaviour on a Mac (flags observed: xpc_pipe_create(name, 0xa)).  No Apple header is used.  The symbols bind
 * at run time to the libxpc of the system.
 */
#pragma once
#include <xpc/xpc.h>
#include <stdio.h>
#include <sys/param.h>
#include <sys/mman.h>

typedef struct _xpc_pipe_s *xpc_pipe_t;
#define XPC_PIPE_PRIVILEGED 0x2
#define XPC_PIPE_PROPAGATE_QOS 0x8

xpc_pipe_t xpc_pipe_create(const char *name, uint64_t flags);
int xpc_pipe_routine(xpc_pipe_t pipe, xpc_object_t message, xpc_object_t *reply);
void xpc_pipe_invalidate(xpc_pipe_t pipe);
void xpc_pipe_close(xpc_pipe_t pipe);
xpc_object_t xpc_create_from_plist(const void *data, size_t size);
void xpc_dictionary_get_audit_token(xpc_object_t xdict, audit_token_t *token);
