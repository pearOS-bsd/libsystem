/* SPDX-License-Identifier: BSD-2-Clause: os_log is not open and this build has no libsystem_trace; the types Libc's sources name, messages go nowhere */
#ifndef PEAR_OS_LOG_H
#define PEAR_OS_LOG_H
#include <stddef.h>
#include <stdint.h>
typedef struct os_log_s *os_log_t;
#include <time.h>
/* the layout of Apple's os_log_pack_s (<os/log_private.h>): only olp_format is read, by Libc/os/assumes.c */
typedef struct os_log_pack_s {
	uint64_t olp_continuous_time;
	struct timespec olp_wall_time;
	const void *olp_mh;
	const void *olp_pc;
	const char *olp_format;
	uint8_t olp_data[0];
} os_log_pack_s, *os_log_pack_t;
#define OS_LOG_F_SEND 0
#define OS_LOG_F_COMPOSE 0
typedef uint8_t os_log_type_t;
#define OS_LOG_DEFAULT ((os_log_t)0)
#define OS_LOG_TYPE_DEFAULT 0
#define OS_LOG_TYPE_INFO 1
#define OS_LOG_TYPE_DEBUG 2
#define OS_LOG_TYPE_ERROR 0x10
#define OS_LOG_TYPE_FAULT 0x11
#define os_log_create(s, c) OS_LOG_DEFAULT
#define os_log(...) ((void)0)
#define os_log_info(...) ((void)0)
#define os_log_debug(...) ((void)0)
#define os_log_error(...) ((void)0)
#define os_log_fault(...) ((void)0)
#define os_log_with_type(...) ((void)0)
#endif
