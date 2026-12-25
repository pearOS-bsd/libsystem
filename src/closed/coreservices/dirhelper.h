/* SPDX-License-Identifier: BSD-2-Clause */
/* The client of dirhelper(8), inside libsystem_coreservices (client.c). */
#include <stddef.h>

const char *dirhelper_suffix(void);	/* NULL: the process has no directory suffix */
int dirhelper_create_user_local(void);	/* 0 or an error */
int dirhelper_server(int which, const char *suffix, char *path, size_t pathlen);	/* 0, ENOSYS (no dirhelper) or errno */
int dirhelper_create_relative(int volume_fd, int which);	/* 0 or errno */
void dirhelper_fork_child(void);
