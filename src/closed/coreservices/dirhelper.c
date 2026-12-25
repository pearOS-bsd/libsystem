/*
 * The per-user directories under /var/folders (_dirhelper, __user_local_dirname): the part of libsystem_coreservices that libSystem and confstr(3) use.
 *
 * Derived from darwin/_dirhelper.c of Apple's Libc-825.40.1 (apple-oss-distributions/Libc), where this code lived before it moved to the closed library.
 * Copyright (c) 2006, 2007, 2010 Apple Inc. All rights reserved.  Subject to the Apple Public Source License Version 2.0 (the "License");
 * http://www.opensource.apple.com/apsl/.  SPDX-License-Identifier: APSL-2.0
 * Changes (2026, pearOS): the two functions alone; a missing user directory and the directory of a suffix are asked of dirhelper(8) over its MIG protocol
 * (client.c; on pearOS launchd serves it), as macOS 26.7.2 does; the "X/" directory of 26.7.2; TMPDIR follows the temporary directory.
 */
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "dirhelper.h"

extern int mbr_uid_to_uuid(uid_t, unsigned char uuid[16]);

#define UUID_UID_SIZE	20
#define ENCODEDSIZE	32		/* 160 bits, five a character */

static const char *const subdirs[] = { "0/", "T/", "C/", "X/" };
static char userdir[PATH_MAX];
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;

static void encode(const unsigned char uuid[16], uid_t uid, char *str)
{
	static const char digits[] = "0123456789_bcdfghjklmnpqrstvwxyz";
	unsigned char buf[UUID_UID_SIZE + 1] = { 0 };
	memcpy(buf, uuid, 16);
	buf[16] = uid >> 24; buf[17] = uid >> 16; buf[18] = uid >> 8; buf[19] = uid;
	for (int i = 0; i < ENCODEDSIZE; i++) {
		int bit = i * 5, b = bit / 8;
		unsigned int two = (unsigned int)buf[b] << 8 | buf[b + 1];
		str[i] = digits[(two >> (11 - bit % 8)) & 31];
	}
	str[ENCODEDSIZE] = 0;
}

char *__user_local_dirname(uid_t uid, int which, char *path, size_t pathlen)
{
	unsigned char uuid[16];
	char str[ENCODEDSIZE + 1];
	int res;

	if (which < 0 || which > 3) { errno = EINVAL; return NULL; }
	if ((res = mbr_uid_to_uuid(uid, uuid)) != 0) { errno = res; return NULL; }
	encode(uuid, uid, str);
	res = snprintf(path, pathlen, "/var/folders/%.2s/%s/%s", str, str + 2, subdirs[which]);
	if (res < 0 || (size_t)res >= pathlen) { errno = EINVAL; return NULL; }
	return path;
}

char *_dirhelper(int which, char *path, size_t pathlen)
{
	static const mode_t modes[] = { 0755, 0700, 0700, 0755 };
	const char *suffix;
	struct stat sb;

	if (which < 0 || which > 3) { errno = EINVAL; return NULL; }
	/* a process with a directory suffix gets its own directory from dirhelper(8) */
	suffix = dirhelper_suffix();
	if (suffix != NULL) {
		int r = dirhelper_server(which, suffix, path, pathlen);
		if (r == 0) goto done;
		if (r != EPERM) { errno = r; if (r != ENOSYS) return NULL; }
	}
	pthread_mutex_lock(&lock);
	if (*userdir && access(userdir, F_OK) != 0)
		*userdir = 0;
	if (!*userdir) {
		if (!__user_local_dirname(geteuid(), 0, userdir, sizeof userdir)) goto fail;
		userdir[strlen(userdir) - 2] = 0;	/* every directory is at the level of "0/": its parent is the user's */
		/* only dirhelper(8), which is root, can make the user's directory under /var/folders */
		if (stat(userdir, &sb) < 0 && (errno != ENOENT || dirhelper_create_user_local() != 0 || access(userdir, F_OK) != 0)) {
			errno = EPERM;
			goto fail;
		}
	}
	pthread_mutex_unlock(&lock);
	if (pathlen < strlen(userdir) + strlen(subdirs[which]) + 1) { errno = EINVAL; return NULL; }
	strcpy(path, userdir);
	strcat(path, subdirs[which]);
	if (mkdir(path, modes[which]) != 0 && errno != EEXIST) return NULL;
done:
	if (which == 1) {		/* TMPDIR follows the temporary directory */
		const char *t = getenv("TMPDIR");
		if (t == NULL || strcmp(t, path) != 0)
			setenv("TMPDIR", path, 1);
	}
	return path;
fail:
	*userdir = 0;
	pthread_mutex_unlock(&lock);
	return NULL;
}

void _libcoreservices_fork_child(void)
{
	userdir[0] = 0;
	pthread_mutex_t fresh = PTHREAD_MUTEX_INITIALIZER;
	lock = fresh;
	dirhelper_fork_child();
}
