/*
 * The per-user directories under /var/folders (_dirhelper, __user_local_dirname): the part of libsystem_coreservices that libSystem and confstr(3) use.
 *
 * Derived from darwin/_dirhelper.c of Apple's Libc-825.40.1 (apple-oss-distributions/Libc), where this code lived before it moved to the closed library.
 * Copyright (c) 2006, 2007, 2010 Apple Inc. All rights reserved.  Subject to the Apple Public Source License Version 2.0 (the "License");
 * http://www.opensource.apple.com/apsl/.  SPDX-License-Identifier: APSL-2.0
 * Changes (2026, pearOS): the two functions alone; a missing user directory is made by this process (Apple's asks dirhelper(8) over its own protocol, which
 * this system does not have yet), so only root can make the first one under /var/folders; no sandbox containers.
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

extern int mbr_uid_to_uuid(uid_t, unsigned char uuid[16]);

#define UUID_UID_SIZE	20
#define ENCODEDSIZE	32		/* 160 bits, five a character */

static const char *const subdirs[] = { "0/", "T/", "C/" };
static const mode_t modes[] = { 0755, 0700, 0700 };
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

	if (which < 0 || which > 2) { errno = EINVAL; return NULL; }
	if ((res = mbr_uid_to_uuid(uid, uuid)) != 0) { errno = res; return NULL; }
	encode(uuid, uid, str);
	res = snprintf(path, pathlen, "/var/folders/%.2s/%s/%s", str, str + 2, subdirs[which]);
	if (res < 0 || (size_t)res >= pathlen) { errno = EINVAL; return NULL; }
	return path;
}

static int mkdirs(char *path)
{
	for (char *p = path + sizeof("/var/folders/") - 1; (p = strchr(p, '/')) != NULL; p++) {
		*p = 0;
		int r = mkdir(path, 0755), e = errno;
		*p = '/';
		if (r != 0 && e != EEXIST) return -1;
	}
	return 0;
}

char *_dirhelper(int which, char *path, size_t pathlen)
{
	struct stat sb;

	if (which < 0 || which > 2) { errno = EINVAL; return NULL; }
	pthread_mutex_lock(&lock);
	if (!*userdir) {
		if (!__user_local_dirname(geteuid(), 0, userdir, sizeof userdir)) goto fail;
		userdir[strlen(userdir) - 2] = 0;	/* every directory is at the level of "0/": its parent is the user's */
		if (stat(userdir, &sb) < 0 && (errno != ENOENT || mkdirs(userdir) != 0)) goto fail;
	}
	pthread_mutex_unlock(&lock);
	if (pathlen < strlen(userdir) + 3) { errno = EINVAL; return NULL; }
	strcpy(path, userdir);
	strcat(path, subdirs[which]);
	if (mkdir(path, modes[which]) != 0 && errno != EEXIST) return NULL;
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
}
