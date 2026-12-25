/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * __user_relative_dirname / _dirhelper_relative: the per-user temporary and trash directories of a volume,
 * written from the behaviour of libsystem_coreservices of macOS 26.7.2 (x86_64, decompiled).
 *   which 0  <volume>/.TemporaryItems/folders.<uid>/TemporaryItems/
 *   which 1  <home>/.Trash/ on the volume of the home directory, else <volume>/.Trashes/<uid>/
 *   which 2  <volume>/.TemporaryItems/folders.<uid>/
 * On the root volume, which 0 and 2 are in the user's temporary directory.
 */
#include <errno.h>
#include <fcntl.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/acl.h>
#include <sys/mount.h>
#include <sys/param.h>
#include <sys/stat.h>
#include <unistd.h>


#include "dirhelper.h"

extern int mbr_gid_to_uuid(gid_t, unsigned char[16]);

extern char *_dirhelper(int, char *, size_t);

/* the component of each level; level 1 belongs to the volume (mode 01311), the others to the user (0700) */
static bool
append_component(int which, int level, uid_t uid, char *path, size_t len, mode_t *mode)
{
	char name[64];

	switch (level) {
	case 1:
		strlcpy(name, which == 1 ? ".Trashes/" : ".TemporaryItems/", sizeof(name));
		*mode = 01311;
		break;
	case 2:
		snprintf(name, sizeof(name), which == 1 ? "%u/" : "folders.%u/", uid);
		*mode = 0700;
		break;
	case 3:
		if (which != 0)
			return false;
		strlcpy(name, "TemporaryItems/", sizeof(name));
		*mode = 0700;
		break;
	default:
		return false;
	}
	if (strlcat(path, name, len) >= len) {
		errno = ENAMETOOLONG;
		return false;
	}
	return true;
}

static int
make_private(const char *path)
{
	if (mkdir(path, 0700) != 0 && errno != EEXIST)
		return errno;
	return 0;
}

/* the trash of the home directory is made with "everyone deny delete" */
static void
deny_delete(const char *path)
{
	acl_t acl = acl_init(1);
	acl_entry_t entry;
	acl_permset_t perms;
	unsigned char everyone[16];

	if (acl == NULL)
		return;
	if (acl_create_entry(&acl, &entry) == 0 && mbr_gid_to_uuid(12, everyone) == 0) {
		acl_set_tag_type(entry, ACL_EXTENDED_DENY);
		acl_get_permset(entry, &perms);
		acl_add_perm(perms, ACL_DELETE);
		acl_set_permset(entry, perms);
		acl_set_qualifier(entry, everyone);
		acl_set_file(path, ACL_TYPE_EXTENDED, acl);
	}
	acl_free(acl);
}

static char *
relative_dir(uid_t uid, const char *volume, char *path, size_t len, bool create, int which)
{
	struct statfs fs, home_fs, data_fs;
	struct stat st;
	mode_t mode;
	int err = 0;

	if (statfs(volume, &fs) != 0)
		return NULL;
	/* the sealed system volume stands for its Data volume */
	if (strcmp(fs.f_mntonname, "/") == 0 && statfs("/System/Volumes/Data", &data_fs) == 0 &&
	    strcmp(data_fs.f_mntonname, "/System/Volumes/Data") == 0)
		fs = data_fs;
	if (fs.f_flags & MNT_RDONLY) {
		errno = EROFS;
		return NULL;
	}
	if (which == 1) {
		struct passwd *pw = getpwuid(uid);
		const char *home = pw != NULL ? pw->pw_dir : NULL;

		if (home == NULL && uid == geteuid())
			home = getenv("HOME");
		if (home != NULL && strlcpy(path, home, len) < len && statfs(path, &home_fs) == 0 &&
		    memcmp(&home_fs.f_fsid, &fs.f_fsid, sizeof(fs.f_fsid)) == 0) {
			if (strlcat(path, "/.Trash/", len) >= len) {
				errno = ENAMETOOLONG;
				return NULL;
			}
			if (!create)
				return path;
			if (lstat(path, &st) != 0) {
				if (errno != ENOENT || make_private(path) != 0)
					return NULL;
				deny_delete(path);
				return path;
			}
			if (!S_ISDIR(st.st_mode)) {
				errno = ENOTDIR;
				return NULL;
			}
			if ((st.st_mode & 0777) != 0700 && !(fs.f_flags & MNT_IGNORE_OWNERSHIP))
				lchmod(path, 0700);
			return path;
		}
	}
	if (!(fs.f_flags & MNT_LOCAL)) {
		errno = ENOENT;
		return NULL;
	}

	if (which != 1 && (strcmp(fs.f_mntonname, "/") == 0 || strcmp(fs.f_mntonname, "/System/Volumes/Data") == 0)) {
		if (_dirhelper(1, path, len) == NULL)
			return NULL;
		if (which == 2)
			return path;
		if (strlcat(path, "TemporaryItems/", len) >= len) {
			errno = ENAMETOOLONG;
			return NULL;
		}
		if (!create)
			return path;
		if (lstat(path, &st) != 0)
			return errno == ENOENT && make_private(path) == 0 ? path : NULL;
		if (!S_ISDIR(st.st_mode))
			errno = ENOTDIR;
		else if (st.st_uid != uid)
			errno = EACCES;
		else
			return path;
		return NULL;
	}

	const char *mnt = fs.f_mntonname;
	if (snprintf(path, len, mnt[strlen(mnt) - 1] == '/' ? "%s" : "%s/", mnt) >= (int)len) {
		errno = ENAMETOOLONG;
		return NULL;
	}
	errno = 0;
	for (int level = 1; append_component(which, level, uid, path, len, &mode); level++) {
		bool fix;

		if (!create)
			continue;
		if (lstat(path, &st) == 0) {
			if (!S_ISDIR(st.st_mode)) {
				errno = ENOTDIR;
				return NULL;
			}
			fix = !(fs.f_flags & MNT_IGNORE_OWNERSHIP) &&
			    ((st.st_mode & 01777) != mode || st.st_uid != (level == 1 ? 0 : uid));
		} else {
			fix = true;
		}
		if (fix) {
			int fd = open(volume, O_SEARCH | O_DIRECTORY);
			if (fd < 0)
				return NULL;
			err = dirhelper_create_relative(fd, which);
			close(fd);
			if (err != 0) {
				errno = err;
				return NULL;
			}
		}
		errno = 0;
	}
	if (errno != 0 && errno != ENOENT)
		return NULL;
	/* without create, Apple's only composes the path: it does not ask whether the directory is there */
	if (create && access(path, F_OK) != 0) {
		errno = ENOENT;
		return NULL;
	}
	return path;
}

/* the hints of the _with_hints calls only save Apple's library a statfs: not used */
char *
__user_relative_dirname_with_hints(uid_t uid, int which, const char *volume, char *path, size_t len, const void *hints)
{
	(void)hints;
	if (uid == 0)
		uid = getuid();
	if (which < 0 || which > 2) {
		errno = EINVAL;
		return NULL;
	}
	return relative_dir(uid, volume, path, len, false, which);
}

char *
__user_relative_dirname(uid_t uid, int which, const char *volume, char *path, size_t len)
{
	return __user_relative_dirname_with_hints(uid, which, volume, path, len, NULL);
}

char *
_dirhelper_relative_with_hints(int which, const char *volume, char *path, size_t len, const void *hints)
{
	uid_t uid = geteuid();

	(void)hints;
	if (uid == 0)
		uid = getuid();
	if (which < 0 || which > 2) {
		errno = EINVAL;
		return NULL;
	}
	return relative_dir(uid, volume, path, len, true, which);
}

char *
_dirhelper_relative(int which, const char *volume, char *path, size_t len)
{
	return _dirhelper_relative_with_hints(which, volume, path, len, NULL);
}
