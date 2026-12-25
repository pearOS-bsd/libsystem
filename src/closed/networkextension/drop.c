/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The destinations that stay reachable when NECP drops everything, and the level of that drop: property lists
 * read here and given to the kernel through sysctl.
 */
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include "ne.h"

#define NECP_PLIST	"/Library/Preferences/com.apple.networkextension.necp.plist"
#define ALF_PLIST	"/Library/Preferences/com.apple.alf.plist"
#define DEST_SYSCTL	"net.necp.drop_dest_level"
#define ALL_SYSCTL	"net.necp.drop_all_level"
#define ENTRIES		8

/* net.necp.drop_dest_level: 0x144 bytes */
struct dest {
	uint32_t level;
	uint32_t unused;
	uint8_t prefix;
	uint8_t address[31];	/* a sockaddr, the unused rest zero */
};
struct dest_table {
	uint32_t count;
	struct dest entry[ENTRIES];
};
_Static_assert(sizeof(struct dest_table) == 0x144, "the size the kernel has");

static const char *const level_names[] = { "Unknown", "Control", "Control1", "PrivilegedTunnel", "High", "High1",
    "High2", "High3", "High4", "HighRestricted", "Default", "Low", "Last" };
#define LEVELS	(sizeof(level_names) / sizeof(level_names[0]))

/* a name, or the number of one of the eleven classic names */
static uint32_t
level_from(xpc_object_t v)
{
	static const uint8_t numbered[] = { 0, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11 };

	if (v == NULL)
		return 0;
	const char *name = xpc_string_get_string_ptr(v);
	if (name == NULL) {
		uint64_t n = (uint64_t)xpc_int64_get_value(v);
		if (n > 10)
			return 0;
		return numbered[n];
	}
	for (uint32_t i = 0; i < LEVELS; i++)
		if (strcasecmp(name, level_names[i]) == 0)
			return i;
	return 0;
}

#define NO_FILE	(-1)
#define EMPTY	(-2)

/* the whole of a small file, or why there is nothing */
static int
read_plist(const char *path, size_t limit, xpc_object_t *out)
{
	struct stat st;
	int error = 0, fd;

	*out = NULL;
	if ((fd = open(path, O_RDONLY)) == -1)
		return NO_FILE;
	off_t size = fstat(fd, &st) == 0 ? st.st_size : 0;
	if (size < 1 || (size_t)size > limit)
		error = size > 0 ? EFBIG : EMPTY;
	else {
		void *p = malloc(size);
		if (p == NULL)
			error = ENOBUFS;
		else if (pread(fd, p, size, 0) != size || (*out = xpc_create_from_plist(p, size)) == NULL)
			error = EINVAL;
		free(p);
	}
	close(fd);
	return error;
}

/* one destination: a dictionary of Level, Address and Prefix */
static bool
add_entry(struct dest_table *table, xpc_object_t d)
{
	__block uint32_t level = (uint32_t)-1;
	__block const char *address = NULL;
	__block int64_t prefix = -1;

	if (d == NULL || xpc_get_type(d) != XPC_TYPE_DICTIONARY)
		return false;
	bool known = xpc_dictionary_apply(d, ^bool(const char *key, xpc_object_t v) {
		if (strcmp(key, "Level") == 0)
			level = level_from(v);
		else if (strcmp(key, "Address") == 0)
			address = xpc_string_get_string_ptr(v);
		else if (strcmp(key, "Prefix") == 0)
			prefix = xpc_int64_get_value(v);
		else
			return false;
		return true;
	});
	if (!known || address == NULL)
		return false;
	/* Control, PrivilegedTunnel, High, Default, Low */
	if (level > 11 || (0xc1a >> level & 1) == 0)
		return false;

	struct dest entry = { .level = level, .prefix = (uint8_t)prefix };
	uint8_t *a = entry.address;
	int r = inet_pton(AF_INET6, address, a + 8);
	if (r == 1) {
		a[0] = sizeof(struct sockaddr_in6);
		a[1] = AF_INET6;
		if ((int)prefix < 1 || (int)prefix > 128)
			return false;
	} else {
		if (r == -1 || inet_pton(AF_INET, address, a + 4) != 1)
			return false;
		a[0] = sizeof(struct sockaddr_in);
		a[1] = AF_INET;
		if ((int)prefix < 1 || (int)prefix > 32)
			return false;
	}
	for (uint32_t i = 0; i < table->count; i++)
		if (table->entry[i].level == level && table->entry[i].prefix == entry.prefix &&
		    memcmp(table->entry[i].address, a, a[0]) == 0)
			return true;
	table->entry[table->count++] = entry;
	return true;
}

static int
add_entries(struct dest_table *table, xpc_object_t array)
{
	if (xpc_array_get_count(array) == 0)
		return 0;
	__block bool bad = false;
	xpc_array_apply(array, ^bool(size_t i, xpc_object_t v) {
		if (table->count >= ENTRIES)
			return false;	/* full: the rest is left out, which is no error */
		bad = !add_entry(table, v);
		return !bad;
	});
	return bad ? EINVAL : 0;
}

static int
add_file(struct dest_table *table, const char *path)
{
	xpc_object_t list;
	int error = read_plist(path, 0x27ff, &list);

	if (list != NULL) {
		error = xpc_get_type(list) == XPC_TYPE_ARRAY ? add_entries(table, list) : EINVAL;
		xpc_release(list);
	}
	return error;
}

static int
get_table(struct dest_table *table)
{
	size_t size = sizeof(*table);

	if (sysctlbyname(DEST_SYSCTL, NULL, &size, NULL, 0) != 0 ||
	    sysctlbyname(DEST_SYSCTL, table, &size, NULL, 0) != 0)
		return errno;
	return 0;
}

static int
set_table(struct dest_table *table)
{
	return sysctlbyname(DEST_SYSCTL, NULL, NULL, table, sizeof(*table)) != 0 ? errno : 0;
}

int
ne_session_add_necp_drop_dest_from_path(const char *path)
{
	struct dest_table table = { 0 };
	int error = get_table(&table);

	if (error != 0)
		return error;
	error = add_file(&table, path);
	if (error == NO_FILE)
		return errno;
	return error > 0 ? error : set_table(&table);
}

/* the list replaces what was there */
int
ne_session_add_necp_drop_dest_from_dest_list(xpc_object_t list)
{
	struct dest_table table = { 0 };

	if (list == NULL || xpc_get_type(list) != XPC_TYPE_ARRAY)
		return EINVAL;
	int error = add_entries(&table, list);
	return error != 0 ? error : set_table(&table);
}

int
ne_session_initialize_necp_drop_dest(void)
{
	static const char *const paths[] = { "/var/mobile/Library/terminus/com.apple.necp_drop_dest.plist",
	    "/var/tmp/com.apple.neutil.necp_drop_dest.plist" };
	struct dest_table table = { 0 };
	int error = 0;

	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		int e = add_file(&table, paths[i]);
		if (e != NO_FILE && e != EMPTY)	/* the last file that says something decides */
			error = e;
	}
	return error != 0 ? error : set_table(&table);
}

/* 1 when the application firewall is on and set to drop everything */
int
check_alf_plist_if_enabled(void)
{
	xpc_object_t d;
	int enabled = 0;

	read_plist(ALF_PLIST, 0x18fff, &d);
	if (d == NULL)
		return 0;
	xpc_object_t v = xpc_dictionary_get_value(d, "enable_drop_all");
	if (v != NULL && xpc_int64_get_value(v) != 0) {
		v = xpc_dictionary_get_value(d, "globalstate");
		enabled = v != NULL && xpc_int64_get_value(v) != 0;
	}
	xpc_release(d);
	return enabled;
}

int
ne_session_initialize_necp_drop_all(void)
{
	xpc_object_t d;
	int error = 0;

	if (!ne_session_is_safeboot()) {
		int e = read_plist(NECP_PLIST, 0x27ff, &d);
		if (e != NO_FILE) {
			error = e > 0 ? e : 0;
			if (d != NULL) {
				xpc_object_t v = xpc_dictionary_get_value(d, "drop_all_level");
				if (v == NULL)
					error = EINVAL;
				else {
					int level = (int)level_from(v);
					if (level == 0)
						level = check_alf_plist_if_enabled();
					error = sysctlbyname(ALL_SYSCTL, NULL, NULL, &level, sizeof(level));
				}
				xpc_release(d);
			}
		}
	}
	int dest = ne_session_initialize_necp_drop_dest();
	return error != 0 ? error : dest;
}

xpc_object_t
necp_drop_dest_copy_dest_entry_list(void)
{
	struct dest_table table = { 0 };

	if (get_table(&table) != 0)
		return NULL;
	xpc_object_t list = xpc_array_create(NULL, 0);
	for (int i = 0; i < ENTRIES; i++) {
		const struct dest *entry = &table.entry[i];
		const uint8_t *a = entry->address;
		char text[INET6_ADDRSTRLEN];
		if (!(a[1] == AF_INET && a[0] == sizeof(struct sockaddr_in)) &&
		    !(a[1] == AF_INET6 && a[0] == sizeof(struct sockaddr_in6)))
			continue;
		inet_ntop(a[1], a + (a[1] == AF_INET ? 4 : 8), text, sizeof(text));
		xpc_object_t d = xpc_dictionary_create(NULL, NULL, 0);
		const char *name = entry->level < LEVELS ? level_names[entry->level] : "Unknown";
		xpc_object_t s = xpc_string_create(name);
		xpc_dictionary_set_value(d, "Level", s);
		xpc_release(s);
		xpc_dictionary_set_int64(d, "Prefix", entry->prefix);
		xpc_dictionary_set_string(d, "Address", text);
		xpc_array_append_value(list, d);
		xpc_release(d);
	}
	return list;
}
