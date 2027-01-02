/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * macOS only: the App Sandbox profile of the Mac (/System/Library/Sandbox/Profiles/application.sb, which imports the others and
 * defines procedures) compiled by Apple's libsandbox and by ours, with the same parameters and entitlements.  A child enters each
 * byte code and the kernel of the Mac is asked the same questions of both.  The files are read from the Mac that runs the test.
 *   sh src/closed/libsandbox/gen-scm.sh . && cc -c src/closed/libsandbox/tinyscheme/ts.c
 *   cc -o sbpl_app_mac -I. test/sbpl_app_mac.c src/closed/libsandbox/sbpl.c ts.o -lsandbox && ./sbpl_app_mac [-v]
 */
#include <sys/stat.h>
#include <sys/wait.h>
#include <xpc/xpc.h>

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../src/closed/libsandbox/sbpl.h"

struct params { const char **items; size_t count, capacity; };
struct prof { char *name; void *data; size_t len; };
extern struct prof *sandbox_compile_entitlements(const char *const *, struct params *, xpc_object_t, char **);
extern int sandbox_apply(struct prof *);
extern int sandbox_check(pid_t, const char *, int, ...);

#define	NOREPORT 0x40000000
#define	PROFILE	"/System/Library/Sandbox/Profiles/application.sb"
#define	T	"/private/tmp/sbapp"
#define	HOME	T "/home"
#define	CONT	HOME "/Library/Containers/org.pearos.sbtest/Data"
/* the shape of the per user folders: contacts.sb takes the first 54 bytes of the name */
#define	V	T "/var/folders/aa/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
#define	GROUP	HOME "/Library/Group Containers/TEAM.org.pearos.group"

/* entitlements: key, then "true", or the strings of an array */
struct ent { const char *key, *values[4]; };
#define	SB	{ "com.apple.security.app-sandbox" }

static const struct { const char *name; struct ent e[12]; } sets[] = {
	{ "plain", { SB } },
	{ "editor", { SB, { "com.apple.security.files.user-selected.read-write" }, { "com.apple.security.print" },
	    { "com.apple.security.application-groups", { "TEAM.org.pearos.group" } } } },
	{ "network", { SB, { "com.apple.security.network.client" }, { "com.apple.security.network.server" } } },
	{ "downloads", { SB, { "com.apple.security.files.downloads.read-write" }, { "com.apple.security.assets.pictures.read-only" },
	    { "com.apple.security.assets.music.read-write" }, { "com.apple.security.assets.movies.read-write" } } },
	{ "devices", { SB, { "com.apple.security.device.camera" }, { "com.apple.security.device.microphone" },
	    { "com.apple.security.device.bluetooth" }, { "com.apple.security.device.usb" },
	    { "com.apple.security.personal-information.location" }, { "com.apple.security.calendars" },
	    { "com.apple.security.addressbook" } } },
	{ "exceptions", { SB,
	    { "com.apple.security.temporary-exception.files.home-relative-path.read-only", { "/Ex1/" } },
	    { "com.apple.security.temporary-exception.files.home-relative-path.read-write", { "/Ex2" } },
	    { "com.apple.security.temporary-exception.files.absolute-path.read-write", { T "/abs/" } },
	    { "com.apple.security.temporary-exception.mach-lookup.global-name", { "org.pearos.exception" } },
	    { "com.apple.security.temporary-exception.shared-preference.read-write", { "org.pearos.shared" } } } },
};

static const char *const dirs[] = {
	T, HOME, HOME "/Documents", HOME "/Desktop", HOME "/Downloads", HOME "/Pictures", HOME "/Music", HOME "/Movies",
	HOME "/Music/iTunes", HOME "/Library", HOME "/Library/Preferences", HOME "/Library/Keychains", HOME "/Library/Caches",
	HOME "/Library/Fonts", HOME "/Library/Containers", HOME "/Library/Containers/org.pearos.sbtest", CONT, CONT "/Documents",
	CONT "/Library", CONT "/Library/Preferences", CONT "/tmp", HOME "/Library/Group Containers", GROUP, GROUP "/Library",
	HOME "/Ex1", HOME "/Ex2", HOME "/Other", T "/abs", T "/var", T "/var/folders", T "/var/folders/aa", V, V "/0", V "/T", V "/C", T "/T.app",
	HOME "/.Trash",
};
static const char *const files[] = {
	HOME "/Documents/a.txt", HOME "/Desktop/a.txt", HOME "/Downloads/a.txt", HOME "/Pictures/a.txt", HOME "/Music/a.txt",
	HOME "/Movies/a.txt", HOME "/Library/Preferences/com.apple.security.plist", HOME "/Library/Preferences/.GlobalPreferences.plist",
	HOME "/Library/Preferences/org.pearos.sbtest.plist", HOME "/Library/Keychains/login.keychain-db", HOME "/Library/Caches/a",
	HOME "/Library/Fonts/a.ttf", CONT "/Documents/a.txt", CONT "/Library/Preferences/org.pearos.sbtest.plist", CONT "/tmp/a",
	GROUP "/a", HOME "/Ex1/a", HOME "/Ex2/a", HOME "/Other/a", T "/abs/a", V "/0/a", V "/T/a", V "/C/a",
	T "/T.app/a", HOME "/.Trash/a",
};
static const char *const more[] = {
	"/", "/usr", "/usr/lib", "/usr/lib/libSystem.B.dylib", "/usr/bin/true", "/bin/ls", "/usr/libexec", "/usr/local",
	"/usr/share/icu", "/System/Library/Frameworks", "/System/Library/CoreServices/SystemVersion.plist", "/Library",
	"/Library/Fonts", "/Library/Preferences", "/Library/Preferences/.GlobalPreferences.plist", "/Library/Caches",
	"/Library/Logs", "/Applications", "/Applications/Calculator.app", "/private/etc/hosts", "/private/etc/passwd",
	"/private/etc/sudoers", "/private/tmp", "/private/var/db/mds", "/private/var/run/syslog", "/private/var/run/mDNSResponder",
	"/private/var/run/usbmuxd", "/private/var/db/timezone", "/dev/null", "/dev/random", "/dev/ptmx", "/dev/tty", "/dev/disk0",
	"/Users", "/Users/Shared", "/Volumes", "/private/var/db/dslocal", "/Library/Keychains",
};
static const char *const fileops[] = { "file-read-data", "file-read-metadata", "file-write-data", "file-write-create",
    "file-write-unlink", "file-read-xattr", "file-write-xattr", "file-write-mode", "file-write-owner", "file-write-flags",
    "file-write-times", "file-ioctl", "file-mknod", "file-link", "file-map-executable", "process-exec*", "network-outbound",
    "network-bind" };
static const char *const mach[] = { "com.apple.cfprefsd.agent", "com.apple.cfprefsd.daemon", "com.apple.pasteboard.1",
    "com.apple.windowserver.active", "com.apple.CARenderServer", "com.apple.dock.server", "com.apple.coreservices.launchservicesd",
    "com.apple.lsd.mapdb", "com.apple.lsd.modifydb", "com.apple.securityd.xpc", "com.apple.SecurityServer", "com.apple.trustd.agent",
    "com.apple.secinitd", "com.apple.fonts", "com.apple.FontServer", "com.apple.distributed_notifications@Uv3",
    "com.apple.tccd", "com.apple.nsurlsessiond", "com.apple.dnssd.service", "com.apple.audio.coreaudiod", "com.apple.CalendarAgent",
    "com.apple.bluetoothd", "com.apple.locationd.desktop.registration", "com.apple.cmio.registerassistantservice",
    "com.apple.metadata.mds", "com.apple.iconservices", "com.apple.CoreServices.coreservicesd", "com.apple.appkit.xpc.openAndSavePanelService",
    "com.apple.tsm.uiserver", "com.apple.scopedbookmarksagent.xpc", "com.apple.printtool.agent", "org.pearos.exception",
    "org.pearos.other", "org.pearos.sbtest", "TEAM.org.pearos.group.svc", "com.apple.quicklook.ui.helper", "com.apple.authd",
    "com.apple.mobileassetd", "com.apple.bird", "x_OpenStep", "com.apple.hiservices-xpcservice", "com.apple.revisiond" };
static const char *const ipc[] = { "apple.shm.notification_center", "apple.cfprefs.x", "CFPBS:501:", "AudioIO1",
    "com.apple.ColorSync.sRGB", "ls.x", "TEAM.org.pearos.group/s", "org.pearos.shm", "com.apple.AppleDatabaseChanged",
    "gdt-Ab1-c", "/tmp/com.apple.csseed.1" };
static const char *const prefs[] = { "kCFPreferencesAnyApplication", "com.apple.HIToolbox", "com.apple.security",
    "org.pearos.shared", "org.pearos.other", "com.apple.AppKit.TextFavorites", "com.apple.CoreGraphics", "com.apple.dock" };

#define	N(a)	(sizeof(a) / sizeof((a)[0]))
#define	NPATH	(N(dirs) + N(files) + N(more))
#define	NQ	(NPATH * N(fileops) + N(mach) * 2 + N(ipc) * 3 + N(prefs) * 2 + 8)

static char label[NQ][200];

static const char *
path_at(size_t i)
{
	return i < N(dirs) ? dirs[i] : i - N(dirs) < N(files) ? files[i - N(dirs)] : more[i - N(dirs) - N(files)];
}

static size_t
ask(struct prof *p, int *answer)
{
	size_t n = 0, i, j;
	pid_t pid;

	if ((pid = fork()) < 0)
		return 0;
	if (pid == 0) {
		if (sandbox_apply(p) != 0)
			_exit(1);
		for (;;)
			;
	}
	for (i = 0; sandbox_check(pid, NULL, 0) != 1; i++) {
		if (waitpid(pid, NULL, WNOHANG) == pid || i > 2000)
			return 0;
		usleep(1000);
	}
#define	ASK(op, type, what) do { \
		snprintf(label[n], sizeof(label[n]), "%s %s", op, what); \
		answer[n++] = sandbox_check(pid, op, (type) | NOREPORT, what); \
	} while (0)
	for (i = 0; i < NPATH; i++)
		for (j = 0; j < N(fileops); j++)
			ASK(fileops[j], 1, path_at(i));
	for (i = 0; i < N(mach); i++) {
		ASK("mach-lookup", 2, mach[i]);
		ASK("mach-register", 2, mach[i]);
	}
	for (i = 0; i < N(ipc); i++) {
		ASK("ipc-posix-shm-read-data", 17, ipc[i]);
		ASK("ipc-posix-shm-write-data", 17, ipc[i]);
		ASK("ipc-posix-sem-open", 17, ipc[i]);
	}
	for (i = 0; i < N(prefs); i++) {
		ASK("user-preference-read", 6, prefs[i]);
		ASK("user-preference-write", 6, prefs[i]);
	}
	snprintf(label[n], sizeof(label[n]), "process-fork");
	answer[n++] = sandbox_check(pid, "process-fork", NOREPORT);
	snprintf(label[n], sizeof(label[n]), "lsopen");
	answer[n++] = sandbox_check(pid, "lsopen", NOREPORT);
	kill(pid, SIGKILL);
	waitpid(pid, NULL, 0);
	return n;
}

static void
tree(void)
{
	size_t i;
	FILE *f;

	for (i = 0; i < N(dirs); i++)
		mkdir(dirs[i], 0755);
	for (i = 0; i < N(files); i++)
		if ((f = fopen(files[i], "a")) != NULL)
			fclose(f);
}

int
main(int argc, char **argv)
{
	static int apple[NQ], ours[NQ];
	const char *paths[] = { PROFILE, NULL };
	const char *items[] = {
		"_HOME", HOME, "_UID", "501", "_USER", "alex",
		"application_bundle", T "/T.app", "application_bundle_id", "org.pearos.sbtest",
		"application_container", CONT, "application_container_id", "org.pearos.sbtest",
		"application_darwin_user_dir", V "/0", "application_darwin_temp_dir", V "/T",
		"application_darwin_cache_dir", V "/C",
	};
	int verbose = argc > 1 && strcmp(argv[1], "-v") == 0, bad = 0;
	long total = 0, differ = 0, allowed = 0;
	size_t s, i, k, n;

	tree();
	for (s = 0; s < N(sets); s++) {
		struct params params = { items, N(items), N(items) };
		xpc_object_t dict = xpc_dictionary_create(NULL, NULL, 0);
		static char scheme[8192];
		char *o = scheme, *error = NULL;

		o += sprintf(o, "(");
		for (i = 0; i < 12 && sets[s].e[i].key != NULL; i++) {
			const struct ent *e = &sets[s].e[i];

			if (e->values[0] == NULL) {
				xpc_dictionary_set_bool(dict, e->key, true);
				o += sprintf(o, "(\"%s\" . #t)", e->key);
				continue;
			}
			xpc_object_t a = xpc_array_create(NULL, 0);

			o += sprintf(o, "(\"%s\"", e->key);
			for (k = 0; k < 4 && e->values[k] != NULL; k++) {
				xpc_array_set_string(a, XPC_ARRAY_APPEND, e->values[k]);
				o += sprintf(o, " \"%s\"", e->values[k]);
			}
			o += sprintf(o, ")");
			xpc_dictionary_set_value(dict, e->key, a);
		}
		sprintf(o, ")");

		struct prof *a = sandbox_compile_entitlements(paths, &params, dict, &error);
		if (a == NULL) {
			printf("%s: Apple's compiler: %s\n", sets[s].name, error ? error : "?");
			bad = 1;
			continue;
		}
		struct sbpl_input in = { .files = paths, .dir = "/System/Library/Sandbox/Profiles", .params = items,
		    .count = N(items), .entitlements = scheme };
		struct prof b = { NULL, NULL, 0 };
		if (sbpl_compile_input(&in, &b.data, &b.len, &error) != 0) {
			printf("%s: our compiler: %s\n", sets[s].name, error ? error : "?");
			bad = 1;
			continue;
		}
		if ((n = ask(a, apple)) == 0 || ask(&b, ours) != n) {
			printf("%s: the kernel does not take the profile (Apple's %zu bytes, ours %zu)\n", sets[s].name, a->len, b.len);
			bad = 1;
			continue;
		}
		long d = 0;
		for (i = 0; i < n; i++) {
			allowed += apple[i] == 0;
			if (apple[i] != ours[i]) {
				d++;
				if (verbose || d <= 20)
					printf("%s: %s: Apple %s, ours %s\n", sets[s].name, label[i], apple[i] ? "deny" : "allow",
					    ours[i] ? "deny" : "allow");
			}
		}
		printf("%s: %zu questions, %ld differ (Apple's profile %zu bytes, ours %zu)\n", sets[s].name, n, d, a->len, b.len);
		total += n;
		differ += d;
	}
	printf("%ld questions (%ld allowed), %ld differ\n", total, allowed, differ);
	return bad || differ != 0;
}
