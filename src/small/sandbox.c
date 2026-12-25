/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_sandbox for a system that has no sandbox: every process is unsandboxed, so every check passes (rootless_restricted_environment asks the kernel).
 * (Apple's answers 0 for an allowed operation, non-zero for a denied one; sandbox_check_by_audit_token and sandbox_check_by_uniqueid likewise.)
 * Only the calls that our libraries and daemons import are here; the rest of Apple's 55 exports are not implemented.
 */
int sandbox_check(int pid, const char *operation, int type, ...) { (void)pid; (void)operation; (void)type; return 0; }
int sandbox_check_by_audit_token(void *token, const char *operation, int type, ...) { (void)token; (void)operation; (void)type; return 0; }
int sandbox_check_by_uniqueid(unsigned long long id, int pid, const char *operation, int type, ...) { (void)id; (void)pid; (void)operation; (void)type; return 0; }
int sandbox_container_path_for_pid(int pid, char *buf, unsigned long len) { (void)pid; if (len) buf[0] = 0; return -1; }

/* su(1) asks before it changes user: 1 when the caller's code signing flags have bit 0x8, -1 when csops fails (read from macOS 26.7.2). */
extern int csops(int pid, unsigned int ops, void *useraddr, unsigned long usersize);
int rootless_restricted_environment(void)
{
	unsigned int flags = 0;
	int failed = csops(0, 0 /* CS_OPS_STATUS */, &flags, sizeof flags) != 0;
	return (failed ? -1 : 0) | (flags >> 3 & 1);
}

/* The one extension call secinit needs (macOS 26.7.2): the token goes to the kernel's policy, which answers a handle; -1 when it refuses.  "invalid" is handle 0. */
#include <stdint.h>
#include <string.h>
extern int __sandbox_ms(const char *policy, int call, void *arg);
int64_t sandbox_extension_consume(const char *token)
{
	int64_t handle = 0;

	if (strcmp(token, "invalid") == 0)
		return 0;
	struct { const char *token; uint64_t size; int64_t *handle; } a = { token, strlen(token) + 1, &handle };
	return __sandbox_ms("Sandbox", 6, &a) != 0 ? -1 : handle;
}
