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
