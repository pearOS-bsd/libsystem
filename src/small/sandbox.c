/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libsystem_sandbox for a system that has no sandbox: every process is unsandboxed, so every check passes.
 * (Apple's answers 0 for an allowed operation, non-zero for a denied one; sandbox_check_by_audit_token and sandbox_check_by_uniqueid likewise.)
 * Only the calls that our libraries and daemons import are here; the rest of Apple's 55 exports are not implemented.
 */
int sandbox_check(int pid, const char *operation, int type, ...) { (void)pid; (void)operation; (void)type; return 0; }
int sandbox_check_by_audit_token(void *token, const char *operation, int type, ...) { (void)token; (void)operation; (void)type; return 0; }
int sandbox_check_by_uniqueid(unsigned long long id, int pid, const char *operation, int type, ...) { (void)id; (void)pid; (void)operation; (void)type; return 0; }
int sandbox_container_path_for_pid(int pid, char *buf, unsigned long len) { (void)pid; if (len) buf[0] = 0; return -1; }
