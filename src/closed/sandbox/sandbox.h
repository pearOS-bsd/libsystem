/* SPDX-License-Identifier: BSD-2-Clause */
/* What libsystem_sandbox needs from the libraries under it. */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

typedef struct { unsigned int val[8]; } audit_token_t;
struct sockaddr;

int __sandbox_ms(const char *, int, void *);
void _simple_asl_log(int, const char *, const char *);
void __sandbox_warn(const char *, ...) __attribute__((format(printf, 1, 2)));
int rootless_check_trusted_class(const char *, const char *);

char *sandbox_extension_issue_file(const char *, const char *, uint32_t);
char *sandbox_extension_issue_mach(const char *, const char *, uint32_t);
int sandbox_check_by_audit_token(audit_token_t, const char *, int, ...);
int64_t sandbox_extension_consume(const char *);
int sandbox_extension_release(int64_t);
int sandbox_register_app_bundle_exception(int, const void *, const char *);
int sandbox_register_app_bundle_package_exception(int, const void *, const char *);
int sandbox_container_path_for_pid(pid_t, char *, size_t);
