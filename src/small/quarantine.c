/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * libquarantine for a system that quarantines nothing: no file is quarantined, so the "get" calls say "not quarantined" and the "apply" calls
 * do nothing.  (Apple's reads and writes the extended attribute com.apple.quarantine, "flags;time;agent;uuid"; that is not done here yet.)
 */
#include <stddef.h>
#include <stdint.h>
const char *_qtn_xattr_name = "com.apple.quarantine";
void *_qtn_file_alloc(void) { return 0; }
void _qtn_file_free(void *q) { (void)q; }
void *_qtn_file_clone(void *q) { (void)q; return 0; }
int _qtn_file_init_with_fd(void *q, int fd) { (void)q; (void)fd; return -1; }
int _qtn_file_init_with_path(void *q, const char *p) { (void)q; (void)p; return -1; }
int _qtn_file_init_with_data(void *q, const void *d, size_t n) { (void)q; (void)d; (void)n; return -1; }
int _qtn_file_apply_to_fd(void *q, int fd) { (void)q; (void)fd; return 0; }
int _qtn_file_apply_to_path(void *q, const char *p) { (void)q; (void)p; return 0; }
int _qtn_file_to_data(void *q, char *d, size_t *n) { (void)q; (void)d; (void)n; return -1; }
uint32_t _qtn_file_get_flags(void *q) { (void)q; return 0; }
int _qtn_file_set_flags(void *q, uint32_t f) { (void)q; (void)f; return 0; }
char *_qtn_error(int e) { (void)e; return 0; }
