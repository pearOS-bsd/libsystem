/* SPDX-License-Identifier: BSD-2-Clause */
/* The calls of Apple's libquarantine that copyfile uses (the header is not in the open sources); names and types as Apple's <quarantine.h>. */
#ifndef PEAR_QUARANTINE_H
#define PEAR_QUARANTINE_H
#include <stddef.h>
#include <stdint.h>
/* Apple's header renames every call with a leading underscore (the exports of libquarantine are __qtn_*) */
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_free _qtn_file_free
#define qtn_file_clone _qtn_file_clone
#define qtn_file_init_with_fd _qtn_file_init_with_fd
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_init_with_data _qtn_file_init_with_data
#define qtn_file_apply_to_fd _qtn_file_apply_to_fd
#define qtn_file_to_data _qtn_file_to_data
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_error _qtn_error
#define qtn_xattr_name _qtn_xattr_name
/* QTN_SERIALIZED_DATA_MAX and QTN_FLAG_DO_NOT_TRANSLOCATE: the values are NOT read from Apple's header (not open); nothing is quarantined here, so they are never stored */
#define QTN_SERIALIZED_DATA_MAX 1024
#define QTN_FLAG_DO_NOT_TRANSLOCATE 0x0100
typedef struct _qtn_file *qtn_file_t;
extern const char *qtn_xattr_name;
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t);
qtn_file_t qtn_file_clone(qtn_file_t);
int qtn_file_init_with_fd(qtn_file_t, int);
int qtn_file_init_with_path(qtn_file_t, const char *);
int qtn_file_init_with_data(qtn_file_t, const void *, size_t);
int qtn_file_apply_to_fd(qtn_file_t, int);
int qtn_file_to_data(qtn_file_t, char *, size_t *);
uint32_t qtn_file_get_flags(qtn_file_t);
int qtn_file_set_flags(qtn_file_t, uint32_t);
char *qtn_error(int);
#endif
