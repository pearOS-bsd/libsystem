/* pearOS shim (BSD-2-Clause) for <quarantine.h> (libquarantine, not in the SDK).  The functions are real exports of
 * libSystem (libquarantine); declared here as copyfile uses them.  QTN_FLAG_DO_NOT_TRANSLOCATE and QTN_SERIALIZED_DATA_MAX
 * are from memory of Apple's header and NOT yet verified against the system library. */
#ifndef PEAR_QUARANTINE_H
#define PEAR_QUARANTINE_H
#include <stdint.h>
#include <stddef.h>
typedef struct _qtn_file *qtn_file_t;
#define QTN_SERIALIZED_DATA_MAX 1024
#define QTN_FLAG_DO_NOT_TRANSLOCATE 0x0100
#define qtn_xattr_name "com.apple.quarantine"  /* a macro, not an export: dlopen of the first build failed with "symbol not found _qtn_xattr_name" */
extern qtn_file_t qtn_file_alloc(void);
extern void qtn_file_free(qtn_file_t);
extern qtn_file_t qtn_file_clone(const qtn_file_t);
extern int qtn_file_init_with_fd(qtn_file_t, int);
extern int qtn_file_init_with_path(qtn_file_t, const char *);
extern int qtn_file_init_with_data(qtn_file_t, const void *, size_t);
extern int qtn_file_apply_to_fd(const qtn_file_t, int);
extern int qtn_file_to_data(const qtn_file_t, char *, size_t *);
extern uint32_t qtn_file_get_flags(const qtn_file_t);
extern int qtn_file_set_flags(qtn_file_t, uint32_t);
extern char *qtn_error(int);
#endif
