/* SPDX-License-Identifier: BSD-2-Clause
 * launchd's private vproc interface is not open.  libdyld asks one question (is this process managed by launchd); the answer here is "cannot tell". */
#ifndef PEAR_VPROC_PRIV_H
#define PEAR_VPROC_PRIV_H
#include <stdint.h>
typedef void *vproc_err_t;
typedef void *vproc_t;
enum { VPROC_GSK_IS_MANAGED = 5 };
static inline vproc_err_t vproc_swap_integer(vproc_t p, int key, int64_t *in, int64_t *out) { (void)p; (void)key; (void)in; (void)out; return (vproc_err_t)1; }
#endif
