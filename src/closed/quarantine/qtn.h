/* SPDX-License-Identifier: BSD-2-Clause */
#ifndef PEAR_QTN_H
#define PEAR_QTN_H

/* Darwin's numbers that the calls test for */
#ifndef ENOATTR
#define ENOATTR 93
#endif
#ifndef ENOPOLICY
#define ENOPOLICY 103
#endif
#define QTN_ENODATA 96	/* ENODATA: the policy has no information */

int __sandbox_ms(const char *, int, void *);
void _simple_asl_log(int, const char *, const char *);

#endif
