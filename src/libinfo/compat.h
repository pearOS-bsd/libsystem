/* SPDX-License-Identifier: BSD-2-Clause: what the private headers of xnu add to <netinet/in.h> and <stdio.h> that Libinfo's sources use (ours, written from RFC 6333 and RFC 3068) */
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <netinet/in.h>
#ifndef IN_DS_LITE
#define IN_DS_LITE(i) (((u_int32_t)(i) & 0xfffffff8) == 0xc0000000)		/* 192.0.0.0/29 */
#endif
#ifndef IN_6TO4_RELAY_ANYCAST
#define IN_6TO4_RELAY_ANYCAST(i) (((u_int32_t)(i) & 0xffffff00) == 0xc0586300)	/* 192.88.99.0/24 */
#endif
