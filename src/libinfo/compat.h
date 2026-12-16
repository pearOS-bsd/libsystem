/* SPDX-License-Identifier: BSD-2-Clause: what the private headers of xnu add to <netinet/in.h> and <stdio.h> that Libinfo's sources use (ours, written from RFC 6333 and RFC 3068) */
#include <stdio.h>
#include <stdlib.h>
#include <sys/types.h>
#include <netinet/in.h>
#include <net/if_dl.h>
#ifndef IN_DS_LITE
#define IN_DS_LITE(i) (((u_int32_t)(i) & 0xfffffff8) == 0xc0000000)		/* 192.0.0.0/29 */
#endif
#ifndef IN_6TO4_RELAY_ANYCAST
#define IN_6TO4_RELAY_ANYCAST(i) (((u_int32_t)(i) & 0xffffff00) == 0xc0586300)	/* 192.88.99.0/24 */
#endif
/* internal availability platforms and one union of xnu's netinet/in.h that the private headers of other projects mention */
#include <Availability.h>
#ifndef __API_AVAILABLE_PLATFORM_bridgeos
#define __API_AVAILABLE_PLATFORM_bridgeos(x) bridgeos,introduced=x
#endif
#ifndef __API_UNAVAILABLE_PLATFORM_bridgeos
#define __API_UNAVAILABLE_PLATFORM_bridgeos bridgeos,unavailable
#endif
#include <netinet/in.h>
union sockaddr_in_4_6 { struct sockaddr sa; struct sockaddr_in sin; struct sockaddr_in6 sin6; };
