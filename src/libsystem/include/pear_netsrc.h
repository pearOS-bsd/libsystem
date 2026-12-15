/* SPDX-License-Identifier: BSD-2-Clause: the union <net/netsrc.h> expects from xnu's private <netinet/in.h> */
#include <sys/socket.h>
#include <netinet/in.h>
union sockaddr_in_4_6 { struct sockaddr sa; struct sockaddr_in sin; struct sockaddr_in6 sin6; };
#include <net/if_dl.h>
/* two address tests of xnu's private <netinet/in.h> that si_getaddrinfo.c uses (RFC 3068, RFC 6333) */
#define IN_6TO4_RELAY_ANYCAST(a) (((in_addr_t)(a) & 0xffffff00) == 0xc0586300)
#define IN_DS_LITE(a) (((in_addr_t)(a) & 0xfffffff8) == 0xc0000000)
