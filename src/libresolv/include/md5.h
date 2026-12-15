/*
 * SPDX-License-Identifier: BSD-2-Clause
 * <md5.h> for libresolv's hmac_link.c: the public macOS SDK has MD5 only in CommonCrypto.
 */
#ifndef _PEAR_RESOLV_MD5_H
#define _PEAR_RESOLV_MD5_H
#include <CommonCrypto/CommonDigest.h>
#define MD5_CTX		CC_MD5_CTX
#define MD5Init(c)	CC_MD5_Init(c)
#define MD5Update(c, p, n)	CC_MD5_Update((c), (p), (CC_LONG)(n))
#define MD5Final(d, c)	CC_MD5_Final((d), (c))
#endif
