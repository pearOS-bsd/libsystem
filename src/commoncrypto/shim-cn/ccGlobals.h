/* SPDX-License-Identifier: BSD-2-Clause */
/* what Apple's libcn takes from CommonCrypto's lib/ccGlobals.h: the two tables it fills on first use */
#include <stdint.h>
#include <CommonNumerics/CommonCRC.h>
#include <CommonNumerics/CommonBaseXX.h>
#include "basexx.h"
#include "crc.h"

#ifndef CN_SUPPORTED_CRCS
#define CN_SUPPORTED_CRCS (kCN_CRC_64_ECMA_182 + 1)
#endif
#ifndef CN_STANDARD_BASE_ENCODERS
#define CN_STANDARD_BASE_ENCODERS (kCNEncodingBase16 + 1)
#endif

typedef struct cc_globals_s {
	crcInfo crcSelectionTab[CN_SUPPORTED_CRCS];
	BaseEncoderFrame encoderTab[CN_STANDARD_BASE_ENCODERS];
} *cc_globals_t;

#ifndef cc_clear	/* libcn's CommonBaseXX.c takes it from corecrypto's cc.h */
#include <strings.h>
#define cc_clear(n, p) explicit_bzero((p), (n))
#endif
cc_globals_t _cc_globals(void) __attribute__((visibility("hidden")));	/* cnglobals.c */
