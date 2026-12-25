/* SPDX-License-Identifier: BSD-2-Clause */
/* The tables of Apple's libcn, filled on first use as init_globals_basexx and init_globals_crc of CommonCrypto's lib/ccGlobals.c do. */
#include <dispatch/dispatch.h>
#include "ccGlobals.h"

static struct cc_globals_s g;

static void
init(void *unused)
{
	static const struct { int n; const crcDescriptor *d; } crc[] = {
		{ kCN_CRC_8, &CC_crc8 },
		{ kCN_CRC_8_ICODE, &CC_crc8_icode },
		{ kCN_CRC_8_ITU, &CC_crc8_itu },
		{ kCN_CRC_8_ROHC, &CC_crc8_rohc },
		{ kCN_CRC_8_WCDMA, &CC_crc8_wcdma },
		{ kCN_CRC_16, &CC_crc16 },
		{ kCN_CRC_16_CCITT_TRUE, &CC_crc16_ccitt_true },
		{ kCN_CRC_16_CCITT_FALSE, &CC_crc16_ccitt_false },
		{ kCN_CRC_16_USB, &CC_crc16_usb },
		{ kCN_CRC_16_XMODEM, &CC_crc16_xmodem },
		{ kCN_CRC_16_DECT_R, &CC_crc16_dect_r },
		{ kCN_CRC_16_DECT_X, &CC_crc16_dect_x },
		{ kCN_CRC_16_ICODE, &CC_crc16_icode },
		{ kCN_CRC_16_VERIFONE, &CC_crc16_verifone },
		{ kCN_CRC_16_A, &CC_crc16_a },
		{ kCN_CRC_16_B, &CC_crc16_b },
		{ kCN_CRC_32_Adler, &CC_adler32 },
		{ kCN_CRC_32, &CC_crc32 },
		{ kCN_CRC_32_CASTAGNOLI, &CC_crc32_castagnoli },
		{ kCN_CRC_32_BZIP2, &CC_crc32_bzip2 },
		{ kCN_CRC_32_MPEG_2, &CC_crc32_mpeg_2 },
		{ kCN_CRC_32_POSIX, &CC_crc32_posix },
		{ kCN_CRC_32_XFER, &CC_crc32_xfer },
		{ kCN_CRC_64_ECMA_182, &CC_crc64_ecma_182 },
	};
	for (size_t i = 0; i < sizeof crc / sizeof *crc; i++) g.crcSelectionTab[crc[i].n].descriptor = crc[i].d;
	g.encoderTab[kCNEncodingBase64].encoderRef = &defaultBase64;
	g.encoderTab[kCNEncodingBase32].encoderRef = &defaultBase32;
	g.encoderTab[kCNEncodingBase32Recovery].encoderRef = &recoveryBase32;
	g.encoderTab[kCNEncodingBase32HEX].encoderRef = &hexBase32;
	g.encoderTab[kCNEncodingBase16].encoderRef = &defaultBase16;
	for (int i = 1; i < CN_STANDARD_BASE_ENCODERS; i++) setReverseMap(&g.encoderTab[i]);
}

cc_globals_t
_cc_globals(void)
{
	static dispatch_once_t once;
	dispatch_once_f(&once, NULL, init);
	return &g;
}
