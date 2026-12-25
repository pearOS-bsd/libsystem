/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * cclr: a Luby-Rackoff (Feistel) block cipher over AES with a block of 8 to 128 bits (a multiple of 8) and 4 to 10 rounds, as macOS 26.7.2 computes it
 * (observed with a cipher that prints what it is given): round i enciphers { bits, rounds, i, the other half } and XORs the start of the result into
 * the left half (i even) or the right half (i odd).  Halves are bits/2 long, kept at the top of their bytes.
 */
#include "pear_cc_pk.h"

struct cclr_info { int (*prf)(const void *ctx, const void *in, void *out); };
struct cclr_ctx { const struct cclr_info *info; size_t bits, rounds; const struct ccmode_ecb *mode; const void *ecb; };

static int aes_prf(const void *c, const void *in, void *out)
{
	const struct cclr_ctx *x = c;
	return x->mode->ecb(x->ecb, 1, in, out);
}
const struct cclr_info cclr_aes_info = { aes_prf };

int cclr_aes_init(struct cclr_ctx *c, const struct ccmode_ecb *mode, const void *ecb_ctx, size_t bits, size_t rounds)
{
	if (!bits || bits > 128 || bits % 8 || rounds < 4 || rounds > 10) return CCERR_PARAMETER;
	*c = (struct cclr_ctx){ &cclr_aes_info, bits, rounds, mode, ecb_ctx };
	return 0;
}

size_t cclr_block_nbytes(const struct cclr_ctx *c) { return (c->bits + 7) / 8; }

static int permute(const struct cclr_ctx *c, size_t nbytes, void *out, const void *in, int decrypt)
{
	size_t n = c->bits / 8, hbits = c->bits / 2, hb = (hbits + 7) / 8, odd = hbits % 8;
	uint8_t half[2][9] = { 0 }, tmp[17] = { 0 }, f[16], mask = odd ? 0xf0 : 0xff;
	int e = 0;
	if (nbytes != n || c->rounds < 4 || c->rounds > 10) return CCERR_PARAMETER;
	memcpy(tmp, in, n);
	memcpy(half[0], tmp, hb);
	half[0][hb - 1] &= mask;
	for (size_t i = 0; i < hb; i++) half[1][i] = odd ? (uint8_t)(tmp[hb - 1 + i] << 4 | tmp[hb + i] >> 4) : tmp[hb + i];
	half[1][hb - 1] &= mask;
	for (size_t j = 0; j < c->rounds && !e; j++) {
		size_t i = decrypt ? c->rounds - 1 - j : j;
		uint8_t block[16] = { (uint8_t)c->bits, (uint8_t)c->rounds, (uint8_t)i };
		memcpy(block + 3, half[!(i & 1)], hb);
		e = c->info->prf(c, block, f);
		for (size_t k = 0; k < hb; k++) half[i & 1][k] ^= f[k];
		half[i & 1][hb - 1] &= mask;
		cc_clear(sizeof block, block);
	}
	if (!e) {
		memset(tmp, 0, sizeof tmp);
		memcpy(tmp, half[0], hb);
		for (size_t i = 0; i < hb; i++) {
			if (odd) { tmp[hb - 1 + i] |= half[1][i] >> 4; tmp[hb + i] = (uint8_t)(half[1][i] << 4); }
			else tmp[hb + i] = half[1][i];
		}
		memcpy(out, tmp, n);
	} else
		cc_clear(n, out);
	cc_clear(sizeof half, half);
	cc_clear(sizeof tmp, tmp);
	cc_clear(sizeof f, f);
	return e;
}

int cclr_encrypt_block(const struct cclr_ctx *c, size_t nbytes, void *out, const void *in) { return permute(c, nbytes, out, in, 0); }
int cclr_decrypt_block(const struct cclr_ctx *c, size_t nbytes, void *out, const void *in) { return permute(c, nbytes, out, in, 1); }
