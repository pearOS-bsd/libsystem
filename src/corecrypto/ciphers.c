/* SPDX-License-Identifier: BSD-2-Clause */
/* The block ciphers: AES and DES from BearSSL (constant time; AES-NI when the processor has it), Blowfish and CAST-128 from OpenBSD (upstream/openbsd-crypto), RC2 from RFC 2268; and RC4. */
#include "inner.h"
#include <sys/types.h>
#include <crypto/blf.h>
#include <crypto/cast.h>
#include "cipher.h"

struct aes_ks { union { const br_block_cbcenc_class *evt; const br_block_cbcdec_class *dvt; br_aes_gen_cbcenc_keys e; br_aes_gen_cbcdec_keys d; } u; };
static int aes_setkey(void *p, size_t len, const void *key, int dec)
{
	struct aes_ks *k = p;
	if (len != 16 && len != 24 && len != 32) return CCERR_PARAMETER;
	if (dec) {
		const br_block_cbcdec_class *vt = br_aes_x86ni_cbcdec_get_vtable();
		if (!vt) vt = &br_aes_ct64_cbcdec_vtable;
		vt->init(&k->u.dvt, key, len);
	} else {
		const br_block_cbcenc_class *vt = br_aes_x86ni_cbcenc_get_vtable();
		if (!vt) vt = &br_aes_ct64_cbcenc_vtable;
		vt->init(&k->u.evt, key, len);
	}
	return 0;
}
static void aes_block(const void *p, int dec, const void *in, void *out)
{
	const struct aes_ks *k = p;
	uint8_t iv[16] = { 0 }, b[16];
	memcpy(b, in, 16);
	if (dec) k->u.dvt->run(&k->u.dvt, iv, b, 16); else k->u.evt->run(&k->u.evt, iv, b, 16);
	memcpy(out, b, 16);
}

struct des_ks { unsigned rounds; uint32_t sk[288]; };
static int des_setkey(void *p, size_t len, const void *key, int dec)
{
	struct des_ks *k = p;
	uint32_t skey[96];
	k->rounds = br_des_ct_keysched(skey, key, len);
	if (!k->rounds) return CCERR_PARAMETER;
	if (dec) {
		if (len == 8) br_des_rev_skey(skey);
		else for (int i = 0; i < 48; i += 2)
			for (int j = 0; j < 2; j++) { uint32_t t = skey[i + j]; skey[i + j] = skey[94 - i + j]; skey[94 - i + j] = t; }
	}
	br_des_ct_skey_expand(k->sk, k->rounds, skey);
	cc_clear(sizeof skey, skey);
	return 0;
}
static int des1_setkey(void *p, size_t len, const void *key, int dec) { return len == 8 ? des_setkey(p, 8, key, dec) : CCERR_PARAMETER; }
static int des3_setkey(void *p, size_t len, const void *key, int dec) { return len == 24 ? des_setkey(p, 24, key, dec) : CCERR_PARAMETER; }
static void des_block(const void *p, int dec, const void *in, void *out)
{
	const struct des_ks *k = p;
	uint8_t b[8];
	(void)dec;
	memcpy(b, in, 8);
	br_des_ct_process_block(k->rounds, k->sk, b);
	memcpy(out, b, 8);
}

static int bf_setkey(void *p, size_t len, const void *key, int dec)
{
	(void)dec;
	if (len < 8 || len > 56) return CCERR_PARAMETER;
	Blowfish_initstate(p);
	Blowfish_expand0state(p, key, len);
	return 0;
}
static void bf_block(const void *p, int dec, const void *in, void *out)
{
	uint32_t x[2] = { br_dec32be(in), br_dec32be((const uint8_t *)in + 4) };
	if (dec) Blowfish_decipher((blf_ctx *)p, x); else Blowfish_encipher((blf_ctx *)p, x);
	br_enc32be(out, x[0]); br_enc32be((uint8_t *)out + 4, x[1]);
}

static int cast_key_set(void *p, size_t len, const void *key, int dec)
{
	uint8_t raw[16];
	(void)dec;
	if (len < 5 || len > 16) return CCERR_PARAMETER;
	memcpy(raw, key, len);
	cast_setkey(p, raw, len);
	cc_clear(sizeof raw, raw);
	return 0;
}
static void cast_block(const void *p, int dec, const void *in, void *out)
{
	if (dec) cast_decrypt((cast_key *)p, (uint8_t *)in, out); else cast_encrypt((cast_key *)p, (uint8_t *)in, out);
}

/* RC2 (RFC 2268), effective key bits = the key's length */
static const uint8_t rc2_pi[256] = {
0xd9,0x78,0xf9,0xc4,0x19,0xdd,0xb5,0xed,0x28,0xe9,0xfd,0x79,0x4a,0xa0,0xd8,0x9d,0xc6,0x7e,0x37,0x83,0x2b,0x76,0x53,0x8e,0x62,0x4c,0x64,0x88,0x44,0x8b,0xfb,0xa2,
0x17,0x9a,0x59,0xf5,0x87,0xb3,0x4f,0x13,0x61,0x45,0x6d,0x8d,0x09,0x81,0x7d,0x32,0xbd,0x8f,0x40,0xeb,0x86,0xb7,0x7b,0x0b,0xf0,0x95,0x21,0x22,0x5c,0x6b,0x4e,0x82,
0x54,0xd6,0x65,0x93,0xce,0x60,0xb2,0x1c,0x73,0x56,0xc0,0x14,0xa7,0x8c,0xf1,0xdc,0x12,0x75,0xca,0x1f,0x3b,0xbe,0xe4,0xd1,0x42,0x3d,0xd4,0x30,0xa3,0x3c,0xb6,0x26,
0x6f,0xbf,0x0e,0xda,0x46,0x69,0x07,0x57,0x27,0xf2,0x1d,0x9b,0xbc,0x94,0x43,0x03,0xf8,0x11,0xc7,0xf6,0x90,0xef,0x3e,0xe7,0x06,0xc3,0xd5,0x2f,0xc8,0x66,0x1e,0xd7,
0x08,0xe8,0xea,0xde,0x80,0x52,0xee,0xf7,0x84,0xaa,0x72,0xac,0x35,0x4d,0x6a,0x2a,0x96,0x1a,0xd2,0x71,0x5a,0x15,0x49,0x74,0x4b,0x9f,0xd0,0x5e,0x04,0x18,0xa4,0xec,
0xc2,0xe0,0x41,0x6e,0x0f,0x51,0xcb,0xcc,0x24,0x91,0xaf,0x50,0xa1,0xf4,0x70,0x39,0x99,0x7c,0x3a,0x85,0x23,0xb8,0xb4,0x7a,0xfc,0x02,0x36,0x5b,0x25,0x55,0x97,0x31,
0x2d,0x5d,0xfa,0x98,0xe3,0x8a,0x92,0xae,0x05,0xdf,0x29,0x10,0x67,0x6c,0xba,0xc9,0xd3,0x00,0xe6,0xcf,0xe1,0x9e,0xa8,0x2c,0x63,0x16,0x01,0x3f,0x58,0xe2,0x89,0xa9,
0x0d,0x38,0x34,0x1b,0xab,0x33,0xff,0xb0,0xbb,0x48,0x0c,0x5f,0xb9,0xb1,0xcd,0x2e,0xc5,0xf3,0xdb,0x47,0xe5,0xa5,0x9c,0x77,0x0a,0xa6,0x20,0x68,0xfe,0x7f,0xc1,0xad };
static int rc2_setkey(void *p, size_t len, const void *key, int dec)
{
	uint8_t l[128];
	uint16_t *k = p;
	(void)dec;
	if (len < 1 || len > 128) return CCERR_PARAMETER;
	memcpy(l, key, len);
	for (size_t i = len; i < 128; i++) l[i] = rc2_pi[(l[i - 1] + l[i - len]) & 255];
	l[128 - len] = rc2_pi[l[128 - len]];
	for (int i = 127 - (int)len; i >= 0; i--) l[i] = rc2_pi[l[i + 1] ^ l[i + len]];
	for (int i = 0; i < 64; i++) k[i] = l[2 * i] | l[2 * i + 1] << 8;
	cc_clear(sizeof l, l);
	return 0;
}
static void rc2_block(const void *p, int dec, const void *in, void *out)
{
	static const int s[4] = { 1, 2, 3, 5 };
	const uint16_t *k = p;
	uint16_t r[4];
	for (int i = 0; i < 4; i++) r[i] = ((const uint8_t *)in)[2 * i] | ((const uint8_t *)in)[2 * i + 1] << 8;
	for (int n = 0; n < 16; n++) {
		int rnd = dec ? 15 - n : n;
		for (int m = 0; m < 4; m++) {
			int i = dec ? 3 - m : m;
			uint16_t f = k[4 * rnd + i] + (r[(i + 3) & 3] & r[(i + 2) & 3]) + (~r[(i + 3) & 3] & r[(i + 1) & 3]);
			if (dec) r[i] = (uint16_t)(r[i] >> s[i] | r[i] << (16 - s[i])) - f;
			else { uint16_t v = r[i] + f; r[i] = v << s[i] | v >> (16 - s[i]); }
		}
		if (n == 4 || n == 10)	/* mashing */
			for (int m = 0; m < 4; m++) {
				int i = dec ? 3 - m : m;
				if (dec) r[i] -= k[r[(i + 3) & 3] & 63]; else r[i] += k[r[(i + 3) & 3] & 63];
			}
	}
	for (int i = 0; i < 4; i++) { ((uint8_t *)out)[2 * i] = r[i]; ((uint8_t *)out)[2 * i + 1] = r[i] >> 8; }
}

const struct pear_cipher pear_aes = { 16, sizeof(struct aes_ks), aes_setkey, aes_block };
const struct pear_cipher pear_des = { 8, sizeof(struct des_ks), des1_setkey, des_block };
const struct pear_cipher pear_des3 = { 8, sizeof(struct des_ks), des3_setkey, des_block };
const struct pear_cipher pear_blowfish = { 8, sizeof(blf_ctx), bf_setkey, bf_block };
const struct pear_cipher pear_cast = { 8, sizeof(cast_key), cast_key_set, cast_block };
const struct pear_cipher pear_rc2 = { 8, 128, rc2_setkey, rc2_block };

/* RC4 */
struct rc4 { uint32_t x, y, s[256]; };
static void rc4_init(void *p, size_t len, const void *key)
{
	struct rc4 *c = p;
	const uint8_t *k = key;
	uint32_t j = 0, t;
	c->x = c->y = 0;
	for (int i = 0; i < 256; i++) c->s[i] = i;
	for (int i = 0; i < 256; i++) { t = c->s[i]; j = (j + t + k[i % len]) & 255; c->s[i] = c->s[j]; c->s[j] = t; }
}
static void rc4_crypt(void *p, size_t n, const void *in, void *out)
{
	struct rc4 *c = p;
	const uint8_t *i = in;
	uint8_t *o = out;
	uint32_t x = c->x, y = c->y, a, b;
	while (n--) {
		x = (x + 1) & 255; a = c->s[x]; y = (y + a) & 255; b = c->s[y];
		c->s[x] = b; c->s[y] = a;
		*o++ = *i++ ^ c->s[(a + b) & 255];
	}
	c->x = x; c->y = y;
}
const struct ccrc4_info ccrc4_eay = { sizeof(struct rc4), rc4_init, rc4_crypt };
const struct ccrc4_info *ccrc4(void) { return &ccrc4_eay; }

/* ---- DES helpers ---- */
void ccdes_key_set_odd_parity(void *key, size_t len)
{
	for (uint8_t *k = key; len--; k++) *k = (*k & 0xfe) | !__builtin_parity(*k & 0xfe);
}
int ccdes_key_is_weak(void *key, size_t len)
{
	static const uint64_t weak[16] = { 0x0101010101010101, 0xfefefefefefefefe, 0x1f1f1f1f0e0e0e0e, 0xe0e0e0e0f1f1f1f1, 0x01fe01fe01fe01fe, 0xfe01fe01fe01fe01, 0x1fe01fe00ef10ef1, 0xe01fe01ff10ef10e,
		0x01e001e001f101f1, 0xe001e001f101f101, 0x1ffe1ffe0efe0efe, 0xfe1ffe1ffe0efe0e, 0x011f011f010e010e, 0x1f011f010e010e01, 0xe0fee0fef1fef1fe, 0xfee0fee0fef1fef1 };
	for (const uint8_t *k = key; len >= 8; k += 8, len -= 8) {
		uint64_t v = br_dec64be(k);
		for (int i = 0; i < 16; i++) if (v == weak[i]) return -1;
	}
	return 0;
}
/* the DES CBC checksum: the last cipher block of the CBC encryption of the input, padded with zeros */
void ccdes_cbc_cksum(const void *in, void *out, size_t length, const void *key, size_t key_len, const void *iv)
{
	struct des_ks k;
	uint8_t x[8];
	const uint8_t *p = in;
	if (des_setkey(&k, key_len, key, 0)) return;
	memcpy(x, iv, 8);
	while (length) {
		size_t n = length < 8 ? length : 8;
		xor_to(x, x, p, n);
		des_block(&k, 0, x, x);
		p += n; length -= n;
	}
	memcpy(out, x, 8);
	cc_clear(sizeof k, &k);
}
