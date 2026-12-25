/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Ascon-128a (Dobraunig, Eichlseder, Mendel, Schläffer; version 1.2) and, as macOS 26.7.2 has it, a MAC that is the same cipher absorbing the
 * message as plaintext.  The call shapes are macOS's.
 */
#include "pear_cc.h"

struct ascon { uint64_t x[5]; uint64_t fill; };	/* 48 bytes of a context */

static uint64_t ror(uint64_t v, int n) { return v >> n | v << (64 - n); }
static void permute(uint64_t *x, int rounds)
{
	for (int r = 12 - rounds; r < 12; r++) {
		uint64_t t[5];
		x[2] ^= (uint64_t)(0xf0 - r * 0x10 + r);
		x[0] ^= x[4]; x[4] ^= x[3]; x[2] ^= x[1];
		for (int i = 0; i < 5; i++) t[i] = x[i] ^ (~x[(i + 1) % 5] & x[(i + 2) % 5]);
		t[1] ^= t[0]; t[0] ^= t[4]; t[3] ^= t[2]; t[2] = ~t[2];
		x[0] = t[0] ^ ror(t[0], 19) ^ ror(t[0], 28);
		x[1] = t[1] ^ ror(t[1], 61) ^ ror(t[1], 39);
		x[2] = t[2] ^ ror(t[2], 1) ^ ror(t[2], 6);
		x[3] = t[3] ^ ror(t[3], 10) ^ ror(t[3], 17);
		x[4] = t[4] ^ ror(t[4], 7) ^ ror(t[4], 41);
	}
}
static uint64_t load(const uint8_t *p) { uint64_t v = 0; for (int i = 0; i < 8; i++) v = v << 8 | p[i]; return v; }
static uint8_t get(const struct ascon *a, size_t i) { return (uint8_t)(a->x[i / 8] >> (56 - 8 * (i % 8))); }
static void flip(struct ascon *a, size_t i, uint8_t v) { a->x[i / 8] ^= (uint64_t)v << (56 - 8 * (i % 8)); }

enum { ABSORB, ENCRYPT, DECRYPT };
/* the 16-byte rate; a full block is followed by 8 rounds.  As in macOS a call starts at a block's beginning: the MAC of parts is not that of the whole */
static void run(struct ascon *a, int what, uint8_t *out, size_t len, const uint8_t *in)
{
	a->fill = 0;
	for (size_t i = 0; i < len; i++) {
		uint8_t b = in[i];
		if (what == DECRYPT) {
			uint8_t p = b ^ get(a, a->fill);
			flip(a, a->fill, p);
			out[i] = p;
		} else {
			flip(a, a->fill, b);
			if (out) out[i] = get(a, a->fill);
		}
		if (++a->fill == 16) { permute(a->x, 8); a->fill = 0; }
	}
}
static void pad(struct ascon *a) { flip(a, a->fill, 0x80); }
static int init(void *ctx, size_t adlen, const uint8_t *ad, const uint8_t *nonce, const uint8_t *key)
{
	struct ascon *a = ctx;
	a->x[0] = 0x80800c0800000000ULL;
	a->x[1] = load(key); a->x[2] = load(key + 8);
	a->x[3] = load(nonce); a->x[4] = load(nonce + 8);
	permute(a->x, 12);
	a->x[3] ^= load(key); a->x[4] ^= load(key + 8);
	a->fill = 0;
	if (adlen) {
		run(a, ABSORB, NULL, adlen, ad);
		pad(a);
		permute(a->x, 8);
		a->fill = 0;
	}
	a->x[4] ^= 1;
	return 0;
}
static void final(struct ascon *a, uint8_t *tag, const uint8_t *key)
{
	pad(a);
	a->x[2] ^= load(key); a->x[3] ^= load(key + 8);
	permute(a->x, 12);
	uint64_t t[2] = { a->x[3] ^ load(key), a->x[4] ^ load(key + 8) };
	for (int i = 0; i < 16; i++) tag[i] = (uint8_t)(t[i / 8] >> (56 - 8 * (i % 8)));
}

/* ---- the AEAD ---- */
static int enc(void *ctx, uint8_t *ct, uint8_t *tag, size_t len, const uint8_t *pt, const uint8_t *key)
{
	run(ctx, ENCRYPT, ct, len, pt);
	final(ctx, tag, key);
	return 0;
}
static int dec(void *ctx, uint8_t *pt, const uint8_t *tag, size_t len, const uint8_t *ct, const uint8_t *key)
{
	uint8_t t[16];
	run(ctx, DECRYPT, pt, len, ct);
	final(ctx, t, key);
	if (!cc_cmp_safe(16, t, tag)) return 0;
	cc_clear(len, pt);
	return -2;
}
struct aead_info {
	size_t keylen, noncelen, taglen;
	int (*init)(void *, size_t, const uint8_t *, const uint8_t *, const uint8_t *);
	int (*encrypt)(void *, uint8_t *, uint8_t *, size_t, const uint8_t *, const uint8_t *);
	int (*decrypt)(void *, uint8_t *, const uint8_t *, size_t, const uint8_t *, const uint8_t *);
};
const struct aead_info *ccascon_ascon128a_ref(void)
{
	static const struct aead_info info = { 16, 16, 16, init, enc, dec };
	return &info;
}
const struct aead_info *ccascon_ascon128a(void) { return ccascon_ascon128a_ref(); }
int ccascon_ascon128a_encrypt(const struct aead_info *i, uint8_t *ct, uint8_t *tag, size_t len, const uint8_t *pt, size_t adlen, const uint8_t *ad, const uint8_t *nonce, const uint8_t *key)
{
	struct ascon a;
	i->init(&a, adlen, ad, nonce, key);
	int e = i->encrypt(&a, ct, tag, len, pt, key);
	cc_clear(sizeof a, &a);
	return e;
}
int ccascon_ascon128a_decrypt(const struct aead_info *i, uint8_t *pt, const uint8_t *tag, size_t len, const uint8_t *ct, size_t adlen, const uint8_t *ad, const uint8_t *nonce, const uint8_t *key)
{
	struct ascon a;
	i->init(&a, adlen, ad, nonce, key);
	int e = i->decrypt(&a, pt, tag, len, ct, key);
	cc_clear(sizeof a, &a);
	return e;
}

/* ---- the MAC ---- */
static int mac_process(void *ctx, size_t len, const uint8_t *data) { run(ctx, ABSORB, NULL, len, data); return 0; }
static int mac_tag(void *ctx, uint8_t *tag, const uint8_t *key)
{
	struct ascon a = *(struct ascon *)ctx;
	final(&a, tag, key);
	cc_clear(sizeof a, &a);
	return 0;
}
static int mac_verify(void *ctx, size_t taglen, const uint8_t *tag, const uint8_t *key)
{
	uint8_t t[16];
	mac_tag(ctx, t, key);
	int e = taglen <= 16 && !cc_cmp_safe(taglen, tag, t) ? 0 : -2;
	cc_clear(sizeof t, t);
	return e;
}
struct mac_info {
	size_t keylen, noncelen, taglen;
	int (*init)(void *, size_t, const uint8_t *, const uint8_t *, const uint8_t *);
	int (*process)(void *, size_t, const uint8_t *);
	int (*tag)(void *, uint8_t *, const uint8_t *);
	int (*verify)(void *, size_t, const uint8_t *, const uint8_t *);
};
const struct mac_info *ccascon_ascon128a_cmac_ref(void)
{
	static const struct mac_info info = { 16, 16, 16, init, mac_process, mac_tag, mac_verify };
	return &info;
}
const struct mac_info *ccascon_ascon128a_cmac(void) { return ccascon_ascon128a_cmac_ref(); }
int ccascon_cmac_init(const struct mac_info *i, void *ctx, size_t adlen, const uint8_t *ad, const uint8_t *nonce, const uint8_t *key) { return i->init(ctx, adlen, ad, nonce, key); }
int ccascon_cmac_process(const struct mac_info *i, void *ctx, size_t len, const uint8_t *data) { return i->process(ctx, len, data); }
int ccascon_cmac_tag(const struct mac_info *i, void *ctx, uint8_t *tag, const uint8_t *key) { return i->tag(ctx, tag, key); }
int ccascon_cmac_verify(const struct mac_info *i, void *ctx, size_t taglen, const uint8_t *tag, const uint8_t *key) { return i->verify(ctx, taglen, tag, key); }
