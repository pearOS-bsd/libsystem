/* SPDX-License-Identifier: BSD-2-Clause */
/* SHAKE128 and SHAKE256 (FIPS 202) as corecrypto's extendable output functions.  Context: uint32 bytes buffered, uint32 squeezing, one block, the state. */
#include "pear_cc_pk.h"

void pear_keccak(uint64_t *a);
struct ccxof_info {
	size_t state_size, block_size;
	void (*init)(const struct ccxof_info *, void *state);
	void (*absorb)(const struct ccxof_info *, void *state, size_t nblocks, const void *data);
	void (*pad)(const struct ccxof_info *, void *state, size_t num, const uint8_t *buf);
	void (*squeeze)(const struct ccxof_info *, void *state, void *block);
};
struct ccxof_ctx { uint32_t num, squeezing; uint8_t data[]; };	/* block_size bytes, then the state */

static void x_init(const struct ccxof_info *i, void *s) { cc_clear(i->state_size, s); }
static void xor_in(uint8_t *s, const uint8_t *d, size_t n) { while (n--) *s++ ^= *d++; }
static void x_absorb(const struct ccxof_info *i, void *s, size_t n, const void *data)
{
	for (const uint8_t *d = data; n--; d += i->block_size) { xor_in(s, d, i->block_size); pear_keccak(s); }
}
static void x_pad(const struct ccxof_info *i, void *s, size_t num, const uint8_t *buf)
{
	xor_in(s, buf, num);
	((uint8_t *)s)[num] ^= 0x1f;
	((uint8_t *)s)[i->block_size - 1] ^= 0x80;
	pear_keccak(s);
}
static void x_squeeze(const struct ccxof_info *i, void *s, void *block) { memcpy(block, s, i->block_size); pear_keccak(s); }

static void one(const struct ccxof_info *, size_t, const void *, size_t, void *);
#define XOF(bits, rate) \
	static const struct ccxof_info shake##bits = { 200, rate, x_init, x_absorb, x_pad, x_squeeze }; \
	const struct ccxof_info *ccshake##bits##_xi(void) { return &shake##bits; } \
	void ccshake##bits(size_t in_len, const void *in, size_t out_len, void *out) { one(&shake##bits, in_len, in, out_len, out); }

static uint8_t *state_of(const struct ccxof_info *i, struct ccxof_ctx *c) { return c->data + i->block_size; }
void ccxof_init(const struct ccxof_info *i, struct ccxof_ctx *c) { c->num = c->squeezing = 0; i->init(i, state_of(i, c)); }

void ccxof_absorb(const struct ccxof_info *i, struct ccxof_ctx *c, size_t len, const void *data)
{
	const uint8_t *d = data;
	size_t bs = i->block_size;
	if (c->num) {
		size_t n = bs - c->num < len ? bs - c->num : len;
		memcpy(c->data + c->num, d, n);
		d += n; len -= n;
		c->num += n;
		if (c->num == bs) { i->absorb(i, state_of(i, c), 1, c->data); c->num = 0; }
		if (!len) return;
	}
	if (len >= bs) i->absorb(i, state_of(i, c), len / bs, d);
	if (len % bs) { memcpy(c->data, d + len / bs * bs, len % bs); c->num = len % bs; }
}

void ccxof_squeeze(const struct ccxof_info *i, struct ccxof_ctx *c, size_t len, void *out)
{
	uint8_t *o = out;
	size_t bs = i->block_size, left = c->num;	/* when squeezing: the bytes of data not yet given out */
	if (!c->squeezing) {
		i->pad(i, state_of(i, c), c->num, c->data);
		c->squeezing = 1;
		left = 0;
	}
	while (len) {
		if (!left) { i->squeeze(i, state_of(i, c), c->data); left = bs; }
		size_t n = len < left ? len : left;
		memcpy(o, c->data + bs - left, n);
		o += n; len -= n; left -= n;
	}
	c->num = (uint32_t)left;
}

static void one(const struct ccxof_info *i, size_t in_len, const void *in, size_t out_len, void *out)
{
	uint64_t ctx[(8 + 168 + 200) / 8];
	struct ccxof_ctx *c = (struct ccxof_ctx *)ctx;
	ccxof_init(i, c);
	ccxof_absorb(i, c, in_len, in);
	ccxof_squeeze(i, c, out_len, out);
	cc_clear(sizeof ctx, ctx);
}
XOF(128, 168)
XOF(256, 136)
