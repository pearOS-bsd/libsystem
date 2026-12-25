/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Differential test of libcorecrypto.  The same program is linked once with Apple's library and once with our objects; the two outputs must be equal
 * (test/corecrypto.sh on macOS).  It uses our declarations, so the run against Apple's library also checks the structure layouts.
 */
#include <stdio.h>
#include <stdlib.h>
#include "pear_cc.h"
#include "corecrypto_test.h"

static uint8_t in[4096], out[4200], tmp[4200];

static void hex(const char *what, long long rc, const void *p, size_t n)
{
	const uint8_t *b = p;
	printf("%s rc=%lld ", what, rc);
	for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
	printf("\n");
}
static void fill(void *p, size_t n, uint32_t seed)
{
	uint8_t *b = p;
	uint32_t x = seed * 2654435761u + 1;
	while (n--) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; *b++ = x >> 11; }
}

static const size_t lens[] = { 0, 1, 3, 15, 16, 17, 55, 56, 63, 64, 65, 71, 72, 104, 111, 112, 128, 136, 144, 200, 1000, 4096 };
#define NLENS (sizeof lens / sizeof *lens)

static void digests(void)
{
	const struct { const char *n; const struct ccdigest_info *di; } d[] = {
		{ "md2", &ccmd2_ltc_di }, { "md4", &ccmd4_ltc_di }, { "md5", ccmd5_di() }, { "md5l", &ccmd5_ltc_di }, { "rmd160", &ccrmd160_ltc_di }, { "sha1", ccsha1_di() },
		{ "sha1l", &ccsha1_ltc_di }, { "sha224", ccsha224_di() }, { "sha256", ccsha256_di() }, { "sha256l", &ccsha256_ltc_di }, { "sha384", ccsha384_di() }, { "sha512", ccsha512_di() },
		{ "sha512_256", ccsha512_256_di() }, { "sha3_224", ccsha3_224_di() }, { "sha3_256", ccsha3_256_di() }, { "sha3_384", ccsha3_384_di() }, { "sha3_512", ccsha3_512_di() } };
	uint8_t md[64], key[300], okm[300];
	char name[64];

	for (size_t i = 0; i < sizeof d / sizeof *d; i++) {
		const struct ccdigest_info *di = d[i].di;
		printf("%s out=%zu state=%zu block=%zu\n", d[i].n, di->output_size, di->state_size, di->block_size);
		for (size_t j = 0; j < NLENS; j++) {
			snprintf(name, sizeof name, "%s %zu", d[i].n, lens[j]);
			ccdigest(di, lens[j], in, md);
			hex(name, 0, md, di->output_size);
		}
		/* the context, in pieces */
		ccdigest_di_decl(di, ctx);
		ccdigest_init(di, ctx);
		ccdigest_update(di, ctx, 5, in);
		ccdigest_update(di, ctx, 300, in + 5);
		printf("%s num=%u nbits=%llu\n", d[i].n, ccdigest_num(di, ctx), (unsigned long long)ccdigest_nbits(di, ctx));
		ccdigest_update(di, ctx, 11, in + 305);
		ccdigest_final(di, ctx, md);
		hex("  pieces", 0, md, di->output_size);

		fill(key, sizeof key, i);
		static const size_t klens[] = { 0, 1, 20, 64, 65, 128, 129, 300 };
		if (i == 0) continue;	/* HMAC-MD2: Apple's differs from H(opad || H(ipad || m)) with its own MD2; ours is the RFC 2104 construction */
		for (size_t k = 0; k < 8; k++) {
			cchmac(di, klens[k], key, 100 + k, in, md);
			hex("  hmac", klens[k], md, di->output_size);
		}
		cchmac_di_decl(di, h);
		cchmac_init(di, h, 32, key);
		cchmac_update(di, h, 7, in);
		cchmac_update(di, h, 500, in + 7);
		cchmac_final(di, h, md);
		hex("  hmac pieces", 0, md, di->output_size);
		int rc = ccpbkdf2_hmac(di, 11, key, 16, in, 7, 150, okm);
		hex("  pbkdf2", rc, okm, 150);
		rc = cchkdf(di, 22, key, 13, in, 10, in + 40, 100, okm);
		hex("  hkdf", rc, okm, 100);
		rc = cchkdf(di, 22, key, 0, NULL, 0, NULL, 42, okm);
		hex("  hkdf nosalt", rc, okm, 42);
		rc = cchkdf_extract(di, 8, in, 22, key, md);
		hex("  extract", rc, md, di->output_size);
		rc = cchkdf_expand(di, di->output_size, md, 5, in, 33, okm);
		hex("  expand", rc, okm, 33);
		rc = ccnistkdf_ctr_hmac(di, 32, key, 5, "label", 7, "context", 90, okm);
		hex("  nistkdf", rc, okm, 90);
		rc = ccnistkdf_ctr_hmac_fixed(di, 32, key, 12, in, 70, okm);
		hex("  nistkdf fixed", rc, okm, 70);
		rc = ccansikdf_x963(di, 32, key, 9, in, 130, okm);
		hex("  x963", rc, okm, 130);
	}
}

static void modes(const char *name, const struct ccmode_ecb *ee, const struct ccmode_ecb *ed, const struct ccmode_cbc *ce, const struct ccmode_cbc *cd, const struct ccmode_stream *fe,
	const struct ccmode_stream *fd, const struct ccmode_stream *f8e, const struct ccmode_stream *f8d, const struct ccmode_stream *of, const struct ccmode_ctr *ctr, const size_t *keys, int nkeys)
{
	uint8_t key[128], iv[16];
	size_t bs = ee->block_size;

	printf("%s bs=%zu %zu %zu %zu %zu %zu ctr=%zu/%zu\n", name, bs, ce->block_size, fe->block_size, f8e->block_size, of->block_size, cd->block_size, ctr->block_size, ctr->ecb_block_size);
	for (int k = 0; k < nkeys; k++) {
		size_t kl = keys[k];
		uint64_t c[2048];
		int rc;

		fill(key, sizeof key, 100 + kl);
		fill(iv, sizeof iv, 200 + kl);
		printf("%s key %zu\n", name, kl);
		rc = ee->init(ee, c, kl, key); ee->ecb(c, 4, in, out); hex("  ecb", rc, out, 4 * bs);
		rc = ed->init(ed, c, kl, key); ed->ecb(c, 4, out, tmp); hex("  ecb dec", rc, tmp, 4 * bs);
		rc = cccbc_one_shot(ce, kl, key, iv, 5, in, out); hex("  cbc", rc, out, 5 * bs);
		rc = cccbc_one_shot(cd, kl, key, iv, 5, out, out); hex("  cbc dec in place", rc, out, 5 * bs);
		cccbc_init(ce, c, kl, key);
		uint64_t v[2];
		cccbc_set_iv(ce, v, iv);
		cccbc_update(ce, c, v, 2, in, out); cccbc_update(ce, c, v, 3, in + 2 * bs, out + 2 * bs);
		hex("  cbc split", 0, out, 5 * bs); hex("  cbc iv", 0, v, bs);
		const struct ccmode_stream *s[5] = { fe, fd, f8e, f8d, of };
		for (int m = 0; m < 5; m++) {
			rc = s[m]->init(s[m], c, kl, key, iv);
			s[m]->crypt(c, 5, in, out); s[m]->crypt(c, 1, in + 5, out + 5); s[m]->crypt(c, 43, in + 6, out + 6);
			hex(m == 0 ? "  cfb" : m == 1 ? "  cfb dec" : m == 2 ? "  cfb8" : m == 3 ? "  cfb8 dec" : "  ofb", rc, out, 49);
		}
		rc = ctr->init(ctr, c, kl, key, iv);
		ctr->ctr(c, 3, in, out); ctr->ctr(c, 70, in + 3, out + 3);
		hex("  ctr", rc, out, 73);
		memset(iv, 0xff, sizeof iv);
		ccctr_one_shot(ctr, kl, key, iv, 40, in, out);
		hex("  ctr wrap", 0, out, 40);
	}
}
#define MODES(p, ...) do { static const size_t k[] = { __VA_ARGS__ }; modes(#p, p##_ecb_encrypt_mode(), p##_ecb_decrypt_mode(), p##_cbc_encrypt_mode(), p##_cbc_decrypt_mode(), \
	p##_cfb_encrypt_mode(), p##_cfb_decrypt_mode(), p##_cfb8_encrypt_mode(), p##_cfb8_decrypt_mode(), p##_ofb_crypt_mode(), p##_ctr_crypt_mode(), k, sizeof k / sizeof *k); } while (0)

static void aead(void)
{
	uint8_t key[64], iv[64], tag[16];
	static const size_t kl[] = { 16, 24, 32 };
	static const size_t plen[] = { 0, 1, 16, 17, 63, 64, 300 };

	for (int k = 0; k < 3; k++) {
		fill(key, sizeof key, 300 + k);
		fill(iv, sizeof iv, 400 + k);
		for (int p = 0; p < 7; p++) {
			size_t n = plen[p];
			memset(tag, 0, 16);
			int rc = ccgcm_one_shot(ccaes_gcm_encrypt_mode(), kl[k], key, 12, iv, p * 7, in, n, in + 100, out, 16, tag);
			hex("gcm", rc, out, n); hex("  tag", 0, tag, 16);
			rc = ccgcm_one_shot(ccaes_gcm_decrypt_mode(), kl[k], key, 12, iv, p * 7, in, n, out, tmp, 16, tag);
			hex("  dec", rc, tmp, n); hex("  dec tag", 0, tag, 16);
			tag[0] ^= 1;
			rc = ccgcm_one_shot(ccaes_gcm_decrypt_mode(), kl[k], key, 12, iv, p * 7, in, n, out, tmp, 16, tag);
			hex("  bad tag", rc != 0, tag, 16);
			rc = ccgcm_one_shot(ccaes_gcm_encrypt_mode(), kl[k], key, 16 + p, iv, 3, in, n, in, out, 12, tag);
			hex("  long iv", rc, out, n); hex("  tag", 0, tag, 12);
		}
		/* pieces, reset, and calls out of order */
		const struct ccmode_gcm *m = ccaes_gcm_encrypt_mode();
		uint64_t c[512];
		int a = ccgcm_init(m, c, kl[k], key);
		int b = ccgcm_update(m, c, 4, in, out);
		int d = ccgcm_set_iv(m, c, 12, iv);
		int e = ccgcm_aad(m, c, 3, in);
		int f = ccgcm_aad(m, c, 30, in + 3);
		ccgcm_update(m, c, 7, in, out); ccgcm_update(m, c, 50, in + 7, out + 7);
		int g = ccgcm_aad(m, c, 1, in);
		int h = ccgcm_finalize(m, c, 16, tag);
		printf("gcm order %d %d %d %d %d %d %d\n", a, b != 0, d, e, f, g != 0, h);
		hex("  pieces", 0, out, 57); hex("  tag", 0, tag, 16);
		a = ccgcm_reset(m, c);
		b = ccgcm_set_iv_legacy(m, c, 0, NULL);
		ccgcm_update(m, c, 20, in, out);
		d = ccgcm_finalize(m, c, 16, tag);
		printf("gcm legacy %d %d %d\n", a, b, d);
		hex("  empty iv", 0, out, 20); hex("  tag", 0, tag, 16);

		/* CCM */
		for (int p = 0; p < 7; p++) {
			const struct ccmode_ccm *ce = ccaes_ccm_encrypt_mode(), *cd = ccaes_ccm_decrypt_mode();
			uint64_t cc[512], nonce[32];
			size_t n = plen[p], nl = 7 + p, tl = 4 + 2 * p, al = p * 5;
			int rc = ce->init(ce, cc, kl[k], key);
			int r2 = ce->set_iv(cc, nonce, nl, iv, tl, al, n);
			if (al) ce->cbcmac(cc, nonce, al, in);
			ce->ccm(cc, nonce, n, in + 9, out);
			ce->finalize(cc, nonce, tag);
			hex("ccm", rc | r2, out, n); hex("  tag", 0, tag, tl);
			cd->init(cd, cc, kl[k], key);
			ccccm_set_iv(cd, (void *)cc, (void *)nonce, nl, iv, tl, al, n);
			if (al) ccccm_cbcmac(cd, (void *)cc, (void *)nonce, al, in);
			cd->ccm(cc, nonce, n, out, tmp);
			cd->finalize(cc, nonce, tag);
			hex("  dec", 0, tmp, n); hex("  tag", 0, tag, tl);
		}

		/* CMAC */
		for (size_t n = 0; n <= 48; n += 8) {
			int rc = cccmac_one_shot_generate(ccaes_cbc_encrypt_mode(), kl[k], key, n, in, 16, tag);
			hex("cmac", rc, tag, 16);
		}
		uint64_t cm[512];
		int rc = cccmac_init(ccaes_cbc_encrypt_mode(), (void *)cm, kl[k], key);
		cccmac_update((void *)cm, 16, in); cccmac_update((void *)cm, 1, in + 16); cccmac_update((void *)cm, 40, in + 17);
		cccmac_final_generate((void *)cm, 10, tag);
		hex("cmac pieces", rc, tag, 10);
		/* key wrap */
		for (size_t n = 16; n <= 40; n += 8) {
			uint64_t ec[512];
			size_t ol = 0, pl = 0;
			const struct ccmode_ecb *ee = ccaes_ecb_encrypt_mode(), *ed = ccaes_ecb_decrypt_mode();
			ee->init(ee, ec, kl[k], key);
			rc = ccwrap_auth_encrypt(ee, (void *)ec, n, in, &ol, out);
			hex("wrap", rc, out, ol);
			ed->init(ed, ec, kl[k], key);
			rc = ccwrap_auth_decrypt(ed, (void *)ec, ol, out, &pl, tmp);
			hex("  unwrap", rc, tmp, pl);
			out[3] ^= 1;
			rc = ccwrap_auth_decrypt(ed, (void *)ec, ol, out, &pl, tmp);
			printf("  unwrap bad %d\n", rc != 0);
		}

		/* padding */
		const struct ccmode_cbc *ce = ccaes_cbc_encrypt_mode(), *cd = ccaes_cbc_decrypt_mode();
		uint64_t ec[512], dc[512], v[2];
		cccbc_init(ce, ec, kl[k], key);
		cccbc_init(cd, dc, kl[k], key);
		static const size_t pl[] = { 0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 100 };
		for (int p = 0; p < 11; p++) {
			size_t n = pl[p], r;
			cccbc_set_iv(ce, v, iv);
			r = ccpad_pkcs7_encrypt(ce, ec, v, n, in, out);
			hex("pkcs7", r, out, r);
			cccbc_set_iv(cd, v, iv);
			r = ccpad_pkcs7_decrypt(cd, dc, v, r, out, tmp);
			hex("  dec", r, tmp, r);
			if (n < 16) continue;
			for (int cs = 1; cs <= 3; cs++) {
				cccbc_set_iv(ce, v, iv);
				r = cs == 1 ? ccpad_cts1_encrypt(ce, ec, v, n, in, out) : cs == 2 ? ccpad_cts2_encrypt(ce, ec, v, n, in, out) : ccpad_cts3_encrypt(ce, ec, v, n, in, out);
				hex("  cts", r, out, n); hex("   iv", cs, v, 16);
				cccbc_set_iv(cd, v, iv);
				r = cs == 1 ? ccpad_cts1_decrypt(cd, dc, v, n, out, tmp) : cs == 2 ? ccpad_cts2_decrypt(cd, dc, v, n, out, tmp) : ccpad_cts3_decrypt(cd, dc, v, n, out, tmp);
				hex("  cts dec", r, tmp, n); hex("   iv", cs, v, 16);
			}
		}
	}
	/* XTS */
	for (size_t k = 16; k <= 32; k += 16) {
		const struct ccmode_xts *xe = ccaes_xts_encrypt_mode(), *xd = ccaes_xts_decrypt_mode();
		uint64_t c[512], t[16];
		fill(key, sizeof key, 500 + k);
		int rc = ccxts_one_shot(xe, k, key, key + 32, iv, 5, in, out);
		hex("xts", rc, out, 80);
		rc = ccxts_one_shot(xd, k, key, key + 32, iv, 5, out, tmp);
		hex("  dec", rc, tmp, 80);
		for (size_t n = 16; n <= 49; n += 11) {
			xe->init(xe, c, k, key, key + 32); xe->set_tweak(c, t, iv);
			size_t r = ccpad_xts_encrypt(xe, (void *)c, t, n, in, out);
			hex("xts pad", 0, out, n);
			(void)r;
			xd->init(xd, c, k, key, key + 32); xd->set_tweak(c, t, iv);
			ccpad_xts_decrypt(xd, (void *)c, t, n, out, tmp);
			hex("  dec", 0, tmp, n);
		}
	}
	/* ChaCha20, Poly1305 */
	fill(key, sizeof key, 600);
	ccchacha20(key, iv, 1, 200, in, out); hex("chacha", 0, out, 200);
	ccpoly1305(key, 0, in, tag); hex("poly", 0, tag, 16);
	ccpoly1305(key, 100, in, tag); hex("poly", 0, tag, 16);
	memset(tmp, 0xff, 200);
	ccpoly1305(tmp, 200, tmp, tag); hex("poly ff", 0, tag, 16);
	const void *info = ccchacha20poly1305_info();
	for (int p = 0; p < 7; p++) {
		size_t n = plen[p];
		int rc = ccchacha20poly1305_encrypt_oneshot(info, key, iv, p * 7, in, n, in + 50, out, tag);
		hex("chachapoly", rc, out, n); hex("  tag", 0, tag, 16);
		rc = ccchacha20poly1305_decrypt_oneshot(info, key, iv, p * 7, in, n, out, tmp, tag);
		hex("  dec", rc, tmp, n);
		tag[1] ^= 1;
		rc = ccchacha20poly1305_decrypt_oneshot(info, key, iv, p * 7, in, n, out, tmp, tag);
		printf("  bad %d\n", rc != 0);
	}
	uint64_t rc4[256];
	ccrc4()->init(rc4, 16, key);
	ccrc4()->crypt(rc4, 10, in, out); ccrc4()->crypt(rc4, 90, in + 10, out + 10);
	hex("rc4", 0, out, 100);
}

static void der(void)
{
	static const ccder_tag tags[] = { 2, 4, 16, 30, 31, 200, 100000, 0x2000000000000010ULL, 0x8000000000000000ULL, 0xa000000000000003ULL, 0xc00000000000001fULL };
	uint8_t buf[512], *end = buf + sizeof buf, *p;
	cc_unit n[4], r[4], s[4];

	for (int i = 0; i < 11; i++) {
		p = ccder_encode_tl(tags[i], 3, buf, end);
		hex("tl", ccder_sizeof(tags[i], 3), p, p ? end - p : 0);
		p = ccder_encode_tl(tags[i], 300, buf, end);
		hex("tl300", ccder_sizeof_tag(tags[i]), p, p ? end - p : 0);
		ccder_tag t = 0;
		const uint8_t *q = ccder_decode_tag(&t, p, end);
		printf("  tag %llx %td\n", (unsigned long long)t, q ? q - p : -1);
	}
	for (int i = 0; i < 8; i++) {
		fill(n, sizeof n, 700 + i);
		if (i == 0) memset(n, 0, sizeof n);
		if (i == 1) { memset(n, 0, sizeof n); n[0] = 0x80; }
		if (i == 2) { n[3] = n[2] = 0; }
		if (i == 3) { n[3] |= 1ULL << 63; }
		size_t us = ccn_write_uint_size(4, n), is = ccn_write_int_size(4, n);
		printf("ccn bitlen=%zu usize=%zu isize=%zu cmp=%d %d\n", ccn_bitlen(4, n), us, is, ccn_cmpn(4, n, 2, n), ccn_cmpn(2, n, 4, n));
		memset(out, 0xaa, 64); size_t off = ccn_write_uint_padded(4, n, 40, out); hex("  padded", off, out, 40);
		memset(out, 0xaa, 64); ccn_write_uint(4, n, 8, out); hex("  trunc", 0, out, 8);
		memset(out, 0xaa, 64); ccn_write_int(4, n, is, out); hex("  int", 0, out, is);
		int rc = ccn_read_uint(4, r, is, out); hex("  read", rc, r, 32);
		rc = ccn_read_uint(1, r, us, out + is - us); printf("  read1 %d\n", rc);
		p = ccder_encode_integer(4, n, buf, end); hex("  integer", ccder_sizeof_integer(4, n), p, end - p);
		memset(r, 0x55, sizeof r);
		const uint8_t *q = ccder_decode_uint(4, r, p, end); hex("  uint", q == end, r, 32);
		cc_size words = 99; q = ccder_decode_uint_n(&words, p, end); printf("  uint_n %zu %d\n", words, q == end);
		uint64_t u = 0; q = ccder_decode_uint64(&u, p, end); printf("  uint64 %d %llx\n", q != NULL, q ? (unsigned long long)u : 0);
		p = ccder_encode_uint64(n[0], buf, end); hex("  e64", ccder_sizeof_uint64(n[0]), p, end - p);
		p = ccder_encode_implicit_uint64(0x8000000000000001ULL, n[0], buf, end); hex("  i64", ccder_sizeof_implicit_uint64(0x8000000000000001ULL, n[0]), p, end - p);
		/* SEQUENCE { r, s } */
		p = ccder_encode_constructed_tl(0x2000000000000010ULL, end, buf, ccder_encode_integer(4, n, buf, ccder_encode_integer(2, n, buf, end)));
		hex("  seqii", 0, p, end - p);
		q = ccder_decode_seqii(4, r, s, p, end); hex("  r", q == end, r, 32); hex("  s", 0, s, 32);
		const uint8_t *be = NULL; q = ccder_decode_sequence_tl(&be, p, end); printf("  seq %td %td\n", q ? q - p : -1, be ? be - p : -1);
		printf("  rsa_n %zu\n", ccder_decode_rsa_pub_n(p, end));
	}
	p = ccder_encode_raw_octet_string(5, in, buf, end); hex("octet", ccder_sizeof_raw_octet_string(5), p, end - p);
	p = ccder_encode_implicit_raw_octet_string(0x8000000000000002ULL, 200, in, buf, end); hex("implicit", ccder_sizeof_implicit_raw_octet_string(0x8000000000000002ULL, 200), p, end - p);
	printf("noroom %d %d %d\n", ccder_encode_raw_octet_string(20, in, buf, buf + 10) == NULL, ccder_encode_tl(4, 5, buf, buf + 1) == NULL, ccder_encode_body(1, in, buf, NULL) == NULL);
	static const uint8_t bad[][8] = { { 4, 0x81, 1, 9 }, { 4, 0x80, 0, 0 }, { 4, 9, 0 }, { 2, 2, 0, 1 }, { 2, 1, 0xff }, { 4, 0x82, 0, 1, 9 }, { 3, 2, 4, 0xf0 }, { 3, 1, 1 } };
	for (int i = 0; i < 8; i++) {
		size_t l = 77; uint64_t u = 0; const uint8_t *bits = NULL; size_t nb = 0;
		const uint8_t *a = ccder_decode_tl(4, &l, bad[i], bad[i] + 6);
		const uint8_t *b = ccder_decode_uint64(&u, bad[i], bad[i] + 6);
		const uint8_t *c = ccder_decode_bitstring(&bits, &nb, bad[i], bad[i] + 6);
		printf("bad%d %td %zu %td %llu %td %zu\n", i, a ? a - bad[i] : -1, a ? l : 0, b ? b - bad[i] : -1, b ? (unsigned long long)u : 0, c ? c - bad[i] : -1, c ? nb : 0);
	}

	/* blobs */
	ccder_blob w = { buf, end }, body;
	bool a = ccder_blob_encode_implicit_uint64(&w, 0x8000000000000000ULL, 1234567);
	bool b = ccder_blob_encode_implicit_raw_octet_string(&w, 0x8000000000000001ULL, 9, in);
	bool c = ccder_blob_encode_body(&w, 4, in);
	bool d = ccder_blob_encode_body_tl(&w, 4, 6, in);
	bool e = ccder_blob_reserve_tl(&w, 4, 8, &body);
	if (e) memset(body.der, 0x42, 8);
	bool f = ccder_blob_encode_tl(&w, 0x2000000000000010ULL, end - w.der_end);
	printf("blob %d%d%d%d%d%d reserved=%td\n", a, b, c, d, e, f, e ? body.der_end - body.der : -1);
	hex("  der", 0, w.der_end, end - w.der_end);
	ccder_read_blob rd = { w.der_end, end }, sub, x;
	a = ccder_blob_decode_sequence_tl(&rd, &sub);
	printf("  seq %d %td %td\n", a, a ? sub.der_end - sub.der : -1, rd.der_end - rd.der);
	a = ccder_blob_decode_range(&sub, 4, &x); hex("  range", a, x.der, a ? x.der_end - x.der : 0);
	size_t l = 0; a = ccder_blob_decode_tl(&sub, 4, &l); printf("  tl %d %zu\n", a, l);
	sub.der += l;
	ccder_tag t = 0; a = ccder_blob_decode_tag(&sub, &t); b = ccder_blob_decode_len(&sub, &l); printf("  tag %d %llx %d %zu\n", a, (unsigned long long)t, b, l);
	a = ccder_blob_decode_tl(&sub, 7, &l); printf("  mismatch %d %td\n", a, sub.der_end - sub.der);
}

static void misc(void)
{
	uint8_t a[8] = { 1, 2, 3 }, b[8] = { 1, 2, 3 };
	printf("cmp %d", cc_cmp_safe(8, a, b)); b[7] = 1; printf(" %d %d\n", cc_cmp_safe(8, a, b), cc_cmp_safe(0, a, b) != 0);
	cc_clear(8, a); hex("clear", 0, a, 8);
	int err = 9;
	struct ccrng_state *rng = ccrng(&err);
	uint64_t v = 99;
	int r1 = rng->generate(rng, 1000, out), bad = 0;
	for (int i = 0; i < 1000; i++) if (ccrng_uniform(rng, 17, &v) || v >= 17) bad++;
	printf("rng %d %d %d %d", err, r1, bad, ccrng_uniform(rng, 1, &v));
	printf(" %llu\n", (unsigned long long)v);
	cc_atfork_prepare(); cc_atfork_parent();
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	fill(in, sizeof in, 1);
	misc();
	digests();
	MODES(ccaes, 16, 24, 32);
	MODES(ccdes, 8);
	MODES(ccdes3, 24);
	MODES(ccblowfish, 8, 16, 56);
	MODES(cccast, 5, 10, 16);
	MODES(ccrc2, 5, 16, 128);
	aead();
	der();
	printf("end\n");
	return 0;
}
