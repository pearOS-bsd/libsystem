/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The symmetric half of libcommonCrypto: CCCryptor and its modes and paddings, GCM, CCM, XTS, ChaCha20-Poly1305, the DES helpers,
 * the RFC 3394 key wrap and AES-CMAC.  The block ciphers are OpenSSL's (Apache-2.0, openssl.sh); what is done around them (buffering,
 * output lengths, padding, error numbers) follows CommonCryptor.c, CommonCryptorGCM.c and CommonSymmetricKeywrap.c of Apple's
 * CommonCrypto, which the differential test compares with (test/commoncrypto_cipher_test.c).
 */
#define OPENSSL_SUPPRESS_DEPRECATED
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonCryptorSPI.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include <CommonCrypto/CommonCMACSPI.h>
#include <openssl/aes.h>
#include <openssl/blowfish.h>
#include <openssl/cast.h>
#include <openssl/cmac.h>
#include <openssl/crypto.h>
#include <openssl/des.h>
#include <openssl/evp.h>
#include <openssl/modes.h>
#include <openssl/rc2.h>
#include <openssl/rc4.h>

typedef void (*blockfn)(const unsigned char *, unsigned char *, const void *);

union sched {
	AES_KEY aes;
	DES_key_schedule des[3];
	CAST_KEY cast;
	RC2_KEY rc2;
	BF_KEY bf;
	RC4_KEY rc4;
};

struct _CCCryptor {
	struct _CCCryptor *compat;	/* set in the caller's memory of CCCryptorCreateFromData */
	uint32_t alg, mode, op, padding;
	size_t bs, pos;			/* cipher block size; bytes held in buf */
	unsigned char buf[32];
	union sched ek, dk, tk;		/* tk: the XTS tweak key */
	blockfn enc, dec;
	unsigned char iv[16], ks[16];	/* chaining value or counter; key stream */
	unsigned num;			/* bytes of ks used */
	GCM128_CONTEXT *gcm;
	int gcm_iv, gcm_data;
	/* CCM */
	size_t noncelen, maclen, total, aadlen, done;
	unsigned char nonce[16], mac[16], cbc[16], ctr0[16];
	int ccm_on;
	unsigned cbcn;
};

static void aes_e(const unsigned char *i, unsigned char *o, const void *k) { AES_encrypt(i, o, k); }
static void aes_d(const unsigned char *i, unsigned char *o, const void *k) { AES_decrypt(i, o, k); }
static void des_e(const unsigned char *i, unsigned char *o, const void *k)
{ const DES_key_schedule *s = k; DES_ecb_encrypt((const_DES_cblock *)i, (DES_cblock *)o, (DES_key_schedule *)s, DES_ENCRYPT); }
static void des_d(const unsigned char *i, unsigned char *o, const void *k)
{ const DES_key_schedule *s = k; DES_ecb_encrypt((const_DES_cblock *)i, (DES_cblock *)o, (DES_key_schedule *)s, DES_DECRYPT); }
static void tdes(const unsigned char *i, unsigned char *o, const void *k, int enc)
{ DES_key_schedule *s = (DES_key_schedule *)k; DES_ecb3_encrypt((const_DES_cblock *)i, (DES_cblock *)o, &s[0], &s[1], &s[2], enc); }
static void tdes_e(const unsigned char *i, unsigned char *o, const void *k) { tdes(i, o, k, DES_ENCRYPT); }
static void tdes_d(const unsigned char *i, unsigned char *o, const void *k) { tdes(i, o, k, DES_DECRYPT); }
static void cast_e(const unsigned char *i, unsigned char *o, const void *k) { CAST_ecb_encrypt(i, o, k, CAST_ENCRYPT); }
static void cast_d(const unsigned char *i, unsigned char *o, const void *k) { CAST_ecb_encrypt(i, o, k, CAST_DECRYPT); }
static void rc2_e(const unsigned char *i, unsigned char *o, const void *k) { RC2_ecb_encrypt(i, o, (RC2_KEY *)k, RC2_ENCRYPT); }
static void rc2_d(const unsigned char *i, unsigned char *o, const void *k) { RC2_ecb_encrypt(i, o, (RC2_KEY *)k, RC2_DECRYPT); }
static void bf_e(const unsigned char *i, unsigned char *o, const void *k) { BF_ecb_encrypt(i, o, k, BF_ENCRYPT); }
static void bf_d(const unsigned char *i, unsigned char *o, const void *k) { BF_ecb_encrypt(i, o, k, BF_DECRYPT); }

static void xor_to(unsigned char *d, const unsigned char *a, const unsigned char *b, size_t n)
{ for (size_t i = 0; i < n; i++) d[i] = a[i] ^ b[i]; }

static bool
streaming(const struct _CCCryptor *c)
{
	return c->mode != kCCModeECB && c->mode != kCCModeCBC && c->mode != kCCModeXTS;
}

static struct _CCCryptor *
real(CCCryptorRef r)
{
	struct _CCCryptor *c = r;
	return c && c->compat ? c->compat : c;
}

/* ---- XTS (IEEE 1619); the tweak block is encrypted once, then doubled per block ---- */
static void
xts_double(unsigned char *t)
{
	unsigned carry = 0;
	for (int i = 0; i < 16; i++) {
		unsigned n = t[i] >> 7;
		t[i] = (unsigned char)((t[i] << 1) | carry);
		carry = n;
	}
	if (carry) t[0] ^= 0x87;
}

static void
xts_block(struct _CCCryptor *c, bool enc, const unsigned char *in, unsigned char *out, const unsigned char *t)
{
	unsigned char x[16];
	xor_to(x, in, t, 16);
	(enc ? c->enc : c->dec)(x, x, enc ? (void *)&c->ek : (void *)&c->dk);
	xor_to(out, x, t, 16);
}

/* len >= 16; a partial last block is handled by ciphertext stealing */
static int
xts_crypt(struct _CCCryptor *c, bool enc, const unsigned char *in, unsigned char *out, size_t len, unsigned char *t)
{
	size_t rest = len % 16, blocks = len / 16;
	if (len < 16) return kCCParamError;
	if (rest && !enc) blocks--;
	for (size_t i = 0; i < blocks; i++, in += 16, out += 16) {
		xts_block(c, enc, in, out, t);
		xts_double(t);
	}
	if (!rest) return kCCSuccess;
	unsigned char pp[16], cc[16];
	if (enc) {
		memcpy(pp, in, rest);
		memcpy(pp + rest, out - 16 + rest, 16 - rest);
		memcpy(out, out - 16, rest);
		xts_block(c, enc, pp, out - 16, t);
	} else {
		unsigned char t2[16];
		memcpy(t2, t, 16);
		xts_double(t2);
		xts_block(c, enc, in, pp, t2);
		memcpy(cc, in + 16, rest);
		memcpy(cc + rest, pp + rest, 16 - rest);
		memcpy(out + 16, pp, rest);
		xts_block(c, enc, cc, out, t);
	}
	return kCCSuccess;
}

/* ---- CCM (RFC 3610), incremental ---- */
static void
ccm_mac(struct _CCCryptor *c, const unsigned char *p, size_t n)
{
	while (n--) {
		c->cbc[c->cbcn++] ^= *p++;
		if (c->cbcn == 16) { AES_encrypt(c->cbc, c->cbc, &c->ek.aes); c->cbcn = 0; }
	}
}

static void
ccm_pad(struct _CCCryptor *c)
{
	if (c->cbcn) { AES_encrypt(c->cbc, c->cbc, &c->ek.aes); c->cbcn = 0; }
}

static int
ccm_start(struct _CCCryptor *c, const unsigned char *aad, size_t aadlen)
{
	unsigned char b0[16] = { 0 }, len[10];
	size_t n = c->noncelen, L = 15 - n, v = c->total, k = 0;
	if (n < 7 || n > 13 || c->maclen < 4 || c->maclen > 16 || (c->maclen & 1)) return kCCParamError;
	b0[0] = (unsigned char)((aadlen ? 0x40 : 0) | ((c->maclen - 2) / 2) << 3 | (L - 1));
	memcpy(b0 + 1, c->nonce, n);
	for (size_t i = 0; i < L; i++, v >>= 8) b0[15 - i] = (unsigned char)v;
	if (v) return kCCParamError;
	memset(c->cbc, 0, 16); c->cbcn = 0; c->done = 0; c->num = 0;
	ccm_mac(c, b0, 16);
	if (aadlen) {
		if (aadlen < 0xff00) { len[k++] = (unsigned char)(aadlen >> 8); len[k++] = (unsigned char)aadlen; }
		else { len[k++] = 0xff; len[k++] = 0xfe; for (int s = 24; s >= 0; s -= 8) len[k++] = (unsigned char)(aadlen >> s); }
		ccm_mac(c, len, k);
		ccm_mac(c, aad, aadlen);
		ccm_pad(c);
	}
	memset(c->ctr0, 0, 16);
	c->ctr0[0] = (unsigned char)(L - 1);
	memcpy(c->ctr0 + 1, c->nonce, n);
	memcpy(c->iv, c->ctr0, 16);
	c->ccm_on = 1;
	return kCCSuccess;
}

static void
ctr_add(unsigned char *ctr)
{
	for (int i = 15; i >= 0; i--) if (++ctr[i]) break;
}

static int
ccm_update(struct _CCCryptor *c, const unsigned char *in, unsigned char *out, size_t n)
{
	if (!c->ccm_on) { int r = ccm_start(c, NULL, 0); if (r) return r; }
	for (size_t i = 0; i < n; i++) {
		if (!c->num) { ctr_add(c->iv); AES_encrypt(c->iv, c->ks, &c->ek.aes); }
		unsigned char x = in[i], y = x ^ c->ks[c->num];
		c->num = (c->num + 1) & 15;
		out[i] = y;
		ccm_mac(c, c->op == kCCEncrypt ? &x : &y, 1);
	}
	c->done += n;
	return kCCSuccess;
}

static void
ccm_finish(struct _CCCryptor *c)
{
	unsigned char s0[16];
	if (!c->ccm_on && ccm_start(c, NULL, 0)) return;
	ccm_pad(c);
	AES_encrypt(c->ctr0, s0, &c->ek.aes);
	xor_to(c->mac, c->cbc, s0, 16);
}

/* ---- one update of whole data: block modes get whole blocks, streaming modes any length ---- */
static int
crypt_data(struct _CCCryptor *c, const unsigned char *in, unsigned char *out, size_t n)
{
	bool enc = c->op == kCCEncrypt;
	const void *ek = &c->ek;
	unsigned char x[16];

	switch (c->mode) {
	case kCCModeECB:
		for (size_t i = 0; i + c->bs <= n; i += c->bs)
			(enc ? c->enc : c->dec)(in + i, out + i, enc ? ek : (void *)&c->dk);
		break;
	case kCCModeCBC:
		for (size_t i = 0; i + c->bs <= n; i += c->bs) {
			if (enc) {
				xor_to(x, in + i, c->iv, c->bs);
				c->enc(x, out + i, ek);
				memcpy(c->iv, out + i, c->bs);
			} else {
				unsigned char k[16];
				memcpy(k, in + i, c->bs);
				c->dec(k, x, &c->dk);
				xor_to(out + i, x, c->iv, c->bs);
				memcpy(c->iv, k, c->bs);
			}
		}
		break;
	case kCCModeXTS:
		return n ? xts_crypt(c, enc, in, out, n, c->iv) : kCCSuccess;
	case kCCModeRC4:
		RC4(&c->ek.rc4, n, in, out);
		break;
	case kCCModeCFB:
		for (size_t i = 0; i < n; i++) {
			if (!c->num) c->enc(c->iv, c->ks, ek);
			unsigned char y = in[i], z = y ^ c->ks[c->num];
			c->iv[c->num] = enc ? z : y;
			out[i] = z;
			c->num = (c->num + 1) % (unsigned)c->bs;
		}
		break;
	case kCCModeCFB8:
		for (size_t i = 0; i < n; i++) {
			c->enc(c->iv, c->ks, ek);
			unsigned char y = in[i], z = y ^ c->ks[0];
			memmove(c->iv, c->iv + 1, c->bs - 1);
			c->iv[c->bs - 1] = enc ? z : y;
			out[i] = z;
		}
		break;
	case kCCModeOFB:
		for (size_t i = 0; i < n; i++) {
			if (!c->num) c->enc(c->iv, c->iv, ek);
			out[i] = in[i] ^ c->iv[c->num];
			c->num = (c->num + 1) % (unsigned)c->bs;
		}
		break;
	case kCCModeCTR:
		for (size_t i = 0; i < n; i++) {
			if (!c->num) {
				c->enc(c->iv, c->ks, ek);
				for (int j = (int)c->bs - 1; j >= 0; j--) if (++c->iv[j]) break;
			}
			out[i] = in[i] ^ c->ks[c->num];
			c->num = (c->num + 1) % (unsigned)c->bs;
		}
		break;
	case kCCModeGCM:
		if (!c->gcm_iv) return kCCUnspecifiedError;
		c->gcm_data = 1;
		if (n && (enc ? CRYPTO_gcm128_encrypt(c->gcm, in, out, n) : CRYPTO_gcm128_decrypt(c->gcm, in, out, n))) return kCCParamError;
		break;
	case kCCModeCCM:
		return ccm_update(c, in, out, n);
	}
	return kCCSuccess;
}

/* ---- set up ---- */
static size_t
block_size(uint32_t alg)
{
	return alg == kCCAlgorithmAES ? 16 : alg == kCCAlgorithmRC4 ? 1 : 8;
}

static int
key_ok(uint32_t alg, size_t n)
{
	switch (alg) {
	case kCCAlgorithmAES: return n == 16 || n == 24 || n == 32;
	case kCCAlgorithmDES: return n == 8;
	case kCCAlgorithm3DES: return n == 24;
	case kCCAlgorithmCAST: return n >= 5 && n <= 16;
	case kCCAlgorithmRC4: return n >= 1 && n <= 512;
	case kCCAlgorithmRC2: return n >= 1 && n <= 128;
	case kCCAlgorithmBlowfish: return n >= 8 && n <= 56;
	}
	return 0;
}

static void
set_key(struct _CCCryptor *c, union sched *e, union sched *d, const unsigned char *key, size_t n)
{
	switch (c->alg) {
	case kCCAlgorithmAES:
		AES_set_encrypt_key(key, (int)n * 8, &e->aes);
		if (d) AES_set_decrypt_key(key, (int)n * 8, &d->aes);
		c->enc = aes_e; c->dec = aes_d;
		return;
	case kCCAlgorithmDES:
		DES_set_key_unchecked((const_DES_cblock *)key, &e->des[0]);
		c->enc = des_e; c->dec = des_d;
		break;
	case kCCAlgorithm3DES:
		for (int i = 0; i < 3; i++) DES_set_key_unchecked((const_DES_cblock *)(key + 8 * i), &e->des[i]);
		c->enc = tdes_e; c->dec = tdes_d;
		break;
	case kCCAlgorithmCAST: CAST_set_key(&e->cast, (int)n, key); c->enc = cast_e; c->dec = cast_d; break;
	case kCCAlgorithmRC2: RC2_set_key(&e->rc2, (int)n, key, (int)n * 8); c->enc = rc2_e; c->dec = rc2_d; break;
	case kCCAlgorithmBlowfish: BF_set_key(&e->bf, (int)n, key); c->enc = bf_e; c->dec = bf_d; break;
	case kCCAlgorithmRC4: RC4_set_key(&e->rc4, (int)n, key); break;
	}
	if (d) *d = *e;
}

static void
destroy(struct _CCCryptor *c)
{
	if (c->gcm) CRYPTO_gcm128_release(c->gcm);
	OPENSSL_cleanse(c, sizeof *c);
	free(c);
}

CCCryptorStatus
CCCryptorCreateWithMode(CCOperation op, CCMode mode, CCAlgorithm alg, CCPadding padding, const void *iv, const void *key, size_t keyLength,
    const void *tweak, size_t tweakLength, int numRounds, CCModeOptions options, CCCryptorRef *ref)
{
	struct _CCCryptor *c;

	if (!ref || !key) return kCCParamError;
	*ref = NULL;
	if (alg > kCCAlgorithmBlowfish || op > kCCBoth) return kCCParamError;
	if (alg == kCCAlgorithmRC4) mode = kCCModeRC4;
	switch (mode) {
	case kCCModeECB: case kCCModeCBC: case kCCModeCFB: case kCCModeCFB8: case kCCModeCTR: case kCCModeOFB: break;
	case kCCModeXTS: case kCCModeGCM: case kCCModeCCM:
		if (alg != kCCAlgorithmAES) return kCCUnimplemented;
		break;
	case kCCModeRC4:
		if (alg != kCCAlgorithmRC4) return kCCUnimplemented;
		break;
	default: return kCCParamError;
	}
	if (!key_ok(alg, keyLength)) return kCCKeySizeError;
	if (mode == kCCModeXTS && !tweak) return kCCUnspecifiedError;
	if (!(c = calloc(1, sizeof *c))) return kCCMemoryFailure;
	c->alg = alg; c->mode = mode; c->op = op; c->padding = padding; c->bs = block_size(alg);
	set_key(c, &c->ek, &c->dk, key, keyLength);
	if (iv && mode != kCCModeECB && mode != kCCModeGCM && mode != kCCModeCCM && alg != kCCAlgorithmRC4) memcpy(c->iv, iv, c->bs);
	if (mode == kCCModeXTS) {
		set_key(c, &c->tk, NULL, tweak, keyLength);
		AES_encrypt(c->iv, c->iv, &c->tk.aes);
	}
	if (mode == kCCModeGCM && !(c->gcm = CRYPTO_gcm128_new(&c->ek, (block128_f)AES_encrypt))) { destroy(c); return kCCMemoryFailure; }
	if (mode == kCCModeCCM) c->noncelen = c->maclen = c->total = (size_t)-1;
	*ref = c;
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorCreate(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key, size_t keyLength, const void *iv, CCCryptorRef *ref)
{
	CCMode mode = alg == kCCAlgorithmRC4 ? kCCModeRC4 : (options & kCCOptionECBMode) ? kCCModeECB : kCCModeCBC;
	return CCCryptorCreateWithMode(op, mode, alg, (options & kCCOptionPKCS7Padding) ? ccPKCS7Padding : ccNoPadding, iv, key, keyLength, NULL, 0, 0, 0, ref);
}

/* the caller's memory holds a pointer to the cryptor */
#define COMPAT_SIZE (2 * sizeof(void *))
static CCCryptorRef
compat_ref(const void *data, size_t length, size_t *used)
{
	uintptr_t start = (uintptr_t)data, at = (start + 7) & ~(uintptr_t)7;
	if (used) *used = at - start + COMPAT_SIZE;
	return at - start + COMPAT_SIZE > length ? NULL : (CCCryptorRef)at;
}

CCCryptorStatus
CCCryptorCreateFromDataWithMode(CCOperation op, CCMode mode, CCAlgorithm alg, CCPadding padding, const void *iv, const void *key, size_t keyLength,
    const void *tweak, size_t tweakLength, int numRounds, CCModeOptions options, const void *data, size_t dataLength, CCCryptorRef *ref, size_t *used)
{
	CCCryptorRef mem = compat_ref(data, dataLength, used), c;
	if (!mem) return kCCBufferTooSmall;
	CCCryptorStatus r = CCCryptorCreateWithMode(op, mode, alg, padding, iv, key, keyLength, tweak, tweakLength, numRounds, options, &c);
	if (r == kCCSuccess) { ((struct _CCCryptor *)mem)->compat = c; *ref = mem; }
	return r;
}

CCCryptorStatus
CCCryptorCreateFromData(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key, size_t keyLength, const void *iv,
    const void *data, size_t dataLength, CCCryptorRef *ref, size_t *used)
{
	CCCryptorRef mem = compat_ref(data, dataLength, used), c;
	if (!mem) return kCCBufferTooSmall;
	CCCryptorStatus r = CCCryptorCreate(op, alg, options, key, keyLength, iv, &c);
	if (r == kCCSuccess) { ((struct _CCCryptor *)mem)->compat = c; *ref = mem; }
	return r;
}

CCCryptorStatus
CCCryptorRelease(CCCryptorRef ref)
{
	if (ref) destroy(real(ref));
	return kCCSuccess;
}

/* ---- lengths, update, final ---- */
static size_t
reserve(const struct _CCCryptor *c)
{
	if (c->padding == ccCBCCTS3) return 2 * c->bs;
	return c->padding == ccPKCS7Padding && c->op != kCCEncrypt ? c->bs : 0;
}

static size_t
output_length(const struct _CCCryptor *c, size_t in, bool final)
{
	if (streaming(c)) return in;
	size_t n = c->pos + in, bs = c->bs;
	bool enc = c->op == kCCEncrypt;
	if (c->padding == ccPKCS7Padding) {
		if (final) return enc ? (n + bs) / bs * bs : n;
		if (!enc && n && n % bs == 0) n--;
	} else if (c->padding == ccCBCCTS3) {
		if (final) return enc ? (n + bs - 1) / bs * bs : n;
		if (enc) return n <= bs ? 0 : (n - bs) / bs * bs;
		return n;
	}
	return n / bs * bs;
}

size_t
CCCryptorGetOutputLength(CCCryptorRef ref, size_t inputLength, bool final)
{
	struct _CCCryptor *c = real(ref);
	return c ? output_length(c, inputLength, final) : (size_t)kCCParamError;
}

CCCryptorStatus
CCCryptorUpdate(CCCryptorRef ref, const void *dataIn, size_t n, void *dataOut, size_t avail, size_t *moved)
{
	struct _CCCryptor *c = real(ref);
	int r;

	if (!c) return kCCParamError;
	if (moved) *moved = 0;
	if (!n) return kCCSuccess;
	size_t need = output_length(c, n, false);
	if (need > avail) { if (moved) *moved = need; return kCCBufferTooSmall; }
	if (streaming(c)) {
		if ((r = crypt_data(c, dataIn, dataOut, n))) return r;
		if (moved) *moved = n;
		return kCCSuccess;
	}
	size_t total = c->pos + n, rest = total % c->bs, res = reserve(c), hold, work;
	if (total <= res) hold = total;
	else hold = rest ? (res ? res : c->bs) - c->bs + rest : res;
	work = total - hold;
	const unsigned char *in = dataIn;
	if (work && !c->pos) {
		if ((r = crypt_data(c, in, dataOut, work))) return r;
		memmove(c->buf, in + work, hold);
	} else if (work) {
		unsigned char *t = malloc(total);
		if (!t) return kCCMemoryFailure;
		memcpy(t, c->buf, c->pos);
		memcpy(t + c->pos, in, n);
		r = crypt_data(c, t, dataOut, work);
		memcpy(c->buf, t + work, hold);
		free(t);
		if (r) return r;
	} else
		memcpy(c->buf + c->pos, in, n);
	c->pos = hold;
	if (moved) *moved = work;
	return kCCSuccess;
}

/* CBC with ciphertext stealing, the last two blocks always swapped (CS3); n is in [bs, 2 bs] (at bs, as corecrypto: a second block of nothing) */
static int
cts3(struct _CCCryptor *c, unsigned char *out)
{
	size_t bs = c->bs, n = c->pos, d = n - bs;
	unsigned char x[16], z[16], last[16];
	if (n < bs) return n ? kCCAlignmentError : kCCSuccess;
	if (c->op == kCCEncrypt) {
		xor_to(x, c->buf, c->iv, bs);
		c->enc(x, x, &c->ek);
		memset(z, 0, bs);
		memcpy(z, c->buf + bs, d);
		xor_to(z, z, x, bs);
		c->enc(z, last, &c->ek);
		memcpy(out, last, bs);
		memcpy(out + bs, x, d);
		memcpy(c->iv, last, bs);
	} else {
		memcpy(last, c->buf, bs);
		c->dec(last, z, &c->dk);
		memcpy(x, c->buf + bs, d);
		memcpy(x + d, z + d, bs - d);
		xor_to(out + bs, z, x, d);
		c->dec(x, z, &c->dk);
		xor_to(out, z, c->iv, bs);
		memcpy(c->iv, d == bs ? last : x, bs);	/* what corecrypto leaves there (measured) */
	}
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorFinal(CCCryptorRef ref, void *dataOut, size_t avail, size_t *moved)
{
	struct _CCCryptor *c = real(ref);
	unsigned char t[32];
	size_t n = 0, bs;

	if (!c) return kCCSuccess;
	if (moved) *moved = 0;
	if (streaming(c)) {
		if (c->mode == kCCModeCCM) ccm_finish(c);
		return kCCSuccess;
	}
	bs = c->bs;
	if (c->padding == ccCBCCTS3) {
		n = c->pos;
		if (cts3(c, t)) return kCCAlignmentError;
	} else if (c->padding == ccPKCS7Padding && c->op == kCCEncrypt) {
		unsigned char pad = (unsigned char)(bs - c->pos);
		memset(c->buf + c->pos, pad, pad);
		if (crypt_data(c, c->buf, t, bs)) return kCCAlignmentError;
		n = bs;
	} else if (c->padding == ccPKCS7Padding) {
		if (c->pos) {
			if (c->pos != bs || crypt_data(c, c->buf, t, bs)) return kCCAlignmentError;
			unsigned pad = t[bs - 1];	/* measured: only the last byte counts, and a bad one is not an error */
			n = pad >= 1 && pad <= bs ? bs - pad : bs;
		}
	} else if (c->pos)
		return kCCAlignmentError;
	if (avail < n) return kCCBufferTooSmall;
	if (dataOut) {
		memcpy(dataOut, t, n);
		if (moved) *moved = n;
	}
	c->pos = 0;
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorReset(CCCryptorRef ref, const void *iv)
{
	struct _CCCryptor *c = real(ref);
	if (!c) return kCCParamError;
	if (c->mode != kCCModeCBC && c->mode != kCCModeCTR) return kCCUnimplemented;
	c->pos = 0; c->num = 0;
	memset(c->iv, 0, sizeof c->iv);
	if (iv) memcpy(c->iv, iv, c->bs);
	return kCCSuccess;
}

/* for programs linked before macOS 10.13: any mode, no error where there is nothing to reset */
CCCryptorStatus
CCCryptorReset_binary_compatibility(CCCryptorRef ref, const void *iv)
{
	CCCryptorStatus r = CCCryptorReset(ref, iv);
	return r == kCCUnimplemented ? kCCSuccess : r;
}

CCCryptorStatus
CCCryptorGetIV(CCCryptorRef ref, void *iv)
{
	struct _CCCryptor *c = real(ref);
	if (!c || streaming(c) || c->mode == kCCModeECB) return kCCParamError;
	memcpy(iv, c->iv, c->bs);
	return kCCSuccess;
}

CCCryptorStatus
CCCrypt(CCOperation op, CCAlgorithm alg, CCOptions options, const void *key, size_t keyLength, const void *iv, const void *dataIn, size_t inLength,
    void *dataOut, size_t avail, size_t *moved)
{
	CCCryptorRef c;
	size_t up = 0, fin = 0;
	CCCryptorStatus r = CCCryptorCreate(op, alg, options, key, keyLength, iv, &c);
	if (r) return r;
	size_t need = CCCryptorGetOutputLength(c, inLength, true);
	if (moved) *moved = need;
	if (need > avail) r = kCCBufferTooSmall;
	else if ((r = CCCryptorUpdate(c, dataIn, inLength, dataOut, avail, &up)) == kCCSuccess) {
		r = CCCryptorFinal(c, (char *)dataOut + up, avail - up, &fin);
		if (moved) *moved = up + fin;
	}
	CCCryptorRelease(c);
	return r;
}

static CCCryptorStatus
data_block(CCCryptorRef ref, CCOperation dir, const void *iv, const void *in, size_t n, void *out)
{
	struct _CCCryptor *c = real(ref);
	unsigned char t[16];

	if (!c || streaming(c)) return kCCParamError;
	uint32_t op = c->op;
	c->op = dir;
	int r;
	if (!iv) r = crypt_data(c, in, out, n);
	else if (c->mode == kCCModeXTS) {
		AES_encrypt(iv, t, &c->tk.aes);
		r = xts_crypt(c, dir == kCCEncrypt, in, out, n, t);
	} else r = kCCParamError;
	c->op = op;
	return r;
}

CCCryptorStatus CCCryptorEncryptDataBlock(CCCryptorRef c, const void *iv, const void *in, size_t n, void *out)
{ return data_block(c, kCCEncrypt, iv, in, n, out); }
CCCryptorStatus CCCryptorDecryptDataBlock(CCCryptorRef c, const void *iv, const void *in, size_t n, void *out)
{ return data_block(c, kCCDecrypt, iv, in, n, out); }

/* ---- GCM ---- */
static struct _CCCryptor *
gcm(CCCryptorRef ref)
{
	struct _CCCryptor *c = real(ref);
	return c && c->mode == kCCModeGCM ? c : NULL;
}

static CCCryptorStatus
gcm_iv(CCCryptorRef ref, const void *iv, size_t n)
{
	struct _CCCryptor *c = gcm(ref);
	if (!c) return kCCParamError;
	if (c->gcm_iv) return kCCUnspecifiedError;
	if (n) CRYPTO_gcm128_setiv(c->gcm, iv, n);
	else {				/* the legacy call allows no IV: the counter block stays zero */
		unsigned char zero[12] = { 0 };
		CRYPTO_gcm128_setiv(c->gcm, zero, sizeof zero);
	}
	c->gcm_iv = 1;
	return kCCSuccess;
}

CCCryptorStatus CCCryptorGCMAddIV(CCCryptorRef c, const void *iv, size_t n) { return n && !iv ? kCCParamError : gcm_iv(c, iv, n); }
CCCryptorStatus CCCryptorGCMSetIV(CCCryptorRef c, const void *iv, size_t n) { return n < 12 || !iv ? kCCParamError : gcm_iv(c, iv, n); }

CCCryptorStatus
CCCryptorGCMAddAAD(CCCryptorRef ref, const void *aad, size_t n)
{
	struct _CCCryptor *c = gcm(ref);
	if (!c || (n && !aad)) return kCCParamError;
	if (!c->gcm_iv || c->gcm_data) return kCCUnspecifiedError;
	return n && CRYPTO_gcm128_aad(c->gcm, aad, n) ? kCCUnspecifiedError : kCCSuccess;
}
CCCryptorStatus CCCryptorGCMAddADD(CCCryptorRef c, const void *aad, size_t n) { return CCCryptorGCMAddAAD(c, aad, n); }
CCCryptorStatus CCCryptorGCMaddAAD(CCCryptorRef c, const void *aad, size_t n) { return CCCryptorGCMAddAAD(c, aad, n); }

static CCCryptorStatus
gcm_update(CCCryptorRef ref, const void *in, size_t n, void *out)
{
	struct _CCCryptor *c = gcm(ref);
	if (!c || (n && !in) || !out) return kCCParamError;
	return crypt_data(c, in, out, n);
}
CCCryptorStatus CCCryptorGCMEncrypt(CCCryptorRef c, const void *in, size_t n, void *out) { return gcm_update(c, in, n, out); }
CCCryptorStatus CCCryptorGCMDecrypt(CCCryptorRef c, const void *in, size_t n, void *out) { return gcm_update(c, in, n, out); }

CCCryptorStatus
CCCryptorGCMFinal(CCCryptorRef ref, void *tag, size_t *n)
{
	struct _CCCryptor *c = gcm(ref);
	if (!c || !tag || !n) return kCCParamError;
	if (!c->gcm_iv) return kCCUnspecifiedError;
	CRYPTO_gcm128_tag(c->gcm, tag, *n < 16 ? *n : 16);
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorGCMFinalize(CCCryptorRef ref, void *tag, size_t n)
{
	struct _CCCryptor *c = gcm(ref);
	unsigned char t[16];
	if (!c || !tag || n < 8 || n > 16 || (c->op != kCCEncrypt && c->op != kCCDecrypt)) return kCCParamError;
	if (!c->gcm_iv) return kCCUnspecifiedError;
	CRYPTO_gcm128_tag(c->gcm, t, 16);
	if (c->op == kCCDecrypt) return CRYPTO_memcmp(t, tag, n) ? kCCUnspecifiedError : kCCSuccess;
	memcpy(tag, t, n);
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorGCMReset(CCCryptorRef ref)
{
	struct _CCCryptor *c = gcm(ref);
	if (!c) return kCCParamError;
	c->gcm_iv = c->gcm_data = 0;
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorGCM(CCOperation op, CCAlgorithm alg, const void *key, size_t keyLength, const void *iv, size_t ivLen, const void *aad, size_t aadLen,
    const void *in, size_t n, void *out, void *tag, size_t *tagLength)
{
	CCCryptorRef c;
	CCCryptorStatus r = CCCryptorCreateWithMode(op, kCCModeGCM, alg, 0, NULL, key, keyLength, NULL, 0, 0, 0, &c);
	if (r) return r;
	if (!(r = CCCryptorGCMAddIV(c, iv, ivLen)) && !(r = CCCryptorGCMAddAAD(c, aad, aadLen)) && !(r = gcm_update(c, in, n, out)))
		r = CCCryptorGCMFinal(c, tag, tagLength);
	CCCryptorRelease(c);
	return r;
}

static CCCryptorStatus
gcm_oneshot(CCOperation op, CCAlgorithm alg, const void *key, size_t keyLength, const void *iv, size_t ivLen, const void *aad, size_t aadLen,
    const void *in, size_t n, void *out, void *tag, size_t tagLength)
{
	CCCryptorRef c;
	if (alg != kCCAlgorithmAES) return kCCParamError;
	if (keyLength != 16 && keyLength != 24 && keyLength != 32) return kCCKeySizeError;
	if (tagLength < 8 || tagLength > 16 || ivLen < 12 || !key || !iv || !tag || (n && !out)) return kCCParamError;
	CCCryptorStatus r = CCCryptorCreateWithMode(op, kCCModeGCM, alg, 0, NULL, key, keyLength, NULL, 0, 0, 0, &c);
	if (r) return r;
	if (!(r = gcm_iv(c, iv, ivLen)) && !(r = CCCryptorGCMAddAAD(c, aad, aadLen)) && (!n || !(r = gcm_update(c, in, n, out))))
		r = CCCryptorGCMFinalize(c, tag, tagLength);
	CCCryptorRelease(c);
	return r;
}

CCCryptorStatus
CCCryptorGCMOneshotEncrypt(CCAlgorithm alg, const void *key, size_t keyLength, const void *iv, size_t ivLen, const void *aad, size_t aadLen,
    const void *in, size_t n, void *out, void *tag, size_t tagLength)
{
	return gcm_oneshot(kCCEncrypt, alg, key, keyLength, iv, ivLen, aad, aadLen, in, n, out, tag, tagLength);
}

CCCryptorStatus
CCCryptorGCMOneshotDecrypt(CCAlgorithm alg, const void *key, size_t keyLength, const void *iv, size_t ivLen, const void *aad, size_t aadLen,
    const void *in, size_t n, void *out, const void *tag, size_t tagLength)
{
	CCCryptorStatus r = gcm_oneshot(kCCDecrypt, alg, key, keyLength, iv, ivLen, aad, aadLen, in, n, out, (void *)tag, tagLength);
	if (r == kCCUnspecifiedError && out) OPENSSL_cleanse(out, n);
	return r;
}

/* ---- parameters (CCM, and the GCM IV and AAD) ---- */
CCCryptorStatus
CCCryptorAddParameter(CCCryptorRef ref, CCParameter parameter, const void *data, size_t n)
{
	struct _CCCryptor *c = real(ref);
	if (!c) return kCCParamError;
	bool ccm = c->mode == kCCModeCCM;
	switch (parameter) {
	case kCCParameterIV:
		if (c->mode == kCCModeGCM) return CCCryptorGCMAddIV(c, data, n) ? kCCParamError : kCCSuccess;
		if (!ccm) return kCCUnimplemented;
		c->noncelen = n;
		memcpy(c->nonce, data, n < sizeof c->nonce ? n : sizeof c->nonce);
		break;
	case kCCParameterAuthData:
		if (c->mode == kCCModeGCM) return CCCryptorGCMAddAAD(c, data, n) ? kCCCallSequenceError : kCCSuccess;
		if (!ccm) return kCCUnimplemented;
		if (c->noncelen == (size_t)-1 || c->maclen == (size_t)-1 || c->total == (size_t)-1) return kCCParamError;
		c->aadlen = n;
		return ccm_start(c, data, n);
	case kCCMacSize:
		if (!ccm) return kCCUnimplemented;
		c->maclen = n;
		break;
	case kCCDataSize:
		if (!ccm) return kCCUnimplemented;
		c->total = n;
		break;
	default:
		return kCCParamError;
	}
	return kCCSuccess;
}

CCCryptorStatus
CCCryptorGetParameter(CCCryptorRef ref, CCParameter parameter, void *data, size_t *n)
{
	struct _CCCryptor *c = real(ref);
	if (!c) return kCCParamError;
	if (parameter != kCCParameterAuthTag) return kCCParamError;
	if (c->mode != kCCModeCCM) return kCCUnimplemented;
	memcpy(data, c->mac, c->maclen);
	*n = c->maclen;
	return kCCSuccess;
}

/* ---- ChaCha20 (RFC 8439) ---- */
CCCryptorStatus
CCCryptorChaCha20(const void *key, size_t keyLength, const void *nonce, size_t nonceLength, uint32_t counter, const void *in, size_t n, void *out)
{
	unsigned char iv[16] = { (unsigned char)counter, (unsigned char)(counter >> 8), (unsigned char)(counter >> 16), (unsigned char)(counter >> 24) };
	int l = 0, ok = 0;
	if (keyLength != 32) return kCCKeySizeError;
	if (nonceLength != 12) return kCCParamError;
	memcpy(iv + 4, nonce, 12);
	EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
	if (x && EVP_EncryptInit_ex(x, EVP_chacha20(), NULL, key, iv))
		ok = !n || EVP_EncryptUpdate(x, out, &l, in, (int)n);
	EVP_CIPHER_CTX_free(x);
	return ok ? kCCSuccess : kCCUnspecifiedError;
}

static CCCryptorStatus
chachapoly(int enc, const void *key, size_t keyLength, const void *iv, size_t ivLength, const void *aad, size_t aadLength,
    const void *in, size_t n, void *out, void *tag, size_t tagLength)
{
	int l = 0, ok = 0;
	if (keyLength != 32) return kCCKeySizeError;
	if (ivLength != 12 || tagLength != 16) return kCCParamError;
	EVP_CIPHER_CTX *x = EVP_CIPHER_CTX_new();
	if (x && EVP_CipherInit_ex(x, EVP_chacha20_poly1305(), NULL, key, iv, enc)
	    && (!aadLength || EVP_CipherUpdate(x, NULL, &l, aad, (int)aadLength))
	    && (!n || EVP_CipherUpdate(x, out, &l, in, (int)n))
	    && (enc || EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_SET_TAG, 16, tag))) {
		unsigned char last[16];
		ok = EVP_CipherFinal_ex(x, last, &l) > 0 && (!enc || EVP_CIPHER_CTX_ctrl(x, EVP_CTRL_AEAD_GET_TAG, 16, tag));
	}
	EVP_CIPHER_CTX_free(x);
	if (!ok && !enc && n) OPENSSL_cleanse(out, n);
	return ok ? kCCSuccess : kCCUnspecifiedError;
}

CCCryptorStatus
CCCryptorChaCha20Poly1305OneshotEncrypt(const void *key, size_t keyLength, const void *iv, size_t ivLength, const void *aad, size_t aadLength,
    const void *in, size_t n, void *out, void *tag, size_t tagLength)
{
	return chachapoly(1, key, keyLength, iv, ivLength, aad, aadLength, in, n, out, tag, tagLength);
}

CCCryptorStatus
CCCryptorChaCha20Poly1305OneshotDecrypt(const void *key, size_t keyLength, const void *iv, size_t ivLength, const void *aad, size_t aadLength,
    const void *in, size_t n, void *out, const void *tag, size_t tagLength)
{
	return chachapoly(0, key, keyLength, iv, ivLength, aad, aadLength, in, n, out, (void *)tag, tagLength);
}

/* ---- DES ---- */
CCCryptorStatus
CCDesIsWeakKey(void *key, size_t length)
{
	return length >= 8 && DES_is_weak_key((const_DES_cblock *)key) ? -1 : 0;	/* as Apple */
}

void
CCDesSetOddParity(void *key, size_t length)
{
	for (size_t i = 0; i + 8 <= length; i += 8) DES_set_odd_parity((DES_cblock *)((char *)key + i));
}

uint32_t
CCDesCBCCksum(void *in, void *out, size_t length, void *key, size_t keylen, void *ivec)
{
	DES_key_schedule s;
	if (keylen != 8) return 0;
	DES_set_key_unchecked((const_DES_cblock *)key, &s);
	return DES_cbc_cksum(in, (DES_cblock *)out, (long)length, &s, (const_DES_cblock *)ivec);
}

/* ---- AES key wrap (RFC 3394) ---- */
static const uint8_t wrap_iv[8] = { 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6 };
const uint8_t *const CCrfc3394_iv = wrap_iv;
const size_t CCrfc3394_ivLen = sizeof wrap_iv;

size_t CCSymmetricWrappedSize(CCWrappingAlgorithm a, size_t raw) { return raw + 8; }
size_t CCSymmetricUnwrappedSize(CCWrappingAlgorithm a, size_t wrapped) { return wrapped < 8 ? 0 : wrapped - 8; }

int
CCSymmetricKeyWrap(CCWrappingAlgorithm a, const uint8_t *iv, const size_t ivLen, const uint8_t *kek, size_t kekLen,
    const uint8_t *raw, size_t rawLen, uint8_t *out, size_t *outLen)
{
	AES_KEY k;
	int err = kCCParamError, n = -1;
	if ((kekLen == 16 || kekLen == 24 || kekLen == 32) && outLen && *outLen >= rawLen + 8 && (!iv || ivLen >= 8)
	    && rawLen >= 16 && !(rawLen & 7)) {
		AES_set_encrypt_key(kek, (int)kekLen * 8, &k);
		n = AES_wrap_key(&k, iv ? iv : wrap_iv, out, raw, (unsigned)rawLen);
	}
	if (n > 0) { *outLen = (size_t)n; err = kCCSuccess; }
	else if (outLen) { OPENSSL_cleanse(out, *outLen); *outLen = 0; }
	return err;
}

int
CCSymmetricKeyUnwrap(CCWrappingAlgorithm a, const uint8_t *iv, const size_t ivLen, const uint8_t *kek, size_t kekLen,
    const uint8_t *wrapped, size_t wrappedLen, uint8_t *out, size_t *outLen)
{
	AES_KEY k;
	int n = -1;
	if ((kekLen != 16 && kekLen != 24 && kekLen != 32) || !outLen || *outLen < CCSymmetricUnwrappedSize(a, wrappedLen)
	    || (iv && ivLen < 8) || wrappedLen < 24 || (wrappedLen & 7)) {
		if (outLen) *outLen = 0;
		return kCCParamError;
	}
	unsigned char *t = malloc(wrappedLen);
	if (!t) return kCCMemoryFailure;
	AES_set_decrypt_key(kek, (int)kekLen * 8, &k);
	if (iv) n = AES_unwrap_key(&k, iv, t, wrapped, (unsigned)wrappedLen);
	if (n <= 0) n = AES_unwrap_key(&k, wrap_iv, t, wrapped, (unsigned)wrappedLen);	/* Apple tries the default IV too */
	if (n > 0) memcpy(out, t, (size_t)n);
	else OPENSSL_cleanse(out, *outLen);
	OPENSSL_cleanse(t, wrappedLen);
	free(t);
	*outLen = n > 0 ? (size_t)n : 0;
	return n > 0 ? kCCSuccess : kCCDecodeError;
}

/* ---- AES-CMAC ---- */
struct CCCmacContext { CMAC_CTX *c; };

CCCmacContextPtr
CCAESCmacCreate(const void *key, size_t keyLength)
{
	const EVP_CIPHER *e = keyLength == 16 ? EVP_aes_128_cbc() : keyLength == 24 ? EVP_aes_192_cbc() : keyLength == 32 ? EVP_aes_256_cbc() : NULL;
	struct CCCmacContext *x = e && key ? malloc(sizeof *x) : NULL;
	if (!x) return NULL;
	if (!(x->c = CMAC_CTX_new()) || !CMAC_Init(x->c, key, keyLength, e, NULL)) { CMAC_CTX_free(x->c); free(x); return NULL; }
	return x;
}
void CCAESCmacUpdate(CCCmacContextPtr x, const void *d, size_t n) { CMAC_Update(x->c, d, n); }
void CCAESCmacFinal(CCCmacContextPtr x, void *mac) { size_t n = 16; CMAC_Final(x->c, mac, &n); }
void CCAESCmacDestroy(CCCmacContextPtr x) { if (x) { CMAC_CTX_free(x->c); free(x); } }
size_t CCAESCmacOutputSizeFromContext(CCCmacContextPtr x) { return 16; }
void
CCAESCmac(const void *key, const uint8_t *data, size_t n, void *mac)
{
	CCCmacContextPtr x = CCAESCmacCreate(key, 16);
	if (!x) return;
	CCAESCmacUpdate(x, data, n);
	CCAESCmacFinal(x, mac);
	CCAESCmacDestroy(x);
}
