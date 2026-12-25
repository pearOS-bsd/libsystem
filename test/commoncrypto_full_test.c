/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The rest of libcommonCrypto (CCCryptor, the key wrap, CMAC, HMAC SPI, KDFs, CRC, base encodings, big numbers, RSA, EC, DH): prints
 * only what has one right answer, so the output with Apple's library and with ours must be the same (src/commoncrypto/mac.sh).
 * Built against the headers of apple-oss-distributions/CommonCrypto (the SPI ones are not in the SDK).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonCryptorSPI.h>
#include <CommonCrypto/CommonDigest.h>
#include <CommonCrypto/CommonDigestSPI.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonHMacSPI.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <CommonCrypto/CommonKeyDerivationSPI.h>
#include <CommonCrypto/CommonSymmetricKeywrap.h>
#include <CommonCrypto/CommonCMACSPI.h>
#include <CommonCrypto/CommonRSACryptor.h>
#include <CommonCrypto/CommonRSACryptorSPI.h>
#include <CommonCrypto/CommonECCryptor.h>
#include <CommonCrypto/CommonDH.h>
#include <CommonCrypto/CommonBigNum.h>
#include <CommonNumerics/CommonCRC.h>
#include <CommonNumerics/CommonBaseXX.h>
#include "commoncrypto_keys.h"

static void
hex(const char *what, const void *p, size_t n)
{
	printf("%s %zu ", what, n);
	for (size_t i = 0; i < n && i < 600; i++) printf("%02x", ((const unsigned char *)p)[i]);
	printf("\n");
}

static unsigned char data[300], key[64], ivec[16], tweak[32];

static void
cipher(unsigned alg, unsigned mode, unsigned pad, size_t klen, size_t n, size_t step)
{
	unsigned char out[400], back[400], iv[16];
	size_t total = 0;
	printf("c %u %u %u %zu %zu %zu:", alg, mode, pad, klen, n, step);
	for (int dir = 0; dir < 2; dir++) {
		CCCryptorRef c = NULL;
		unsigned char *o = dir ? back : out, *in = dir ? out : data;
		size_t len = dir ? total : n, at = 0, m = 0, off = 0;
		int r = CCCryptorCreateWithMode(dir, mode, alg, pad, ivec, key, klen, mode == kCCModeXTS ? tweak : NULL, 0, 0, 0, &c);
		printf(" %d", r);
		if (r) break;
		memset(o, 0, 400);
		while (at < len) {
			size_t k = len - at < step ? len - at : step;
			size_t need = CCCryptorGetOutputLength(c, k, 0);
			r = CCCryptorUpdate(c, in + at, k, o + off, 400 - off, &m);
			printf(" u%d,%zu,%zu", r, need, m);
			if (r) break;
			off += m; at += k;
		}
		size_t need = CCCryptorGetOutputLength(c, 0, 1);
		m = 0;
		r = CCCryptorFinal(c, o + off, 400 - off, &m);
		off += m;
		int g = CCCryptorGetIV(c, iv);
		int rs = CCCryptorReset(c, ivec);
		printf(" f%d,%zu,%zu g%d r%d ", r, need, m, g, rs);
		if (!g) for (int i = 0; i < 8; i++) printf("%02x", iv[i]);
		printf(" =");
		for (size_t i = 0; i < off; i++) printf("%02x", o[i]);
		total = off;
		CCCryptorRelease(c);
	}
	printf("\n");
}

static void
symmetric(void)
{
	static const struct { unsigned alg; size_t k[3]; } algs[] = {
		{ 0, { 16, 24, 32 } }, { 1, { 8, 8, 8 } }, { 2, { 24, 24, 24 } }, { 3, { 5, 10, 16 } }, { 4, { 1, 16, 200 } },
		{ 5, { 1, 8, 128 } }, { 6, { 8, 16, 56 } } };
	static const size_t lens[] = { 0, 1, 7, 8, 15, 16, 17, 31, 32, 33, 64, 100 };
	static const size_t steps[] = { 300, 1, 7, 16, 23 };
	for (int a = 0; a < 7; a++) {
		unsigned alg = algs[a].alg;
		for (int m = 1; m <= 10; m++) {
			if (m == 5 || m == 6 || m == 8 || (alg == 4 && m != 9) || (alg != 4 && m == 9)) continue;
			for (int l = 0; l < 12; l++)
				for (int s = 0; s < 5; s += (l > 6 ? 1 : 2)) {
					cipher(alg, m, ccNoPadding, algs[a].k[l % 3], lens[l], steps[s]);
					if (m == kCCModeECB || m == kCCModeCBC) cipher(alg, m, ccPKCS7Padding, algs[a].k[l % 3], lens[l], steps[s]);
				}
		}
	}
	for (int l = 0; l < 12; l++)
		if (lens[l] >= 16 && lens[l] <= 64) cipher(0, kCCModeCBC, 12, 16, lens[l], 300);	/* ccCBCCTS3, one update: Apple's crashes below one block, on longer data and on some chunked lengths */

	/* errors */
	CCCryptorRef c;
	printf("e %d %d %d\n", CCCryptorCreate(0, 0, 0, key, 15, NULL, &c),	/* an unknown algorithm crashes in Apple's */
	    CCCryptorCreate(0, 0, 0, NULL, 16, NULL, &c), CCCryptorCreate(0, 1, 0, key, 16, NULL, &c));	/* GCM with DES crashes in Apple's */
	unsigned char out[400];
	size_t m = 99;
	int r = CCCrypt(0, 0, 1, key, 16, ivec, data, 33, out, 40, &m);
	printf("e %d %zu\n", r, m);
	r = CCCrypt(0, 0, 1, key, 16, ivec, data, 33, out, 48, &m);
	printf("e %d %zu\n", r, m);
	for (int bad = 0; bad < 40; bad++) {	/* wrong padding on decryption */
		r = CCCrypt(1, 0, 1, key, 16, ivec, data + bad, 32, out, 64, &m);
		printf("p %d %zu\n", r, m);
	}
	unsigned char mem[64];
	size_t used = 0;
	r = CCCryptorCreateFromData(0, 0, 0, key, 16, ivec, mem, 4, &c, &used);
	printf("fd %d %zu", r, used);
	r = CCCryptorCreateFromData(0, 0, 0, key, 16, ivec, mem, sizeof mem, &c, &used);
	printf(" %d %d\n", r, CCCryptorRelease(c));

	/* XTS data blocks */
	CCCryptorRef e, d;
	CCCryptorCreateWithMode(0, kCCModeXTS, 0, 0, NULL, key, 32, tweak, 32, 0, 0, &e);
	CCCryptorCreateWithMode(1, kCCModeXTS, 0, 0, NULL, key, 32, tweak, 32, 0, 0, &d);
	static const size_t xl[] = { 16, 17, 31, 32, 47, 64, 200 };
	for (int i = 0; i < 7; i++) {
		unsigned char back[400];
		int a = CCCryptorEncryptDataBlock(e, ivec, data, xl[i], out);
		int b = CCCryptorDecryptDataBlock(d, ivec, out, xl[i], back);
		printf("x %d %d %d ", a, b, memcmp(back, data, xl[i]) != 0);
		hex("", out, xl[i]);
	}

	/* GCM */
	static const size_t gl[] = { 0, 1, 16, 17, 100 };
	for (int i = 0; i < 5; i++)
		for (size_t k = 16; k <= 32; k += 8) {
			unsigned char tag[16], back[400], t2[16];
			size_t tl = 16;
			int a = CCCryptorGCMOneshotEncrypt(0, key, k, ivec, 12, data + 5, gl[i], data, gl[i], out, tag, 16);
			int b = CCCryptorGCMOneshotDecrypt(0, key, k, ivec, 12, data + 5, gl[i], out, gl[i], back, tag, 16);
			memcpy(t2, tag, 16); t2[0] ^= 1;
			int bad = CCCryptorGCMOneshotDecrypt(0, key, k, ivec, 12, data + 5, gl[i], out, gl[i], back, t2, 16);
			printf("g %d %d %d ", a, b, bad);
			hex("c", out, gl[i]); hex("t", tag, 16);
			CCCryptorCreateWithMode(0, kCCModeGCM, 0, 0, NULL, key, k, NULL, 0, 0, 0, &c);
			a = CCCryptorAddParameter(c, kCCParameterIV, ivec, 16);
			b = CCCryptorAddParameter(c, kCCParameterAuthData, data, gl[i]);
			int u = CCCryptorUpdate(c, data, gl[i] / 2, out, 400, &m), v = CCCryptorUpdate(c, data + gl[i] / 2, gl[i] - gl[i] / 2, out + gl[i] / 2, 400, &m);
			int f = CCCryptorGCMFinal(c, tag, &tl);
			printf("gs %d %d %d %d %d %d ", a, b, u, v, f, CCCryptorGCMReset(c));
			hex("c", out, gl[i]); hex("t", tag, tl);
			CCCryptorRelease(c);
		}

	/* CCM */
	static const size_t nl[] = { 7, 12, 13 }, ml[] = { 4, 8, 16 };
	for (int i = 0; i < 5; i++)
		for (int j = 0; j < 3; j++) {
			unsigned char tag[16];
			size_t tl = 16;
			CCCryptorCreateWithMode(0, kCCModeCCM, 0, 0, NULL, key, 16, NULL, 0, 0, 0, &c);
			int a = CCCryptorAddParameter(c, kCCMacSize, NULL, ml[j]), b = CCCryptorAddParameter(c, kCCDataSize, NULL, gl[i]);
			int n = CCCryptorAddParameter(c, kCCParameterIV, ivec, nl[j]), ad = CCCryptorAddParameter(c, kCCParameterAuthData, data, j * 10);
			int u = CCCryptorUpdate(c, data, gl[i], out, 400, &m);
			int f = CCCryptorFinal(c, out + gl[i], 400 - gl[i], &m);
			int g = CCCryptorGetParameter(c, kCCParameterAuthTag, tag, &tl);
			printf("ccm %d %d %d %d %d %d %d ", a, b, n, ad, u, f, g);
			hex("c", out, gl[i]); hex("t", tag, tl);
			CCCryptorRelease(c);
		}

	/* ChaCha20 */
	for (int i = 0; i < 5; i++) {
		unsigned char tag[16], back[400];
		int a = CCCryptorChaCha20(key, 32, ivec, 12, 1, data, gl[i], out);
		printf("cha %d ", a); hex("", out, gl[i]);
		a = CCCryptorChaCha20Poly1305OneshotEncrypt(key, 32, ivec, 12, data + 3, gl[i], data, gl[i], out, tag, 16);
		int b = CCCryptorChaCha20Poly1305OneshotDecrypt(key, 32, ivec, 12, data + 3, gl[i], out, gl[i], back, tag, 16);
		tag[1] ^= 1;
		int bad = CCCryptorChaCha20Poly1305OneshotDecrypt(key, 32, ivec, 12, data + 3, gl[i], out, gl[i], back, tag, 16);
		printf("chapoly %d %d %d ", a, b, bad); hex("c", out, gl[i]); hex("t", tag, 16);
	}

	/* key wrap, CMAC, DES */
	for (size_t raw = 16; raw <= 40; raw += 8) {
		unsigned char w[64], u[64];
		size_t wl = sizeof w, ul = sizeof u;
		int a = CCSymmetricKeyWrap(kCCWRAPAES, CCrfc3394_iv, CCrfc3394_ivLen, key, 32, data, raw, w, &wl);
		int b = CCSymmetricKeyUnwrap(kCCWRAPAES, NULL, 0, key, 32, w, wl, u, &ul);
		printf("wrap %d %d %d %zu %zu %zu ", a, b, memcmp(u, data, raw), ul, CCSymmetricWrappedSize(1, raw), CCSymmetricUnwrappedSize(1, wl));
		hex("", w, wl);
		w[3] ^= 1; ul = sizeof u;
		b = CCSymmetricKeyUnwrap(kCCWRAPAES, NULL, 0, key, 32, w, wl, u, &ul);
		printf("wrapbad %d %zu\n", b, ul);
	}
	for (int i = 0; i < 5; i++) {
		unsigned char mac[16];
		CCAESCmac(key, data, gl[i], mac);
		hex("cmac", mac, 16);
		for (size_t k = 16; k <= 32; k += 8) {
			CCCmacContextPtr x = CCAESCmacCreate(key, k);
			CCAESCmacUpdate(x, data, gl[i] / 3); CCAESCmacUpdate(x, data + gl[i] / 3, gl[i] - gl[i] / 3);
			CCAESCmacFinal(x, mac);
			CCAESCmacDestroy(x);
			hex("cmac", mac, 16);
		}
	}
	unsigned char weak[8] = { 1, 1, 1, 1, 1, 1, 1, 1 }, par[24], ck[8];
	memcpy(par, data, 24);
	CCDesSetOddParity(par, 24);
	hex("par", par, 24);
	printf("weak %d %d\n", CCDesIsWeakKey(weak, 8), CCDesIsWeakKey(par, 8));
	printf("cksum %u ", CCDesCBCCksum(data, ck, 64, par, 8, ivec)); hex("", ck, 8);
}

static void
spi(void)
{
	unsigned char md[64];
	for (size_t n = 0; n < 70; n += 23) {
		CC_MD2(data, (CC_LONG)n, md); hex("md2", md, 16);
		printf("%d ", CCDigest(kCCDigestMD2, data, n, md)); hex("", md, 16);
	}
	for (int alg = 1; alg <= 12; alg++) {
		CCDigestRef r = CCDigestCreate(alg);
		if (!r) { printf("oid %d none\n", alg); continue; }
		const uint8_t *o = CCDigestOID(r);
		size_t n = CCDigestOIDLen(r);
		printf("oid %d ", alg); hex("", o ? o : data, o ? n : 0);
		CCDigestRef s = o ? CCDigestCreateByOID(o, n) : NULL;
		printf("%d %zu\n", s != NULL, s ? CCDigestGetOutputSizeFromRef(s) : 0);
	}
	for (int alg = kCCDigestMD5; alg <= kCCDigestSHA512; alg++) {
		if (alg > 3 && alg < 8) continue;
		CCHmacContextRef h = CCHmacCreate(alg, key, 40), h2;
		if (!h) { printf("hm %d none\n", alg); continue; }
		CCHmacUpdate(h, data, 50);
		h2 = CCHmacClone(h);
		CCHmacUpdate(h, data + 50, 50);
		CCHmacFinal(h, md); printf("hm %zu %zu ", CCHmacOutputSize(alg), CCHmacOutputSizeFromRef(h)); hex("", md, CCHmacOutputSize(alg));
		CCHmacFinal(h2, md); hex("clone", md, CCHmacOutputSize(alg));
		CCHmacOneShot(alg, key, 40, data, 100, md); hex("one", md, CCHmacOutputSize(alg));
		CCHmacDestroy(h); CCHmacDestroy(h2);
	}
	static const size_t ol[] = { 1, 20, 32, 65, 150 };
	for (int alg = 0; alg <= 7; alg++)
		for (int d = kCCDigestSHA1; d <= kCCDigestSHA512; d += 2)
			for (int i = 0; i < 5; i++) {
				unsigned char out[200] = { 0 };
				int r = CCKeyDerivationHMac(alg, d, 5, key, 30, data, 9, data + 9, 11, NULL, 0, data + 20, 16, out, ol[i]);
				printf("kdf %d %d %d ", alg, d, r);
				hex("", out, r ? 0 : ol[i]);
			}
	CCKDFParametersRef p;
	CCKDFParametersCreateAnsiX963(&p, data, 7);
	unsigned char out[100], prk[64];
	int r = CCDeriveKey(p, kCCDigestSHA256, key, 32, out, 90);
	printf("x963 %d ", r); hex("", out, 90);
	CCKDFParametersDestroy(p);
	CCKDFParametersCreateHkdf(&p, data, 13, data + 13, 10);
	r = CCHKDFExtract(p, kCCDigestSHA256, key, 22, prk, 32);
	printf("hkx %d %d ", r, CCHKDFExtract(p, kCCDigestSHA256, key, 22, prk, 31)); hex("", prk, 32);
	r = CCHKDFExpand(p, kCCDigestSHA256, prk, 32, out, 77);
	printf("hke %d ", r); hex("", out, 77);
	CCKDFParametersDestroy(p);
	printf("cal %d %d\n", CCCalibratePBKDF(2, 8, 8, 3, 32, 100) >= 10000, (int)CCCalibratePBKDF(7, 8, 8, 3, 32, 100));
}

static void
numerics(void)
{
	for (unsigned alg = 0; alg < 61; alg++) {
		uint64_t a = 0, b = 0;
		int r = CNCRC(alg, data, 133, &a);
		CNCRCRef c = NULL;
		int i = CNCRCInit(alg, &c), u = -1, f = -1;
		if (!i) { u = CNCRCUpdate(c, data, 60); CNCRCUpdate(c, data + 60, 73); f = CNCRCFinal(c, &b); CNCRCRelease(c); }
		printf("crc %u %d %d %d %d %llx %llx\n", alg, r, i, u, f, r ? 0 : (unsigned long long)a, f ? 0 : (unsigned long long)b);
	}
	for (unsigned enc = 1; enc <= 5; enc++)
		for (size_t n = 0; n < 20; n++) {
			char out[100], back[100];
			size_t ol = sizeof out, bl = sizeof back;
			int a = CNEncode(enc, kCNEncode, data, n, out, &ol);
			int b = CNEncode(enc, kCNDecode, out, ol, back, &bl);
			printf("b %u %zu %d %d %d %zu %zu %.*s\n", enc, n, a, b, !b && memcmp(back, data, n), bl,
			    CNEncoderGetOutputLengthFromEncoding(enc, kCNEncode, n), (int)ol, out);
		}
}

static void
bignums(void)
{
	CCStatus s;
	CCBigNumRef a = CCBigNumFromData(&s, data, 40), b = CCBigNumFromData(&s, data + 50, 17), r = CCCreateBigNum(&s), q = CCCreateBigNum(&s),
	    m = CCBigNumFromHexString(&s, "ffffffffffffffffffffffffffffff61");
#define SHOW(what, st, x) do { int st_ = (st); char *h = CCBigNumToHexString(&s, x); printf("bn %s %d %s\n", what, st_, h); free(h); } while (0)
	SHOW("a", 0, a);
	SHOW("add", CCBigNumAdd(r, a, b), r); SHOW("sub", CCBigNumSub(r, b, a), r); SHOW("mul", CCBigNumMul(r, a, b), r);
	SHOW("addi", CCBigNumAddI(r, a, 77), r); SHOW("subi", CCBigNumSubI(r, a, 77), r); SHOW("muli", CCBigNumMulI(r, a, 77), r);
	SHOW("div", CCBigNumDiv(q, r, a, b), q); SHOW("rem", 0, r);
	SHOW("mod", CCBigNumMod(r, a, m), r); SHOW("mulmod", CCBigNumMulMod(r, a, b, m), r); SHOW("modexp", CCBigNumModExp(r, a, b, m), r);
	SHOW("shl", CCBigNumLeftShift(r, a, 13), r); SHOW("shr", CCBigNumRightShift(r, a, 13), r);
	uint32_t w = 0;
	int st = CCBigNumModI(&w, a, 1000003);
	printf("bn modi %d %u\n", st, w);
	char *d = CCBigNumToDecimalString(&s, a);
	CCBigNumRef a2 = CCBigNumFromDecimalString(&s, d), cp = CCBigNumCopy(&s, a);
	printf("bn dec %s %d %d %d %d\n", d, CCBigNumCompare(a, a2), CCBigNumCompare(a, cp), CCBigNumCompare(b, a), CCBigNumCompare(a, b));
	unsigned char buf[64];
	size_t n = CCBigNumToData(&s, a, buf);
	hex("bn data", buf, n);
	printf("bn %u %u %u %d %d %d %d\n", CCBigNumBitCount(a), CCBigNumByteCount(a), CCBigNumZeroLSBCount(r), CCBigNumIsZero(&s, a),
	    CCBigNumIsNegative(&s, a), CCBigNumIsPrime(&s, m), CCBigNumCompareI(a, 5));
	CCBigNumSetI(r, 40);
	printf("bn i %u %d %u", CCBigNumGetI(&s, r), s, CCBigNumZeroLSBCount(r));
	CCBigNumSetNegative(r);
	printf(" %d", CCBigNumIsNegative(&s, r));
	CCBigNumClear(r);
	printf(" %d\n", CCBigNumIsZero(&s, r));
	CCBigNumRef rnd = CCBigNumCreateRandom(&s, 128, 0, 1);
	printf("bn rand %d %u\n", s, CCBigNumBitCount(rnd));
	CCBigNumFree(a); CCBigNumFree(a2); CCBigNumFree(b); CCBigNumFree(r); CCBigNumFree(q); CCBigNumFree(m); CCBigNumFree(cp); CCBigNumFree(rnd);
}

static void
rsa(void)
{
	CCRSACryptorRef pub = NULL, priv = NULL, imp = NULL;
	int a = CCRSACryptorCreateFromData(ccRSAKeyPublic, rsa_n, sizeof rsa_n, rsa_e, 3, NULL, 0, NULL, 0, &pub);
	int b = CCRSACryptorCreateFromData(ccRSAKeyPrivate, NULL, 0, rsa_e, 3, rsa_p, sizeof rsa_p, rsa_q, sizeof rsa_q, &priv);
	printf("rsa %d %d %d %d %d %d\n", a, b, CCRSAGetKeyType(pub), CCRSAGetKeyType(priv), CCRSAGetKeySize(pub), CCRSAGetKeySize(priv));
	if (a || b) return;
	unsigned char out[1000], sig[256], back[256];
	size_t n = sizeof out;
	int r = CCRSACryptorExport(pub, out, &n);
	printf("exp %d ", r); hex("", out, n);
	printf("imp %d ", CCRSACryptorImport(out, n, &imp)); printf("%d\n", CCRSAGetKeyType(imp));
	CCRSACryptorRelease(imp);
	n = sizeof out;
	r = CCRSACryptorExport(priv, out, &n);
	printf("exp %d ", r); hex("", out, n);
	printf("imp %d ", CCRSACryptorImport(out, n, &imp)); printf("%d\n", CCRSAGetKeyType(imp));
	CCRSACryptorRelease(imp);
	n = 10;
	r = CCRSACryptorExport(priv, out, &n);
	printf("small %d %d\n", r, n > 500);
	printf("garbage %d\n", CCRSACryptorImport(data, 100, &imp));
	for (int d = kCCDigestSHA1; d <= kCCDigestSHA512; d++) {
		size_t sl = sizeof sig, hl = CCDigestGetOutputSize(d);
		r = CCRSACryptorSign(priv, ccPKCS1Padding, data, hl, d, 0, sig, &sl);
		printf("sign %d %d %d ", d, r, CCRSACryptorVerify(pub, ccPKCS1Padding, data, hl, d, 0, sig, sl)); hex("", sig, sl);
		printf("bad %d\n", CCRSACryptorVerify(pub, ccPKCS1Padding, data + 1, hl, d, 0, sig, sl));
		sl = sizeof sig;
		r = CCRSACryptorSign(priv, ccRSAPSSPadding, data, hl, d, 20, sig, &sl);
		printf("pss %d %d %d %d %zu\n", d, r, CCRSACryptorVerify(pub, ccRSAPSSPadding, data, hl, d, 20, sig, sl),
		    CCRSACryptorVerify(pub, ccRSAPSSPadding, data + 1, hl, d, 20, sig, sl), sl);
		sl = sizeof sig;
		size_t bl = sizeof back;
		r = CCRSACryptorEncrypt(pub, ccOAEPPadding, data, 20, sig, &sl, data, 5, d);
		int q = CCRSACryptorDecrypt(priv, ccOAEPPadding, sig, sl, back, &bl, data, 5, d);
		printf("oaep %d %d %d %zu %zu\n", r, q, q ? 0 : memcmp(back, data, 20), sl, q ? 0 : bl);
	}
	size_t sl = sizeof sig, bl = sizeof back;
	r = CCRSACryptorEncrypt(pub, ccPKCS1Padding, data, 30, sig, &sl, NULL, 0, 0);
	int q = CCRSACryptorDecrypt(priv, ccPKCS1Padding, sig, sl, back, &bl, NULL, 0, 0);
	printf("p1 %d %d %zu %d\n", r, q, bl, memcmp(back, data, 30));
	memcpy(out, data, 128); out[0] = 0;
	sl = sizeof sig;
	r = CCRSACryptorCrypt(pub, out, 128, sig, &sl);
	printf("raw %d ", r); hex("", sig, sl);
	bl = sizeof back;
	q = CCRSACryptorCrypt(priv, sig, 128, back, &bl);
	printf("raw %d %d\n", q, memcmp(back, out, 128));

	unsigned char mod[256], ex[256], p[128], qq[128];
	size_t ml = 256, el = 256, pl = 128, ql = 128;
	r = CCRSAGetKeyComponents(pub, mod, &ml, ex, &el, NULL, NULL, NULL, NULL);
	printf("comp %d ", r); hex("n", mod, ml); hex("e", ex, el);
	ml = 256; el = 256;
	r = CCRSAGetKeyComponents(priv, mod, &ml, ex, &el, p, &pl, qq, &ql);
	printf("comp %d ", r); hex("d", ex, el); hex("p", p, pl); hex("q", qq, ql);
	if (!CCRSACryptorRecoverPrivateKey(mod, ml, rsa_e, 3, ex, el, &imp)) {
		size_t dp, dq, qi;
		unsigned char x[128], y[128], z[128];
		r = CCRSAGetCRTComponentsSizes(imp, &dp, &dq, &qi);
		printf("crt %d %zu %zu %zu %d ", r, dp, dq, qi, CCRSAGetCRTComponents(imp, x, 128, y, 128, z, 128));
		hex("dp", x, dp); hex("dq", y, dq); hex("qi", z, qi);
		CCRSACryptorRelease(imp);
	} else printf("recover failed\n");
	CCRSACryptorRef g1 = NULL, g2 = NULL;
	r = CCRSACryptorGeneratePair(1024, 65537, &g1, &g2);
	printf("gen %d %d %d\n", r, CCRSAGetKeySize(g1), CCRSAGetKeyType(g2));
	CCRSACryptorRelease(g1); CCRSACryptorRelease(g2); CCRSACryptorRelease(pub); CCRSACryptorRelease(priv);
}

static void
ec_one(size_t bits, unsigned char *k1, size_t len, unsigned char *k2)
{
	size_t f = (bits + 7) / 8, publen = 1 + 2 * f;
	CCECCryptorRef a = NULL, b = NULL, apub = NULL, bpub = NULL, c = NULL;
	int r1 = CCECCryptorImportKey(kCCImportKeyBinary, k1, len, ccECKeyPrivate, &a);
	int r2 = CCECCryptorImportKey(kCCImportKeyBinary, k2, len, ccECKeyPrivate, &b);
	int r3 = CCECCryptorImportKey(kCCImportKeyBinary, k1, publen, ccECKeyPublic, &apub);
	int r4 = CCECCryptorImportPublicKey(k2, publen, &bpub);
	printf("ec %zu %d %d %d %d\n", bits, r1, r2, r3, r4);
	if (r1 || r2 || r3 || r4) return;
	printf("t %d %d %d\n", CCECGetKeyType(a), CCECGetKeyType(apub), CCECGetKeySize(a));
	unsigned char out[512], o2[512];
	size_t n = sizeof out, m = sizeof o2;
	int r = CCECCryptorExportKey(kCCImportKeyBinary, out, &n, ccECKeyPrivate, a);
	printf("x %d ", r); hex("", out, n);
	n = sizeof out;
	r = CCECCryptorExportPublicKey(a, out, &n);
	printf("x %d ", r); hex("", out, n);
	n = sizeof out;
	r = CCECCryptorExportKey(kCCImportKeyCompact, out, &n, ccECKeyPublic, a);
	printf("compact %d ", r); hex("", out, n);
	if (!r && !CCECCryptorImportKey(kCCImportKeyCompact, out, n, ccECKeyPublic, &c)) {
		r = CCECCryptorExportPublicKey(c, o2, &m);
		printf("back %d ", r); hex("", o2, m);
		CCECCryptorRelease(c);
	}
	n = sizeof out;
	printf("der %d\n", CCECCryptorExportKey(kCCImportKeyDER, out, &n, ccECKeyPublic, a));
	unsigned char z[100], z2[100];
	size_t zl = sizeof z, zl2 = sizeof z2;
	r = CCECCryptorComputeSharedSecret(a, bpub, z, &zl);
	int q = CCECCryptorComputeSharedSecret(b, apub, z2, &zl2);
	printf("ecdh %d %d %d ", r, q, memcmp(z, z2, zl)); hex("", z, zl);
	n = sizeof out;
	uint32_t valid = 9, bad = 9;
	r = CCECCryptorSignHash(a, data, 32, out, &n);
	q = CCECCryptorVerifyHash(apub, data, 32, out, n, &valid);
	int q2 = CCECCryptorVerifyHash(apub, data + 1, 32, out, n, &bad);
	printf("ecdsa %d %d %d %u %u\n", r, q, q2, valid, bad);
	size_t kb = 0, xl = 100, yl = 100, dl = 100;
	unsigned char x[100], y[100], d[100];
	r = CCECCryptorGetKeyComponents(a, &kb, x, &xl, y, &yl, d, &dl);
	printf("comp %d %zu ", r, kb); hex("x", x, xl); hex("y", y, yl); hex("d", d, dl);
	if (!CCECCryptorCreateFromData(bits, x, xl, y, yl, &c)) {
		m = sizeof o2;
		CCECCryptorExportPublicKey(c, o2, &m);
		hex("made", o2, m);
		CCECCryptorRelease(c);
	}
	CCECCryptorRef t = NULL, tp = NULL;
	size_t el = CCECCryptorTwinDiversifyEntropySize(a);
	printf("twin %zu ", el);
	r = CCECCryptorTwinDiversifyKey(ccECKeyPrivate, a, data, el, &t);
	q = CCECCryptorTwinDiversifyKey(ccECKeyPublic, apub, data, el, &tp);
	printf("%d %d ", r, q);
	if (!r) { n = sizeof out; CCECCryptorExportKey(kCCImportKeyBinary, out, &n, ccECKeyPrivate, t); hex("", out, n); CCECCryptorRelease(t); }
	if (!q) { n = sizeof out; CCECCryptorExportPublicKey(tp, out, &n); hex("twinpub", out, n); CCECCryptorRelease(tp); }
	CCBlindingKeysRef bk = CCECCryptorGenerateBlindingKeys(bits);
	if (bk) {
		CCECCryptorRef bl = CCECCryptorBlind(bk, bpub), un = bl ? CCECCryptorUnblind(bk, bl) : NULL;
		m = sizeof o2;
		if (un) CCECCryptorExportPublicKey(un, o2, &m);
		printf("blind %d %d %d\n", bl != NULL, un != NULL, un ? memcmp(o2, k2, m) : -1);
		CCECCryptorBlindingKeysRelease(bk);
	} else printf("blind none\n");
	CCECCryptorRef g1 = NULL, g2 = NULL;
	r = CCECCryptorGeneratePair(bits, &g1, &g2);
	printf("gen %d %d\n", r, CCECGetKeySize(g2));
	CCECCryptorRelease(g1); CCECCryptorRelease(g2);
	CCECCryptorRelease(a); CCECCryptorRelease(b); CCECCryptorRelease(apub); CCECCryptorRelease(bpub);
}

static void
ec(void)
{
#define EC(n) ec_one(n, ec##n##_1, sizeof ec##n##_1, ec##n##_2)
	EC(192); EC(224); EC(256); EC(384); EC(521);
	for (int s = 0; s < 3; s++)
		for (size_t n = 0; n < 100; n += 33) {
			CCECCryptorRef p = CCECCryptorH2C(s, 20, data + 1, n, data);
			unsigned char out[200];
			size_t m = sizeof out;
			if (p) CCECCryptorExportPublicKey(p, out, &m);
			printf("h2c %d %zu ", s, n); hex("", out, p ? m : 0);
			CCECCryptorRelease(p);
		}
}

static void
dh(void)
{
	CCDHRef a = CCDHCreate(kCCDHRFC3526Group5), b = CCDHCreate(kCCDHRFC3526Group5);
	unsigned char pa[300], pb[300], sa[300], sb[300];
	size_t na = sizeof pa, nb = sizeof pb, x = sizeof sa, y = sizeof sb;
	int r = CCDHGenerateKey(a, pa, &na), q = CCDHGenerateKey(b, pb, &nb);
	int u = CCDHComputeKey(sa, &x, pb, nb, a), v = CCDHComputeKey(sb, &y, pa, na, b);
	printf("dh %d %d %d %d %d %d\n", r, q, u, v, x == y && !memcmp(sa, sb, x), CCDHCreate(7) == NULL);
	x = 10;
	r = CCDHComputeKey(sa, &x, pb, nb, a);
	printf("dh small %d %zu\n", r, x);
	CCDHRelease(a); CCDHRelease(b);
}

int
main(int argc, char **argv)
{
	for (size_t i = 0; i < sizeof data; i++) data[i] = (unsigned char)(i * 131 + 7 + (i >> 8) * 11);
	for (size_t i = 0; i < sizeof key; i++) key[i] = (unsigned char)(i * 7 + 1);
	for (size_t i = 0; i < sizeof ivec; i++) ivec[i] = (unsigned char)(0xf0 + i);
	for (size_t i = 0; i < sizeof tweak; i++) tweak[i] = (unsigned char)(255 - i * 3);
	setvbuf(stdout, NULL, _IONBF, 0);
	symmetric(); spi(); numerics(); bignums(); rsa(); ec(); dh();
	printf("end\n");
	return 0;
}
