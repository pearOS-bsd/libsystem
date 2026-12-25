/* SPDX-License-Identifier: BSD-2-Clause */
/* DER of EC private keys (RFC 5915) and of DH parameters (PKCS #3), and the small DH and digest calls that are only accessors. */
#include <openssl/bn.h>
#include "dh.h"

#define INTEGER 2ull
#define SEQUENCE 0x2000000000000010ull
#define CONTEXT(n) (0xa000000000000000ull | (n))
typedef struct { const uint8_t *oid; } oid_t_;
bool ccder_blob_decode_sequence_tl_strict(ccder_read_blob *, ccder_read_blob *), ccder_blob_decode_uint_strict(ccder_read_blob *, cc_size, cc_unit *);
size_t ccder_sizeof(ccder_tag, size_t), ccder_sizeof_oid(oid_t_), ccder_sizeof_tag(ccder_tag), ccder_sizeof_len(size_t), ccder_sizeof_uint64(uint64_t);
size_t ccder_sizeof_integer(cc_size, const cc_unit *);
uint8_t *ccder_encode_uint64(uint64_t, const uint8_t *, uint8_t *), *ccder_encode_integer(cc_size, const cc_unit *, const uint8_t *, uint8_t *),
	*ccder_encode_constructed_tl(ccder_tag, const uint8_t *, const uint8_t *, uint8_t *), *ccder_encode_body(size_t, const uint8_t *, const uint8_t *, uint8_t *),
	*ccder_encode_tl(ccder_tag, size_t, const uint8_t *, uint8_t *), *ccder_encode_oid(oid_t_, const uint8_t *, uint8_t *);
const uint8_t *ccder_decode_constructed_tl(ccder_tag, const uint8_t **, const uint8_t *, const uint8_t *), *ccder_decode_uint(cc_size, cc_unit *, const uint8_t *, const uint8_t *),
	*ccder_decode_uint64(uint64_t *, const uint8_t *, const uint8_t *), *ccder_decode_uint_n(cc_size *, const uint8_t *, const uint8_t *),
	*ccder_decode_tl(ccder_tag, size_t *, const uint8_t *, const uint8_t *);

size_t ccder_sizeof_overflow(ccder_tag tag, size_t len, bool *overflow)
{
	if (*overflow) return 0;
	size_t r;
	*overflow = __builtin_add_overflow(ccder_sizeof_tag(tag) + ccder_sizeof_len(len), len, &r);
	return r;
}
size_t ccder_sizeof_implicit_raw_octet_string_overflow(ccder_tag tag, size_t len, bool *overflow) { return ccder_sizeof_overflow(tag, len, overflow); }

bool ccder_blob_decode_seqii_strict(ccder_read_blob *b, cc_size n, cc_unit *r, cc_unit *s)
{
	ccder_read_blob in;
	return ccder_blob_decode_sequence_tl_strict(b, &in) && ccder_blob_decode_uint_strict(&in, n, r) && ccder_blob_decode_uint_strict(&in, n, s) && in.der == in.der_end;
}

/* ---- ECPrivateKey: SEQUENCE { 1, OCTET STRING, [0] OID OPTIONAL, [1] BIT STRING OPTIONAL } ---- */
size_t ccder_sizeof_eckey(size_t priv_size, oid_t_ oid, size_t pub_size)
{
	size_t l = ccder_sizeof_uint64(1) + ccder_sizeof(4, priv_size);
	if (oid.oid) l += ccder_sizeof(CONTEXT(0), ccder_sizeof_oid(oid));
	if (pub_size) l += ccder_sizeof(CONTEXT(1), ccder_sizeof(3, pub_size + 1));
	return ccder_sizeof(SEQUENCE, l);
}
size_t ccder_encode_eckey_size(size_t priv_size, oid_t_ oid, size_t pub_size) { return ccder_sizeof_eckey(priv_size, oid, pub_size); }
uint8_t *ccder_encode_eckey(size_t priv_size, const uint8_t *priv, oid_t_ oid, size_t pub_size, const uint8_t *pub, uint8_t *der, uint8_t *end)
{
	uint8_t *p = end, *q;
	if (pub_size) {
		uint8_t zero = 0;
		q = ccder_encode_body(pub_size, pub, der, p);
		q = ccder_encode_body(1, &zero, der, q);
		q = ccder_encode_tl(3, pub_size + 1, der, q);
		p = ccder_encode_constructed_tl(CONTEXT(1), p, der, q);
	}
	if (oid.oid) p = ccder_encode_constructed_tl(CONTEXT(0), p, der, ccder_encode_oid(oid, der, p));
	p = ccder_encode_tl(4, priv_size, der, ccder_encode_body(priv_size, priv, der, p));
	p = ccder_encode_uint64(1, der, p);
	return ccder_encode_constructed_tl(SEQUENCE, end, der, p);
}
bool ccder_blob_encode_eckey(ccder_blob *b, size_t priv_size, const uint8_t *priv, oid_t_ oid, size_t pub_size, const uint8_t *pub)
{
	uint8_t *p = ccder_encode_eckey(priv_size, priv, oid, pub_size, pub, b->der, b->der_end);
	if (!p) return false;
	b->der_end = p;
	return true;
}
const uint8_t *ccder_decode_eckey(uint64_t *version, size_t *priv_size, const uint8_t **priv, oid_t_ *oid, size_t *pub_size, const uint8_t **pub,
	const uint8_t *der, const uint8_t *end)
{
	const uint8_t *body, *p, *inner;
	size_t len;
	oid->oid = NULL;
	*pub = NULL;
	*pub_size = 0;
	if (!(p = ccder_decode_constructed_tl(SEQUENCE, &body, der, end)) || !(p = ccder_decode_uint64(version, p, body)) || *version != 1) return NULL;
	if (!(p = ccder_decode_tl(4, &len, p, body))) return NULL;
	*priv = p;
	*priv_size = len;
	p += len;
	const uint8_t *q = ccder_decode_constructed_tl(CONTEXT(0), &inner, p, body);
	if (q) {
		size_t l;
		if (!ccder_decode_tl(6, &l, q, inner)) return NULL;
		oid->oid = q;
		p = inner;
	}
	if ((q = ccder_decode_constructed_tl(CONTEXT(1), &inner, p, body))) {
		size_t l;
		const uint8_t *s = ccder_decode_tl(3, &l, q, inner);
		if (!s || !l) return NULL;
		*pub = s + 1;
		*pub_size = 8 * (l - 1) - *s;
		p = inner;
	}
	return body;
}
/* the blob form also gives the public key's length in bytes */
bool ccder_blob_decode_eckey(ccder_read_blob *b, uint64_t *version, size_t *priv_size, const uint8_t **priv, oid_t_ *oid, size_t *pub_len,
	const uint8_t **pub, size_t *pub_bits)
{
	const uint8_t *p = ccder_decode_eckey(version, priv_size, priv, oid, pub_bits, pub, b->der, b->der_end);
	if (!p) return false;
	*pub_len = (*pub_bits + 7) / 8;
	b->der = p;
	return true;
}

/* ---- DH parameters: SEQUENCE { p, g, l OPTIONAL } ---- */
const cc_unit *ccdh_gp_prime(ccdh_const_gp_t gp) { return dh_p(gp); }
const cc_unit *ccdh_gp_g(ccdh_const_gp_t gp) { return dh_g(gp); }
const cc_unit *ccdh_gp_order(ccdh_const_gp_t gp) { return dh_q(gp); }
size_t ccdh_gp_l(ccdh_const_gp_t gp) { return dh_l(gp); }
size_t ccdh_gp_order_bitlen(ccdh_const_gp_t gp)
{
	const cc_unit *q = dh_q(gp);
	for (cc_size i = gp->n; i--;)
		if (q[i]) return 64 * i + 64 - __builtin_clzll(q[i]);
	return 0;
}
size_t ccder_encode_dhparams_size(ccdh_const_gp_t gp)
{
	size_t l = ccder_sizeof_integer(gp->n, dh_p(gp)) + ccder_sizeof_integer(gp->n, dh_g(gp));
	if (dh_l(gp)) l += ccder_sizeof_uint64(dh_l(gp));
	return ccder_sizeof(SEQUENCE, l);
}
uint8_t *ccder_encode_dhparams(ccdh_const_gp_t gp, uint8_t *der, uint8_t *end)
{
	uint8_t *p = end;
	if (dh_l(gp)) p = ccder_encode_uint64(dh_l(gp), der, p);
	p = ccder_encode_integer(gp->n, dh_g(gp), der, p);
	p = ccder_encode_integer(gp->n, dh_p(gp), der, p);
	return ccder_encode_constructed_tl(SEQUENCE, end, der, p);
}
cc_size ccder_decode_dhparam_n(const uint8_t *der, const uint8_t *end)
{
	const uint8_t *body;
	cc_size n;
	der = ccder_decode_constructed_tl(SEQUENCE, &body, der, end);
	return der && ccder_decode_uint_n(&n, der, body) ? n : 0;
}

/* ---- DH keys from their numbers ---- */
int ccdh_import_full(ccdh_const_gp_t gp, size_t xlen, const uint8_t *x, size_t ylen, const uint8_t *y, ccdh_full_ctx_t k)
{
	ccdh_ctx_init(gp, k);
	if (ccn_read_uint(gp->n, k->ccn + gp->n, xlen, x)) return -52;
	if (ccn_cmpn(gp->n, k->ccn + gp->n, gp->n, dh_p(gp)) >= 0) return -49;
	return ccdh_import_pub(gp, ylen, y, k);
}
int ccdh_import_priv(ccdh_const_gp_t gp, size_t xlen, const uint8_t *x, ccdh_full_ctx_t k)
{
	if (!gp) return -13;
	cc_size n = gp->n;
	ccdh_ctx_init(gp, k);
	if (ccn_read_uint(n, k->ccn + n, xlen, x)) return -52;
	if (ccn_cmpn(n, k->ccn + n, n, dh_p(gp)) >= 0) return -49;
	BN_CTX *c = BN_CTX_new();
	BIGNUM *p = BN_lebin2bn((const void *)dh_p(gp), (int)(8 * n), NULL), *g = BN_lebin2bn((const void *)dh_g(gp), (int)(8 * n), NULL),
		*e = BN_lebin2bn((const void *)(k->ccn + n), (int)(8 * n), NULL), *r = BN_new();
	int rc = c && p && g && e && r && BN_mod_exp(r, g, e, p, c) && BN_bn2lebinpad(r, (void *)k->ccn, (int)(8 * n)) > 0 ? 0 : -46;
	BN_clear_free(e);
	BN_free(p);
	BN_free(g);
	BN_free(r);
	BN_CTX_free(c);
	return rc;
}

/* the Intel vector variants: the same digests under their own names */
#define SAME(name, of) struct ccdigest_info name; __attribute__((constructor)) static void set_##name(void) { memcpy(&name, of(), sizeof name); }
struct ccdigest_info ccsha1_vng_intel_SupplementalSSE3_di;	/* macOS's has no OID in this one */
__attribute__((constructor)) static void set_sha1_sse3(void)
{
	memcpy(&ccsha1_vng_intel_SupplementalSSE3_di, ccsha1_di(), sizeof ccsha1_vng_intel_SupplementalSSE3_di);
	ccsha1_vng_intel_SupplementalSSE3_di.oid_size = 0;
	ccsha1_vng_intel_SupplementalSSE3_di.oid = NULL;
}
SAME(ccsha224_vng_intel_SupplementalSSE3_di, ccsha224_di) SAME(ccsha256_vng_intel_SupplementalSSE3_di, ccsha256_di)
