/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA's whole operations (pad, raw operation) over rsa.c and rsa_pad.c, the key's components, and the DER calls on RSA and EC private keys. */
#include <stdlib.h>
#include "rsa.h"

#define INVALID_INPUT (-23)
const uint8_t *ccder_decode_sequence_tl(const uint8_t **, const uint8_t *, const uint8_t *);
const uint8_t *ccder_decode_constructed_tl(ccder_tag, const uint8_t **, const uint8_t *, const uint8_t *);
const uint8_t *ccder_decode_oid(const uint8_t **, const uint8_t *, const uint8_t *);
cc_size ccder_decode_rsa_pub_n(const uint8_t *, const uint8_t *);

/* the number as the block's bytes; *len: the room, then the block size */
static int store(ccrsa_pub_ctx_t k, const cc_unit *s, size_t *len, uint8_t *out)
{
	size_t bs = ccrsa_block_size(k);
	ccn_write_uint_padded(k->n, s, bs, out);
	*len = bs;
	return 0;
}
/* pads with fill(block size, number) and runs the raw operation */
static int run(ccrsa_pub_ctx_t k, int private, const cc_unit *m, size_t *len, uint8_t *out)
{
	cc_unit *s = calloc(k->n, sizeof *s);
	if (!s) return CCERR_INTERNAL;
	int e = private ? ccrsa_priv_crypt(k, s, m) : ccrsa_pub_crypt(k, s, m);
	if (!e) e = store(k, s, len, out);
	cc_clear(8 * k->n, s);
	free(s);
	return e;
}

int ccrsa_sign_pkcs1v15(ccrsa_full_ctx_t k, const uint8_t *oid, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *sig)
{
	size_t bs = ccrsa_block_size(k);
	if (*siglen < bs) return INVALID_INPUT;
	uint8_t *em = malloc(bs);
	cc_unit *m = calloc(k->n, 8);
	int e = em && m ? ccrsa_emsa_pkcs1v15_encode(bs, em, dlen, digest, oid) : CCERR_INTERNAL;
	if (!e) e = ccn_read_uint(k->n, m, bs, em);
	if (!e) e = run(k, 1, m, siglen, sig);
	free(em);
	free(m);
	return e;
}
int ccrsa_sign_pkcs1v15_msg(ccrsa_full_ctx_t k, const struct ccdigest_info *di, size_t len, const void *msg, size_t *siglen, uint8_t *sig)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccrsa_sign_pkcs1v15(k, di->oid, di->output_size, md, siglen, sig);
}

int ccrsa_sign_pss(ccrsa_full_ctx_t k, const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t saltlen, struct ccrng_state *rng, size_t hlen,
	const uint8_t *hash, size_t *siglen, uint8_t *sig)
{
	size_t bits = k->bitlen, bs = ccrsa_block_size(k), embits = bits - 1, emlen = (embits + 7) / 8;
	uint8_t salt[64];
	if (bits < 512 || *siglen < bs || hlen != di->output_size || saltlen > sizeof salt) return INVALID_INPUT;
	uint8_t *em = calloc(1, emlen);
	cc_unit *m = calloc(k->n, 8);
	int e = em && m ? 0 : CCERR_INTERNAL;
	if (!e && saltlen) e = rng->generate(rng, saltlen, salt);
	if (!e) e = ccrsa_emsa_pss_encode(di, mgf, saltlen, salt, hlen, hash, embits, em);
	if (!e) e = ccn_read_uint(k->n, m, emlen, em);
	if (!e) e = run(k, 1, m, siglen, sig);
	cc_clear(sizeof salt, salt);
	free(em);
	free(m);
	return e;
}
int ccrsa_sign_pss_msg(ccrsa_full_ctx_t k, const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t saltlen, struct ccrng_state *rng, size_t len,
	const void *msg, size_t *siglen, uint8_t *sig)
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccrsa_sign_pss(k, di, mgf, saltlen, rng, di->output_size, md, siglen, sig);
}

/* what a good PSS check leaves in the caller's buffer */
const uint8_t CCRSA_PSS_FAULT_CANARY[16] = { 0xef, 0x49, 0xba, 0x59, 0x22, 0xfe, 0x10, 0xdd, 0x84, 0x4f, 0x24, 0xd6, 0xad, 0xc0, 0xa9, 0x93 };

int ccrsa_verify_pss_digest(ccrsa_pub_ctx_t k, const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t hlen, const uint8_t *hash,
	size_t siglen, const uint8_t *sig, size_t saltlen, uint8_t canary[16])
{
	size_t bs = ccrsa_block_size(k), embits = k->bitlen - 1, emlen = (embits + 7) / 8;
	if (canary) cc_clear(16, canary);
	if (siglen > bs || hlen != di->output_size) return INVALID_INPUT;
	cc_unit *s = calloc(2 * k->n, 8), *m = s + k->n;
	uint8_t *em = malloc(emlen);
	int e = s && em ? ccn_read_uint(k->n, s, siglen, sig) : CCERR_INTERNAL;
	if (!e) e = ccrsa_pub_crypt(k, m, s);
	if (!e) {
		if (ccn_write_uint_size(k->n, m) > emlen) e = -146;
		else {
			ccn_write_uint_padded(k->n, m, emlen, em);
			e = ccrsa_emsa_pss_decode(di, mgf, saltlen, hlen, hash, embits, em) ? -146 : 0;
		}
	}
	if (!e && canary) memcpy(canary, CCRSA_PSS_FAULT_CANARY, 16);
	free(s);
	free(em);
	return e;
}
int ccrsa_verify_pss_msg(ccrsa_pub_ctx_t k, const struct ccdigest_info *di, const struct ccdigest_info *mgf, size_t len, const void *msg,
	size_t siglen, const uint8_t *sig, size_t saltlen, uint8_t canary[16])
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccrsa_verify_pss_digest(k, di, mgf, di->output_size, md, siglen, sig, saltlen, canary);
}
int ccrsa_verify_pkcs1v15_msg(ccrsa_pub_ctx_t k, const struct ccdigest_info *di, size_t len, const void *msg, size_t siglen, const uint8_t *sig, uint8_t canary[16])
{
	uint8_t md[64];
	ccdigest(di, len, msg, md);
	return ccrsa_verify_pkcs1v15_digest(k, di->oid, di->output_size, md, siglen, sig, canary);
}

int ccrsa_encrypt_eme_pkcs1v15(ccrsa_pub_ctx_t k, struct ccrng_state *rng, size_t *rlen, uint8_t *r, size_t slen, const uint8_t *s)
{
	size_t bs = ccrsa_block_size(k);
	if (*rlen < bs) return INVALID_INPUT;
	cc_unit *m = calloc(k->n, 8);
	int e = m ? ccrsa_eme_pkcs1v15_encode(rng, bs, m, slen, s) : CCERR_INTERNAL;
	if (!e) e = run(k, 0, m, rlen, r);
	free(m);
	return e;
}
int ccrsa_encrypt_oaep(ccrsa_pub_ctx_t k, const struct ccdigest_info *di, struct ccrng_state *rng, size_t *rlen, uint8_t *r, size_t slen, const uint8_t *s,
	size_t label_len, const void *label)
{
	size_t bs = ccrsa_block_size(k);
	if (*rlen < bs) return INVALID_INPUT;
	cc_unit *m = calloc(k->n, 8);
	int e = m ? pear_cc_oaep_encode(di, rng, bs, m, slen, s, label_len, label) : CCERR_INTERNAL;
	if (!e) e = run(k, 0, m, rlen, r);
	free(m);
	return e;
}
static int private_block(ccrsa_full_ctx_t k, size_t clen, const uint8_t *c, cc_unit **m)
{
	if (clen != ccrsa_block_size(k)) return INVALID_INPUT;
	cc_unit *s = calloc(2 * k->n, 8);
	if (!s) return CCERR_INTERNAL;
	int e = ccn_read_uint(k->n, s, clen, c);
	if (!e) e = ccrsa_priv_crypt(k, s + k->n, s);
	if (e) free(s);
	else *m = s;
	return e;
}
int ccrsa_decrypt_eme_pkcs1v15(ccrsa_full_ctx_t k, size_t *rlen, uint8_t *r, size_t clen, const uint8_t *c)
{
	cc_unit *s;
	int e = private_block(k, clen, c, &s);
	if (e) return e;
	e = ccrsa_eme_pkcs1v15_decode_safe(k, rlen, r, clen, s + k->n);
	free(s);
	return e;
}
int ccrsa_decrypt_oaep(ccrsa_full_ctx_t k, const struct ccdigest_info *di, size_t *rlen, uint8_t *r, size_t clen, const uint8_t *c, size_t label_len, const void *label)
{
	cc_unit *s;
	int e = private_block(k, clen, c, &s);
	if (e) return e;
	e = pear_cc_oaep_decode(di, rlen, r, clen, s + k->n, label_len, label);
	free(s);
	return e;
}
int ccrsa_oaep_encode_parameter(const struct ccdigest_info *di, struct ccrng_state *rng, size_t rsize, cc_unit *r, size_t mlen, const uint8_t *m, size_t label_len, const void *label)
{
	return pear_cc_oaep_encode(di, rng, rsize, r, mlen, m, label_len, label);
}
int ccrsa_oaep_decode_parameter(const struct ccdigest_info *di, size_t *rlen, uint8_t *r, size_t clen, cc_unit *c, size_t label_len, const void *label)
{
	return pear_cc_oaep_decode(di, rlen, r, clen, c, label_len, label);
}

/* ---- small things about a key ---- */
void *ccrsa_block_start(size_t len, uint8_t *p, int clear)
{
	size_t pad = ((len + 7) & ~(size_t)7) - len;
	if (clear) cc_clear(pad, p);
	return p + pad;
}
size_t ccrsa_n_from_size(size_t size) { return (size + 7) / 8; }
size_t ccrsa_sizeof_n_from_size(size_t size) { return (size + 7) & ~(size_t)7; }
size_t ccrsa_pubkeylength(ccrsa_pub_ctx_t k) { return k->bitlen; }
int ccrsa_init_pub(ccrsa_pub_ctx_t k, const cc_unit *mod, const cc_unit *e)
{
	size_t n = k->n, len = ccn_write_uint_size(n, mod), elen = ccn_write_uint_size(n, e);
	uint8_t *b = malloc(2 * 8 * n);
	if (!b) return CCERR_INTERNAL;
	ccn_write_uint(n, mod, len, b);
	ccn_write_uint(n, e, elen, b + 8 * n);
	int rc = ccrsa_make_pub(k, elen, b + 8 * n, len, b);
	k->n = n;
	free(b);
	return rc;
}
/* one number out: *len is the room, then the bytes used */
static int number_out(size_t n, const cc_unit *s, uint8_t *out, size_t *len)
{
	size_t need = ccn_write_uint_size(n, s);
	if (need > *len) return -1;
	*len = need;
	ccn_write_uint(n, s, need, out);
	return 0;
}
int ccrsa_get_pubkey_components(ccrsa_pub_ctx_t k, uint8_t *mod, size_t *mod_len, uint8_t *e, size_t *e_len)
{
	int rc = number_out(k->n, rsa_N(k), mod, mod_len);
	return rc ? rc : number_out(k->n, rsa_e(k), e, e_len);
}
int ccrsa_get_fullkey_components(ccrsa_full_ctx_t k, uint8_t *mod, size_t *mod_len, uint8_t *d, size_t *d_len, uint8_t *p, size_t *p_len, uint8_t *q, size_t *q_len)
{
	const struct cczp *zp = rsa_zp(k), *zq = (const struct cczp *)((const cc_unit *)zp + 4 + 2 * zp->n);
	int rc = number_out(zp->n, zp->ccn, p, p_len);
	if (!rc) rc = number_out(zq->n, zq->ccn, q, q_len);
	if (!rc) rc = number_out(k->n, rsa_N(k), mod, mod_len);
	return rc ? rc : number_out(k->n, rsa_d(k), d, d_len);
}
int ccrsa_generate_key(size_t bits, ccrsa_full_ctx_t k, size_t elen, const void *e, struct ccrng_state *rng)
{
	return ccrsa_generate_fips186_key(bits, k, elen, e, rng, rng);
}

/* ---- DER of RSA keys (PKCS #1 and X.509), from where it starts in the caller's buffer ---- */
#define SEQUENCE 0x2000000000000010ull
static size_t sequence_bytes(const uint8_t *der, const uint8_t *end)
{
	const uint8_t *body_end = NULL;
	return ccder_decode_sequence_tl(&body_end, der, end) ? (size_t)(body_end - der) : 0;
}
const uint8_t *ccder_decode_rsa_pub(ccrsa_pub_ctx_t k, const uint8_t *der, const uint8_t *end)
{
	size_t len = sequence_bytes(der, end), n = k->n;
	if (!len || ccrsa_import_pub(k, len, der)) return NULL;
	return der + len;
}
/* the RSAPublicKey inside a SubjectPublicKeyInfo */
static const uint8_t *x509_key(const uint8_t *der, const uint8_t *end, const uint8_t **key_end)
{
	const uint8_t *outer, *alg_end, *oid, *bits_end;
	if (!(der = ccder_decode_sequence_tl(&outer, der, end))) return NULL;
	if (!(der = ccder_decode_sequence_tl(&alg_end, der, outer)) || !ccder_decode_oid(&oid, der, alg_end)) return NULL;
	if (!(der = ccder_decode_constructed_tl(3, &bits_end, alg_end, outer)) || der == bits_end) return NULL;
	*key_end = bits_end;
	return der + !*der;	/* the count of unused bits */
}
const uint8_t *ccder_decode_rsa_pub_x509(ccrsa_pub_ctx_t k, const uint8_t *der, const uint8_t *end)
{
	const uint8_t *key_end, *p = x509_key(der, end, &key_end);
	return p ? ccder_decode_rsa_pub(k, p, key_end) : NULL;
}
size_t ccder_decode_rsa_pub_x509_n(const uint8_t *der, const uint8_t *end)
{
	const uint8_t *key_end, *p = x509_key(der, end, &key_end);
	return p ? ccder_decode_rsa_pub_n(p, key_end) : 0;
}
const uint8_t *ccder_decode_rsa_priv(ccrsa_full_ctx_t k, const uint8_t *der, const uint8_t *end)
{
	size_t len = sequence_bytes(der, end);
	if (!len || ccrsa_import_priv(k, len, der)) return NULL;
	return der + len;
}
size_t ccder_decode_rsa_priv_n(const uint8_t *der, const uint8_t *end)
{
	size_t len = sequence_bytes(der, end);
	return len ? ccrsa_import_priv_n(len, der) : 0;
}
size_t ccder_encode_rsa_pub_size(ccrsa_pub_ctx_t k) { return ccrsa_export_pub_size(k); }
size_t ccder_encode_rsa_priv_size(ccrsa_full_ctx_t k) { return ccrsa_export_priv_size(k); }
uint8_t *ccder_encode_rsa_pub(ccrsa_pub_ctx_t k, uint8_t *der, uint8_t *end)
{
	size_t len = ccrsa_export_pub_size(k);
	return (size_t)(end - der) >= len && !ccrsa_export_pub(k, len, end - len) ? end - len : NULL;
}
uint8_t *ccder_encode_rsa_priv(ccrsa_full_ctx_t k, uint8_t *der, uint8_t *end)
{
	size_t len = ccrsa_export_priv_size(k);
	return (size_t)(end - der) >= len && !ccrsa_export_priv(k, len, end - len) ? end - len : NULL;
}
