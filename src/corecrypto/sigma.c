/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * ccsigma: SIGMA-I over P-256 and SHA-256 in the three forms macOS has (MFi, MFi NVM, exclave pairing) and the exclave secure session.
 * The order of the transcripts, the labels and the salts are macOS 26.7.2's, observed in a running program (test/corecrypto_sigma_test.c compares).
 */
#include <stdlib.h>
#include <string.h>
#include "sigma.h"

#define BIG (-5)	/* a length larger than the buffer for it */

int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccnistkdf_ctr_cmac(const struct ccmode_cbc *, unsigned, size_t, const void *, size_t, const void *, size_t, const void *, size_t, size_t, void *);
int ccccm_one_shot(const struct ccmode_ccm *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, const void *, size_t, void *);

struct ccsigma_info {
	ccec_const_cp_t cp;
	ccec_full_ctx_t (*kex_ctx)(struct ccsigma_ctx *);
	ccec_pub_ctx_t (*peer_kex_ctx)(struct ccsigma_ctx *);
	ccec_const_cp_t sign_cp;
	const struct ccdigest_info *di;
	size_t sig_size;
	ccec_full_ctx_t (*sign_ctx)(struct ccsigma_ctx *);
	ccec_pub_ctx_t (*peer_sign_ctx)(struct ccsigma_ctx *);
	size_t nkeys;
	const size_t *key_sizes;
	size_t keys_total;
	uint8_t *(*keys)(struct ccsigma_ctx *);
	int (*derive)(struct ccsigma_ctx *, size_t, const uint8_t *, size_t, const void *);
	size_t mac_len;
	int (*mac)(struct ccsigma_ctx *, size_t, const void *, size_t, const void *, uint8_t *);
	size_t mac_key[2];	/* which derived key makes the initiator's and the responder's identity MAC */
	int (*mac_and_digest)(struct ccsigma_ctx *, int, size_t, const void *, uint8_t *);
	size_t tag_len;
	int (*seal)(struct ccsigma_ctx *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, uint8_t *);
	int (*open)(struct ccsigma_ctx *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, const uint8_t *);
	void (*next_iv)(size_t, uint8_t *);
	void (*clear)(struct ccsigma_ctx *);
	const uint8_t *salt;
	size_t salt_len;
	const char *kdf_label;	/* MFi: the SP 800-108 label */
	size_t kdf_label_len;
	const char *kdf_context;	/* starts the context (exclave: the HKDF info) before the two key shares */
	size_t kdf_context_len;
	const char *sign_prefix;
	size_t sign_prefix_len;
};

struct ccsigma_ctx {
	const struct ccsigma_info *info;
	int role;
	ccsigma_sign_fn sign;
	void *sign_arg;
	uint8_t kex[0x90], peer_kex[0x70], sign_key[0x90], peer_sign[0x70];
	uint8_t keys[];
};

static ccec_full_ctx_t kex_ctx(struct ccsigma_ctx *c) { return (void *)c->kex; }
static ccec_pub_ctx_t peer_kex_ctx(struct ccsigma_ctx *c) { return (void *)c->peer_kex; }
static ccec_full_ctx_t sign_ctx(struct ccsigma_ctx *c) { return (void *)c->sign_key; }
static ccec_pub_ctx_t peer_sign_ctx(struct ccsigma_ctx *c) { return (void *)c->peer_sign; }
static uint8_t *keys(struct ccsigma_ctx *c) { return c->keys; }

ccec_full_ctx_t ccsigma_kex_init_ctx(struct ccsigma_ctx *c) { return c->role ? c->info->peer_kex_ctx(c) : c->info->kex_ctx(c); }
ccec_full_ctx_t ccsigma_kex_resp_ctx(struct ccsigma_ctx *c) { return c->role != 1 ? c->info->peer_kex_ctx(c) : c->info->kex_ctx(c); }
int ccsigma_peer_role(const struct ccsigma_ctx *c) { return c->role == 0; }

static uint8_t *key_at(struct ccsigma_ctx *c, size_t i)
{
	uint8_t *p = c->info->keys(c);
	for (size_t j = 0; j < i; j++) p += c->info->key_sizes[j];
	return p;
}

/* the two key shares, compressed, initiator's first */
static int shares(struct ccsigma_ctx *c, uint8_t *out)
{
	size_t n = ccec_compressed_x962_export_pub_size(c->info->cp);
	int e = ccec_compressed_x962_export_pub(ccsigma_kex_init_ctx(c), out);
	return e ? e : ccec_compressed_x962_export_pub(ccsigma_kex_resp_ctx(c), out + n);
}

/* context || init share || responder share || extra, at most 256 bytes */
static int kdf_context(struct ccsigma_ctx *c, size_t extra_len, const void *extra, uint8_t out[0x100], size_t *len)
{
	const struct ccsigma_info *in = c->info;
	size_t n = ccec_compressed_x962_export_pub_size(in->cp);
	if (extra_len > 0x100 || in->kdf_context_len + 2 * n + extra_len > 0x100) return CCERR_PARAMETER;
	*len = in->kdf_context_len + 2 * n + extra_len;
	memcpy(out, in->kdf_context, in->kdf_context_len);
	int e = shares(c, out + in->kdf_context_len);
	if (!e && extra_len) memcpy(out + in->kdf_context_len + 2 * n, extra, extra_len);
	return e;
}

static int exclave_derive(struct ccsigma_ctx *c, size_t zlen, const uint8_t *z, size_t extra_len, const void *extra)
{
	const struct ccsigma_info *in = c->info;
	uint8_t ctx[0x100], prk[32];
	size_t n;
	int e = kdf_context(c, extra_len, extra, ctx, &n);
	if (!e) e = cchkdf_extract(in->di, in->salt_len, in->salt, zlen, z, prk);
	if (!e) e = cchkdf_expand(in->di, sizeof prk, prk, n, ctx, in->keys_total, in->keys(c));
	cc_clear(sizeof prk, prk);
	return e;
}

static int mfi_derive(struct ccsigma_ctx *c, size_t zlen, const uint8_t *z, size_t extra_len, const void *extra)
{
	const struct ccsigma_info *in = c->info;
	uint8_t ctx[0x100], kdk[16];
	size_t n;
	int e = kdf_context(c, extra_len, extra, ctx, &n);
	if (!e) e = cccmac_one_shot_generate(ccaes_cbc_encrypt_mode(), in->salt_len, in->salt, zlen, z, sizeof kdk, kdk);
	if (!e) e = ccnistkdf_ctr_cmac(ccaes_cbc_encrypt_mode(), 32, sizeof kdk, kdk, in->kdf_label_len, in->kdf_label, n, ctx, in->keys_total, 4, in->keys(c));
	cc_clear(sizeof kdk, kdk);
	return e;
}

static int exclave_mac(struct ccsigma_ctx *c, size_t klen, const void *key, size_t len, const void *data, uint8_t *mac)
{
	if (c->info->di->output_size != c->info->mac_len) return CCERR_PARAMETER;
	cchmac(c->info->di, klen, key, len, data, mac);
	return 0;
}
static int mfi_mac(struct ccsigma_ctx *c, size_t klen, const void *key, size_t len, const void *data, uint8_t *mac)
{
	return cccmac_one_shot_generate(ccaes_cbc_encrypt_mode(), klen, key, len, data, c->info->mac_len, mac);
}

int ccsigma_compute_mac(struct ccsigma_ctx *c, size_t i, size_t len, const void *data, uint8_t *mac)
{
	if (i >= c->info->nkeys) return CCERR_PARAMETER;
	return c->info->mac(c, c->info->key_sizes[i], key_at(c, i), len, data, mac);
}

/* H(prefix || init share || responder share || MAC(identity of `role`)): what that role signs */
static int mac_and_digest(struct ccsigma_ctx *c, int role, size_t id_len, const void *id, uint8_t *digest)
{
	const struct ccsigma_info *in = c->info;
	const struct ccdigest_info *di = in->di;
	size_t n = ccec_compressed_x962_export_pub_size(in->cp);
	uint8_t share[2 * 33], mac[64];
	if (n > 33) return BIG;
	uint64_t state[(8 + di->state_size + di->block_size + 4 + 7) / 8];
	int e = shares(c, share);
	if (!e) e = ccsigma_compute_mac(c, in->mac_key[role], id_len, id, mac);
	if (e) return e;
	ccdigest_init(di, (void *)state);
	ccdigest_update(di, (void *)state, in->sign_prefix_len, in->sign_prefix);
	ccdigest_update(di, (void *)state, 2 * n, share);
	ccdigest_update(di, (void *)state, in->mac_len, mac);
	di->final(di, (void *)state, digest);
	return 0;
}

static int ccm_seal(struct ccsigma_ctx *c, size_t klen, const void *key, size_t ivlen, const void *iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag)
{
	return ccccm_one_shot(ccaes_ccm_encrypt_mode(), klen, key, ivlen, iv, len, in, out, aad_len, aad, c->info->tag_len, tag);
}
static int ccm_open(struct ccsigma_ctx *c, size_t klen, const void *key, size_t ivlen, const void *iv, size_t aad_len, const void *aad, size_t len, const void *in, void *out,
	const uint8_t *tag)
{
	uint8_t t[16];
	size_t tl = c->info->tag_len;
	if (tl > sizeof t) return BIG;
	int e = ccccm_one_shot(ccaes_ccm_decrypt_mode(), klen, key, ivlen, iv, len, in, out, aad_len, aad, tl, t);
	return e ? e : cc_cmp_safe(tl, t, tag) ? -2 : 0;
}
/* the IV as one big-endian number, plus 1 */
static void next_iv(size_t len, uint8_t *iv)
{
	while (len && !++iv[--len])
		;
}
static void exclave_clear(struct ccsigma_ctx *c) { cc_clear(0x330, c); }
static void mfi_clear(struct ccsigma_ctx *c) { cc_clear(0x2f0, c); }

static const size_t exclave_sizes[] = { 32, 12, 32, 12, 32, 32, 32, 12, 32, 12, 32 };
static const size_t mfi_sizes[] = { 16, 12, 16, 16, 12, 16, 12, 16, 12, 16, 16, 12, 16, 12 };
static const size_t nvm_sizes[] = { 16, 12, 16, 0, 0, 16, 12, 16, 12, 16, 0, 0, 16, 12 };
static const uint8_t exclave_salt[] = { 0x97, 0xdb, 0x43, 0x68, 0xee, 0xf3, 0x28, 0x42, 0x48, 0xff, 0x80, 0x61, 0xdc, 0xd4, 0xb4, 0x70,
	0x80, 0x47, 0x86, 0x24, 0xd4, 0x4e, 0x6c, 0xff, 0x6a, 0xe5, 0x31, 0xb4, 0x3b, 0x3f, 0x8b, 0xfe };
static const uint8_t mfi_salt[] = { 0xb6, 0x3f, 0xd4, 0x30, 0x48, 0x2f, 0x6d, 0x50, 0x62, 0x41, 0x99, 0xe9, 0x88, 0x81, 0xb1, 0xf6 };
static const uint8_t nvm_salt[] = { 0x04, 0x2b, 0x29, 0x81, 0xa1, 0x87, 0xcb, 0x0d, 0x72, 0x90, 0x76, 0x1b, 0x33, 0xe5, 0x84, 0x0e };

#define LIT(s) s, sizeof s - 1
static void common(struct ccsigma_info *i)
{
	i->cp = i->sign_cp = ccec_cp_256();
	i->di = ccsha256_di();
	i->sig_size = 64;
	i->kex_ctx = kex_ctx; i->peer_kex_ctx = peer_kex_ctx; i->sign_ctx = sign_ctx; i->peer_sign_ctx = peer_sign_ctx;
	i->keys = keys;
	i->next_iv = next_iv;
	i->seal = ccm_seal; i->open = ccm_open; i->tag_len = 16;
	i->mac_and_digest = mac_and_digest;
}
const struct ccsigma_info *ccsigma_exclave_pairing_info(void)
{
	static struct ccsigma_info i;
	common(&i);
	i.nkeys = 11; i.key_sizes = exclave_sizes; i.keys_total = 0x110;
	i.derive = exclave_derive; i.mac = exclave_mac; i.mac_len = 32; i.mac_key[0] = 4; i.mac_key[1] = 5; i.clear = exclave_clear;
	i.salt = exclave_salt; i.salt_len = sizeof exclave_salt;
	i.kdf_context = "Exclave Pairing v1 SIGMA KDF"; i.kdf_context_len = 28;
	i.sign_prefix = "Exclave Pairing v1 SIGMA Sign"; i.sign_prefix_len = 29;
	return &i;
}
static void mfi(struct ccsigma_info *i)
{
	common(i);
	i->nkeys = 14;
	i->derive = mfi_derive; i->mac = mfi_mac; i->mac_len = 16; i->mac_key[0] = 9; i->mac_key[1] = 2; i->clear = mfi_clear;
}
const struct ccsigma_info *ccsigma_mfi_info(void)
{
	static struct ccsigma_info i;
	mfi(&i);
	i.key_sizes = mfi_sizes; i.keys_total = 0xc8;
	i.salt = mfi_salt; i.salt_len = sizeof mfi_salt;
	i.kdf_label = "MFi 4.0 SIGMA-I Authentication Key Expansion"; i.kdf_label_len = 44;
	i.kdf_context = "\1"; i.kdf_context_len = 1; i.sign_prefix = "\1"; i.sign_prefix_len = 1;
	return &i;
}
const struct ccsigma_info *ccsigma_mfi_nvm_info(void)
{
	static struct ccsigma_info i;
	mfi(&i);
	i.key_sizes = nvm_sizes; i.keys_total = 0x90;
	i.salt = nvm_salt; i.salt_len = sizeof nvm_salt;
	i.kdf_label = "MFi 4.0 NVM Authentication Key Expansion"; i.kdf_label_len = 40;
	i.kdf_context = "\2"; i.kdf_context_len = 1; i.sign_prefix = "\2"; i.sign_prefix_len = 1;
	return &i;
}

int ccsigma_init(const struct ccsigma_info *info, struct ccsigma_ctx *c, int role, struct ccrng_state *rng)
{
	c->info = info;
	c->role = role;
	return ccec_generate_key_fips(info->cp, rng, info->kex_ctx(c));
}

int ccsigma_export_key_share(struct ccsigma_ctx *c, size_t *len, uint8_t *out)
{
	size_t n = ccec_compressed_x962_export_pub_size(c->info->cp);
	int e = CCERR_PARAMETER;
	if (*len >= n) {
		*len = n;
		e = ccec_compressed_x962_export_pub(c->info->kex_ctx(c), out);
	}
	if (e) cc_clear(*len, out);
	return e;
}
int ccsigma_import_peer_key_share(struct ccsigma_ctx *c, size_t len, const uint8_t *in)
{
	return ccec_compressed_x962_import_pub(c->info->cp, len, in, c->info->peer_kex_ctx(c));
}
int ccsigma_import_peer_verification_key(struct ccsigma_ctx *c, size_t len, const uint8_t *in)
{
	return ccec_x963_import_pub(c->info->sign_cp, len, in, c->info->peer_sign_ctx(c));
}

static int sign_internal(void *arg, size_t dlen, const uint8_t *digest, size_t *siglen, uint8_t *sig, struct ccrng_state *rng)
{
	struct ccsigma_ctx *c = arg;
	if (*siglen < c->info->sig_size) return CCERR_PARAMETER;
	*siglen = c->info->sig_size;
	ccec_full_ctx_t key = c->info->sign_ctx(c);
	return ccec_sign_composite(key, dlen, digest, sig, sig + ccec_signature_r_s_size(key), rng);
}
int ccsigma_import_signing_key(struct ccsigma_ctx *c, size_t len, const uint8_t *in)
{
	int e = ccec_x963_import_priv(c->info->sign_cp, len, in, c->info->sign_ctx(c));
	if (!e) {
		c->sign = sign_internal;
		c->sign_arg = c;
	}
	return e;
}
int ccsigma_set_signing_function(struct ccsigma_ctx *c, ccsigma_sign_fn fn, void *arg)
{
	c->sign = fn;
	c->sign_arg = arg;
	return 0;
}

int ccsigma_derive_session_keys(struct ccsigma_ctx *c, size_t extra_len, const void *extra, struct ccrng_state *rng)
{
	size_t n = (cczp_bitlen(c->info->cp) + 7) / 8;
	uint8_t z[32];
	if (n > sizeof z) return BIG;
	int e = ccecdh_compute_shared_secret(c->info->kex_ctx(c), c->info->peer_kex_ctx(c), &n, z, rng);
	if (!e) e = c->info->derive(c, n, z, extra_len, extra);
	cc_clear(sizeof z, z);
	return e;
}

int ccsigma_sign(struct ccsigma_ctx *c, uint8_t *sig, size_t id_len, const void *id, struct ccrng_state *rng)
{
	uint8_t md[64];
	size_t dlen = c->info->di->output_size, siglen;
	if (dlen > sizeof md) return BIG;
	int e = c->info->mac_and_digest(c, c->role, id_len, id, md);
	if (e) return e;
	siglen = c->info->sig_size;
	return c->sign(c->sign_arg, dlen, md, &siglen, sig, rng);
}
int ccsigma_verify(struct ccsigma_ctx *c, const uint8_t *sig, size_t id_len, const void *id)
{
	uint8_t md[64];
	size_t dlen = c->info->di->output_size;
	if (dlen > sizeof md) return BIG;
	int e = c->info->mac_and_digest(c, c->role == 0, id_len, id, md);
	if (e) return e;
	ccec_pub_ctx_t key = c->info->peer_sign_ctx(c);
	return ccec_verify_composite_digest(key, dlen, md, sig, sig + ccec_signature_r_s_size(key), NULL);
}

int ccsigma_seal(struct ccsigma_ctx *c, size_t k, size_t v, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag)
{
	const struct ccsigma_info *i = c->info;
	if (k >= i->nkeys || v >= i->nkeys) return CCERR_PARAMETER;
	uint8_t *iv = key_at(c, v);
	int e = i->seal(c, i->key_sizes[k], key_at(c, k), i->key_sizes[v], iv, aad_len, aad, len, in, out, tag);
	if (!e) i->next_iv(i->key_sizes[v], iv);
	return e;
}
int ccsigma_open(struct ccsigma_ctx *c, size_t k, size_t v, size_t aad_len, const void *aad, size_t len, const void *in, void *out, const uint8_t *tag)
{
	const struct ccsigma_info *i = c->info;
	uint8_t t[16];
	if (i->tag_len > sizeof t) return BIG;
	if (k >= i->nkeys || v >= i->nkeys) return CCERR_PARAMETER;
	uint8_t *iv = key_at(c, v);
	memcpy(t, tag, i->tag_len);
	int e = i->open(c, i->key_sizes[k], key_at(c, k), i->key_sizes[v], iv, aad_len, aad, len, in, out, t);
	if (!e) i->next_iv(i->key_sizes[v], iv);
	return e;
}
int ccsigma_clear_key(struct ccsigma_ctx *c, size_t i)
{
	if (i >= c->info->nkeys) return CCERR_PARAMETER;
	cc_clear(c->info->key_sizes[i], key_at(c, i));
	return 0;
}
void ccsigma_clear(struct ccsigma_ctx *c) { c->info->clear(c); }

/* ---- the secure session of the exclave pairing: AES-256-CCM, nonce = IV xor the sequence number ---- */
struct ccsigma_session {
	const struct ccsigma_session_info *info;
	int role;	/* 0 seals, 1 opens */
	uint8_t key[32], iv[12];
	uint64_t seqnum;
};
struct ccsigma_session_info {
	const struct ccdigest_info *di;
	size_t tag_len;
	int (*seal)(struct ccsigma_session *, size_t, const void *, size_t, const void *, void *, uint8_t *);
	int (*open)(struct ccsigma_session *, size_t, const void *, size_t, const void *, void *, const uint8_t *, uint64_t);
	uint64_t (*get_seqnum)(const struct ccsigma_session *);
	void (*set_seqnum)(struct ccsigma_session *, uint64_t);
	void (*advance)(struct ccsigma_session *);
	int (*duplex_init)(int, size_t, const void *, size_t, const void *, struct ccsigma_session *, struct ccsigma_session *);
	int (*import)(struct ccsigma_session *, const uint8_t *);
	size_t (*serialized)(const struct ccsigma_session *);
	int (*export)(const struct ccsigma_session *, uint8_t *);
	void (*clear)(struct ccsigma_session *);
};

static void nonce(const struct ccsigma_session *s, uint64_t seq, uint8_t n[12])
{
	for (int i = 0; i < 12; i++) n[i] = s->iv[i] ^ (i < 4 ? 0 : (uint8_t)(seq >> (8 * (11 - i))));
}
static int session_seal(struct ccsigma_session *s, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag)
{
	uint8_t n[12];
	if (s->seqnum == UINT64_MAX) return -12;
	nonce(s, s->seqnum, n);
	return ccccm_one_shot(ccaes_ccm_encrypt_mode(), sizeof s->key, s->key, sizeof n, n, len, in, out, aad_len, aad, 16, tag);
}
static int session_open(struct ccsigma_session *s, size_t aad_len, const void *aad, size_t len, const void *in, void *out, const uint8_t *tag, uint64_t seq)
{
	uint8_t n[12], t[16];
	if (seq == UINT64_MAX) return -12;
	nonce(s, seq, n);
	if (s->info->tag_len > sizeof t) return BIG;
	int e = ccccm_one_shot(ccaes_ccm_decrypt_mode(), sizeof s->key, s->key, sizeof n, n, len, in, out, aad_len, aad, sizeof t, t);
	return e ? e : cc_cmp_safe(s->info->tag_len, t, tag) ? -2 : 0;
}
static uint64_t get_seqnum(const struct ccsigma_session *s) { return s->seqnum; }
static void set_seqnum(struct ccsigma_session *s, uint64_t v) { s->seqnum = v; }
static void advance(struct ccsigma_session *s) { s->seqnum++; }

/* HKDF(traffic key, "ep i|r traffic\0" || context) = key || IV */
static int session_derive(struct ccsigma_session *s, size_t klen, const void *key, const char label[13], size_t ctx_len, const void *ctx)
{
	uint8_t prk[32], info[32], okm[44];
	if (klen != 32 || ctx_len > 0x13) return CCERR_PARAMETER;
	memcpy(info, label, 13);
	if (ctx_len) memcpy(info + 13, ctx, ctx_len);
	int e = cchkdf_extract(s->info->di, 0, NULL, klen, key, prk);
	if (!e) e = cchkdf_expand(s->info->di, sizeof prk, prk, 13 + ctx_len, info, sizeof okm, okm);
	if (!e) {
		memcpy(s->key, okm, 32);
		memcpy(s->iv, okm + 32, 12);
		s->seqnum = 0;
	}
	cc_clear(sizeof prk, prk);
	cc_clear(sizeof okm, okm);
	return e;
}
static int duplex_init(int role, size_t klen, const void *key, size_t ctx_len, const void *ctx, struct ccsigma_session *send, struct ccsigma_session *recv)
{
	if (ctx_len > 0x13 || (role != 0 && role != 1)) return CCERR_PARAMETER;
	int e = session_derive(send, klen, key, role ? "ep r traffic" : "ep i traffic", ctx_len, ctx);
	return e ? e : session_derive(recv, klen, key, role ? "ep i traffic" : "ep r traffic", ctx_len, ctx);
}
/* version 1, role, key, IV, sequence number big-endian: 54 bytes */
static int session_import(struct ccsigma_session *s, const uint8_t *in)
{
	if (in[0] != 1 || in[1] > 1) return CCERR_PARAMETER;
	s->role = in[1];
	memcpy(s->key, in + 2, 32);
	memcpy(s->iv, in + 34, 12);
	s->seqnum = 0;
	for (int i = 0; i < 8; i++) s->seqnum = s->seqnum << 8 | in[46 + i];
	return 0;
}
static size_t serialized(const struct ccsigma_session *s) { (void)s; return 54; }
static int session_export(const struct ccsigma_session *s, uint8_t *out)
{
	out[0] = 1;
	out[1] = (uint8_t)s->role;
	memcpy(out + 2, s->key, 32);
	memcpy(out + 34, s->iv, 12);
	for (int i = 0; i < 8; i++) out[46 + i] = (uint8_t)(s->seqnum >> (8 * (7 - i)));
	return 0;
}
static void session_clear(struct ccsigma_session *s) { cc_clear(sizeof *s, s); }

const struct ccsigma_session_info *ccsigma_exclave_pairing_session_info(void)
{
	static struct ccsigma_session_info i = { NULL, 16, session_seal, session_open, get_seqnum, set_seqnum, advance, duplex_init,
		session_import, serialized, session_export, session_clear };
	i.di = ccsha256_di();
	return &i;
}

int ccsigma_session_init(struct ccsigma_ctx *c, size_t k, size_t ctx_len, const void *ctx, const struct ccsigma_session_info *info,
	struct ccsigma_session *send, struct ccsigma_session *recv)
{
	if (k >= c->info->nkeys) return CCERR_PARAMETER;
	send->info = recv->info = info;
	send->role = 0;
	recv->role = 1;
	return info->duplex_init(c->role, c->info->key_sizes[k], key_at(c, k), ctx_len, ctx, send, recv);
}
int ccsigma_session_seal(struct ccsigma_session *s, size_t aad_len, const void *aad, size_t len, const void *in, void *out, uint8_t *tag, uint64_t *seqnum)
{
	if (s->role != 0) return -86;
	int e = s->info->seal(s, aad_len, aad, len, in, out, tag);
	if (e) {
		if (out) cc_clear(len, out);
		if (tag) cc_clear(s->info->tag_len, tag);
		return e;
	}
	*seqnum = s->info->get_seqnum(s);
	s->info->advance(s);
	return 0;
}
int ccsigma_session_open(struct ccsigma_session *s, size_t aad_len, const void *aad, size_t len, const void *in, void *out, const uint8_t *tag, uint64_t seqnum)
{
	if (s->role != 1) return -86;
	if (seqnum < s->info->get_seqnum(s)) return CCERR_PARAMETER;
	int e = s->info->open(s, aad_len, aad, len, in, out, tag, seqnum);
	if (e) {
		if (out) cc_clear(len, out);
		return e;
	}
	if (seqnum > s->info->get_seqnum(s)) s->info->set_seqnum(s, seqnum);
	s->info->advance(s);
	return 0;
}
int ccsigma_session_export(struct ccsigma_session *s, size_t len, uint8_t *out)
{
	return len < s->info->serialized(s) ? CCERR_PARAMETER : s->info->export(s, out);
}
int ccsigma_session_import(const struct ccsigma_session_info *info, struct ccsigma_session *s, size_t len, const uint8_t *in)
{
	if (len < info->serialized(s)) return CCERR_PARAMETER;
	s->info = info;
	return info->import(s, in);
}
void ccsigma_session_clear(struct ccsigma_session *s) { s->info->clear(s); }
