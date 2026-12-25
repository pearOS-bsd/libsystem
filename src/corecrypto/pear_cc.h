/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * The part of corecrypto's ABI that pearOS's libcorecrypto implements.  Written for pearOS: no Apple corecrypto source or header is used.  The structure layouts
 * are the ones callers depend on; they were measured on macOS 26.7.2 (test/corecrypto_probe.c) and follow from the public callers (CommonCrypto, Security, APSL).
 */
#ifndef PEAR_CC_H
#define PEAR_CC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t cc_unit;
typedef size_t cc_size;
enum { CCERR_OK = 0, CCERR_PARAMETER = -7, CCERR_INTERNAL = -73, CCERR_CALL_SEQUENCE = -76, CCERR_INTEGRITY = -69, CCERR_OUT_OF_ENTROPY = -68 };

void cc_clear(size_t len, void *dst);
int cc_cmp_safe(size_t num, const void *a, const void *b);	/* 0: equal */

struct ccrng_state { int (*generate)(struct ccrng_state *rng, size_t outlen, void *out); };
struct ccrng_state *ccrng(int *error);
int ccrng_uniform(struct ccrng_state *rng, uint64_t bound, uint64_t *rand);

/* ---- digests ----  context: uint64 nbits | state[state_size] | data[block_size] | uint32 num */
struct ccdigest_info {
	size_t output_size, state_size, block_size, oid_size;
	const unsigned char *oid;
	const void *initial_state;
	void (*compress)(void *state, size_t nblocks, const void *data);
	void (*final)(const struct ccdigest_info *di, void *ctx, unsigned char *digest);
	uint64_t impl;
};
typedef void *ccdigest_ctx_t;
#define CCDIGEST_MAX_STATE 200
#define CCDIGEST_MAX_BLOCK 168
#define ccdigest_ctx_size(state, block) (8 + (state) + (block) + 4)
#define ccdigest_di_size(di) ccdigest_ctx_size((di)->state_size, (di)->block_size)
#define ccdigest_nbits(di, c) (*(uint64_t *)(c))
#define ccdigest_state(di, c) ((unsigned char *)(c) + 8)
#define ccdigest_data(di, c) ((unsigned char *)(c) + 8 + (di)->state_size)
#define ccdigest_num(di, c) (*(uint32_t *)((unsigned char *)(c) + 8 + (di)->state_size + (di)->block_size))
#define ccdigest_di_decl(di, name) uint64_t name##_[(ccdigest_di_size(di) + 7) / 8]; void *name = name##_
#define CCDIGEST_MAX_CTX ((ccdigest_ctx_size(CCDIGEST_MAX_STATE, CCDIGEST_MAX_BLOCK) + 7) / 8)
void ccdigest_init(const struct ccdigest_info *di, ccdigest_ctx_t ctx);
void ccdigest_update(const struct ccdigest_info *di, ccdigest_ctx_t ctx, size_t len, const void *data);
void ccdigest(const struct ccdigest_info *di, size_t len, const void *data, void *digest);
static inline void ccdigest_final(const struct ccdigest_info *di, ccdigest_ctx_t ctx, void *digest) { di->final(di, ctx, digest); }

extern const struct ccdigest_info ccmd2_ltc_di, ccmd4_ltc_di, ccmd5_ltc_di, ccrmd160_ltc_di, ccsha1_eay_di, ccsha1_ltc_di, ccsha224_ltc_di, ccsha256_ltc_di, ccsha384_ltc_di,
	ccsha512_ltc_di, ccsha512_256_ltc_di;
const struct ccdigest_info *ccmd5_di(void), *ccsha1_di(void), *ccsha224_di(void), *ccsha256_di(void), *ccsha384_di(void), *ccsha512_di(void), *ccsha512_256_di(void),
	*ccsha3_224_di(void), *ccsha3_256_di(void), *ccsha3_384_di(void), *ccsha3_512_di(void);

/* ---- HMAC ----  context: a digest context (inner), then the outer state */
#define cchmac_ctx_size(di) (ccdigest_di_size(di) + (di)->state_size)
#define cchmac_di_decl(di, name) uint64_t name##_[(cchmac_ctx_size(di) + 7) / 8]; void *name = name##_
#define CCHMAC_MAX_CTX ((ccdigest_ctx_size(CCDIGEST_MAX_STATE, CCDIGEST_MAX_BLOCK) + CCDIGEST_MAX_STATE + 7) / 8)
void cchmac_init(const struct ccdigest_info *di, void *ctx, size_t key_len, const void *key);
void cchmac_update(const struct ccdigest_info *di, void *ctx, size_t len, const void *data);
void cchmac_final(const struct ccdigest_info *di, void *ctx, unsigned char *mac);
void cchmac(const struct ccdigest_info *di, size_t key_len, const void *key, size_t data_len, const void *data, unsigned char *mac);

/* ---- block cipher modes ----  callers allocate mode->size bytes for a context and use the leading members; what follows the functions is private. */
struct pear_cipher;
struct ccmode_ecb { size_t size, block_size; int (*init)(const struct ccmode_ecb *, void *, size_t, const void *); int (*ecb)(const void *, size_t, const void *, void *); const struct pear_cipher *c; int dec; };
struct ccmode_cbc { size_t size, block_size; int (*init)(const struct ccmode_cbc *, void *, size_t, const void *); int (*cbc)(const void *, void *, size_t, const void *, void *); const struct pear_cipher *c; int dec; };
/* cfb, cfb8 and ofb */
struct ccmode_stream { size_t size, block_size; int (*init)(const struct ccmode_stream *, void *, size_t, const void *, const void *); int (*crypt)(void *, size_t, const void *, void *); const struct pear_cipher *c; int dec; };
struct ccmode_ctr { size_t size, block_size, ecb_block_size; int (*init)(const struct ccmode_ctr *, void *, size_t, const void *, const void *); int (*setctr)(const struct ccmode_ctr *, void *, const void *);
	int (*ctr)(void *, size_t, const void *, void *); const struct pear_cipher *c; };
struct ccmode_xts { size_t size, tweak_size, block_size; int (*init)(const struct ccmode_xts *, void *, size_t, const void *, const void *); void (*key_sched)(const struct ccmode_xts *, void *, size_t, const void *, const void *);
	int (*set_tweak)(const void *, void *, const void *); void *(*xts)(const void *, void *, size_t, const void *, void *); const struct pear_cipher *c; int dec; };
#define CCGCM_ENCRYPT 0x3e29db	/* the values of mode->encdec, as macOS has them */
#define CCGCM_DECRYPT 0x13337
struct ccmode_gcm { size_t size; int encdec; size_t block_size; int (*init)(const struct ccmode_gcm *, void *, size_t, const void *); int (*set_iv)(void *, size_t, const void *); int (*gmac)(void *, size_t, const void *);
	int (*gcm)(void *, size_t, const void *, void *); int (*finalize)(void *, size_t, void *); int (*reset)(void *); const struct pear_cipher *c; };
struct ccmode_ccm { size_t size, nonce_size, block_size; int (*init)(const struct ccmode_ccm *, void *, size_t, const void *); int (*set_iv)(void *, void *, size_t, const void *, size_t, size_t, size_t);
	int (*cbcmac)(void *, void *, size_t, const void *); int (*ccm)(void *, void *, size_t, const void *, void *); int (*finalize)(void *, void *, void *); int (*reset)(void *, void *); const struct pear_cipher *c; int encdec; };

#define MODE(T, name) const struct T *name(void)
MODE(ccmode_ecb, ccaes_ecb_encrypt_mode); MODE(ccmode_ecb, ccaes_ecb_decrypt_mode); MODE(ccmode_cbc, ccaes_cbc_encrypt_mode); MODE(ccmode_cbc, ccaes_cbc_decrypt_mode);
MODE(ccmode_ctr, ccaes_ctr_crypt_mode); MODE(ccmode_gcm, ccaes_gcm_encrypt_mode); MODE(ccmode_gcm, ccaes_gcm_decrypt_mode); MODE(ccmode_ccm, ccaes_ccm_encrypt_mode);
MODE(ccmode_ccm, ccaes_ccm_decrypt_mode); MODE(ccmode_xts, ccaes_xts_encrypt_mode); MODE(ccmode_xts, ccaes_xts_decrypt_mode);

struct ccrc4_info { size_t size; void (*init)(void *ctx, size_t key_len, const void *key); void (*crypt)(void *ctx, size_t nbytes, const void *in, void *out); };
extern const struct ccrc4_info ccrc4_eay;
const struct ccrc4_info *ccrc4(void);

/* ---- DER ---- */
typedef uint64_t ccder_tag;
typedef struct { uint8_t *der, *der_end; } ccder_blob;
typedef struct { const uint8_t *der, *der_end; } ccder_read_blob;

/* ---- big numbers: n words of 64 bits, least significant first ---- */
size_t ccn_bitlen(cc_size n, const cc_unit *s);
int ccn_cmpn(cc_size ns, const cc_unit *s, cc_size nt, const cc_unit *t);
int ccn_read_uint(cc_size n, cc_unit *r, size_t data_size, const uint8_t *data);
size_t ccn_write_uint_size(cc_size n, const cc_unit *s);
size_t ccn_write_uint_padded(cc_size n, const cc_unit *s, size_t out_size, uint8_t *out);
void ccn_write_uint(cc_size n, const cc_unit *s, size_t out_size, void *out);
size_t ccn_write_int_size(cc_size n, const cc_unit *s);
void ccn_write_int(cc_size n, const cc_unit *s, size_t out_size, void *out);
#endif
