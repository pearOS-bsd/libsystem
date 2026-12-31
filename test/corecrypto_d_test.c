/* SPDX-License-Identifier: BSD-2-Clause */
/* DER of EC private keys and DH parameters, DH accessors and imports: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
static void show(const char *name, long e, const void *p, size_t len)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < len; i++) h = (h ^ ((const uint8_t *)p)[i]) * 1099511628211ULL;
	printf("%s %ld %zu %016llx ", name, e, len, (unsigned long long)h);
	for (size_t i = 0; i < len && i < 16; i++) printf("%02x", ((const uint8_t *)p)[i]);
	printf("\n");
}
typedef struct { const uint8_t *oid; } oid_t_;
typedef struct { uint8_t *der, *end; } blob;
typedef struct { const uint8_t *der, *end; } rblob;
size_t ccder_sizeof_overflow(uint64_t, size_t, bool *), ccder_sizeof_implicit_raw_octet_string_overflow(uint64_t, size_t, bool *);
bool ccder_blob_decode_seqii_strict(rblob *, size_t, uint64_t *, uint64_t *);
size_t ccder_sizeof_eckey(size_t, oid_t_, size_t), ccder_encode_eckey_size(size_t, oid_t_, size_t);
uint8_t *ccder_encode_eckey(size_t, const uint8_t *, oid_t_, size_t, const uint8_t *, uint8_t *, uint8_t *);
bool ccder_blob_encode_eckey(blob *, size_t, const uint8_t *, oid_t_, size_t, const uint8_t *);
const uint8_t *ccder_decode_eckey(uint64_t *, size_t *, const uint8_t **, oid_t_ *, size_t *, const uint8_t **, const uint8_t *, const uint8_t *);
bool ccder_blob_decode_eckey(rblob *, uint64_t *, size_t *, const uint8_t **, oid_t_ *, size_t *, const uint8_t **, size_t *);
const void *ccdh_gp_rfc3526group14(void), *ccdh_gp_rfc5114_MODP_2048_256(void);
const uint64_t *ccdh_gp_prime(const void *), *ccdh_gp_g(const void *), *ccdh_gp_order(const void *);
size_t ccdh_gp_l(const void *), ccdh_gp_order_bitlen(const void *), ccder_encode_dhparams_size(const void *), ccder_decode_dhparam_n(const uint8_t *, const uint8_t *);
uint8_t *ccder_encode_dhparams(const void *, uint8_t *, uint8_t *);
int ccdh_import_full(const void *, size_t, const uint8_t *, size_t, const uint8_t *, void *), ccdh_import_priv(const void *, size_t, const uint8_t *, void *);
extern const struct di { size_t out, state, block, oidlen; } ccsha1_vng_intel_SupplementalSSE3_di, ccsha224_vng_intel_SupplementalSSE3_di, ccsha256_vng_intel_SupplementalSSE3_di;
void ccdigest(const void *, size_t, const void *, void *);
extern void *fipspost_trace_vtable;
int fipspost_post(uint32_t, const void *);

static uint8_t der[1024], k[80], pk[140], x[300], y[300], md[64];
static uint64_t key[200];

int main(void)
{
	printf("trace %d %d %d\n", fipspost_trace_vtable == 0, fipspost_post(4, 0), fipspost_trace_vtable == 0);
	setvbuf(stdout, NULL, _IONBF, 0);
	for (int i = 0; i < 80; i++) k[i] = (uint8_t)(i * 5 + 1);
	for (int i = 0; i < 140; i++) pk[i] = (uint8_t)(i * 7 + 3);
	for (int i = 0; i < 300; i++) x[i] = (uint8_t)(i * 3 + 2);
	static const uint8_t p256[] = { 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7 };
	for (int o = 0; o < 2; o++)
		for (int pl = 0; pl <= 65; pl += 65) {
			oid_t_ oid = { o ? p256 : NULL }, got;
			size_t l = ccder_sizeof_eckey(32, oid, pl);
			printf("size %zu %zu\n", l, ccder_encode_eckey_size(32, oid, pl));
			uint8_t *p = ccder_encode_eckey(32, k, oid, pl, pk, der, der + sizeof der);
			show("eckey", p ? der + sizeof der - p : -1, p, l);
			blob b = { der, der + sizeof der };
			int e = ccder_blob_encode_eckey(&b, 32, k, oid, pl, pk);
			show("blob", e, b.end, der + sizeof der - b.end);
			printf("short %d\n", ccder_encode_eckey(32, k, oid, pl, pk, der + sizeof der - l + 1, der + sizeof der) != NULL);
			p = ccder_encode_eckey(32, k, oid, pl, pk, der, der + sizeof der);
			uint64_t v = 9; size_t kl = 0, ql = 0; const uint8_t *kp = NULL, *qp = NULL;
			const uint8_t *r = ccder_decode_eckey(&v, &kl, &kp, &got, &ql, &qp, p, der + sizeof der);
			printf("dec %ld %llu %zu %ld %ld %zu %ld\n", r ? (long)(r - p) : -1, (unsigned long long)v, kl, kp ? (long)(kp - p) : -1, got.oid ? (long)(got.oid - p) : -1, ql, qp ? (long)(qp - p) : -1);
			rblob rb = { p, der + sizeof der };
			size_t qb = 0;
			e = ccder_blob_decode_eckey(&rb, &v, &kl, &kp, &got, &ql, &qp, &qb);
			printf("blobdec %d %ld %zu %zu %zu\n", e, (long)(rb.der - p), kl, ql, qb);
			printf("trunc %d\n", ccder_decode_eckey(&v, &kl, &kp, &got, &ql, &qp, p, der + sizeof der - 1) != NULL);
		}
	bool ov = false;
	size_t s = ccder_sizeof_overflow(4, 300, &ov); printf("ov %zu %d\n", s, ov);
	s = ccder_sizeof_overflow(4, (size_t)-3, &ov); printf("ov %zu %d\n", s, ov);
	s = ccder_sizeof_overflow(4, 3, &ov); printf("ov %zu %d\n", s, ov);
	ov = false; s = ccder_sizeof_implicit_raw_octet_string_overflow(4, 70000, &ov); printf("ov %zu %d\n", s, ov);
	static const uint8_t ii[] = { 0x30, 6, 2, 1, 5, 2, 1, 7 }, ij[] = { 0x30, 9, 2, 1, 5, 2, 1, 7, 2, 1, 1 };
	uint64_t a = 0, c = 0;
	rblob rb = { ii, ii + sizeof ii }; int e = ccder_blob_decode_seqii_strict(&rb, 1, &a, &c); printf("ii %d %llu %llu %ld\n", e, (unsigned long long)a, (unsigned long long)c, (long)(rb.der - ii));
	rblob rc = { ij, ij + sizeof ij }; printf("iii %d\n", ccder_blob_decode_seqii_strict(&rc, 1, &a, &c));
	const void *gps[] = { ccdh_gp_rfc3526group14(), ccdh_gp_rfc5114_MODP_2048_256() };
	for (int i = 0; i < 2; i++) {
		const void *gp = gps[i];
		printf("gp %zu %zu\n", ccdh_gp_l(gp), ccdh_gp_order_bitlen(gp));
		show("p", 0, ccdh_gp_prime(gp), 256); show("g", 0, ccdh_gp_g(gp), 256); show("q", 0, ccdh_gp_order(gp), 256);
		size_t l = ccder_encode_dhparams_size(gp);
		uint8_t *p = ccder_encode_dhparams(gp, der, der + sizeof der);
		show("dhparams", p ? der + sizeof der - p : -1, p, l);
		printf("n %zu\n", ccder_decode_dhparam_n(p, der + sizeof der));
		memset(key, 0, sizeof key);
		e = ccdh_import_priv(gp, 32, x, key); show("priv", e, key + 2, 512);
		memcpy(y, key + 2, 256);
		memset(key, 0, sizeof key);
		e = ccdh_import_full(gp, 32, x, 32, x + 40, key); show("full", e, key + 2, 512);
		memset(x, 0xff, 4);
		printf("big %d %d\n", ccdh_import_priv(gp, 256, x + 0, key), ccdh_import_priv(gp, 300, x, key));
		for (int j = 0; j < 4; j++) x[j] = (uint8_t)(j * 3 + 2);
	}
	const struct di *d[] = { &ccsha1_vng_intel_SupplementalSSE3_di, &ccsha224_vng_intel_SupplementalSSE3_di, &ccsha256_vng_intel_SupplementalSSE3_di };
	for (int i = 0; i < 3; i++) {
		printf("di %zu %zu %zu %zu\n", d[i]->out, d[i]->state, d[i]->block, d[i]->oidlen);
		ccdigest(d[i], 100, x, md); show("sha", 0, md, d[i]->out);
	}
	return 0;
}
