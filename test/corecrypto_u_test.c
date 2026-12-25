/* SPDX-License-Identifier: BSD-2-Clause */
/* More of the elliptic curves: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <unistd.h>
#include "corecrypto_show.h"

typedef uint64_t key_t_[64];
typedef struct { const uint8_t *oid; } oid_t_;
const void *ccec_cp_192(void), *ccec_cp_224(void), *ccec_cp_256(void), *ccec_cp_384(void), *ccec_cp_521(void), *ccsha1_di(void), *ccsha256_di(void), *ccsha512_di(void);
int ccec_compact_generate_key(const void *, void *, void *), ccec_generate_key(const void *, void *, void *), ccec_export_pub(void *, void *), ccec_x963_export(int, void *, void *);
int ccec_sign_msg(void *, const void *, size_t, const void *, size_t *, uint8_t *, void *), ccec_sign_composite(void *, size_t, const uint8_t *, uint8_t *, uint8_t *, void *),
	ccec_sign_composite_msg(void *, const void *, size_t, const void *, uint8_t *, uint8_t *, void *), ccec_sign_composite_hedged(void *, size_t, const uint8_t *, uint8_t *, uint8_t *, void *),
	ccec_verify_digest(void *, size_t, const uint8_t *, size_t, const uint8_t *, uint8_t *), ccec_verify_msg(void *, const void *, size_t, const void *, size_t, const uint8_t *, uint8_t *),
	ccec_verify_composite_digest(void *, size_t, const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *),
	ccec_verify_composite_msg(void *, const void *, size_t, const void *, const uint8_t *, const uint8_t *, uint8_t *), ccec_extract_rs(void *, size_t, const uint8_t *, uint8_t *, uint8_t *);
size_t ccec_signature_r_s_size(void *), ccec_export_affine_point_size(const void *, int), ccec_diversify_min_entropy_len(const void *);
int ccec_projectify(const void *, uint64_t *, const uint64_t *, void *), ccec_affinify(const void *, uint64_t *, const uint64_t *), ccec_full_add(const void *, uint64_t *, const uint64_t *, const uint64_t *),
	ccec_full_sub(const void *, uint64_t *, const uint64_t *, const uint64_t *), ccec_export_affine_point(const void *, int, const uint64_t *, size_t *, uint8_t *),
	ccec_import_affine_point(const void *, int, size_t, const uint8_t *, uint64_t *), ccec_compact_export_pub(void *, void *);
_Bool ccec_is_compactable_pub(void *), ccec_validate_pub(void *), ccec_pairwise_consistency_check(void *, void *);
int ccec_raw_import_pub(const void *, size_t, const uint8_t *, void *), ccec_raw_import_priv_only(const void *, size_t, const uint8_t *, void *),
	ccec_get_pubkey_components(void *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *),
	ccec_get_fullkey_components(void *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *),
	ccecdh_generate_key(const void *, void *, void *), ccec_generate_scalar_fips_retry(const void *, void *, uint64_t *), ccec_generate_key_legacy(const void *, void *, void *);
void ccec_print_public_key(const char *, void *), ccec_print_full_key(const char *, void *);
size_t ccec_der_export_priv_size(void *, oid_t_, int), ccec_der_export_diversified_pub_size(void *, void *, uint32_t);
uint8_t *ccec_der_export_diversified_pub(void *, void *, uint32_t, size_t, uint8_t *);
int ccec_der_export_priv(void *, oid_t_, int, size_t, uint8_t *), ccec_der_import_diversified_pub(const void *, size_t, const uint8_t *, uint32_t *, void *, void *);
int ccec_diversify_pub(const void *, void *, size_t, const uint8_t *, void *, void *, void *), ccec_diversify_pub_twin(const void *, void *, size_t, const uint8_t *, void *, void *),
	ccec_diversify_priv_twin(const void *, void *, size_t, const uint8_t *, void *, void *);
extern const uint8_t CCEC_FAULT_CANARY[16];

static key_t_ a, b, c, d;
static uint64_t p[64], q[64], r[64], s[64];
static uint8_t out[1024], sig[256], md[64], rr[80], ss[80], ent[256], can[16];
static size_t n_;

static void key(const char *name, void *k, int full)
{
	memset(out, 0, 300);
	ccec_x963_export(full, out, k);
	show(name, full, out, 1 + (2 + full) * n_);
}

int main(void)
{
	start();
	dup2(1, 2);
	const void *cps[] = { ccec_cp_192(), ccec_cp_224(), ccec_cp_256(), ccec_cp_384(), ccec_cp_521() };
	size_t nb[] = { 24, 28, 32, 48, 66 };
	for (int i = 0; i < 256; i++) ent[i] = (uint8_t)(i * 13 + 5);
	for (int i = 0; i < 64; i++) md[i] = (uint8_t)(i * 5 + 1);
	show("canary", 0, CCEC_FAULT_CANARY, 16);
	for (int k = 0; k < 5; k++) {
		const void *cp = cps[k];
		seed = 1000 + k;
		size_t l = n_ = nb[k], sl = sizeof sig, w = (l + 7) / 8;
		printf("gen %d %d\n", ccec_generate_key(cp, &rng, a), ccec_generate_key(cp, &rng, b));
		key("a", a, 1); key("b", b, 1);
		printf("sign %d\n", ccec_sign_msg(a, ccsha256_di(), 100, ent, &sl, sig, &rng));
		memset(can, 0, 16);
		int e = ccec_verify_msg(a, ccsha256_di(), 100, ent, sl, sig, can);
		show("verify", e, can, 16);
		printf("verify bad %d %d %d\n", ccec_verify_msg(a, ccsha256_di(), 99, ent, sl, sig, can), ccec_verify_msg(a, ccsha256_di(), 100, ent, sl - 1, sig, can),
			ccec_verify_msg(b, ccsha256_di(), 100, ent, sl, sig, can));
		printf("rs size %zu extract %d\n", ccec_signature_r_s_size(a), ccec_extract_rs(a, sl, sig, rr, ss));
		printf("composite %d %d\n", ccec_verify_composite_msg(a, ccsha256_di(), 100, ent, rr, ss, can), ccec_verify_composite_msg(a, ccsha256_di(), 99, ent, rr, ss, 0 ? 0 : can));
		printf("extract bad %d\n", ccec_extract_rs(a, sl - 1, sig, rr, ss));
		printf("signc %d\n", ccec_sign_composite(a, 32, md, rr, ss, &rng));
		memset(can, 0, 16);
		e = ccec_verify_composite_digest(a, 32, md, rr, ss, can);
		show("verifyc", e, can, 16);
		printf("signcm %d\n", ccec_sign_composite_msg(a, ccsha512_di(), 7, ent, rr, ss, &rng));
		printf("verifycm %d\n", ccec_verify_composite_msg(a, ccsha512_di(), 7, ent, rr, ss, can));
		printf("hedged %d\n", ccec_sign_composite_hedged(a, 20, md, rr, ss, &rng));
		printf("verifyh %d\n", ccec_verify_composite_digest(a, 20, md, rr, ss, can));
		sl = sizeof sig;
		ccec_sign_msg(a, ccsha1_di(), 3, ent, &sl, sig, &rng);
		uint8_t dg[64];
		memset(can, 0, 16);
		extern void ccdigest(const void *, size_t, const void *, void *);
		ccdigest(ccsha1_di(), 3, ent, dg);
		e = ccec_verify_digest(a, 20, dg, sl, sig, can);
		show("verifyd", e, can, 16);
		printf("verifyd bad %d\n", ccec_verify_digest(a, 19, dg, sl, sig, can));

		uint64_t *pa = (uint64_t *)a + 2, *pb = (uint64_t *)b + 2;
		printf("proj %d %d\n", ccec_projectify(cp, p, pa, &rng), ccec_projectify(cp, q, pb, &rng));
		printf("add %d", ccec_full_add(cp, r, p, q));
		e = ccec_affinify(cp, s, r);
		show(" sum", e, s, 16 * w);
		printf("sub %d", ccec_full_sub(cp, r, p, q));
		e = ccec_affinify(cp, s, r);
		show(" diff", e, s, 16 * w);
		printf("double %d", ccec_full_add(cp, r, p, p));
		e = ccec_affinify(cp, s, r);
		show(" twice", e, s, 16 * w);
		for (int f = 1; f <= 5; f++) {
			size_t need = ccec_export_affine_point_size(cp, f), ol = sizeof out;
			memset(out, 0, 200);
			e = ccec_export_affine_point(cp, f, pa, &ol, out);
			printf("format %d size %zu len %zu ", f, need, e ? 0 : ol);
			show("export", e, out, e ? 0 : ol);
			memset(s, 0, sizeof s);
			e = ccec_import_affine_point(cp, f, need, out, s);
			show("import", e, s, e ? 0 : 16 * w);
			ol = 3;
			printf("short %d\n", ccec_export_affine_point(cp, f, pa, &ol, out));
		}
		memset(out, 0, 200);
		e = ccec_compact_export_pub(out, a);
		show("compact", e, out, l);
		printf("compactable %d %d valid %d pair %d\n", ccec_is_compactable_pub(a), ccec_is_compactable_pub(b), ccec_validate_pub(a), ccec_pairwise_consistency_check(a, &rng));
		memcpy(c, a, sizeof c);
		((uint64_t *)c)[2] ^= 1;
		printf("invalid %d %d\n", ccec_validate_pub(c), ccec_is_compactable_pub(c));

		ccec_export_pub(a, out);
		printf("raw %d %d\n", ccec_raw_import_pub(cp, 2 * l, out + 1, c), ccec_raw_import_pub(cp, 2 * l - 1, out + 1, c));
		key("raw", c, 0);
		memset(d, 0, sizeof d);
		printf("rawk %d %d\n", ccec_raw_import_priv_only(cp, l, ent, d), ccec_raw_import_priv_only(cp, l - 1, ent, d));
		show("rawk", 0, (uint64_t *)d + 2, 32 * w);
		uint8_t x[80], y[80], kk[80];
		size_t xl = 80, yl = 80, kl = 80, bits = 0;
		e = ccec_get_pubkey_components(a, &bits, x, &xl, y, &yl);
		printf("comp %d %zu %zu %zu\n", e, bits, xl, yl); show("x", 0, x, xl); show("y", 0, y, yl);
		xl = yl = 80; bits = 0;
		e = ccec_get_fullkey_components(a, &bits, x, &xl, y, &yl, kk, &kl);
		printf("full %d %zu %zu %zu %zu\n", e, bits, xl, yl, kl); show("k", 0, kk, kl);
		xl = 3;
		printf("comp short %d\n", ccec_get_pubkey_components(a, &bits, x, &xl, y, &yl));
		seed = 100 + k;
		printf("ecdh gen %d\n", ccecdh_generate_key(cp, &rng, c));
		key("c", c, 1);
		memset(s, 0, sizeof s);
		seed = 200 + k;
		e = ccec_generate_scalar_fips_retry(cp, &rng, s);
		show("scalar", e, s, 8 * w);
		seed = 300 + k;
		printf("compact gen %d\n", ccec_compact_generate_key(cp, &rng, c));
		key("cg", c, 1);
		seed = 400 + k;
		printf("legacy %d\n", ccec_generate_key_legacy(cp, &rng, c));
		key("legacy", c, 1);
		printf("seed %llu\n", (unsigned long long)seed);

		oid_t_ oid = { (const uint8_t *)"\x06\x03\x2a\x03\x04" };
		for (int pub = 0; pub < 2; pub++) {
			size_t sz = ccec_der_export_priv_size(a, oid, pub);
			printf("der size %zu %d", sz, ccec_der_export_priv(a, oid, pub, sz - 1, out));
			e = ccec_der_export_priv(a, oid, pub, sz, out);
			show(" der", e, out, sz);
		}
		size_t ml = ccec_diversify_min_entropy_len(cp);
		printf("minent %zu\n", ml);
		e = ccec_diversify_pub(cp, a, ml, ent, &rng, c, d);
		printf("diversify %d short %d\n", e, ccec_diversify_pub(cp, a, ml - 1, ent, &rng, c, d));
		ccec_diversify_pub(cp, a, ml + 3, ent, &rng, c, d);
		key("gen", c, 0); key("pub", d, 0);
		for (uint32_t f = 0; f <= 4; f += 4) {
			size_t sz = ccec_der_export_diversified_pub_size(c, d, f);
			uint8_t *got = ccec_der_export_diversified_pub(c, d, f, sz, out);
			printf("div size %zu %d ", sz, got == out);
			show("der", 0, out, sz);
			uint32_t fl = 99;
			static key_t_ u, v;
			memset(u, 0, sizeof u); memset(v, 0, sizeof v);
			e = ccec_der_import_diversified_pub(cp, sz, out, &fl, u, v);
			printf("div import %d %u\n", e, fl);
			if (!e) { key("u", u, 0); key("v", v, 0); }
		}
		memset(c, 0, sizeof c);
		((const void **)c)[0] = cp;
		memset(d, 0, sizeof d);
		((const void **)d)[0] = cp;
		e = ccec_diversify_pub_twin(cp, a, 2 * ml, ent, &rng, c);
		printf("twin %d\n", e);
		key("twin", c, 0);
		e = ccec_diversify_priv_twin(cp, (uint64_t *)a + 2 + 3 * ((l + 7) / 8), 2 * ml, ent, &rng, d);
		printf("priv twin %d\n", e);
		key("priv", d, 1);
		ccec_print_public_key("P", a);
		printf("\n");
		ccec_print_full_key("F", a);
		printf("\n");
	}
	return 0;
}
