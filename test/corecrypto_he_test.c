/* SPDX-License-Identifier: BSD-2-Clause */
/* cche_*: homomorphic encryption with a generator that repeats itself, so both libraries must give the same bytes. */
#include <stdlib.h>
#include "corecrypto_show.h"

typedef uint64_t u64;
struct he_ctx; struct he_pt; struct he_ct; struct he_ks;
uint32_t cche_encryption_params_polynomial_degree(uint32_t); u64 cche_encryption_params_plaintext_modulus(uint32_t);
uint32_t cche_encryption_params_coefficient_nmoduli(uint32_t); void cche_encryption_params_coefficient_moduli(size_t, u64 *, uint32_t);
size_t cche_rng_seed_sizeof(void);
size_t cche_param_ctx_sizeof(uint32_t); int cche_param_ctx_init(struct he_ctx *, uint32_t, uint32_t);
uint32_t cche_param_ctx_he_scheme(const struct he_ctx *); u64 cche_param_ctx_plaintext_modulus(const struct he_ctx *);
uint32_t cche_param_ctx_polynomial_degree(const struct he_ctx *); const u64 *cche_param_ctx_coefficient_moduli(const struct he_ctx *);
uint32_t cche_param_ctx_key_ctx_nmoduli(const struct he_ctx *); uint32_t cche_param_ctx_ciphertext_ctx_nmoduli(const struct he_ctx *);
bool cche_param_ctx_supports_simd_encoding(const struct he_ctx *); int cche_param_ctx_plaintext_modulus_inverse(u64 *, const struct he_ctx *, u64);
size_t cche_param_ctx_key_ctx_poly_nbytes(const struct he_ctx *);
int cche_bytes_to_coeffs(size_t, u64 *, size_t, const uint8_t *, size_t); int cche_coeffs_to_bytes(size_t, uint8_t *, size_t, const u64 *, size_t);
int cche_crt_compose(size_t, u64 *, const u64 *, uint32_t, const u64 *);
size_t cche_secret_key_sizeof(const struct he_ctx *); int cche_secret_key_generate(struct he_pt *, const struct he_ctx *, struct ccrng_state *);
int cche_secret_key_generate_from_seed(struct he_pt *, const struct he_ctx *, const void *);
uint32_t cche_ciphertext_fresh_npolys(void); u64 cche_ciphertext_fresh_correction_factor(void); u64 cche_ciphertext_correction_factor(const struct he_ct *);
size_t cche_ciphertext_sizeof(const struct he_ctx *, uint32_t, uint32_t); int cche_ciphertext_fwd_ntt(struct he_ct *); int cche_ciphertext_inv_ntt(struct he_ct *);
int cche_ciphertext_plaintext_add(struct he_ct *, const struct he_ct *, const struct he_pt *);
int cche_encrypt_symmetric(struct he_ct *, const struct he_pt *, const struct he_ctx *, const struct he_pt *, uint32_t, void *, struct ccrng_state *);
int cche_decrypt(struct he_pt *, const struct he_ctx *, const struct he_ct *, const struct he_pt *);
size_t cche_serialize_ciphertext_coeff_nbytes(const struct he_ct *, const uint32_t *); size_t cche_serialize_ciphertext_eval_nbytes(const struct he_ct *);
size_t cche_serialize_seeded_ciphertext_coeff_nbytes(const struct he_ct *); size_t cche_serialize_seeded_ciphertext_eval_nbytes(const struct he_ct *);
void cche_serialize_ciphertext_coeff_max_nskip_lsbs(uint32_t *, const struct he_ct *);
int cche_serialize_ciphertext_coeff(size_t, uint8_t *, const struct he_ct *, const uint32_t *);
int cche_serialize_ciphertext_eval(size_t, uint8_t *, const struct he_ct *);
int cche_serialize_seeded_ciphertext_coeff(size_t, uint8_t *, const struct he_ct *); int cche_serialize_seeded_ciphertext_eval(size_t, uint8_t *, const struct he_ct *);
int cche_deserialize_ciphertext_coeff(struct he_ct *, size_t, const uint8_t *, const struct he_ctx *, uint32_t, uint32_t, u64, const uint32_t *);
int cche_deserialize_ciphertext_eval(struct he_ct *, size_t, const uint8_t *, const struct he_ctx *, uint32_t, uint32_t, u64);
int cche_deserialize_seeded_ciphertext_coeff(struct he_ct *, size_t, const uint8_t *, const void *, const struct he_ctx *, uint32_t, u64);
int cche_deserialize_seeded_ciphertext_eval(struct he_ct *, size_t, const uint8_t *, const void *, const struct he_ctx *, uint32_t, u64);
size_t cche_galois_key_sizeof(const struct he_ctx *, uint32_t); size_t cche_relin_key_sizeof(const struct he_ctx *);
int cche_galois_key_generate(struct he_ks *, uint32_t, const uint32_t *, const struct he_pt *, const struct he_ctx *, size_t, uint8_t *, struct ccrng_state *);
int cche_relin_key_generate(struct he_ks *, const struct he_pt *, const struct he_ctx *, size_t, uint8_t *, struct ccrng_state *);
int cche_galois_key_save(size_t, uint8_t *, const struct he_ks *); int cche_relin_key_save(size_t, uint8_t *, const struct he_ks *);
int cche_galois_key_load(struct he_ks *, uint32_t, const uint32_t *, const struct he_ctx *, size_t, const uint8_t *, size_t, const uint8_t *);
int cche_relin_key_load(struct he_ks *, const struct he_ctx *, size_t, const uint8_t *, size_t, const uint8_t *);
int cche_ciphertext_apply_galois(struct he_ct *, const struct he_ct *, uint32_t, const struct he_ks *);
int cche_ciphertext_galois_elt_rotate_rows_left(uint32_t *, int32_t, uint32_t); int cche_ciphertext_galois_elt_rotate_rows_right(uint32_t *, int32_t, uint32_t);
int cche_ciphertext_galois_elt_swap_columns(uint32_t *, uint32_t);
size_t cche_plaintext_sizeof(const struct he_ctx *); size_t cche_dcrt_plaintext_sizeof(const struct he_ctx *, uint32_t);
int cche_encode_poly_uint64(struct he_pt *, const struct he_ctx *, uint32_t, const u64 *); int cche_decode_poly_uint64(uint32_t, u64 *, const struct he_pt *);
int cche_encode_simd_uint64(struct he_pt *, const struct he_ctx *, uint32_t, const u64 *); int cche_encode_simd_int64(struct he_pt *, const struct he_ctx *, uint32_t, const int64_t *);
int cche_encode_simd_reduced_int64(struct he_pt *, const struct he_ctx *, uint32_t, const int64_t *);
int cche_decode_simd_uint64(const struct he_ctx *, uint32_t, u64 *, const struct he_pt *); int cche_decode_simd_int64(const struct he_ctx *, uint32_t, int64_t *, const struct he_pt *);
int cche_dcrt_plaintext_encode(struct he_pt *, const struct he_pt *, const struct he_ctx *, uint32_t);
int cche_ciphertext_coeff_dcrt_plaintext_mul(struct he_ct *, const struct he_ct *, const struct he_pt *);
int cche_ciphertext_eval_dcrt_plaintext_mul(struct he_ct *, const struct he_ct *, const struct he_pt *);
int cche_ciphertext_coeff_plaintext_mul(struct he_ct *, const struct he_ct *, const struct he_pt *);
int cche_ciphertext_eval_plaintext_mul(struct he_ct *, const struct he_ct *, const struct he_pt *);
int cche_ciphertext_coeff_decompose_nptexts(uint32_t *, const struct he_ct *, const uint32_t *);
int cche_ciphertext_coeff_decompose(uint32_t, struct he_pt **, const struct he_ct *, const uint32_t *);
int cche_ciphertext_coeff_compose(struct he_ct *, uint32_t, struct he_pt *const *, const struct he_ctx *, uint32_t, u64, const uint32_t *);

#define BIG (8 << 20)
static void *big(void) { return calloc(1, BIG); }
static uint8_t out[BIG], seeds[1024], sd[32];
static u64 v[8192], w[8192];
static struct he_ctx *ctx; static struct he_pt *sk, *pt, *pt2, *dc; static struct he_ct *ct, *ct2, *ct3;

/* serialize, show the bytes, decrypt, show the values */
static void see(const char *name, const struct he_ct *c, long e)
{
	size_t n = e ? 0 : cche_serialize_ciphertext_eval_nbytes(c);
	long r = n ? cche_serialize_ciphertext_eval(n, out, c) : 0;
	show(name, e ? e : r, out, n);
	if (e) return;
	u64 cf = cche_ciphertext_correction_factor(c);
	show("  cf", 0, &cf, 8);
	long d = cche_decrypt(pt2, ctx, c, sk);
	uint32_t N = cche_param_ctx_polynomial_degree(ctx);
	if (!d) d = cche_decode_poly_uint64(N, w, pt2);
	show("  dec", d, w, d ? 0 : 8 * N);
}

static void run(uint32_t scheme, uint32_t id)
{
	printf("== scheme %u params %u\n", scheme, id);
	seed = 7 + id + 100 * scheme;
	u64 q[8] = { 0 }, t = cche_encryption_params_plaintext_modulus(id);
	uint32_t N = cche_encryption_params_polynomial_degree(id), L = cche_encryption_params_coefficient_nmoduli(id);
	cche_encryption_params_coefficient_moduli(L, q, id);
	show("params", N + L, q, 8 * L);
	int e = cche_param_ctx_init(ctx, scheme, id);
	uint32_t M = cche_param_ctx_ciphertext_ctx_nmoduli(ctx), simd = cche_param_ctx_supports_simd_encoding(ctx);
	printf("init %d scheme %u N %u L %u M %u simd %u t %llu poly %zu\n", e, cche_param_ctx_he_scheme(ctx), cche_param_ctx_polynomial_degree(ctx),
	    cche_param_ctx_key_ctx_nmoduli(ctx), M, simd, (unsigned long long)cche_param_ctx_plaintext_modulus(ctx), cche_param_ctx_key_ctx_poly_nbytes(ctx));
	show("moduli", 0, cche_param_ctx_coefficient_moduli(ctx), 8 * L);
	u64 inv = 0;
	for (u64 x = 0; x < 6; x++) { e = cche_param_ctx_plaintext_modulus_inverse(&inv, ctx, x); printf("inv %llu %d %llu\n", (unsigned long long)x, e, (unsigned long long)(e ? 0 : inv)); }

	for (int i = 0; i < 32; i++) sd[i] = (uint8_t)(i * 7 + id);
	e = cche_secret_key_generate_from_seed(sk, ctx, sd);
	printf("skseed %d\n", e);
	e = cche_encode_poly_uint64(pt, ctx, 0, v);
	printf("zero %d\n", e);
	uint32_t half = N < 64 ? N : 64;
	for (uint32_t i = 0; i < N; i++) v[i] = (i * 2654435761u + 3) % t;
	printf("enc_poly %d", cche_encode_poly_uint64(pt, ctx, N, v));
	printf(" %d", cche_encode_poly_uint64(pt2, ctx, N + 1, v));
	v[1] = t; printf(" %d\n", cche_encode_poly_uint64(pt2, ctx, 3, v)); v[1] = (2654435761u + 3) % t;
	/* a ciphertext under the seeded key: the seeded key shows through the decryption */
	e = cche_encrypt_symmetric(ct, pt, ctx, sk, M, NULL, &rng);
	see("enc from seeded key", ct, e);

	e = cche_secret_key_generate(sk, ctx, &rng);
	printf("sk %d\n", e);
	memset(seeds, 0, sizeof seeds);
	e = cche_encrypt_symmetric(ct, pt, ctx, sk, M, sd, &rng);
	show("seed", e, sd, 32);
	see("enc", ct, e);
	size_t n = cche_serialize_seeded_ciphertext_coeff_nbytes(ct);
	e = cche_serialize_seeded_ciphertext_coeff(n, out, ct);
	show("seeded", e, out, n);
	printf("short %d\n", cche_serialize_seeded_ciphertext_coeff(n - 1, out, ct));
	e = cche_deserialize_seeded_ciphertext_coeff(ct2, n, out, sd, ctx, M, 1);
	see("seeded back", ct2, e);
	cche_serialize_seeded_ciphertext_coeff(n, out, ct);
	e = cche_deserialize_seeded_ciphertext_eval(ct2, n, out, sd, ctx, M, 1);
	see("as eval", ct2, e);

	n = cche_serialize_ciphertext_coeff_nbytes(ct, NULL);
	e = cche_serialize_ciphertext_coeff(n, out, ct, NULL);
	show("coeff", e, out, n);
	e = cche_deserialize_ciphertext_coeff(ct2, n, out, ctx, M, 2, 1, NULL);
	see("coeff back", ct2, e);
	printf("bad %d %d\n", cche_deserialize_ciphertext_coeff(ct3, n - 1, out, ctx, M, 2, 1, NULL), cche_deserialize_ciphertext_coeff(ct3, n, out, ctx, M, 3, 1, NULL));
	uint32_t skip[2] = { 77, 77 };
	cche_serialize_ciphertext_coeff_max_nskip_lsbs(skip, ct);
	printf("skip %u %u\n", skip[0], skip[1]);
	if (M == 1) {
		n = cche_serialize_ciphertext_coeff_nbytes(ct, skip);
		e = cche_serialize_ciphertext_coeff(n, out, ct, skip);
		show("skipped", e, out, n);
		e = cche_deserialize_ciphertext_coeff(ct2, n, out, ctx, M, 2, 1, skip);
		see("skipped back", ct2, e);
	}
	e = cche_ciphertext_fwd_ntt(ct);
	n = cche_serialize_ciphertext_eval_nbytes(ct);
	long r = cche_serialize_ciphertext_eval(n, out, ct);
	show("eval", e ? e : r, out, n);
	e = cche_deserialize_ciphertext_eval(ct2, n, out, ctx, M, 2, 1);
	if (!e) e = cche_ciphertext_inv_ntt(ct2);
	see("eval back", ct2, e);
	e = cche_ciphertext_inv_ntt(ct);

	/* plaintext operations */
	for (uint32_t i = 0; i < N; i++) v[i] = (i * 40503u + 11) % t;
	struct he_pt *m = big();
	struct he_ct *blank = big();
	size_t cts = cche_ciphertext_sizeof(ctx, M, 2);
#define LIKE_CT(r) memcpy(r, ct, cts)
	cche_encode_poly_uint64(m, ctx, half, v);
	LIKE_CT(ct2); e = cche_ciphertext_plaintext_add(ct2, ct, m);
	see("add", ct2, e);
	printf("blank %d\n", cche_ciphertext_plaintext_add(blank, ct, m));
	e = cche_dcrt_plaintext_encode(dc, m, ctx, M);
	printf("dcrt %d\n", e);
	LIKE_CT(ct2); e = cche_ciphertext_coeff_dcrt_plaintext_mul(ct2, ct, dc);
	see("mul dcrt", ct2, e);
	LIKE_CT(ct3); e = cche_ciphertext_coeff_plaintext_mul(ct3, ct, m);
	see("mul", ct3, e);
	e = cche_ciphertext_plaintext_add(ct3, ct3, m);
	see("add after mul", ct3, e);
	memcpy(ct2, ct, cts);
	cche_ciphertext_fwd_ntt(ct2);
	LIKE_CT(ct3); e = cche_ciphertext_eval_plaintext_mul(ct3, ct2, m);
	if (!e) e = cche_ciphertext_inv_ntt(ct3);
	see("eval mul", ct3, e);
	LIKE_CT(ct3); e = cche_ciphertext_eval_dcrt_plaintext_mul(ct3, ct2, dc);
	if (!e) e = cche_ciphertext_inv_ntt(ct3);
	see("eval mul dcrt", ct3, e);
	free(m); free(blank);

	/* digits */
	uint32_t nd = 0, sk2[16] = { 0 };
	e = cche_ciphertext_coeff_decompose_nptexts(&nd, ct, NULL);
	printf("nptexts %d %u\n", e, nd);
	if (nd <= 64) {
		struct he_pt *pts[64];
		for (uint32_t i = 0; i < nd; i++) pts[i] = calloc(1, cche_plaintext_sizeof(ctx));
		e = cche_ciphertext_coeff_decompose(nd, pts, ct, NULL);
		for (uint32_t i = 0; i < nd && !e; i++) { cche_decode_poly_uint64(N, w, pts[i]); show("digit", e, w, 8 * N); }
		e = cche_ciphertext_coeff_compose(ct2, nd, pts, ctx, M, 1, NULL);
		see("composed", ct2, e);
		for (uint32_t i = 0; i < nd; i++) free(pts[i]);
	}
	for (uint32_t i = 0; i < 2 * M; i++) sk2[i] = i < M ? 5 : 3;
	e = cche_ciphertext_coeff_decompose_nptexts(&nd, ct, sk2);
	printf("nptexts skipped %d %u\n", e, nd);

	/* slots */
	printf("simd");
	for (uint32_t i = 0; i < N; i++) v[i] = (i * 7919u + 1) % t;
	e = cche_encode_simd_uint64(pt, ctx, N, v); printf(" %d\n", e);
	if (!e) {
		cche_decode_poly_uint64(N, w, pt); show("slots", 0, w, 8 * N);
		e = cche_decode_simd_uint64(ctx, N, w, pt); show("slots back", e, w, 8 * N);
		int64_t s[8] = { 0, -1, 1, -(int64_t)(t / 2), (int64_t)((t - 1) / 2), 2, -2, 3 };
		e = cche_encode_simd_int64(pt, ctx, 8, s); cche_decode_poly_uint64(N, w, pt); show("signed", e, w, 8 * N);
		e = cche_decode_simd_int64(ctx, 8, (int64_t *)w, pt); show("signed back", e, w, 64);
		s[0] = (int64_t)(t / 2) + 1; printf("range %d\n", cche_encode_simd_int64(pt2, ctx, 1, s));
		int64_t big_[4] = { INT64_MIN, INT64_MAX, -(int64_t)t - 3, (int64_t)t + 3 };
		e = cche_encode_simd_reduced_int64(pt, ctx, 4, big_); cche_decode_poly_uint64(N, w, pt); show("reduced", e, w, 8 * N);
	}

	/* rotations */
	uint32_t el[3] = { 0, 0, 0 };
	for (int32_t step = -3; step < 4; step++) {
		uint32_t a = 0, b = 0;
		int x = cche_ciphertext_galois_elt_rotate_rows_left(&a, step, N), y = cche_ciphertext_galois_elt_rotate_rows_right(&b, step, N);
		printf("step %d %d %u %d %u\n", step, x, a, y, b);
	}
	cche_ciphertext_galois_elt_rotate_rows_left(&el[0], 1, N);
	cche_ciphertext_galois_elt_rotate_rows_right(&el[1], 2, N);
	printf("swap %d %u\n", cche_ciphertext_galois_elt_swap_columns(&el[2], N), el[2]);
	if (L < 2) return;
	cche_encode_poly_uint64(pt, ctx, half, v);
	e = cche_encrypt_symmetric(ct, pt, ctx, sk, M, NULL, &rng);
	see("enc again", ct, e);
	struct he_ks *gk = big(), *gk2 = big();
	cts = cche_ciphertext_sizeof(ctx, M, 2);
	size_t sl = 32 * 3 * M, one = cche_param_ctx_key_ctx_poly_nbytes(ctx);
	e = cche_galois_key_generate(gk, 3, el, sk, ctx, sl, seeds, &rng);
	show("gk seeds", e, seeds, sl);
	n = one * 3 * M;
	e = cche_galois_key_save(n, out, gk); show("gk", e, out, n);
	e = cche_galois_key_load(gk2, 3, el, ctx, n, out, sl, seeds); printf("gk load %d\n", e);
	/* with several keys macOS 26.7.2 switches with the first one whatever the element is (ours takes the element's), so only the first is compared */
	LIKE_CT(ct2); e = cche_ciphertext_apply_galois(ct2, ct, el[0], gk); see("rot", ct2, e);
	LIKE_CT(ct3); e = cche_ciphertext_apply_galois(ct3, ct, el[0], gk2); see("rot loaded", ct3, e);
	for (int i = 1; i < 3; i++) {
		e = cche_galois_key_generate(gk2, 1, &el[i], sk, ctx, 32 * M, seeds, &rng);
		show("gk one", e, seeds, 32 * M);
		LIKE_CT(ct2); e = cche_ciphertext_apply_galois(ct2, ct, el[i], gk2); see("rot one", ct2, e);
	}
	printf("no elt %d\n", cche_ciphertext_apply_galois(ct2, ct, 2 * N - 3, gk) != 0);
	struct he_ks *rk = big(), *rk2 = big();
	e = cche_relin_key_generate(rk, sk, ctx, 32 * M, seeds, &rng);
	show("rk seeds", e, seeds, 32 * M);
	n = one * M;
	e = cche_relin_key_save(n, out, rk); show("rk", e, out, n);
	e = cche_relin_key_load(rk2, ctx, n, out, 32 * M, seeds); printf("rk load %d\n", e);
	e = cche_relin_key_save(n, out, rk2); show("rk again", e, out, n);
	free(gk); free(gk2); free(rk); free(rk2);
}

int main(void)
{
	start();
	printf("seed %zu fresh %u %llu\n", cche_rng_seed_sizeof(), cche_ciphertext_fresh_npolys(), (unsigned long long)cche_ciphertext_fresh_correction_factor());
	u64 x[24], y[64], rns[3][8];
	uint8_t b[256];
	for (int i = 0; i < 24; i++) x[i] = (u64)(i + 1) * 0x9e3779b97f4a7c15ULL;
	for (size_t width = 1; width <= 64; width += 7) {
		size_t n = (24 * width + 7) / 8;
		memset(b, 0, sizeof b);
		int e = cche_coeffs_to_bytes(n, b, 24, x, width); show("c2b", e, b, n);
		memset(y, 0, sizeof y);
		e = cche_bytes_to_coeffs(24, y, n, b, width); show("b2c", e, y, 8 * 24);
		size_t nc = (8 * n + width - 1) / width;
		memset(y, 0, sizeof y);
		e = cche_bytes_to_coeffs(nc, y, n - 1, b, width); show("b2c short", e, y, e ? 0 : 8 * nc);
	}
	u64 q[3] = { 40961, 8589852673ULL, 65537 };
	for (int i = 0; i < 3; i++) for (int j = 0; j < 8; j++) rns[i][j] = x[i * 8 + j] % q[i];
	for (uint32_t k = 1; k <= 3; k++) { int e = cche_crt_compose(8, y, &rns[0][0], k, q); show("crt", e, y, e ? 0 : 64); }
	ctx = big(); sk = big(); pt = big(); pt2 = big(); dc = big(); ct = big(); ct2 = big(); ct3 = big();
	static const uint32_t ids[] = { 0, 12, 2, 6, 10, 16, 1, 3, 8 };
	for (uint32_t s = 1; s <= 2; s++)
		for (unsigned i = 0; i < sizeof ids / sizeof ids[0]; i++) run(s, ids[i]);
	return 0;
}
