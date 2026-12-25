/* SPDX-License-Identifier: BSD-2-Clause */
/* ccz, the cczp calls and the ccn leftovers: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
typedef uint64_t cc_unit;
struct ccz_class { void *ctx; void *(*alloc)(void *, size_t); void *(*realloc)(void *, size_t, void *, size_t); void (*free)(void *, size_t, void *); };
struct ccz { size_t n; const struct ccz_class *isa; int capacity, pad; cc_unit *u; };
size_t ccz_size(const void *), ccz_n(const struct ccz *), ccz_capacity(const struct ccz *), ccz_bitlen(const struct ccz *), ccz_trailing_zeros(const struct ccz *),
	ccz_write_uint_size(const struct ccz *), ccz_write_int_size(const struct ccz *), ccz_write_radix_size(const struct ccz *, unsigned);
int ccz_sign(const struct ccz *), ccz_cmp(const struct ccz *, const struct ccz *), ccz_cmpi(const struct ccz *, uint32_t), ccz_expmod(struct ccz *, const struct ccz *, const struct ccz *, const struct ccz *),
	ccz_is_prime(const struct ccz *, unsigned), ccz_read_radix(struct ccz *, size_t, const char *, unsigned), ccz_write_radix(const struct ccz *, size_t, char *, unsigned);
bool ccz_is_zero(const struct ccz *), ccz_is_one(const struct ccz *), ccz_is_negative(const struct ccz *), ccz_bit(const struct ccz *, size_t);
void ccz_init(const struct ccz_class *, struct ccz *), ccz_free(struct ccz *), ccz_set_capacity(struct ccz *, size_t), ccz_set_n(struct ccz *, size_t), ccz_set_sign(struct ccz *, int),
	ccz_zero(struct ccz *), ccz_set(struct ccz *, const struct ccz *), ccz_seti(struct ccz *, uint64_t), ccz_set_bit(struct ccz *, size_t, unsigned), ccz_neg(struct ccz *),
	ccz_add(struct ccz *, const struct ccz *, const struct ccz *), ccz_sub(struct ccz *, const struct ccz *, const struct ccz *), ccz_mul(struct ccz *, const struct ccz *, const struct ccz *),
	ccz_addi(struct ccz *, const struct ccz *, uint32_t), ccz_subi(struct ccz *, const struct ccz *, uint32_t), ccz_muli(struct ccz *, const struct ccz *, uint32_t),
	ccz_divmod(struct ccz *, struct ccz *, const struct ccz *, const struct ccz *), ccz_mod(struct ccz *, const struct ccz *, const struct ccz *),
	ccz_mulmod(struct ccz *, const struct ccz *, const struct ccz *, const struct ccz *), ccz_lsl(struct ccz *, const struct ccz *, size_t), ccz_lsr(struct ccz *, const struct ccz *, size_t),
	ccz_read_uint(struct ccz *, size_t, const uint8_t *), ccz_write_uint(const struct ccz *, size_t, void *), ccz_write_int(const struct ccz *, size_t, void *);
const void *ccec_cp_192(void), *ccec_cp_224(void), *ccec_cp_256(void), *ccec_cp_384(void), *ccec_cp_521(void);
size_t cczp_n(const void *); const cc_unit *cczp_prime(const void *); size_t cczp_bitlen(const void *);
int cczp_add(const void *, cc_unit *, const cc_unit *, const cc_unit *), cczp_sub(const void *, cc_unit *, const cc_unit *, const cc_unit *),
	cczp_mul(const void *, cc_unit *, const cc_unit *, const cc_unit *), cczp_mod(const void *, cc_unit *, const cc_unit *), cczp_inv(const void *, cc_unit *, const cc_unit *);
cc_unit ccn_sub(size_t, cc_unit *, const cc_unit *, const cc_unit *);
void ccn_seti(size_t, cc_unit *, cc_unit), ccn_xor(size_t, cc_unit *, const cc_unit *, const cc_unit *), ccn_print(size_t, const cc_unit *), ccn_lprint(size_t, const char *, const cc_unit *);
int ccn_cmp(size_t, const cc_unit *, const cc_unit *);
size_t ccn_write_uint_padded_ct(size_t, const cc_unit *, size_t, uint8_t *);

static uint64_t seed = 1;
static uint64_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static void hex(const char *name, const void *p, size_t len) { printf("%s ", name); for (size_t i = 0; i < len; i++) printf("%02x", ((const uint8_t *)p)[i]); printf("\n"); }

static void *a_alloc(void *c, size_t n) { return malloc(n); }
static void *a_realloc(void *c, size_t o, void *p, size_t n) { return realloc(p, n); }
static void a_free(void *c, size_t n, void *p) { free(p); }
static const struct ccz_class isa = { 0, a_alloc, a_realloc, a_free };

static void show(const char *name, const struct ccz *z)
{
	printf("%s sign %d n %zu bits %zu cap %zu ", name, ccz_sign(z), ccz_n(z), ccz_bitlen(z), ccz_capacity(z));
	for (size_t i = ccz_n(z); i--;) printf("%016llx", (unsigned long long)z->u[i]);
	printf("\n");
}

static void random_z(struct ccz *z)
{
	uint8_t b[64];
	size_t len = rnd() % 5 ? rnd() % 40 : rnd() % 3;
	for (size_t i = 0; i < len; i++) b[i] = rnd() % 4 ? (uint8_t)rnd() : (rnd() & 1 ? 0 : 255);
	ccz_read_uint(z, len, b);
	if (rnd() % 3 == 0 && ccz_n(z)) ccz_set_sign(z, -1);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);
	struct ccz a, b, c, d, m;
	ccz_init(&isa, &a); ccz_init(&isa, &b); ccz_init(&isa, &c); ccz_init(&isa, &d); ccz_init(&isa, &m);
	printf("size %zu\n", ccz_size(&isa));
	ccz_seti(&a, 5); show("seti", &a);
	ccz_set_capacity(&a, 100); show("cap", &a);
	for (int i = 0; i < 600; i++) {
		random_z(&a); random_z(&b);
		uint32_t w = rnd() % 4 ? (uint32_t)rnd() : (uint32_t)(rnd() % 3);
		size_t k = rnd() % 200;
		show("a", &a); show("b", &b);
		ccz_add(&c, &a, &b); show("add", &c);
		ccz_sub(&c, &a, &b); show("sub", &c);
		ccz_mul(&c, &a, &b); show("mul", &c);
		ccz_addi(&c, &a, w); show("addi", &c);
		if (w || !ccz_is_zero(&a)) { ccz_subi(&c, &a, w); show("subi", &c); }	/* macOS crashes for 0 - 0 */
		ccz_muli(&c, &a, w); show("muli", &c);
		ccz_lsl(&c, &a, k); show("lsl", &c);
		ccz_lsr(&c, &a, k); show("lsr", &c);
		printf("cmp %d %d is %d %d %d bit %d tz %zu\n", ccz_cmp(&a, &b), ccz_cmpi(&a, w), ccz_is_zero(&a), ccz_is_one(&a), ccz_is_negative(&a), ccz_bit(&a, k),
		    ccz_is_zero(&a) ? 0 : ccz_trailing_zeros(&a));
		if (!ccz_is_zero(&b)) {
			ccz_divmod(&c, &d, &a, &b); show("q", &c); show("r", &d);
			ccz_mod(&c, &a, &b); show("mod", &c);
			ccz_mulmod(&c, &a, &a, &b); show("mulmod", &c);
		}
		ccz_set(&c, &a); ccz_neg(&c); show("neg", &c);
		ccz_set_bit(&c, k, rnd() & 1); show("setbit", &c);
		for (unsigned radix = 10; radix <= 16; radix += 6) {
			char s[200] = "";
			size_t len = ccz_write_radix_size(&a, radix), want = rnd() % 3 ? len : rnd() % (len + 4);
			int e = ccz_write_radix(&a, want, s, radix);
			printf("radix %zu %zu %d %.*s\n", len, want, e, e ? 0 : (int)want, s);
			if (!e) { e = ccz_read_radix(&c, want, s, radix); printf("read %d\n", e); if (!e) show("rr", &c); }
		}
		uint8_t out[64];
		size_t ul = ccz_write_uint_size(&a), il = ccz_write_int_size(&a);
		printf("sizes %zu %zu\n", ul, il);
		memset(out, 0xaa, sizeof out); ccz_write_uint(&a, ul + 2, out); hex("uint", out, ul + 3);
		memset(out, 0xaa, sizeof out); ccz_write_int(&a, il, out); hex("int", out, il + 1);
		ccz_zero(&c); show("zero", &c);
	}
	const char *bad[] = { "", "-", "+0", "-000", "12a", "0x1", "fg", "  1", "-12", "+AbC", "00000000000000000000000000000001" };
	for (size_t i = 0; i < sizeof bad / sizeof *bad; i++)
		for (unsigned radix = 8; radix <= 16; radix += 2) {
			ccz_seti(&c, 77);
			int e = ccz_read_radix(&c, strlen(bad[i]), bad[i], radix);
			printf("read '%s' %u: %d ", bad[i], radix, e);
			if (!e) show("", &c); else printf("\n");
		}
	/* expmod and primes */
	for (int i = 0; i < 40; i++) {
		random_z(&a); random_z(&b); random_z(&m);
		ccz_set_sign(&a, 1); ccz_set_sign(&b, 1); ccz_set_sign(&m, 1); ccz_set_bit(&m, 0, 1);
		if (ccz_cmpi(&m, 1) <= 0) continue;
		ccz_mod(&a, &a, &m);
		int e = ccz_expmod(&c, &a, &b, &m);
		printf("expmod %d ", e); show("", &c);
		printf("prime %d\n", ccz_is_prime(&m, 16));
	}
	static const unsigned small[] = { 0, 1, 2, 3, 4, 5, 9, 97, 341, 561, 65537, 1000003 };
	for (size_t i = 0; i < sizeof small / sizeof *small; i++) { ccz_seti(&a, small[i]); printf("prime %u %d\n", small[i], ccz_is_prime(&a, 8)); }
	ccz_free(&a); ccz_free(&b); ccz_free(&c); ccz_free(&d); ccz_free(&m);

	const void *cp[] = { ccec_cp_192(), ccec_cp_224(), ccec_cp_256(), ccec_cp_384(), ccec_cp_521() };
	for (int i = 0; i < 5; i++) {
		size_t n = cczp_n(cp[i]);
		const cc_unit *p = cczp_prime(cp[i]);
		printf("zp %zu %zu\n", n, cczp_bitlen(cp[i]));
		hex("p", p, n * 8);
		for (int k = 0; k < 8; k++) {
			cc_unit x[9], y[9], r[18], l[18];
			for (size_t j = 0; j < n; j++) x[j] = rnd(), y[j] = rnd();
			x[n - 1] &= p[n - 1] >> 1; y[n - 1] &= p[n - 1] >> 1;
			for (size_t j = 0; j < 2 * n; j++) l[j] = 64 * (j + 1) < 2 * cczp_bitlen(cp[i]) ? rnd() : 0;
			hex("x", x, n * 8); hex("y", y, n * 8); int e = cczp_add(cp[i], r, x, y); printf("add %d ", e); hex("", r, n * 8);
			e = cczp_sub(cp[i], r, x, y); printf("sub %d ", e); hex("", r, n * 8);
			e = cczp_mul(cp[i], r, x, y); printf("mul %d ", e); hex("", r, n * 8);
			e = cczp_mod(cp[i], r, l); printf("mod %d ", e); hex("", r, n * 8);
			e = cczp_inv(cp[i], r, x); printf("inv %d ", e); hex("", r, n * 8);
		}
	}

	cc_unit x[4] = { 1, 2, 3, 4 }, y[4] = { 5, 1, 7, 2 }, r[4];
	printf("sub %llu ", (unsigned long long)ccn_sub(4, r, x, y)); hex("", r, 32);
	ccn_seti(4, r, 9); hex("seti", r, 32);
	ccn_xor(4, r, x, y); hex("xor", r, 32);
	printf("cmp %d %d %d\n", ccn_cmp(4, x, y), ccn_cmp(4, y, x), ccn_cmp(4, x, x));
	fflush(stdout);
	dup2(1, 2);
	ccn_print(4, x); fflush(stderr); printf("\n"); fflush(stdout);
	ccn_lprint(4, "x", x); fflush(stderr);
	uint8_t o[40];
	memset(o, 1, sizeof o);
	printf("padded %zu ", ccn_write_uint_padded_ct(4, x, 33, o)); hex("", o, 34);
	return 0;
}
