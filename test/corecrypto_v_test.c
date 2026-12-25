/* SPDX-License-Identifier: BSD-2-Clause */
/* ECIES with its parts apart: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
typedef uint64_t key_t_[64];
struct gcm { const void *di; void *rng; const void *mode; uint32_t keylen, taglen, options; };
const void *ccec_cp_256(void), *ccec_cp_384(void), *ccsha256_di(void), *ccaes_gcm_encrypt_mode(void), *ccaes_gcm_decrypt_mode(void);
int ccec_generate_key(const void *, void *, void *), ccec_export_pub(void *, void *), ccecdh_compute_shared_secret(void *, void *, size_t *, uint8_t *, void *);
int ccecies_encrypt_gcm_setup(struct gcm *, const void *, void *, const void *, uint32_t, uint32_t, uint32_t), ccecies_decrypt_gcm_setup(struct gcm *, const void *, const void *, uint32_t, uint32_t, uint32_t);
size_t ccecies_pub_key_size_cp(const void *, const struct gcm *), ccecies_decrypt_gcm_plaintext_size_cp(const void *, const struct gcm *, size_t);
int ccecies_import_eph_pub(const void *, const struct gcm *, size_t, const void *, void *),
	ccecies_encrypt_gcm_from_shared_secret(void *, const struct gcm *, void *, size_t, const uint8_t *, size_t, const void *, size_t, const void *, size_t, const void *, size_t *, uint8_t *),
	ccecies_decrypt_gcm_from_shared_secret(const void *, const struct gcm *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const void *, size_t, const void *, size_t *, void *),
	ccecies_encrypt_gcm_composite(void *, const struct gcm *, uint8_t *, uint8_t *, uint8_t *, size_t, const void *, size_t, const void *, size_t, const void *),
	ccecies_decrypt_gcm_composite(void *, const struct gcm *, void *, size_t, const void *, size_t, const void *, size_t, const void *, const uint8_t *, const void *);
static key_t_ a, b, c;
static uint8_t in[400], out[600], back[600], eph[200], ct[400], tag[16], z[80];

int main(void)
{
	start();
	for (int i = 0; i < 400; i++) in[i] = (uint8_t)(i * 7 + 2);
	const void *cps[] = { ccec_cp_256(), ccec_cp_384() };
	uint32_t opts[] = { 1 | 2, 2 | 0x20, 4 | 1 | 0x10, 2, 4 | 0x20 | 0x10 };
	for (int k = 0; k < 2; k++) for (int o = 0; o < 5; o++) {
		struct gcm e, d;
		seed = 10 + k * 10 + o;
		printf("setup %d %d", ccecies_encrypt_gcm_setup(&e, ccsha256_di(), &rng, ccaes_gcm_encrypt_mode(), 16 + 8 * (o % 3), 16, opts[o]),
			ccecies_decrypt_gcm_setup(&d, ccsha256_di(), ccaes_gcm_decrypt_mode(), 16 + 8 * (o % 3), 16, opts[o]));
		printf(" %u %u %u %d\n", d.keylen, d.taglen, d.options, d.rng != 0);
		size_t p = ccecies_pub_key_size_cp(cps[k], &e);
		printf("size %zu %zu %zu %zu\n", p, ccecies_decrypt_gcm_plaintext_size_cp(cps[k], &d, p + 16 + 40), ccecies_decrypt_gcm_plaintext_size_cp(cps[k], &d, p + 15),
			ccecies_decrypt_gcm_plaintext_size_cp(cps[k], &d, 3));
		ccec_generate_key(cps[k], &rng, a);
		ccec_generate_key(cps[k], &rng, b);
		size_t zl = sizeof z, s1 = opts[o] & 1 ? 0 : 9, ol = sizeof out, bl = sizeof back;
		ccecdh_compute_shared_secret(b, a, &zl, z, &rng);
		memset(out, 0, sizeof out);
		int r = ccecies_encrypt_gcm_from_shared_secret(a, &e, b, zl, z, 40, in, s1, in + 50, 11, in + 80, &ol, out);
		printf("enc %d %zu ", r, r ? 0 : ol); show("ct", r, out, r ? 0 : ol);
		if (!r) {
			memset(back, 0, sizeof back);
			r = ccecies_decrypt_gcm_from_shared_secret(cps[k], &d, zl, z, ol, out, s1, in + 50, 11, in + 80, &bl, back);
			show("dec", r, back, r ? 0 : bl);
			bl = sizeof back;
			out[ol - 1] ^= 1;
			printf("bad %d\n", ccecies_decrypt_gcm_from_shared_secret(cps[k], &d, zl, z, ol, out, s1, in + 50, 11, in + 80, &bl, back) != 0);
			out[ol - 1] ^= 1;
			bl = 3;
			printf("small %d\n", ccecies_decrypt_gcm_from_shared_secret(cps[k], &d, zl, z, ol, out, s1, in + 50, 11, in + 80, &bl, back));
			ol = 10;
			printf("small %d\n", ccecies_encrypt_gcm_from_shared_secret(a, &e, b, zl, z, 40, in, s1, in + 50, 11, in + 80, &ol, out));
			ol = p + 56;
		}
		memset(eph, 0, sizeof eph); memset(ct, 0, sizeof ct); memset(tag, 0, sizeof tag);
		seed = 500 + o;
		r = ccecies_encrypt_gcm_composite(a, &e, eph, ct, tag, 40, in, s1, in + 50, 11, in + 80);
		printf("composite %d ", r); show("eph", r, eph, r ? 0 : p); show("ct", r, ct, r ? 0 : 40); show("tag", r, tag, r ? 0 : 16);
		if (!r) {
			memset(back, 0, sizeof back);
			r = ccecies_decrypt_gcm_composite(a, &d, back, s1, in + 50, 11, in + 80, 40, ct, eph, tag);
			show("dec", r, back, 40);
			tag[0] ^= 1;
			printf("bad %d\n", ccecies_decrypt_gcm_composite(a, &d, back, s1, in + 50, 11, in + 80, 40, ct, eph, tag) != 0);
			memset(c, 0, sizeof c);
			r = ccecies_import_eph_pub(cps[k], &d, p, eph, c);
			if (!r) ccec_export_pub(c, out);
			show("import", r, out, r ? 0 : 65);
			printf("import short %d\n", ccecies_import_eph_pub(cps[k], &d, p - 1, eph, c) != 0);
		}
	}
	return 0;
}
