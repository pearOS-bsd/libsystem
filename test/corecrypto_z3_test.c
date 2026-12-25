/* SPDX-License-Identifier: BSD-2-Clause */
/* RSA keys from their parts, and printing them: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"
#include <unistd.h>
#include "rsa_test_keys.h"
int ccrsa_import_priv(void *, size_t, const uint8_t *), ccrsa_export_priv(void *, size_t, uint8_t *);
size_t ccrsa_import_priv_n(size_t, const uint8_t *), ccrsa_export_priv_size(void *);
int ccrsa_make_priv(void *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *),
	ccrsa_recover_priv(void *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, void *);
int ccrsa_get_fullkey_components(void *, uint8_t *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *, uint8_t *, size_t *);
void ccrsa_dump_public_key(void *), ccrsa_dump_full_key(void *);
static uint64_t full[1200], k2[1200];
static uint8_t m[600], e[600], p[600], q[600], der[3000], d[600];

static void out(const char *what, int rc, void *k)
{
	size_t l = rc ? 0 : ccrsa_export_priv_size(k);
	if (l) ccrsa_export_priv(k, l, der);
	show(what, rc, der, l);
}

int main(void)
{
	start();
	setvbuf(stdout, NULL, _IONBF, 0);
	dup2(1, 2);	/* the dumps go to stderr */
	const uint8_t *keys[] = { rsa1024_der, rsa2048_der, rsa1088_der };
	size_t lens[] = { sizeof rsa1024_der, sizeof rsa2048_der, sizeof rsa1088_der };
	for (int i = 0; i < 3; i++) {
		size_t n = ccrsa_import_priv_n(lens[i], keys[i]);
		full[0] = n;
		ccrsa_import_priv(full, lens[i], keys[i]);
		size_t a = sizeof m, b = sizeof e, c = sizeof p, f = sizeof q;
		ccrsa_get_fullkey_components(full, m, &a, e, &b, p, &c, q, &f);
		ccrsa_dump_public_key(full);
		ccrsa_dump_full_key(full);
		/* d is in the block: after N, e and the field's constants */
		for (size_t j = 0; j < 8 * n; j++) d[j] = ((uint8_t *)(full + 4 + 3 * n))[8 * n - 1 - j];
		memset(k2, 0, sizeof k2); k2[0] = n;
		out("make", ccrsa_make_priv(k2, b, e, c, p, f, q), k2);
		memset(k2, 0, sizeof k2); k2[0] = n;
		out("swapped", ccrsa_make_priv(k2, b, e, f, q, c, p), k2);
		memset(k2, 0, sizeof k2); k2[0] = n;
		out("recover", ccrsa_recover_priv(k2, a, m, b, e, 8 * n, d, &rng), k2);
		k2[0] = n;
		printf("same %d\n", ccrsa_make_priv(k2, b, e, c, p, c, p));
		uint8_t three = 3, one = 1;
		printf("tiny %d %d\n", ccrsa_make_priv(k2, b, e, c, p, 1, &three), ccrsa_make_priv(k2, 1, &one, c, p, f, q) != 0);
		k2[0] = n - 1;
		printf("small %d\n", ccrsa_make_priv(k2, b, e, c, p, f, q));
		k2[0] = n;
		m[a - 1] ^= 1;
		printf("even %d\n", ccrsa_recover_priv(k2, a, m, b, e, 8 * n, d, &rng));
	}
	return 0;
}
