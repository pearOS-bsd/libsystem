/* SPDX-License-Identifier: BSD-2-Clause */
/* Each key pair sets the generator's seed again: macOS also draws from it to blind the scalar multiplication.  X25519, X448, Ed25519, Ed448.  macOS randomizes its signatures (RFC 8032's do not), so they are only verified. */
static void curves(void)
{
	uint8_t pk[64], sk[64], pk2[64], sk2[64], z[64], sig[128], base[64] = { 0 };
	for (int i = 0; i < 8; i++) {
		int rc;
		det_seed = 1000 + i; rc = cccurve25519_make_key_pair(&det, pk, sk); hex("x25519sk", rc, sk, 32); hex("x25519pk", rc, pk, 32);
		det_seed = 2000 + i; rc = cccurve25519_make_key_pair(&det, pk2, sk2);
		rc = cccurve25519_with_rng(&det, z, sk, pk2); hex("x25519z", rc, z, 32);
		rc = cccurve25519(z, sk2, pk); hex("x25519z2", rc, z, 32);
		fill(sk, 32, 200 + i);
		rc = cccurve25519_make_pub(pk, sk); hex("x25519raw", rc, pk, 32);
		rc = cccurve25519_make_pub_with_rng(&det, pk, sk); hex("x25519raw2", rc, pk, 32);
		fill(base, 32, 300 + i);
		memset(z, 0x55, 32); rc = cccurve25519(z, sk, base); hex("x25519any", rc, z, 32);

		det_seed = 3000 + i; rc = cccurve448_make_key_pair(&det, pk, sk); hex("x448sk", rc, sk, 56); hex("x448pk", rc, pk, 56);
		det_seed = 4000 + i; rc = cccurve448_make_key_pair(&det, pk2, sk2);
		rc = cccurve448(&det, z, sk, pk2); hex("x448z", rc, z, 56);
		fill(sk, 56, 400 + i);
		rc = cccurve448_make_pub(&det, pk, sk); hex("x448raw", rc, pk, 56);

		det_seed = 5000 + i; rc = cced25519_make_key_pair(ccsha512_di(), &det, pk, sk); hex("ed25519sk", rc, sk, 32); hex("ed25519pk", rc, pk, 32);
		rc = cced25519_make_pub_with_rng(ccsha512_di(), &det, pk2, sk); hex("ed25519pk2", rc, pk2, 32);
		rc = cced25519_sign_with_rng(ccsha512_di(), &det, sig, 10 * i, in, pk, sk);
		printf("ed25519sig %d ver %d", rc, cced25519_verify(ccsha512_di(), 10 * i, in, sig, pk));
		sig[3] ^= 1; printf(" %d", cced25519_verify(ccsha512_di(), 10 * i, in, sig, pk)); sig[3] ^= 1;
		printf(" %d\n", cced25519_verify(ccsha512_di(), 10 * i + 1, in, sig, pk));

		det_seed = 6000 + i; rc = cced448_make_key_pair(&det, pk, sk); hex("ed448sk", rc, sk, 57); hex("ed448pk", rc, pk, 57);
		rc = cced448_make_pub(&det, pk2, sk); hex("ed448pk2", rc, pk2, 57);
		rc = cced448_sign(&det, sig, 10 * i, in, pk, sk); printf("ed448ver %d %d", rc, cced448_verify(10 * i, in, sig, pk));
		sig[3] ^= 1; printf(" %d\n", cced448_verify(10 * i, in, sig, pk));
	}
	/* low order points */
	for (int i = 0; i < 2; i++) {
		memset(base, 0, sizeof base); base[0] = i; fill(sk, 56, 9);
		memset(z, 0x55, 56); int rc = cccurve25519(z, sk, base); hex("x25519low", rc, z, 32);
		memset(z, 0x55, 56); rc = cccurve448(&det, z, sk, base); hex("x448low", rc, z, 56);
	}
}
