/* SPDX-License-Identifier: BSD-2-Clause */
/* Shamir sharing: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "corecrypto_show.h"

size_t ccss_sizeof_parameters(size_t), ccss_sizeof_share(const void *), ccss_sizeof_generator(const void *), ccss_sizeof_share_bag(const void *),
	ccss_shamir_share_sizeof_y(const void *), ccss_shamir_parameters_maximum_secret_length(const void *);
int ccss_shamir_parameters_init(void *, size_t, const uint8_t *, uint32_t), ccss_shamir_share_export(const void *, uint32_t *, uint8_t *, size_t),
	ccss_shamir_share_import(void *, uint32_t, const uint8_t *, size_t), ccss_shamir_share_generator_init(void *, const void *, void *, const uint8_t *, size_t),
	ccss_shamir_share_generator_init_with_secrets_less_than_prime(void *, const void *, void *, const uint8_t *, size_t),
	ccss_shamir_share_generator_generate_share(const void *, uint32_t, void *), ccss_shamir_share_generator_serialize(size_t, uint8_t *, const void *),
	ccss_shamir_share_generator_deserialize(void *, const void *, size_t, const uint8_t *), ccss_shamir_share_bag_add_share(void *, const void *),
	ccss_shamir_share_bag_recover_secret(const void *, uint8_t *, size_t);
void ccss_shamir_share_init(void *, const void *), ccss_shamir_share_bag_init(void *, const void *);
_Bool ccss_sizeof_shamir_share_generator_serialization(const void *, size_t *), csss_shamir_share_bag_can_recover_secret(const void *);
extern const uint8_t CCSS_PRIME_P192[], CCSS_PRIME_P224[], CCSS_PRIME_P256[], CCSS_PRIME_P384[], CCSS_PRIME_P521[];

static uint64_t par[64], par2[64], par3[64], gen[1024], gen2[1024], bag[1024], sh[64], sh2[64];
static uint8_t ser[2048], sec[128], out[128];

int main(void)
{
	start();
	const uint8_t *primes[] = { CCSS_PRIME_P192, CCSS_PRIME_P224, CCSS_PRIME_P256, CCSS_PRIME_P384, CCSS_PRIME_P521 };
	size_t lens[] = { 24, 28, 32, 48, 66 };
	for (int i = 0; i < 100; i++) sec[i] = (uint8_t)(i * 7 + 3);
	for (int k = 0; k < 5; k++) {
		size_t l = lens[k], sl = l - 1, size = 0;
		show("prime", 0, primes[k], l);
		printf("t1 %d\n", ccss_shamir_parameters_init(par, l, primes[k], 1));
		printf("init %d size %zu\n", ccss_shamir_parameters_init(par, l, primes[k], 3), ccss_sizeof_parameters(l));
		printf("sizes %zu %zu %zu %zu\n", ccss_sizeof_share(par), ccss_sizeof_generator(par), ccss_sizeof_share_bag(par), ccss_shamir_parameters_maximum_secret_length(par));
		printf("long %d\n", ccss_shamir_share_generator_init(gen, par, &rng, sec, l));
		printf("gen %d\n", ccss_shamir_share_generator_init(gen, par, &rng, sec, sl));
		printf("serialization %d %zu\n", ccss_sizeof_shamir_share_generator_serialization(gen, &size), size);
		printf("ser short %d\n", ccss_shamir_share_generator_serialize(size - 1, ser, gen));
		int e = ccss_shamir_share_generator_serialize(size, ser, gen);
		show("ser", e, ser, size);
		printf("deser %d %d\n", ccss_shamir_share_generator_deserialize(gen2, par, size, ser), ccss_shamir_share_generator_deserialize(gen2, par, size - 1, ser));
		printf("deser %d\n", ccss_shamir_share_generator_deserialize(gen2, par, size, ser));
		ccss_shamir_share_init(sh, par);
		ccss_shamir_share_bag_init(bag, par);
		printf("y %zu\n", ccss_shamir_share_sizeof_y(sh));
		printf("x0 %d\n", ccss_shamir_share_generator_generate_share(gen, 0, sh));
		uint32_t xs[] = { 5, 1, 0xfffffff1u };
		for (int i = 0; i < 3; i++) {
			uint32_t x = 0;
			printf("share %d\n", ccss_shamir_share_generator_generate_share(i ? gen2 : gen, xs[i], sh));
			printf("export %d short %d\n", ccss_shamir_share_export(sh, &x, out, l), ccss_shamir_share_export(sh, &x, out, 3));
			show("y", (long)x, out, l);
			ccss_shamir_share_init(sh2, par);
			printf("import %d\n", ccss_shamir_share_import(sh2, x, out, l));
			printf("can %d recover %d\n", csss_shamir_share_bag_can_recover_secret(bag), ccss_shamir_share_bag_recover_secret(bag, out, l));
			printf("add %d\n", ccss_shamir_share_bag_add_share(bag, sh2));
			printf("again %d\n", ccss_shamir_share_bag_add_share(bag, sh2));
		}
		printf("can %d\n", csss_shamir_share_bag_can_recover_secret(bag));
		printf("small %d\n", ccss_shamir_share_bag_recover_secret(bag, out, sl - 1));
		e = ccss_shamir_share_bag_recover_secret(bag, out, sl);
		show("secret", e, out, sl);
		printf("over %d\n", ccss_shamir_share_import(sh2, 9, primes[k], l));
		printf("less %d %d\n", ccss_shamir_share_generator_init_with_secrets_less_than_prime(gen, par, &rng, sec, l),
			ccss_shamir_share_generator_init_with_secrets_less_than_prime(gen, par, &rng, primes[k], l));
		ccss_shamir_parameters_init(par2, lens[(k + 1) % 5], primes[(k + 1) % 5], 2);
		ccss_shamir_share_init(sh2, par2);
		printf("fields %d\n", ccss_shamir_share_generator_generate_share(gen, 4, sh2));
	}
	uint8_t p7 = 7;
	printf("small prime %d %d\n", ccss_shamir_parameters_init(par3, 1, &p7, 7), ccss_shamir_parameters_init(par3, 1, &p7, 6));
	return 0;
}
