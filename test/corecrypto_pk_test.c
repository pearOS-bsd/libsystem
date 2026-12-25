/* SPDX-License-Identifier: BSD-2-Clause */
/* Public key and newer parts of libcorecrypto: the lines must be the same with Apple's library and with ours. */
#include <stdio.h>
#include <stdlib.h>
#include "pear_cc_pk.h"
#include "dh.h"
#include "pq.h"
#include "rfc6637.h"
#include "ecies.h"
#include "hpke.h"
#include "vrf.h"
#include "srp.h"
#include "spake.h"
#include "sae.h"

static void hex(const char *tag, int rc, const void *p, size_t n)
{
	printf("%s %d ", tag, rc);
	for (size_t i = 0; i < n; i++) printf("%02x", ((const uint8_t *)p)[i]);
	printf("\n");
}
static void fill(uint8_t *p, size_t n, unsigned seed) { for (size_t i = 0; i < n; i++) p[i] = (uint8_t)(seed * 167 + i * 13 + (i >> 3)); }

/* a generator that repeats: the same private keys with both libraries */
static unsigned det_seed;
static int det_generate(struct ccrng_state *r, size_t n, void *out) { (void)r; fill(out, n, det_seed++); return 0; }
static struct ccrng_state det = { det_generate };

static uint8_t in[4096], out[8192], back[4096];

#include "corecrypto_pk_sym.h"
#include "corecrypto_pk_curves.h"
#include "corecrypto_pk_ec.h"
#include "corecrypto_pk_rsa.h"
#include "corecrypto_pk_misc.h"
#include "corecrypto_pk_dh.h"
#include "corecrypto_pk_pq.h"
#include "corecrypto_pk_6637.h"
#include "corecrypto_pk_ecies.h"
#include "corecrypto_pk_hpke.h"
#include "corecrypto_pk_vrf.h"
#include "corecrypto_pk_srp.h"
#include "corecrypto_pk_spake.h"
#include "corecrypto_pk_sae.h"

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	fill(in, sizeof in, 7);
	bignum();
	siv();
	scrypt();
	hmacmd2();
	curves();
	ec();
	rsa();
	lr();
	ec_more();
	dh();
	pq();
	rfc6637();
	ecies();
	hpke();
	vrf();
	srp();
	spake();
	sae();
	printf("end\n");
	return 0;
}
