/* SPDX-License-Identifier: BSD-2-Clause */
/* SRP with every option, client against server: the same lines from Apple's library and from ours (test/corecrypto.sh). */
#include "srp.h"
#include "corecrypto_show.h"

static uint64_t cc[1600], sc[1600];
static uint8_t A[1024], B[1024], v[1024], salt[64], M[64], HAMK[64], junk[1024];

static void state(const char *who, struct ccsrp_ctx *c)
{
	size_t len = 0;
	const void *k = ccsrp_get_session_key(c, &len), *s = ccsrp_get_premaster_secret(c);
	printf("%s flags=%x auth=%d len=%zu\n", who, c->flags, ccsrp_is_authenticated(c), len);
	if (k) show("K", 0, k, len);
	if (s) show("S", 0, s, ccsrp_exchange_size(c));
}

static void run(ccdh_const_gp_t gp, const struct ccdigest_info *di, uint32_t opt, unsigned s0, int nouser)
{
	struct ccsrp_ctx *c = (void *)cc, *s = (void *)sc;
	size_t n = ccsrp_sizeof_public_key(gp), h = ccsrp_sizeof_M_HAMK(di);
	printf("-- opt %x seed %u sizes %zu %zu %zu %zu\n", opt, s0, n, ccsrp_sizeof_verifier(gp), h, ccsrp_sizeof_session_key(di, opt));
	ccsrp_ctx_init_option(c, di, gp, opt, &rng);
	ccsrp_ctx_init_option(s, di, gp, opt, &rng);
	ccsrp_client_set_noUsernameInX(c, nouser);
	printf("sizes2 %zu %zu %zu\n", ccsrp_exchange_size(c), ccsrp_session_size(c), ccsrp_get_session_key_length(c));
	seed = s0;
	int r = ccsrp_generate_salt_and_verification(c, &rng, "alice", 8, "password", 16, salt, v);
	show("salt", r, salt, 16);
	show("v", r, v, n);
	seed = s0 + 1;
	r = ccsrp_client_start_authentication(c, &rng, A);
	show("A", r, A, n);
	seed = s0 + 2;
	r = ccsrp_server_generate_public_key(s, &rng, v, B);
	show("B", r, B, n);
	seed = s0 + 3;
	r = ccsrp_client_process_challenge(c, "alice", 8, "password", 16, salt, B, M);
	show("M", r, M, r ? 0 : h);
	if (r) return;
	seed = s0 + 4;
	r = ccsrp_server_compute_session(s, "alice", 16, salt, A);
	printf("compute %d\n", r);
	state("client", c);
	state("server", s);
	memset(HAMK, 0, sizeof HAMK);
	M[0] ^= 1;
	printf("bad M %d\n", ccsrp_server_verify_session(s, M, HAMK));
	M[0] ^= 1;
	int ok = ccsrp_server_verify_session(s, M, HAMK);
	printf("server %d\n", ok);
	show("HAMK", ok, HAMK, h);
	HAMK[0] ^= 1;
	printf("bad HAMK %d\n", ccsrp_client_verify_session(c, HAMK));
	HAMK[0] ^= 1;
	printf("client %d\n", ccsrp_client_verify_session(c, HAMK));
	state("client", c);
	state("server", s);
	/* the server in one call */
	ccsrp_ctx_init_option(s, di, gp, opt, &rng);
	seed = s0 + 2;
	r = ccsrp_server_start_authentication(s, &rng, "alice", 16, salt, v, A, B);
	show("B one", r, B, n);
	state("server one", s);
	/* a zero and a multiple of N from the peer */
	memset(junk, 0, sizeof junk);
	printf("zero %d\n", ccsrp_server_compute_session(s, "alice", 16, salt, junk));
	ccsrp_ctx_init_option(c, di, gp, opt, &rng);
	ccsrp_client_start_authentication(c, &rng, A);
	printf("zero B %d\n", ccsrp_client_process_challenge(c, "alice", 8, "password", 16, salt, junk, M));
	state("client zero", c);
	printf("early %d %d\n", ccsrp_client_verify_session(c, HAMK), ccsrp_server_verify_session(c, M, HAMK));
}

int main(void)
{
	start();
	const struct ccdigest_info *d[] = { ccsha1_di(), ccsha256_di(), ccsha512_di() };
	for (int kdf = 0; kdf < 3; kdf++)
		for (int old = 0; old < 2; old++)
			for (int strip = 0; strip < 4; strip++) {
				uint32_t opt = kdf | old << 3 | strip << 6;
				run(ccsrp_gp_rfc5054_1024(), d[(kdf + strip) % 3], opt, 100 * (opt + 1), strip == 1);
			}
	/* leading zeros somewhere: many keys over the smallest group */
	for (int i = 0; i < 300; i++) run(ccsrp_gp_rfc5054_1024(), d[0], (i % 3) | (i / 3 % 4) << 6, 100000 + 17 * i, 0);
	run(ccsrp_gp_rfc5054_2048(), d[1], 0, 5, 0);
	run(ccsrp_gp_rfc5054_8192(), d[2], 1, 6, 0);
	return 0;
}
