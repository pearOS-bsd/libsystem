/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * Diffie-Hellman over a prime field (measured on macOS 26.7.2).  A group is the field of p {n, bitlen, funcs, p[n], -p^-1, R^2 mod p}, then g[n],
 * q[n] (zero when not known) and l, the private key's bits (zero: not set).  A key is {group, pad, y[n]} and, private, x[n].
 */
#ifndef PEAR_CC_DH_H
#define PEAR_CC_DH_H
#include "ec.h"

struct ccdh_gp { cc_size n; size_t bitlen; const void *funcs; cc_unit ccn[]; };
typedef const struct ccdh_gp *ccdh_const_gp_t;
struct ccdh_key { ccdh_const_gp_t gp; uint64_t pad; cc_unit ccn[]; };
typedef struct ccdh_key *ccdh_full_ctx_t, *ccdh_pub_ctx_t;

#define dh_p(g) ((g)->ccn)
#define dh_g(g) ((g)->ccn + 1 + 2 * (g)->n)
#define dh_q(g) ((g)->ccn + 1 + 3 * (g)->n)
#define dh_l(g) ((g)->ccn[1 + 4 * (g)->n])
#define dh_y(k) ((k)->ccn)
#define dh_x(k) ((k)->ccn + (k)->gp->n)

cc_size ccdh_gp_n(ccdh_const_gp_t);
size_t ccdh_ccn_size(ccdh_const_gp_t);
size_t ccdh_gp_size(size_t nbytes);
int ccdh_init_gp_from_bytes(struct ccdh_gp *, cc_size n, size_t plen, const uint8_t *p, size_t glen, const uint8_t *g, size_t qlen, const uint8_t *q, size_t l);
void ccdh_ctx_init(ccdh_const_gp_t, ccdh_pub_ctx_t);
ccdh_pub_ctx_t ccdh_ctx_public(ccdh_full_ctx_t);
int ccdh_import_pub(ccdh_const_gp_t, size_t len, const uint8_t *, ccdh_pub_ctx_t);
size_t ccdh_export_pub_size(ccdh_pub_ctx_t);
void ccdh_export_pub(ccdh_pub_ctx_t, void *);
int ccdh_generate_key(ccdh_const_gp_t, struct ccrng_state *, ccdh_full_ctx_t);
int ccdh_compute_shared_secret(ccdh_full_ctx_t, ccdh_pub_ctx_t, size_t *len, uint8_t *out, struct ccrng_state *);

ccdh_const_gp_t ccdh_gp_rfc2409group02(void), ccdh_gp_rfc3526group05(void), ccdh_gp_rfc3526group14(void), ccdh_gp_rfc3526group15(void), ccdh_gp_rfc3526group16(void),
	ccdh_gp_rfc3526group17(void), ccdh_gp_rfc3526group18(void), ccdh_gp_rfc5114_MODP_1024_160(void), ccdh_gp_rfc5114_MODP_2048_224(void), ccdh_gp_rfc5114_MODP_2048_256(void),
	ccsrp_gp_rfc5054_1024(void), ccsrp_gp_rfc5054_2048(void), ccsrp_gp_rfc5054_3072(void), ccsrp_gp_rfc5054_4096(void), ccsrp_gp_rfc5054_8192(void), ccdh_gp_apple768(void);
const uint8_t *ccder_decode_dhparams(struct ccdh_gp *, const uint8_t *der, const uint8_t *end);
#endif
