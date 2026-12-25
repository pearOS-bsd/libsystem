/* SPDX-License-Identifier: BSD-2-Clause */
/* ccapsic: private set intersection of one element of the client against one of the server, on P-256, P-384 and P-521. */
#ifndef PEAR_CC_APSIC_H
#define PEAR_CC_APSIC_H
#include "ec.h"

struct ccapsic_ctx;	/* the client's and the server's state */
size_t ccapsic_client_state_sizeof(ccec_pub_ctx_t);
size_t ccapsic_server_state_sizeof(ccec_pub_ctx_t);
int ccapsic_client_init(struct ccapsic_ctx *, ccec_pub_ctx_t server_pub, struct ccrng_state *, size_t, const void *info);
int ccapsic_server_init(struct ccapsic_ctx *, ccec_full_ctx_t server_key, struct ccrng_state *, size_t, const void *info);
int ccapsic_server_encode_element(struct ccapsic_ctx *, ccec_pub_ctx_t encoded, size_t, const void *element);
int ccapsic_client_check_intersect_response(struct ccapsic_ctx *, ccec_pub_ctx_t request, ccec_pub_ctx_t expected, size_t, const void *element, ccec_pub_ctx_t encoded);
int ccapsic_client_generate_match_response(struct ccapsic_ctx *, ccec_pub_ctx_t request, ccec_pub_ctx_t expected);
int ccapsic_server_determine_intersection(struct ccapsic_ctx *, bool *match, ccec_pub_ctx_t request, ccec_pub_ctx_t expected);
#endif
