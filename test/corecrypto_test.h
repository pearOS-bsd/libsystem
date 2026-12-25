/* SPDX-License-Identifier: BSD-2-Clause */
/* The functions the test calls that pear_cc.h does not declare (our files define them). */
#include "pear_cc.h"

int ccpbkdf2_hmac(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, size_t, void *);
int cchkdf(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, void *);
int cchkdf_extract(const struct ccdigest_info *, size_t, const void *, size_t, const void *, void *);
int cchkdf_expand(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccnistkdf_ctr_hmac(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, void *);
int ccnistkdf_ctr_hmac_fixed(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);
int ccansikdf_x963(const struct ccdigest_info *, size_t, const void *, size_t, const void *, size_t, void *);

#define M(T, p) const struct T *p(void);
#define SET(p) M(ccmode_ecb, p##_ecb_encrypt_mode) M(ccmode_ecb, p##_ecb_decrypt_mode) M(ccmode_cbc, p##_cbc_encrypt_mode) M(ccmode_cbc, p##_cbc_decrypt_mode) \
	M(ccmode_stream, p##_cfb_encrypt_mode) M(ccmode_stream, p##_cfb_decrypt_mode) M(ccmode_stream, p##_cfb8_encrypt_mode) M(ccmode_stream, p##_cfb8_decrypt_mode) \
	M(ccmode_stream, p##_ofb_crypt_mode) M(ccmode_ctr, p##_ctr_crypt_mode)
SET(ccdes) SET(ccdes3) SET(ccblowfish) SET(cccast) SET(ccrc2)
M(ccmode_stream, ccaes_cfb_encrypt_mode) M(ccmode_stream, ccaes_cfb_decrypt_mode) M(ccmode_stream, ccaes_cfb8_encrypt_mode) M(ccmode_stream, ccaes_cfb8_decrypt_mode)
M(ccmode_stream, ccaes_ofb_crypt_mode)

int cccbc_init(const struct ccmode_cbc *, void *, size_t, const void *);
int cccbc_set_iv(const struct ccmode_cbc *, void *, const void *);
int cccbc_update(const struct ccmode_cbc *, const void *, void *, size_t, const void *, void *);
int cccbc_one_shot(const struct ccmode_cbc *, size_t, const void *, const void *, size_t, const void *, void *);
int ccctr_one_shot(const struct ccmode_ctr *, size_t, const void *, const void *, size_t, const void *, void *);

int ccgcm_init(const struct ccmode_gcm *, void *, size_t, const void *);
int ccgcm_set_iv(const struct ccmode_gcm *, void *, size_t, const void *);
int ccgcm_set_iv_legacy(const struct ccmode_gcm *, void *, size_t, const void *);
int ccgcm_aad(const struct ccmode_gcm *, void *, size_t, const void *);
int ccgcm_update(const struct ccmode_gcm *, void *, size_t, const void *, void *);
int ccgcm_finalize(const struct ccmode_gcm *, void *, size_t, void *);
int ccgcm_reset(const struct ccmode_gcm *, void *);
int ccgcm_one_shot(const struct ccmode_gcm *, size_t, const void *, size_t, const void *, size_t, const void *, size_t, const void *, void *, size_t, void *);

int ccccm_set_iv(const struct ccmode_ccm *, void *, void *, size_t, const void *, size_t, size_t, size_t);
int ccccm_cbcmac(const struct ccmode_ccm *, void *, void *, size_t, const void *);

int cccmac_init(const struct ccmode_cbc *, void *, size_t, const void *);
int cccmac_update(void *, size_t, const void *);
int cccmac_final_generate(void *, size_t, void *);
int cccmac_one_shot_generate(const struct ccmode_cbc *, size_t, const void *, size_t, const void *, size_t, void *);

int ccwrap_auth_encrypt(const struct ccmode_ecb *, void *, size_t, const void *, size_t *, void *);
int ccwrap_auth_decrypt(const struct ccmode_ecb *, void *, size_t, const void *, size_t *, void *);

#define PAD(n) size_t ccpad_cts##n##_encrypt(const struct ccmode_cbc *, void *, void *, size_t, const void *, void *); \
	size_t ccpad_cts##n##_decrypt(const struct ccmode_cbc *, void *, void *, size_t, const void *, void *);
PAD(1) PAD(2) PAD(3)
size_t ccpad_pkcs7_encrypt(const struct ccmode_cbc *, void *, void *, size_t, const void *, void *);
size_t ccpad_pkcs7_decrypt(const struct ccmode_cbc *, void *, void *, size_t, const void *, void *);
int ccxts_one_shot(const struct ccmode_xts *, size_t, const void *, const void *, const void *, size_t, const void *, void *);
size_t ccpad_xts_encrypt(const struct ccmode_xts *, void *, void *, size_t, const void *, void *);
size_t ccpad_xts_decrypt(const struct ccmode_xts *, void *, void *, size_t, const void *, void *);

int ccchacha20(const void *, const void *, uint32_t, size_t, const void *, void *);
int ccpoly1305(const void *, size_t, const void *, void *);
const void *ccchacha20poly1305_info(void);
int ccchacha20poly1305_encrypt_oneshot(const void *, const void *, const void *, size_t, const void *, size_t, const void *, void *, void *);
int ccchacha20poly1305_decrypt_oneshot(const void *, const void *, const void *, size_t, const void *, size_t, const void *, void *, const void *);

size_t ccder_sizeof(ccder_tag, size_t), ccder_sizeof_tag(ccder_tag), ccder_sizeof_integer(cc_size, const cc_unit *), ccder_sizeof_uint64(uint64_t),
	ccder_sizeof_implicit_uint64(ccder_tag, uint64_t), ccder_sizeof_raw_octet_string(size_t), ccder_sizeof_implicit_raw_octet_string(ccder_tag, size_t);
uint8_t *ccder_encode_tl(ccder_tag, size_t, const uint8_t *, uint8_t *), *ccder_encode_integer(cc_size, const cc_unit *, const uint8_t *, uint8_t *),
	*ccder_encode_uint64(uint64_t, const uint8_t *, uint8_t *), *ccder_encode_implicit_uint64(ccder_tag, uint64_t, const uint8_t *, uint8_t *),
	*ccder_encode_constructed_tl(ccder_tag, const uint8_t *, const uint8_t *, uint8_t *), *ccder_encode_raw_octet_string(size_t, const uint8_t *, const uint8_t *, uint8_t *),
	*ccder_encode_implicit_raw_octet_string(ccder_tag, size_t, const uint8_t *, const uint8_t *, uint8_t *), *ccder_encode_body(size_t, const uint8_t *, const uint8_t *, uint8_t *);
const uint8_t *ccder_decode_tag(ccder_tag *, const uint8_t *, const uint8_t *), *ccder_decode_tl(ccder_tag, size_t *, const uint8_t *, const uint8_t *),
	*ccder_decode_uint(cc_size, cc_unit *, const uint8_t *, const uint8_t *), *ccder_decode_uint_n(cc_size *, const uint8_t *, const uint8_t *),
	*ccder_decode_uint64(uint64_t *, const uint8_t *, const uint8_t *), *ccder_decode_seqii(cc_size, cc_unit *, cc_unit *, const uint8_t *, const uint8_t *),
	*ccder_decode_sequence_tl(const uint8_t **, const uint8_t *, const uint8_t *), *ccder_decode_bitstring(const uint8_t **, size_t *, const uint8_t *, const uint8_t *);
cc_size ccder_decode_rsa_pub_n(const uint8_t *, const uint8_t *);
bool ccder_blob_encode_implicit_uint64(ccder_blob *, ccder_tag, uint64_t);
bool ccder_blob_encode_implicit_raw_octet_string(ccder_blob *, ccder_tag, size_t, const void *);
bool ccder_blob_encode_body(ccder_blob *, size_t, const void *);
bool ccder_blob_encode_body_tl(ccder_blob *, ccder_tag, size_t, const void *);
bool ccder_blob_reserve_tl(ccder_blob *, ccder_tag, size_t, ccder_blob *);
bool ccder_blob_encode_tl(ccder_blob *, ccder_tag, size_t);
bool ccder_blob_decode_sequence_tl(ccder_read_blob *, ccder_read_blob *);
bool ccder_blob_decode_range(ccder_read_blob *, ccder_tag, ccder_read_blob *);
bool ccder_blob_decode_tl(ccder_read_blob *, ccder_tag, size_t *);
bool ccder_blob_decode_tag(ccder_read_blob *, ccder_tag *);
bool ccder_blob_decode_len(ccder_read_blob *, size_t *);

void cc_atfork_prepare(void), cc_atfork_parent(void);
