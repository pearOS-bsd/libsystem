/* SPDX-License-Identifier: BSD-2-Clause */
/* between spi.c and pk.c: OpenSSL's digest for a CCDigestAlgorithm, NULL if there is none */
#include <openssl/evp.h>
const EVP_MD *pear_md(uint32_t alg) __attribute__((visibility("hidden")));
