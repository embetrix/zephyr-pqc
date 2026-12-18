/* SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> */
/* SPDX-License-Identifier: Apache-2.0 */

#ifndef PQC_TLS_BRIDGE_H
#define PQC_TLS_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

/* Fixed byte buffers keep leancrypto structs behind the C boundary */
#define PQC_TLS_HASH_SIZE 256
#define PQC_TLS_KX_SECRET_SIZE 2432
#define PQC_TLS_KX_PUBLIC_SIZE 1216
#define PQC_TLS_KX_PEER_SIZE 1120

struct pqc_tls_slice {
	const uint8_t *data;
	size_t len;
};

/* Call once before starting any TLS connections */
int pqc_tls_init(void);
int pqc_tls_random(uint8_t *out, size_t len);
int pqc_tls_hash_init(uint8_t state[PQC_TLS_HASH_SIZE]);
void pqc_tls_hash_update(uint8_t state[PQC_TLS_HASH_SIZE], const uint8_t *in,
			 size_t len);
void pqc_tls_hash_final(uint8_t state[PQC_TLS_HASH_SIZE], uint8_t out[32]);
int pqc_tls_hmac(const uint8_t *key, size_t keylen,
		 const struct pqc_tls_slice *parts, size_t count, uint8_t out[32]);
int pqc_tls_kx_start(uint8_t secret[PQC_TLS_KX_SECRET_SIZE],
		     uint8_t public_key[PQC_TLS_KX_PUBLIC_SIZE]);
int pqc_tls_kx_complete(const uint8_t secret[PQC_TLS_KX_SECRET_SIZE],
			const uint8_t peer[PQC_TLS_KX_PEER_SIZE], uint8_t out[64]);
int pqc_tls_ed25519_verify(const uint8_t pk[32], const uint8_t sig[64],
			   const uint8_t *msg, size_t len);
int pqc_tls_aes_gcm(int decrypt, const uint8_t key[16], const uint8_t iv[12],
		    const uint8_t aad[5], uint8_t *data, size_t len,
		    uint8_t tag[16]);

#endif
