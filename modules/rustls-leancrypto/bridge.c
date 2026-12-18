/* SPDX-FileCopyrightText: 2026 Embetrix Embedded Systems Solutions <ayoub.zaki@embetrix.com> */
/* SPDX-License-Identifier: Apache-2.0 */

#include <string.h>
#include <lc_sha256.h>
#include <lc_hmac.h>
#include <lc_aes_gcm.h>
#include <lc_ed25519.h>
#include <lc_x25519.h>
#include <lc_kyber_768.h>
#include <lc_memset_secure.h>
#include "bridge.h"

#ifdef __ZEPHYR__
#include <status_algorithms.h>
#else
#include <lc_init.h>
#endif

int pqc_tls_init(void)
{
#ifdef __ZEPHYR__
	non_pqc_algs_enable();
	return 0;
#else
	return lc_init(LC_INIT_NON_PQC_ENABLED);
#endif
}

_Static_assert(sizeof(struct lc_hash_ctx) <= PQC_TLS_HASH_SIZE, "hash buffer");
_Static_assert(sizeof(struct lc_kyber_768_sk) == 2400, "ML-KEM secret size");
_Static_assert(sizeof(struct lc_kyber_768_pk) == 1184, "ML-KEM public size");
_Static_assert(sizeof(struct lc_kyber_768_ct) == 1088, "ML-KEM ciphertext size");

int pqc_tls_random(uint8_t *out, size_t len)
{
	return lc_rng_generate(lc_seeded_rng, NULL, 0, out, len);
}

int pqc_tls_hash_init(uint8_t state[PQC_TLS_HASH_SIZE])
{
	struct lc_hash_ctx ctx = { 0 };
	int ret;

	LC_HASH_SET_CTX((&ctx), lc_sha256);
	ret = lc_hash_init(&ctx);
	memset(state, 0, PQC_TLS_HASH_SIZE);
	memcpy(state, &ctx, sizeof(ctx));
	lc_memset_secure(&ctx, 0, sizeof(ctx));
	return ret;
}

void pqc_tls_hash_update(uint8_t state[PQC_TLS_HASH_SIZE], const uint8_t *in,
			 size_t len)
{
	struct lc_hash_ctx ctx;

	memcpy(&ctx, state, sizeof(ctx));
	lc_hash_update(&ctx, in, len);
	memcpy(state, &ctx, sizeof(ctx));
	lc_memset_secure(&ctx, 0, sizeof(ctx));
}

void pqc_tls_hash_final(uint8_t state[PQC_TLS_HASH_SIZE], uint8_t out[32])
{
	struct lc_hash_ctx ctx;

	memcpy(&ctx, state, sizeof(ctx));
	lc_hash_final(&ctx, out);
	lc_memset_secure(&ctx, 0, sizeof(ctx));
	lc_memset_secure(state, 0, PQC_TLS_HASH_SIZE);
}

int pqc_tls_hmac(const uint8_t *key, size_t keylen,
		 const struct pqc_tls_slice *parts, size_t count, uint8_t out[32])
{
	LC_HMAC_CTX_ON_STACK(ctx, lc_sha256);
	int ret = lc_hmac_init(ctx, key, keylen);

	if (!ret) {
		for (size_t i = 0; i < count; i++) {
			lc_hmac_update(ctx, parts[i].data, parts[i].len);
		}
		lc_hmac_final(ctx, out);
	}
	lc_hmac_zero(ctx);
	return ret;
}

int pqc_tls_kx_start(uint8_t secret[PQC_TLS_KX_SECRET_SIZE],
		     uint8_t public_key[PQC_TLS_KX_PUBLIC_SIZE])
{
	struct lc_kyber_768_sk sk;
	struct lc_kyber_768_pk pk;
	struct lc_x25519_sk xsk;
	struct lc_x25519_pk xpk;
	int ret = lc_kyber_768_keypair(&pk, &sk, lc_seeded_rng);

	if (!ret) {
		ret = lc_x25519_keypair(&xpk, &xsk, lc_seeded_rng);
	}
	if (!ret) {
		memcpy(secret, sk.sk, sizeof(sk.sk));
		memcpy(secret + sizeof(sk.sk), xsk.sk, sizeof(xsk.sk));
		memcpy(public_key, pk.pk, sizeof(pk.pk));
		memcpy(public_key + sizeof(pk.pk), xpk.pk, sizeof(xpk.pk));
	} else {
		lc_memset_secure(secret, 0, PQC_TLS_KX_SECRET_SIZE);
	}
	lc_memset_secure(&sk, 0, sizeof(sk));
	lc_memset_secure(&xsk, 0, sizeof(xsk));
	return ret;
}

int pqc_tls_kx_complete(const uint8_t secret[PQC_TLS_KX_SECRET_SIZE],
			const uint8_t peer[PQC_TLS_KX_PEER_SIZE], uint8_t out[64])
{
	struct lc_kyber_768_sk sk;
	struct lc_kyber_768_ct ct;
	struct lc_kyber_768_ss ss;
	struct lc_x25519_sk xsk;
	struct lc_x25519_pk xpk;
	struct lc_x25519_ss xss;
	int ret;

	memcpy(sk.sk, secret, sizeof(sk.sk));
	memcpy(xsk.sk, secret + sizeof(sk.sk), sizeof(xsk.sk));
	memcpy(ct.ct, peer, sizeof(ct.ct));
	memcpy(xpk.pk, peer + sizeof(ct.ct), sizeof(xpk.pk));
	ret = lc_kyber_768_dec(&ss, &ct, &sk);
	if (!ret) {
		ret = lc_x25519_ss(&xss, &xpk, &xsk);
	}
	if (!ret) {
		memcpy(out, ss.ss, sizeof(ss.ss));
		memcpy(out + sizeof(ss.ss), xss.ss, sizeof(xss.ss));
	} else {
		lc_memset_secure(out, 0, 64);
	}
	lc_memset_secure(&sk, 0, sizeof(sk));
	lc_memset_secure(&xsk, 0, sizeof(xsk));
	lc_memset_secure(&ss, 0, sizeof(ss));
	lc_memset_secure(&xss, 0, sizeof(xss));
	return ret;
}

int pqc_tls_ed25519_verify(const uint8_t pk[32], const uint8_t sig[64],
			   const uint8_t *msg, size_t len)
{
	struct lc_ed25519_pk key;
	struct lc_ed25519_sig signature;

	memcpy(key.pk, pk, sizeof(key.pk));
	memcpy(signature.sig, sig, sizeof(signature.sig));
	return lc_ed25519_verify(&signature, msg, len, &key);
}

int pqc_tls_aes_gcm(int decrypt, const uint8_t key[16], const uint8_t iv[12],
		    const uint8_t aad[5], uint8_t *data, size_t len,
		    uint8_t tag[16])
{
	LC_AES_GCM_CTX_ON_STACK(ctx);
	int ret = lc_aead_setkey(ctx, key, 16, iv, 12);

	if (!ret) {
		if (decrypt) {
			ret = lc_aead_decrypt(ctx, data, data, len, aad, 5, tag, 16);
		} else {
			ret = lc_aead_encrypt(ctx, data, data, len, aad, 5, tag, 16);
		}
	}
	if (ret < 0) {
		lc_memset_secure(data, 0, len);
	}
	lc_aead_zero(ctx);
	return ret < 0 ? ret : 0;
}
