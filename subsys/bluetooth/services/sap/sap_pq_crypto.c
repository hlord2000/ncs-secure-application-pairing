/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <psa/crypto.h>

#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/aes.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/memory.h>

#include "sap_pq_crypto.h"

BUILD_ASSERT(WC_ML_KEM_768_PUBLIC_KEY_SIZE == SAP_PQ_MLKEM_EK_LEN);
BUILD_ASSERT(WC_ML_KEM_768_CIPHER_TEXT_SIZE == SAP_PQ_MLKEM_CT_LEN);
BUILD_ASSERT(WC_ML_KEM_SS_SZ == SAP_PQ_MLKEM_SS_LEN);
BUILD_ASSERT(CURVE25519_KEYSIZE == SAP_PQ_X25519_LEN);

static const uint8_t label_sap3[] = {'S', 'A', 'P', '3'};
static const char label_rid[] = "SAP3 rid";
static const char label_ratchet[] = "SAP3 ratchet";

K_MUTEX_DEFINE(pq_lock);

static bool initialized;
static WC_RNG rng;
static struct sap_pq_metrics metrics;

/* Central ephemeral state. Static so that no heap and little stack is used. */
static MlKemKey central_mlkem;
static curve25519_key central_x25519;
static bool central_pending;

/* Peripheral scratch, used under pq_lock only. */
static MlKemKey periph_mlkem;
static curve25519_key periph_x25519;
static curve25519_key peer_x25519_key;

/* wolfCrypt RNG hook (CUSTOM_RAND_GENERATE_BLOCK in wolfssl_user_settings.h). */
int sap_pq_rand_block(unsigned char *output, unsigned int sz)
{
	return (psa_generate_random(output, sz) == PSA_SUCCESS) ? 0 : -1;
}

void sap_pq_zeroize(void *buf, size_t len)
{
	volatile uint8_t *p = buf;

	while (len--) {
		*p++ = 0;
	}
	__asm__ volatile("" ::: "memory");
}

static uint32_t cyc_now(void)
{
	return k_cycle_get_32();
}

static uint32_t cyc_us(uint32_t start)
{
	return k_cyc_to_us_floor32(k_cycle_get_32() - start);
}

int sap_pq_init(void)
{
	int err = 0;

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (!initialized) {
		if (psa_crypto_init() != PSA_SUCCESS || wolfCrypt_Init() != 0 ||
		    wc_InitRng(&rng) != 0) {
			err = -EIO;
		} else {
			initialized = true;
		}
	}
	k_mutex_unlock(&pq_lock);
	return err;
}

void sap_pq_metrics_get(struct sap_pq_metrics *out)
{
	k_mutex_lock(&pq_lock, K_FOREVER);
	*out = metrics;
	k_mutex_unlock(&pq_lock);
}

int sap_pq_random(uint8_t *buf, size_t len)
{
	return (psa_generate_random(buf, len) == PSA_SUCCESS) ? 0 : -EIO;
}

static bool all_zero(const uint8_t *buf, size_t len)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < len; i++) {
		acc |= buf[i];
	}
	return acc == 0;
}

/* X25519(priv, peer_pub) into out[32]. RFC 7748 all-zero result rejected. */
static int x25519_shared(curve25519_key *priv, const uint8_t peer_pub[SAP_PQ_X25519_LEN],
			 uint8_t out[SAP_PQ_X25519_LEN])
{
	word32 out_len = SAP_PQ_X25519_LEN;
	uint32_t t;
	int ret;

	wc_curve25519_init(&peer_x25519_key);
	ret = wc_curve25519_import_public_ex(peer_pub, SAP_PQ_X25519_LEN, &peer_x25519_key,
					     EC25519_LITTLE_ENDIAN);
	if (ret != 0) {
		wc_curve25519_free(&peer_x25519_key);
		return -EBADMSG;
	}

	t = cyc_now();
	ret = wc_curve25519_shared_secret_ex(priv, &peer_x25519_key, out, &out_len,
					     EC25519_LITTLE_ENDIAN);
	metrics.x25519_shared_us = cyc_us(t);
	wc_curve25519_free(&peer_x25519_key);

	if (ret != 0 || out_len != SAP_PQ_X25519_LEN || all_zero(out, SAP_PQ_X25519_LEN)) {
		sap_pq_zeroize(out, SAP_PQ_X25519_LEN);
		return -EBADMSG;
	}
	return 0;
}

static int x25519_keygen(curve25519_key *key, uint8_t pub[SAP_PQ_X25519_LEN])
{
	word32 len = SAP_PQ_X25519_LEN;
	uint32_t t = cyc_now();
	int ret;

	ret = wc_curve25519_init(key);
	if (ret == 0) {
		ret = wc_curve25519_make_key(&rng, CURVE25519_KEYSIZE, key);
	}
	if (ret == 0) {
		ret = wc_curve25519_export_public_ex(key, pub, &len, EC25519_LITTLE_ENDIAN);
	}
	metrics.x25519_keygen_us = cyc_us(t);

	return (ret == 0 && len == SAP_PQ_X25519_LEN) ? 0 : -EIO;
}

static void central_destroy(void)
{
	if (central_pending) {
		wc_MlKemKey_Free(&central_mlkem);
		wc_curve25519_free(&central_x25519);
	}
	sap_pq_zeroize(&central_mlkem, sizeof(central_mlkem));
	sap_pq_zeroize(&central_x25519, sizeof(central_x25519));
	central_pending = false;
}

int sap_pq_central_keygen(uint8_t x25519_pub[SAP_PQ_X25519_LEN],
			  uint8_t mlkem_ek[SAP_PQ_MLKEM_EK_LEN])
{
	uint32_t t;
	int err = 0;

	if (!x25519_pub || !mlkem_ek) {
		return -EINVAL;
	}

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (!initialized) {
		err = -EIO;
		goto out;
	}
	central_destroy();

	if (wc_MlKemKey_Init(&central_mlkem, WC_ML_KEM_768, NULL, INVALID_DEVID) != 0) {
		err = -EIO;
		goto out;
	}
	central_pending = true;

	t = cyc_now();
	if (wc_MlKemKey_MakeKey(&central_mlkem, &rng) != 0) {
		err = -EIO;
		goto out;
	}
	metrics.mlkem_keygen_us = cyc_us(t);
	metrics.mlkem_calls++;

	if (wc_MlKemKey_EncodePublicKey(&central_mlkem, mlkem_ek, SAP_PQ_MLKEM_EK_LEN) != 0) {
		err = -EIO;
		goto out;
	}

	err = x25519_keygen(&central_x25519, x25519_pub);

out:
	if (err) {
		central_destroy();
	}
	k_mutex_unlock(&pq_lock);
	return err;
}

int sap_pq_central_finish(const uint8_t peer_x25519[SAP_PQ_X25519_LEN],
			  const uint8_t mlkem_ct[SAP_PQ_MLKEM_CT_LEN], uint8_t ikm[SAP_PQ_IKM_LEN])
{
	uint32_t t;
	int err;

	if (!peer_x25519 || !mlkem_ct || !ikm) {
		return -EINVAL;
	}

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (!central_pending) {
		err = -EINVAL;
		goto out;
	}

	err = x25519_shared(&central_x25519, peer_x25519, ikm);
	if (err) {
		goto out;
	}

	/* FIPS 203 decapsulation uses implicit rejection: a bad ct yields a
	 * pseudorandom secret, so failure surfaces later as a CF/PF tag mismatch.
	 */
	t = cyc_now();
	if (wc_MlKemKey_Decapsulate(&central_mlkem, ikm + SAP_PQ_X25519_LEN, mlkem_ct,
				    SAP_PQ_MLKEM_CT_LEN) != 0) {
		err = -EBADMSG;
		goto out;
	}
	metrics.mlkem_decaps_us = cyc_us(t);
	metrics.mlkem_calls++;

out:
	if (err) {
		sap_pq_zeroize(ikm, SAP_PQ_IKM_LEN);
	}
	central_destroy();
	k_mutex_unlock(&pq_lock);
	return err;
}

void sap_pq_central_abort(void)
{
	k_mutex_lock(&pq_lock, K_FOREVER);
	central_destroy();
	k_mutex_unlock(&pq_lock);
}

int sap_pq_peripheral_respond(const uint8_t peer_x25519[SAP_PQ_X25519_LEN],
			      const uint8_t mlkem_ek[SAP_PQ_MLKEM_EK_LEN],
			      uint8_t x25519_pub[SAP_PQ_X25519_LEN],
			      uint8_t mlkem_ct[SAP_PQ_MLKEM_CT_LEN], uint8_t ikm[SAP_PQ_IKM_LEN])
{
	bool mlkem_init = false;
	bool x_init = false;
	uint32_t t;
	int err = 0;

	if (!peer_x25519 || !mlkem_ek || !x25519_pub || !mlkem_ct || !ikm) {
		return -EINVAL;
	}

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (!initialized) {
		err = -EIO;
		goto out;
	}

	if (wc_MlKemKey_Init(&periph_mlkem, WC_ML_KEM_768, NULL, INVALID_DEVID) != 0) {
		err = -EIO;
		goto out;
	}
	mlkem_init = true;

	/* Includes the FIPS 203 section 7.2 encapsulation key modulus check. */
	if (wc_MlKemKey_DecodePublicKey(&periph_mlkem, mlkem_ek, SAP_PQ_MLKEM_EK_LEN) != 0) {
		err = -EBADMSG;
		goto out;
	}

	err = x25519_keygen(&periph_x25519, x25519_pub);
	x_init = true;
	if (err) {
		goto out;
	}

	err = x25519_shared(&periph_x25519, peer_x25519, ikm);
	if (err) {
		goto out;
	}

	t = cyc_now();
	if (wc_MlKemKey_Encapsulate(&periph_mlkem, mlkem_ct, ikm + SAP_PQ_X25519_LEN, &rng) !=
	    0) {
		err = -EIO;
		goto out;
	}
	metrics.mlkem_encaps_us = cyc_us(t);
	metrics.mlkem_calls++;

out:
	if (err) {
		sap_pq_zeroize(ikm, SAP_PQ_IKM_LEN);
	}
	if (mlkem_init) {
		wc_MlKemKey_Free(&periph_mlkem);
	}
	if (x_init) {
		wc_curve25519_free(&periph_x25519);
	}
	sap_pq_zeroize(&periph_mlkem, sizeof(periph_mlkem));
	sap_pq_zeroize(&periph_x25519, sizeof(periph_x25519));
	k_mutex_unlock(&pq_lock);
	return err;
}

int sap_pq_sha256(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
		  const uint8_t *c, size_t c_len, const uint8_t *d, size_t d_len,
		  uint8_t out[SAP_PQ_HASH_LEN])
{
	const uint8_t *parts[] = {a, b, c, d};
	const size_t lens[] = {a_len, b_len, c_len, d_len};
	wc_Sha256 sha;
	int ret;

	ret = wc_InitSha256(&sha);
	for (size_t i = 0; ret == 0 && i < ARRAY_SIZE(parts); i++) {
		if (parts[i] && lens[i]) {
			ret = wc_Sha256Update(&sha, parts[i], lens[i]);
		}
	}
	if (ret == 0) {
		ret = wc_Sha256Final(&sha, out);
	}
	wc_Sha256Free(&sha);

	return ret == 0 ? 0 : -EIO;
}

int sap_pq_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
		   uint8_t prk[SAP_PQ_HASH_LEN])
{
	if (!ikm || !prk) {
		return -EINVAL;
	}
	return wc_HKDF_Extract(WC_SHA256, salt, salt_len, ikm, ikm_len, prk) == 0 ? 0 : -EIO;
}

int sap_pq_stage(const uint8_t prk[SAP_PQ_HASH_LEN], uint8_t stage,
		 const uint8_t th[SAP_PQ_HASH_LEN], uint8_t *out, size_t out_len)
{
	uint8_t info[sizeof(label_sap3) + 1 + SAP_PQ_HASH_LEN];
	int ret;

	if (!prk || !th || !out || out_len == 0 || out_len > 255 * SAP_PQ_HASH_LEN) {
		return -EINVAL;
	}

	memcpy(info, label_sap3, sizeof(label_sap3));
	info[sizeof(label_sap3)] = stage;
	memcpy(&info[sizeof(label_sap3) + 1], th, SAP_PQ_HASH_LEN);

	ret = wc_HKDF_Expand(WC_SHA256, prk, SAP_PQ_HASH_LEN, info, sizeof(info), out, out_len);
	return ret == 0 ? 0 : -EIO;
}

static int hkdf_label(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], const char *label, uint8_t *out,
		      size_t out_len)
{
	uint8_t tmp[SAP_PQ_ROOT_KEY_LEN];
	int ret;

	if (!rk || !out || out_len > sizeof(tmp)) {
		return -EINVAL;
	}
	ret = wc_HKDF(WC_SHA256, rk, SAP_PQ_ROOT_KEY_LEN, NULL, 0, (const byte *)label,
		      strlen(label), tmp, out_len);
	if (ret == 0) {
		memcpy(out, tmp, out_len); /* allows out to alias rk */
	}
	sap_pq_zeroize(tmp, sizeof(tmp));
	return ret == 0 ? 0 : -EIO;
}

int sap_pq_rid(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t rid[SAP_PQ_RID_LEN])
{
	return hkdf_label(rk, label_rid, rid, SAP_PQ_RID_LEN);
}

int sap_pq_ratchet(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t next[SAP_PQ_ROOT_KEY_LEN])
{
	return hkdf_label(rk, label_ratchet, next, SAP_PQ_ROOT_KEY_LEN);
}

int sap_pq_aead_seal(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out)
{
	Aes aes;
	int ret;

	if (!key || !nonce || !out || (pt_len && !pt) || (aad_len && !aad)) {
		return -EINVAL;
	}

	ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
	if (ret == 0) {
		ret = wc_AesGcmSetKey(&aes, key, SAP_PQ_AEAD_KEY_LEN);
	}
	if (ret == 0) {
		ret = wc_AesGcmEncrypt(&aes, out, pt, pt_len, nonce, SAP_PQ_AEAD_NONCE_LEN,
				       out + pt_len, SAP_PQ_AEAD_TAG_LEN, aad, aad_len);
	}
	wc_AesFree(&aes);
	sap_pq_zeroize(&aes, sizeof(aes));

	return ret == 0 ? 0 : -EIO;
}

int sap_pq_aead_open(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *ct, size_t ct_len, uint8_t *out)
{
	size_t pt_len;
	Aes aes;
	int ret;

	if (!key || !nonce || !ct || !out || ct_len < SAP_PQ_AEAD_TAG_LEN ||
	    (aad_len && !aad)) {
		return -EINVAL;
	}
	pt_len = ct_len - SAP_PQ_AEAD_TAG_LEN;

	ret = wc_AesInit(&aes, NULL, INVALID_DEVID);
	if (ret == 0) {
		ret = wc_AesGcmSetKey(&aes, key, SAP_PQ_AEAD_KEY_LEN);
	}
	if (ret == 0) {
		ret = wc_AesGcmDecrypt(&aes, out, ct, pt_len, nonce, SAP_PQ_AEAD_NONCE_LEN,
				       ct + pt_len, SAP_PQ_AEAD_TAG_LEN, aad, aad_len);
		if (ret == AES_GCM_AUTH_E) {
			sap_pq_zeroize(out, pt_len);
			wc_AesFree(&aes);
			sap_pq_zeroize(&aes, sizeof(aes));
			return -EBADMSG;
		}
	}
	wc_AesFree(&aes);
	sap_pq_zeroize(&aes, sizeof(aes));

	if (ret != 0) {
		sap_pq_zeroize(out, pt_len);
		return -EIO;
	}
	return 0;
}
