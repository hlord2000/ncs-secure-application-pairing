/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

/*
 * SAP v3 hybrid PQ primitives on PSA Crypto. On nRF54L15 every operation goes to
 * the CRACEN driver: ML-KEM-768 (FIPS 203), X25519, SHA-256, HMAC and AES-256-GCM.
 * All keys are volatile and destroyed before a function returns, except the
 * central's ephemeral pair, which lives until sap_pq_central_finish()/abort().
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <psa/crypto.h>

#include "sap_pq_crypto.h"

#ifdef CONFIG_BT_SAP_LOG_LEVEL
LOG_MODULE_REGISTER(sap_pq_crypto, CONFIG_BT_SAP_LOG_LEVEL);
#else
LOG_MODULE_REGISTER(sap_pq_crypto, LOG_LEVEL_INF);
#endif

#define MLKEM_BITS  768U
#define X25519_BITS 255U

static const uint8_t label_sap3[] = {'S', 'A', 'P', '3'};
static const char label_rid[] = "SAP3 rid";
static const char label_ratchet[] = "SAP3 ratchet";

K_MUTEX_DEFINE(pq_lock);

static bool initialized;
static struct sap_pq_metrics metrics;

/* Central ephemeral keys (PSA key ids, key material lives in the PSA key store). */
static psa_key_id_t central_mlkem;
static psa_key_id_t central_x25519;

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

static void destroy(psa_key_id_t *key)
{
	if (*key != PSA_KEY_ID_NULL) {
		(void)psa_destroy_key(*key);
		*key = PSA_KEY_ID_NULL;
	}
}

int sap_pq_init(void)
{
	int err = 0;

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (!initialized) {
		if (psa_crypto_init() == PSA_SUCCESS) {
			initialized = true;
		} else {
			err = -EIO;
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

/* Shared-secret output key for psa_encapsulate/psa_decapsulate: exported once into the IKM. */
static void kem_secret_attributes(psa_key_attributes_t *attr)
{
	psa_set_key_type(attr, PSA_KEY_TYPE_DERIVE);
	psa_set_key_bits(attr, SAP_PQ_MLKEM_SS_LEN * 8U);
	psa_set_key_usage_flags(attr, PSA_KEY_USAGE_EXPORT | PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(attr, PSA_ALG_HKDF(PSA_ALG_SHA_256));
	psa_set_key_lifetime(attr, PSA_KEY_LIFETIME_VOLATILE);
}

static int export_secret(psa_key_id_t *key, uint8_t out[SAP_PQ_MLKEM_SS_LEN])
{
	size_t len = 0;
	psa_status_t st = psa_export_key(*key, out, SAP_PQ_MLKEM_SS_LEN, &len);

	destroy(key);
	return (st == PSA_SUCCESS && len == SAP_PQ_MLKEM_SS_LEN) ? 0 : -EIO;
}

static int x25519_keygen(psa_key_id_t *key, uint8_t pub[SAP_PQ_X25519_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	uint32_t t = cyc_now();
	psa_status_t st;
	size_t len = 0;

	psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_MONTGOMERY));
	psa_set_key_bits(&attr, X25519_BITS);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attr, PSA_ALG_ECDH);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);

	st = psa_generate_key(&attr, key);
	if (st == PSA_SUCCESS) {
		st = psa_export_public_key(*key, pub, SAP_PQ_X25519_LEN, &len);
	}
	metrics.x25519_keygen_us = cyc_us(t);

	if (st != PSA_SUCCESS || len != SAP_PQ_X25519_LEN) {
		LOG_WRN("X25519 keygen failed (%d)", st);
		destroy(key);
		return -EIO;
	}
	return 0;
}

/* X25519(priv, peer_pub). RFC 7748 all-zero result rejected. */
static int x25519_shared(psa_key_id_t key, const uint8_t peer_pub[SAP_PQ_X25519_LEN],
			 uint8_t out[SAP_PQ_X25519_LEN])
{
	uint32_t t = cyc_now();
	psa_status_t st;
	size_t len = 0;

	st = psa_raw_key_agreement(PSA_ALG_ECDH, key, peer_pub, SAP_PQ_X25519_LEN, out,
				   SAP_PQ_X25519_LEN, &len);
	metrics.x25519_shared_us = cyc_us(t);

	if (st != PSA_SUCCESS || len != SAP_PQ_X25519_LEN || all_zero(out, SAP_PQ_X25519_LEN)) {
		LOG_WRN("X25519 agreement failed (%d)", st);
		sap_pq_zeroize(out, SAP_PQ_X25519_LEN);
		return -EBADMSG;
	}
	return 0;
}

static void central_destroy(void)
{
	destroy(&central_mlkem);
	destroy(&central_x25519);
}

int sap_pq_central_keygen(uint8_t x25519_pub[SAP_PQ_X25519_LEN],
			  uint8_t mlkem_ek[SAP_PQ_MLKEM_EK_LEN])
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_status_t st;
	size_t len = 0;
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

	psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_KEY_PAIR);
	psa_set_key_bits(&attr, MLKEM_BITS);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);

	/* CRACEN stores the (d || z) seed; exporting ek runs K-PKE.KeyGen, so time both. */
	t = cyc_now();
	st = psa_generate_key(&attr, &central_mlkem);
	if (st == PSA_SUCCESS) {
		st = psa_export_public_key(central_mlkem, mlkem_ek, SAP_PQ_MLKEM_EK_LEN, &len);
	}
	metrics.mlkem_keygen_us = cyc_us(t);
	if (st != PSA_SUCCESS || len != SAP_PQ_MLKEM_EK_LEN) {
		LOG_WRN("ML-KEM keygen failed (%d)", st);
		err = -EIO;
		goto out;
	}
	metrics.mlkem_calls++;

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
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t ss = PSA_KEY_ID_NULL;
	psa_status_t st;
	uint32_t t;
	int err;

	if (!peer_x25519 || !mlkem_ct || !ikm) {
		return -EINVAL;
	}

	k_mutex_lock(&pq_lock, K_FOREVER);
	if (central_mlkem == PSA_KEY_ID_NULL || central_x25519 == PSA_KEY_ID_NULL) {
		err = -EINVAL;
		goto out;
	}

	err = x25519_shared(central_x25519, peer_x25519, ikm);
	if (err) {
		goto out;
	}

	/* FIPS 203 implicit rejection: a bad ct yields a pseudorandom secret, so the
	 * failure surfaces later as a CF/PF tag mismatch.
	 */
	kem_secret_attributes(&attr);
	t = cyc_now();
	st = psa_decapsulate(central_mlkem, PSA_ALG_ML_KEM, mlkem_ct, SAP_PQ_MLKEM_CT_LEN, &attr,
			     &ss);
	metrics.mlkem_decaps_us = cyc_us(t);
	if (st != PSA_SUCCESS) {
		LOG_WRN("ML-KEM decapsulate failed (%d)", st);
		err = -EBADMSG;
		goto out;
	}
	metrics.mlkem_calls++;
	err = export_secret(&ss, ikm + SAP_PQ_X25519_LEN);

out:
	destroy(&ss);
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
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t ek = PSA_KEY_ID_NULL;
	psa_key_id_t x = PSA_KEY_ID_NULL;
	psa_key_id_t ss = PSA_KEY_ID_NULL;
	psa_status_t st;
	size_t len = 0;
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

	psa_set_key_type(&attr, PSA_KEY_TYPE_ML_KEM_PUBLIC_KEY);
	psa_set_key_bits(&attr, MLKEM_BITS);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_ML_KEM);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);
	st = psa_import_key(&attr, mlkem_ek, SAP_PQ_MLKEM_EK_LEN, &ek);
	if (st != PSA_SUCCESS) {
		LOG_WRN("ML-KEM ek import failed (%d)", st);
		err = -EBADMSG;
		goto out;
	}

	err = x25519_keygen(&x, x25519_pub);
	if (err) {
		goto out;
	}
	err = x25519_shared(x, peer_x25519, ikm);
	if (err) {
		goto out;
	}

	/* Encapsulation performs the FIPS 203 section 7.2 ek modulus check. */
	psa_reset_key_attributes(&attr);
	kem_secret_attributes(&attr);
	t = cyc_now();
	st = psa_encapsulate(ek, PSA_ALG_ML_KEM, &attr, &ss, mlkem_ct, SAP_PQ_MLKEM_CT_LEN, &len);
	metrics.mlkem_encaps_us = cyc_us(t);
	if (st != PSA_SUCCESS || len != SAP_PQ_MLKEM_CT_LEN) {
		LOG_WRN("ML-KEM encapsulate failed (%d)", st);
		err = (st == PSA_ERROR_INVALID_ARGUMENT) ? -EBADMSG : -EIO;
		goto out;
	}
	metrics.mlkem_calls++;
	err = export_secret(&ss, ikm + SAP_PQ_X25519_LEN);

out:
	destroy(&ss);
	destroy(&x);
	destroy(&ek);
	if (err) {
		sap_pq_zeroize(ikm, SAP_PQ_IKM_LEN);
	}
	k_mutex_unlock(&pq_lock);
	return err;
}

int sap_pq_sha256(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
		  const uint8_t *c, size_t c_len, const uint8_t *d, size_t d_len,
		  uint8_t out[SAP_PQ_HASH_LEN])
{
	const uint8_t *parts[] = {a, b, c, d};
	const size_t lens[] = {a_len, b_len, c_len, d_len};
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	psa_status_t st;
	size_t len = 0;

	st = psa_hash_setup(&op, PSA_ALG_SHA_256);
	for (size_t i = 0; st == PSA_SUCCESS && i < ARRAY_SIZE(parts); i++) {
		if (parts[i] && lens[i]) {
			st = psa_hash_update(&op, parts[i], lens[i]);
		}
	}
	if (st == PSA_SUCCESS) {
		st = psa_hash_finish(&op, out, SAP_PQ_HASH_LEN, &len);
	}
	if (st != PSA_SUCCESS) {
		(void)psa_hash_abort(&op);
		return -EIO;
	}
	return len == SAP_PQ_HASH_LEN ? 0 : -EIO;
}

/* HMAC-SHA-256 over the concatenation of up to three parts. */
static int hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *a, size_t a_len,
		       const uint8_t *b, size_t b_len, const uint8_t *c, size_t c_len,
		       uint8_t out[SAP_PQ_HASH_LEN])
{
	static const uint8_t zero_key[SAP_PQ_HASH_LEN];
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
	psa_key_id_t id = PSA_KEY_ID_NULL;
	psa_status_t st;
	size_t len = 0;

	/* RFC 5869: an absent salt is HashLen zero bytes (PSA rejects empty keys). */
	if (key_len == 0) {
		key = zero_key;
		key_len = sizeof(zero_key);
	}

	psa_set_key_type(&attr, PSA_KEY_TYPE_HMAC);
	psa_set_key_bits(&attr, PSA_BYTES_TO_BITS(key_len));
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
	psa_set_key_algorithm(&attr, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);

	st = psa_import_key(&attr, key, key_len, &id);
	if (st == PSA_SUCCESS) {
		st = psa_mac_sign_setup(&op, id, PSA_ALG_HMAC(PSA_ALG_SHA_256));
	}
	if (st == PSA_SUCCESS && a_len) {
		st = psa_mac_update(&op, a, a_len);
	}
	if (st == PSA_SUCCESS && b_len) {
		st = psa_mac_update(&op, b, b_len);
	}
	if (st == PSA_SUCCESS && c_len) {
		st = psa_mac_update(&op, c, c_len);
	}
	if (st == PSA_SUCCESS) {
		st = psa_mac_sign_finish(&op, out, SAP_PQ_HASH_LEN, &len);
	} else {
		(void)psa_mac_abort(&op);
	}
	destroy(&id);

	return (st == PSA_SUCCESS && len == SAP_PQ_HASH_LEN) ? 0 : -EIO;
}

int sap_pq_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
		   uint8_t prk[SAP_PQ_HASH_LEN])
{
	if (!ikm || !prk || (salt_len && !salt)) {
		return -EINVAL;
	}
	return hmac_sha256(salt, salt_len, ikm, ikm_len, NULL, 0, NULL, 0, prk);
}

int sap_pq_expand(const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
		  uint8_t *out, size_t out_len)
{
	uint8_t t[SAP_PQ_HASH_LEN];
	size_t t_len = 0;
	size_t done = 0;
	int err = 0;

	if (!prk || !out || out_len == 0 || out_len > 255U * SAP_PQ_HASH_LEN ||
	    (info_len && !info)) {
		return -EINVAL;
	}

	for (uint8_t i = 1; done < out_len; i++) {
		/* T(i) = HMAC(PRK, T(i-1) || info || i) */
		err = hmac_sha256(prk, prk_len, t, t_len, info, info_len, &i, 1, t);
		if (err) {
			break;
		}
		t_len = SAP_PQ_HASH_LEN;
		memcpy(out + done, t, MIN(SAP_PQ_HASH_LEN, out_len - done));
		done += MIN(SAP_PQ_HASH_LEN, out_len - done);
	}

	sap_pq_zeroize(t, sizeof(t));
	if (err) {
		sap_pq_zeroize(out, out_len);
	}
	return err;
}

int sap_pq_stage(const uint8_t prk[SAP_PQ_HASH_LEN], uint8_t stage,
		 const uint8_t th[SAP_PQ_HASH_LEN], uint8_t *out, size_t out_len)
{
	uint8_t info[sizeof(label_sap3) + 1 + SAP_PQ_HASH_LEN];

	if (!prk || !th) {
		return -EINVAL;
	}

	memcpy(info, label_sap3, sizeof(label_sap3));
	info[sizeof(label_sap3)] = stage;
	memcpy(&info[sizeof(label_sap3) + 1], th, SAP_PQ_HASH_LEN);

	return sap_pq_expand(prk, SAP_PQ_HASH_LEN, info, sizeof(info), out, out_len);
}

/* HKDF(IKM = rk, salt = empty, info = label, out_len); out may alias rk. */
static int hkdf_label(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], const char *label, uint8_t *out,
		      size_t out_len)
{
	uint8_t prk[SAP_PQ_HASH_LEN];
	uint8_t tmp[SAP_PQ_ROOT_KEY_LEN];
	int err;

	if (!rk || !out || out_len > sizeof(tmp)) {
		return -EINVAL;
	}

	err = sap_pq_extract(NULL, 0, rk, SAP_PQ_ROOT_KEY_LEN, prk);
	if (!err) {
		err = sap_pq_expand(prk, sizeof(prk), (const uint8_t *)label, strlen(label), tmp,
				    out_len);
	}
	if (!err) {
		memcpy(out, tmp, out_len);
	}
	sap_pq_zeroize(prk, sizeof(prk));
	sap_pq_zeroize(tmp, sizeof(tmp));
	return err;
}

int sap_pq_rid(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t rid[SAP_PQ_RID_LEN])
{
	return hkdf_label(rk, label_rid, rid, SAP_PQ_RID_LEN);
}

int sap_pq_ratchet(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t next[SAP_PQ_ROOT_KEY_LEN])
{
	return hkdf_label(rk, label_ratchet, next, SAP_PQ_ROOT_KEY_LEN);
}

static int aes_gcm_key(const uint8_t key[SAP_PQ_AEAD_KEY_LEN], psa_key_id_t *id)
{
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;

	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, SAP_PQ_AEAD_KEY_LEN * 8U);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_GCM);
	psa_set_key_lifetime(&attr, PSA_KEY_LIFETIME_VOLATILE);

	return psa_import_key(&attr, key, SAP_PQ_AEAD_KEY_LEN, id) == PSA_SUCCESS ? 0 : -EIO;
}

int sap_pq_aead_seal(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out)
{
	psa_key_id_t id = PSA_KEY_ID_NULL;
	psa_status_t st;
	size_t len = 0;
	int err;

	if (!key || !nonce || !out || (pt_len && !pt) || (aad_len && !aad)) {
		return -EINVAL;
	}

	err = aes_gcm_key(key, &id);
	if (err) {
		return err;
	}
	st = psa_aead_encrypt(id, PSA_ALG_GCM, nonce, SAP_PQ_AEAD_NONCE_LEN, aad, aad_len, pt,
			      pt_len, out, pt_len + SAP_PQ_AEAD_TAG_LEN, &len);
	destroy(&id);

	return (st == PSA_SUCCESS && len == pt_len + SAP_PQ_AEAD_TAG_LEN) ? 0 : -EIO;
}

int sap_pq_aead_open(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *ct, size_t ct_len, uint8_t *out)
{
	psa_key_id_t id = PSA_KEY_ID_NULL;
	psa_status_t st;
	size_t pt_len;
	size_t len = 0;
	int err;

	if (!key || !nonce || !ct || !out || ct_len < SAP_PQ_AEAD_TAG_LEN ||
	    (aad_len && !aad)) {
		return -EINVAL;
	}
	pt_len = ct_len - SAP_PQ_AEAD_TAG_LEN;

	err = aes_gcm_key(key, &id);
	if (err) {
		return err;
	}
	st = psa_aead_decrypt(id, PSA_ALG_GCM, nonce, SAP_PQ_AEAD_NONCE_LEN, aad, aad_len, ct,
			      ct_len, out, pt_len, &len);
	destroy(&id);

	if (st == PSA_ERROR_INVALID_SIGNATURE) {
		sap_pq_zeroize(out, pt_len);
		return -EBADMSG;
	}
	if (st != PSA_SUCCESS || len != pt_len) {
		sap_pq_zeroize(out, pt_len);
		return -EIO;
	}
	return 0;
}
