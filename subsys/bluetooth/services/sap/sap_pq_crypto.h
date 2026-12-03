/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef SAP_PQ_CRYPTO_H__
#define SAP_PQ_CRYPTO_H__

/**
 * @file
 * @brief SAP v3 hybrid post-quantum primitives and key schedule (PSA Crypto backend).
 *
 * Internal to the SAP service, not part of the public API. See doc/PQC_SPEC.md.
 *
 * Primitives: X25519 (RFC 7748), ML-KEM-768 (FIPS 203), SHA-256, HKDF-SHA-256
 * (RFC 5869, built on PSA HMAC), AES-256-GCM. All through PSA Crypto; on nRF54L15
 * the CRACEN driver serves every one of them (ML-KEM is PSA_WANT_ALG_ML_KEM,
 * marked experimental in NCS 3.5). No heap is used by this module.
 *
 * Key schedule (all concatenations raw bytes, labels ASCII without NUL):
 *
 * Full handshake
 *   CH  = 03 03 || Nc16 || Xc32 || ek1184               (1234 bytes)
 *   PH  = 03 04 || Np16 || Xp32 || ct1088               (1138 bytes)
 *   T0  = SHA256("SAP3" || CH || PH)
 *   IKM = X25519(xc, Xp)32 || ML-KEM.Decaps/Encaps ss32  (64 bytes)
 *   PRK = HKDF-Extract(salt = T0, IKM)
 *   stage(s, TH, L) = HKDF-Expand(PRK, "SAP3" || s1 || TH32, L)
 *   handshake AEAD (CA s=01 TH=T0, PA s=02 TH=TC, CF s=05 TH=TP, PF s=06 TH=TP):
 *     L = 44: key = [0:32], nonce = [32:44]
 *   application (s=80 C->P, s=81 P->C, TH=TP): L = 38: key = [0:32], nonce base = [32:38]
 *   root key RK_0 = stage(0x90, TP, 32), epoch 0
 *
 * Resumption (no ML-KEM, no X25519)
 *   rid_e  = HKDF(IKM = RK_e, salt = empty, info = "SAP3 rid", 16)
 *   RC     = 03 07 || rid_e16 || epoch_le32 || Nc16     (38 bytes)
 *   RP     = 03 08 || Np16                              (18 bytes)
 *   TR     = SHA256("SAP3-res" || RC || RP)
 *   PRK    = HKDF-Extract(salt = TR, IKM = RK_e)
 *   stage(s, TR, L) exactly as above with this PRK:
 *     RF_C s=09 / RF_P s=0A (L=44), application s=80 / s=81 (L=38)
 *   RK_{e+1} = HKDF(IKM = RK_e, salt = empty, info = "SAP3 ratchet", 32)
 *   The peripheral commits RK_{e+1} after verifying RF_C (keeping RK_e as
 *   "previous" until the central shows epoch e+1); the central commits after
 *   verifying RF_P. RK_e is then erased, giving forward secrecy for epochs < e.
 *
 * Functions return 0 on success or a negative errno:
 *   -EINVAL bad argument/length, -EBADMSG authentication/validation failure,
 *   -EIO backend failure.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SAP_PQ_VERSION		   3U
#define SAP_PQ_NONCE_LEN	   16U
#define SAP_PQ_X25519_LEN	   32U
#define SAP_PQ_MLKEM_EK_LEN	   1184U
#define SAP_PQ_MLKEM_CT_LEN	   1088U
#define SAP_PQ_MLKEM_SS_LEN	   32U
#define SAP_PQ_IKM_LEN		   (SAP_PQ_X25519_LEN + SAP_PQ_MLKEM_SS_LEN)
#define SAP_PQ_HASH_LEN		   32U
#define SAP_PQ_ROOT_KEY_LEN	   32U
#define SAP_PQ_RID_LEN		   16U
#define SAP_PQ_AEAD_KEY_LEN	   32U
#define SAP_PQ_AEAD_NONCE_LEN	   12U
#define SAP_PQ_AEAD_NONCE_BASE_LEN 6U
#define SAP_PQ_AEAD_TAG_LEN	   16U

/** HKDF stage identifiers (the s byte of the info string). */
enum sap_pq_stage {
	SAP_PQ_STAGE_CA = 0x01,
	SAP_PQ_STAGE_PA = 0x02,
	SAP_PQ_STAGE_CF = 0x05,
	SAP_PQ_STAGE_PF = 0x06,
	SAP_PQ_STAGE_RF_C = 0x09,
	SAP_PQ_STAGE_RF_P = 0x0a,
	SAP_PQ_STAGE_APP_C2P = 0x80,
	SAP_PQ_STAGE_APP_P2C = 0x81,
	SAP_PQ_STAGE_ROOT = 0x90,
};

/** Output length of a handshake/finished stage: AES-256 key + 12-byte nonce. */
#define SAP_PQ_STAGE_HS_LEN  (SAP_PQ_AEAD_KEY_LEN + SAP_PQ_AEAD_NONCE_LEN)
/** Output length of an application stage: AES-256 key + 6-byte nonce base. */
#define SAP_PQ_STAGE_APP_LEN (SAP_PQ_AEAD_KEY_LEN + SAP_PQ_AEAD_NONCE_BASE_LEN)

/** Optional timing of the last expensive operations, in microseconds. */
struct sap_pq_metrics {
	uint32_t mlkem_keygen_us;
	uint32_t mlkem_encaps_us;
	uint32_t mlkem_decaps_us;
	uint32_t x25519_keygen_us;
	uint32_t x25519_shared_us;
	uint32_t mlkem_calls; /**< Total ML-KEM operations since boot. */
};

/** @brief Initialize PSA Crypto. Idempotent. Call before anything else. */
int sap_pq_init(void);

/** @brief Read the metrics accumulated so far. */
void sap_pq_metrics_get(struct sap_pq_metrics *out);

/*
 * Hybrid key exchange. A single central exchange is in flight at a time
 * (its ephemeral keys are volatile PSA keys held until finish/abort); the
 * peripheral side is stateless. Calls are serialized internally by a mutex.
 * Peak stack on nRF54L15 is about 15 KB (CRACEN ML-KEM decapsulation).
 */

/**
 * @brief Central: generate ephemeral X25519 and ML-KEM-768 key pairs.
 *
 * @param[out] x25519_pub Xc, 32 bytes.
 * @param[out] mlkem_ek ML-KEM-768 encapsulation key, 1184 bytes.
 */
int sap_pq_central_keygen(uint8_t x25519_pub[SAP_PQ_X25519_LEN],
			  uint8_t mlkem_ek[SAP_PQ_MLKEM_EK_LEN]);

/**
 * @brief Central: finish the exchange with the peripheral hello contents.
 *
 * Destroys the ephemeral private keys whether or not it succeeds.
 *
 * @param[in] peer_x25519 Xp.
 * @param[in] mlkem_ct ML-KEM ciphertext from the peripheral.
 * @param[out] ikm X25519 secret || ML-KEM shared secret, 64 bytes.
 * @retval -EBADMSG Low-order/all-zero X25519 result.
 */
int sap_pq_central_finish(const uint8_t peer_x25519[SAP_PQ_X25519_LEN],
			  const uint8_t mlkem_ct[SAP_PQ_MLKEM_CT_LEN], uint8_t ikm[SAP_PQ_IKM_LEN]);

/** @brief Central: destroy ephemeral keys without finishing (abort path). */
void sap_pq_central_abort(void);

/**
 * @brief Peripheral: respond to a central hello (X25519 keygen + ML-KEM encapsulate).
 *
 * @param[in] peer_x25519 Xc.
 * @param[in] mlkem_ek Central's encapsulation key (FIPS 203 modulus check applied).
 * @param[out] x25519_pub Xp.
 * @param[out] mlkem_ct Ciphertext, 1088 bytes.
 * @param[out] ikm X25519 secret || ML-KEM shared secret, 64 bytes.
 * @retval -EBADMSG Invalid ek or all-zero X25519 result.
 */
int sap_pq_peripheral_respond(const uint8_t peer_x25519[SAP_PQ_X25519_LEN],
			      const uint8_t mlkem_ek[SAP_PQ_MLKEM_EK_LEN],
			      uint8_t x25519_pub[SAP_PQ_X25519_LEN],
			      uint8_t mlkem_ct[SAP_PQ_MLKEM_CT_LEN], uint8_t ikm[SAP_PQ_IKM_LEN]);

/* Hashing and key schedule. */

/** @brief Fill @p buf with random bytes from the TRNG (for nonces). */
int sap_pq_random(uint8_t *buf, size_t len);

/** @brief SHA-256 of the concatenation of up to four buffers (NULL/0 entries skipped). */
int sap_pq_sha256(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
		  const uint8_t *c, size_t c_len, const uint8_t *d, size_t d_len,
		  uint8_t out[SAP_PQ_HASH_LEN]);

/** @brief PRK = HKDF-Extract(salt, ikm). */
int sap_pq_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
		   uint8_t prk[SAP_PQ_HASH_LEN]);

/** @brief out = HKDF-Expand(prk, info, out_len) (RFC 5869). */
int sap_pq_expand(const uint8_t *prk, size_t prk_len, const uint8_t *info, size_t info_len,
		  uint8_t *out, size_t out_len);

/** @brief out = HKDF-Expand(prk, "SAP3" || stage || th32, out_len). */
int sap_pq_stage(const uint8_t prk[SAP_PQ_HASH_LEN], uint8_t stage,
		 const uint8_t th[SAP_PQ_HASH_LEN], uint8_t *out, size_t out_len);

/** @brief rid = HKDF(rk, "SAP3 rid", 16). */
int sap_pq_rid(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t rid[SAP_PQ_RID_LEN]);

/** @brief next = HKDF(rk, "SAP3 ratchet", 32). @p next may alias @p rk. */
int sap_pq_ratchet(const uint8_t rk[SAP_PQ_ROOT_KEY_LEN], uint8_t next[SAP_PQ_ROOT_KEY_LEN]);

/* AES-256-GCM, 16-byte tag appended to the ciphertext. */

/** @brief Encrypt; @p out receives pt_len + 16 bytes. @p out must not overlap @p pt. */
int sap_pq_aead_seal(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *out);

/**
 * @brief Decrypt and verify; @p out receives ct_len - 16 bytes. @p out must not overlap @p ct.
 * @retval -EBADMSG Tag mismatch (output is zeroed).
 */
int sap_pq_aead_open(const uint8_t key[SAP_PQ_AEAD_KEY_LEN],
		     const uint8_t nonce[SAP_PQ_AEAD_NONCE_LEN], const uint8_t *aad,
		     size_t aad_len, const uint8_t *ct, size_t ct_len, uint8_t *out);

/** @brief Zeroize memory in a way the compiler cannot elide. */
void sap_pq_zeroize(void *buf, size_t len);

#endif /* SAP_PQ_CRYPTO_H__ */
