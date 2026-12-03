/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef SAP_PROTOCOL_H__
#define SAP_PROTOCOL_H__

/**
 * @file
 * @defgroup bt_sap_protocol Secure Application Pairing Protocol (SAP v3 PQC)
 * @{
 * @brief Protocol constants and wire-format structures for Secure Application Pairing v3.
 *
 * SAP v3 upgrades SAP v2 with hybrid post-quantum key exchange (X25519 + FIPS 203 ML-KEM-768),
 * AES-256-GCM AEAD, chunked GATT authentication framing, and persistent root-key fast symmetric
 * reconnection with forward-secret HKDF ratcheting. See doc/PQC_SPEC.md for the normative spec.
 *
 * SAP v3 full handshake messages (sent chunked over SAP_AUTH characteristic):
 * - CENTRAL_HELLO (0x03):    03 03 || Nc16 || Xc32 || ek1184             (1234 bytes)
 * - PERIPHERAL_HELLO (0x04): 03 04 || Np16 || Xp32 || ct1088             (1138 bytes)
 * - CENTRAL_AUTH (0x01):     03 01 || AES-256-GCM(cert || sig)           (215 bytes)
 * - PERIPHERAL_AUTH (0x02):  03 02 || AES-256-GCM(cert || sig)           (215 bytes)
 * - CENTRAL_FINISHED (0x05): 03 05 || tag16                              (18 bytes)
 * - PERIPHERAL_FINISHED (06):03 06 || tag16                              (18 bytes)
 *
 * SAP v3 fast symmetric resumption messages (zero ML-KEM, zero X25519):
 * - RESUME_CENTRAL (0x07):   03 07 || rid16 || epoch_le32 || Nc16        (38 bytes)
 * - RESUME_PERIPHERAL (0x08):03 08 || Np16                               (18 bytes)
 * - RESUME_CF (0x09):        03 09 || tag16                              (18 bytes)
 * - RESUME_PF (0x0A):        03 0A || tag16                              (18 bytes)
 * - RESUME_REJECT (0x0B):    03 0B || reason1                            (3 bytes)
 *
 * SAP secure frame (AES-256-GCM):
 * | Offset | Size | Field | Notes |
 * | ---: | ---: | --- | --- |
 * | 0 | 1 | version | SAP_VERSION (3) |
 * | 1 | 1 | type | Application message type, @ref SAP_APP_MSG_TYPE_MIN or greater. |
 * | 2 | 6 | counter_le | Little-endian AEAD frame counter. |
 * | 8 | payload + 16 | ciphertext_and_tag | AES-256-GCM output; bytes 0..7 are AAD. |
 */

#include <zephyr/types.h>
#include <zephyr/bluetooth/uuid.h>
#include <zephyr/sys/util.h>

/** @brief SAP protocol version (v3 = Hybrid X25519 + ML-KEM-768 + AES-256-GCM). */
#define SAP_VERSION 3U
/** @brief Unchanged CA-signed credential format version. */
#define SAP_CERT_VERSION 1U

/** @brief Length of SAP nonce values in bytes. */
#define SAP_NONCE_LEN		     16U
/** @brief Length of an identity private key in bytes. */
#define SAP_IDENTITY_PRIVATE_KEY_LEN 32U
/** @brief Length of an uncompressed identity public key in bytes. */
#define SAP_IDENTITY_PUBLIC_KEY_LEN  65U
/** @brief Length of an identity signature in bytes. */
#define SAP_IDENTITY_SIGNATURE_LEN   64U
/** @brief Length of an X25519 ephemeral public key in bytes. */
#define SAP_X25519_PUBLIC_KEY_LEN    32U
/** @brief Length of an ML-KEM-768 encapsulation key in bytes (FIPS 203). */
#define SAP_MLKEM_EK_LEN	     1184U
/** @brief Length of an ML-KEM-768 ciphertext in bytes (FIPS 203). */
#define SAP_MLKEM_CT_LEN	     1088U
/** @brief Length of a rotating resumption identifier (rid) in bytes. */
#define SAP_RID_LEN		     16U
/** @brief Length of an AEAD key in bytes (AES-256-GCM). */
#define SAP_AEAD_KEY_LEN	     32U
/** @brief Length of an AEAD nonce base in bytes. */
#define SAP_AEAD_NONCE_BASE_LEN	     6U
/** @brief Length of an AEAD frame counter in bytes. */
#define SAP_AEAD_COUNTER_LEN	     6U
/** @brief Length of a complete AEAD nonce in bytes. */
#define SAP_AEAD_NONCE_LEN	     12U
/** @brief Length of an AEAD tag in bytes. */
#define SAP_AEAD_TAG_LEN	     16U
/** @brief Length of the secure frame header in bytes. */
#define SAP_SECURE_HEADER_LEN	     8U
/** @brief ATT operation overhead for GATT characteristic values. */
#define SAP_ATT_VALUE_OVERHEAD	     3U

/** @brief Certificate role mask bit for central credentials. */
#define SAP_ROLE_MASK_CENTRAL	 BIT(0)
/** @brief Certificate role mask bit for peripheral credentials. */
#define SAP_ROLE_MASK_PERIPHERAL BIT(1)

/** @brief SAP GATT service UUID value. */
#define BT_UUID_SAP_SERVICE_VAL                                                                    \
	BT_UUID_128_ENCODE(0x7a18e2d1, 0x3bd2, 0x4f31, 0x8c4b, 0xb6c5b8f7a001)
/** @brief SAP authentication characteristic UUID value. */
#define BT_UUID_SAP_AUTH_VAL BT_UUID_128_ENCODE(0x7a18e2d1, 0x3bd2, 0x4f31, 0x8c4b, 0xb6c5b8f7a002)
/** @brief SAP secure TX characteristic UUID value. */
#define BT_UUID_SAP_SECURE_TX_VAL                                                                  \
	BT_UUID_128_ENCODE(0x7a18e2d1, 0x3bd2, 0x4f31, 0x8c4b, 0xb6c5b8f7a003)
/** @brief SAP secure RX characteristic UUID value. */
#define BT_UUID_SAP_SECURE_RX_VAL                                                                  \
	BT_UUID_128_ENCODE(0x7a18e2d1, 0x3bd2, 0x4f31, 0x8c4b, 0xb6c5b8f7a004)
/** @brief SAP GATT service UUID. */
#define BT_UUID_SAP_SERVICE   BT_UUID_DECLARE_128(BT_UUID_SAP_SERVICE_VAL)
/** @brief SAP authentication characteristic UUID. */
#define BT_UUID_SAP_AUTH      BT_UUID_DECLARE_128(BT_UUID_SAP_AUTH_VAL)
/** @brief SAP secure TX characteristic UUID. */
#define BT_UUID_SAP_SECURE_TX BT_UUID_DECLARE_128(BT_UUID_SAP_SECURE_TX_VAL)
/** @brief SAP secure RX characteristic UUID. */
#define BT_UUID_SAP_SECURE_RX BT_UUID_DECLARE_128(BT_UUID_SAP_SECURE_RX_VAL)

/** @brief First SAP message type value reserved for application payloads. */
#define SAP_APP_MSG_TYPE_MIN 0x80U

/** @brief SAP device role. */
enum sap_role {
	/** Central role. */
	SAP_ROLE_CENTRAL = 1,
	/** Peripheral role. */
	SAP_ROLE_PERIPHERAL = 2,
};

/** @brief SAP authentication message types. */
enum sap_message_type {
	/** Central authentication message (encrypted cert + signature). */
	SAP_MSG_CENTRAL_AUTH = 1,
	/** Peripheral authentication message (encrypted cert + signature). */
	SAP_MSG_PERIPHERAL_AUTH = 2,
	/** Central hybrid PQ hello (Nc || Xc || ML-KEM-768 ek). */
	SAP_MSG_CENTRAL_HELLO = 3,
	/** Peripheral hybrid PQ hello (Np || Xp || ML-KEM-768 ct). */
	SAP_MSG_PERIPHERAL_HELLO = 4,
	/** Central key confirmation (full handshake). */
	SAP_MSG_CENTRAL_FINISHED = 5,
	/** Peripheral key confirmation (full handshake). */
	SAP_MSG_PERIPHERAL_FINISHED = 6,
	/** Central fast symmetric resumption request (rid || epoch || Nc). */
	SAP_MSG_RESUME_CENTRAL = 7,
	/** Peripheral fast symmetric resumption response (Np). */
	SAP_MSG_RESUME_PERIPHERAL = 8,
	/** Central key confirmation (resumption). */
	SAP_MSG_RESUME_CENTRAL_FINISHED = 9,
	/** Peripheral key confirmation (resumption). */
	SAP_MSG_RESUME_PERIPHERAL_FINISHED = 10,
	/** Peripheral rejects resumption (triggers upward fallback to full PQ handshake). */
	SAP_MSG_RESUME_REJECT = 11,
	/** Explicit on-demand PQ rekey request (triggers fresh full PQ handshake). */
	SAP_MSG_REKEY_REQ = 12,
};

/** @brief Reason codes for @ref SAP_MSG_RESUME_REJECT. */
enum sap_resume_reject_reason {
	SAP_RESUME_REJECT_UNKNOWN_RID = 1,
	SAP_RESUME_REJECT_EPOCH_MISMATCH = 2,
	SAP_RESUME_REJECT_REKEY_REQUIRED = 3,
};

/** @brief SAP certificate body signed by the certificate authority. */
struct sap_cert_body {
	/** SAP certificate version. */
	uint8_t version;
	/** Mask of roles allowed for the credential. */
	uint8_t role_mask;
	/** Device identifier assigned by the certificate authority. */
	uint8_t device_id;
	/** Group identifier assigned by the certificate authority. */
	uint8_t group_id;
	/** Identity public key. */
	uint8_t public_key[SAP_IDENTITY_PUBLIC_KEY_LEN];
} __packed;

/** @brief SAP certificate. */
struct sap_certificate {
	/** Certificate body. */
	struct sap_cert_body body;
	/** Certificate authority signature over @ref sap_cert_body. */
	uint8_t ca_signature[SAP_IDENTITY_SIGNATURE_LEN];
} __packed;

/** @brief Central hybrid PQ hello (1234 bytes). */
struct sap_msg_central_hello {
	uint8_t version;
	uint8_t type;
	uint8_t nonce[SAP_NONCE_LEN];
	uint8_t x25519_public_key[SAP_X25519_PUBLIC_KEY_LEN];
	uint8_t mlkem_ek[SAP_MLKEM_EK_LEN];
} __packed;

/** @brief Peripheral hybrid PQ hello (1138 bytes). */
struct sap_msg_peripheral_hello {
	uint8_t version;
	uint8_t type;
	uint8_t nonce[SAP_NONCE_LEN];
	uint8_t x25519_public_key[SAP_X25519_PUBLIC_KEY_LEN];
	uint8_t mlkem_ct[SAP_MLKEM_CT_LEN];
} __packed;

/** @brief Decrypted authentication payload; never sent in cleartext. */
struct sap_auth_plaintext {
	struct sap_certificate cert;
	uint8_t signature[SAP_IDENTITY_SIGNATURE_LEN];
} __packed;

/** @brief Encrypted certificate and transcript signature (both directions, 215 bytes). */
struct sap_msg_auth {
	uint8_t version;
	uint8_t type;
	uint8_t ciphertext[sizeof(struct sap_auth_plaintext) + SAP_AEAD_TAG_LEN];
} __packed;

/** @brief Empty AEAD record providing transcript-bound key confirmation (18 bytes). */
struct sap_msg_finished {
	uint8_t version;
	uint8_t type;
	uint8_t tag[SAP_AEAD_TAG_LEN];
} __packed;

/** @brief Central fast symmetric resumption hello (38 bytes). */
struct sap_msg_resume_central {
	uint8_t version;
	uint8_t type;
	uint8_t rid[SAP_RID_LEN];
	uint8_t epoch_le[4];
	uint8_t nonce[SAP_NONCE_LEN];
} __packed;

/** @brief Peripheral fast symmetric resumption hello (18 bytes). */
struct sap_msg_resume_peripheral {
	uint8_t version;
	uint8_t type;
	uint8_t nonce[SAP_NONCE_LEN];
} __packed;

/** @brief Peripheral resumption rejection (3 bytes). */
struct sap_msg_resume_reject {
	uint8_t version;
	uint8_t type;
	uint8_t reason;
} __packed;

/** @brief Header for encrypted SAP secure frames (8 bytes). */
struct sap_secure_header {
	/** SAP protocol version. */
	uint8_t version;
	/** Message type. */
	uint8_t type;
	/** Little-endian AEAD frame counter. */
	uint8_t counter_le[SAP_AEAD_COUNTER_LEN];
} __packed;

/** @brief Maximum reassembled SAP authentication frame length (CENTRAL_HELLO = 1234 B). */
#define SAP_MAX_AUTH_FRAME_LEN sizeof(struct sap_msg_central_hello)

/** @brief Maximum SAP secure frame length. */
#define SAP_MAX_SECURE_FRAME_LEN                                                                   \
	(CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE + sizeof(struct sap_secure_header) + SAP_AEAD_TAG_LEN)

/** @brief Minimum negotiated ATT MTU required for SAP secure frames.
 *
 * Authentication frames are chunked over GATT via sap_gatt_frag, so ATT MTU only
 * needs to fit secure frames (and >= 247 B is recommended for 2M PHY + DLE 251 B).
 */
#define SAP_REQUIRED_ATT_MTU (SAP_MAX_SECURE_FRAME_LEN + SAP_ATT_VALUE_OVERHEAD)

/**
 * @}
 */

#endif /* SAP_PROTOCOL_H__ */
