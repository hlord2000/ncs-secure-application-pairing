/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef BT_SAP_H_
#define BT_SAP_H_

/**
 * @file
 * @defgroup bt_sap Secure Application Pairing (SAP v3 PQC)
 * @{
 * @brief API for the Secure Application Pairing (SAP) library.
 */

#include <stdbool.h>
#include <zephyr/bluetooth/conn.h>

#include <bluetooth/services/sap_protocol.h>

struct bt_sap_context;
struct bt_sap_session;

/** @brief Local SAP device credential. */
struct bt_sap_device_credential {
	/** Identity private key. */
	uint8_t private_key[SAP_IDENTITY_PRIVATE_KEY_LEN];
	/** Device certificate matching @ref private_key. */
	struct sap_certificate cert;
};

/** @brief SAP authentication session state. */
enum bt_sap_session_state {
	/** Session is allocated and no authentication exchange is active. */
	BT_SAP_STATE_IDLE = 0,
	/** Central is waiting for the peripheral authentication message. */
	BT_SAP_STATE_WAIT_PERIPHERAL_AUTH,
	/** Waiting for a fresh identity-free peripheral hello. */
	BT_SAP_STATE_WAIT_PERIPHERAL_HELLO,
	/** Waiting for central authentication bound to our challenge. */
	BT_SAP_STATE_WAIT_CENTRAL_AUTH,
	/** Waiting for explicit central key confirmation (full handshake). */
	BT_SAP_STATE_WAIT_CENTRAL_FINISHED,
	/** Waiting for peripheral acceptance of central confirmation (full handshake). */
	BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED,
	/** Central waiting for peripheral fast resumption response (or reject). */
	BT_SAP_STATE_WAIT_RESUME_PERIPHERAL,
	/** Peripheral waiting for central resumption key confirmation. */
	BT_SAP_STATE_WAIT_RESUME_CENTRAL_FINISHED,
	/** Central waiting for peripheral resumption key confirmation. */
	BT_SAP_STATE_WAIT_RESUME_PERIPHERAL_FINISHED,
	/** Session is authenticated. */
	BT_SAP_STATE_AUTHENTICATED,
	/** Session failed authentication or secure frame handling. */
	BT_SAP_STATE_FAILED,
};

/** @brief SAP event type. */
enum bt_sap_event_type {
	/** SAP authentication completed. */
	BT_SAP_EVENT_AUTHENTICATED = 0,
	/** SAP authentication or secure frame handling failed. */
	BT_SAP_EVENT_FAILED,
	/** SAP session disconnected or was released. */
	BT_SAP_EVENT_DISCONNECTED,
	/** Authenticated application payload received. */
	BT_SAP_EVENT_PAYLOAD_RECEIVED,
};

/** @brief SAP event snapshot passed to callbacks. */
struct bt_sap_event {
	/** Event type. */
	enum bt_sap_event_type type;
	/** Local SAP role for the session. */
	enum sap_role role;
	/** Session state when the event snapshot was captured. */
	enum bt_sap_session_state state;
	/** Stable SAP session identifier within the context. */
	uint8_t session_id;
	/** Application user data attached to the SAP session when the event was captured. */
	void *user_data;
	/** Authenticated peer device identifier, if known. */
	uint8_t peer_device_id;
	/** Authenticated peer group identifier, if known. */
	uint8_t peer_group_id;
	/** Whether the SAP session is authenticated. */
	bool authenticated;
	/** True if authenticated via fast symmetric ratchet resumption (zero ML-KEM). */
	bool resumed;
	/** Current persistent root-key ratchet epoch. */
	uint32_t epoch;
	/** Total handshake wall-clock time in milliseconds. */
	uint32_t handshake_ms;
	/** Number of ML-KEM operations executed during this handshake (0 on resume). */
	uint32_t mlkem_calls;
	/** Event reason code, or zero when no error occurred. */
	int reason;
};

/** @brief Post-quantum crypto timing and call count diagnostics. */
struct bt_sap_pq_metrics {
	uint32_t mlkem_keygen_us;
	uint32_t mlkem_encaps_us;
	uint32_t mlkem_decaps_us;
	uint32_t x25519_keygen_us;
	uint32_t x25519_shared_us;
	uint32_t mlkem_calls;
};

/** @brief SAP authentication and transport policy. */
struct bt_sap_policy {
	/** Local credential used for SAP authentication. */
	const struct bt_sap_device_credential *local_credential;
	/** Certificate authority public key used to verify peer certificates. */
	const uint8_t *ca_public_key;
	/** Length of @ref ca_public_key in bytes. */
	size_t ca_public_key_len;
	/** Expected peer certificate group identifier. */
	uint8_t expected_group_id;
	/** Allowed central device identifier when authenticating a central. */
	uint8_t allowed_central_id;
};

/** @brief Callback structure used by the SAP service. */
struct bt_sap_cb {
	/** @brief Send SAP authentication transport data (chunking handled by transport). */
	int (*send_auth)(struct bt_sap_session *session, uint8_t msg_type, const uint8_t *data,
			 size_t len);

	/** @brief Send SAP secure transport data. */
	int (*send_secure)(struct bt_sap_session *session, uint8_t msg_type, const uint8_t *data,
			   size_t len);

	/** @brief Receive an authenticated application payload. */
	void (*secure_payload_received)(const struct bt_sap_event *event, uint8_t msg_type,
					const uint8_t *data, size_t len);

	/** @brief SAP authentication completed for a session. */
	void (*authenticated)(const struct bt_sap_event *event);

	/** @brief SAP authentication or secure frame handling failed. */
	void (*failed)(const struct bt_sap_event *event);

	/** @brief SAP session disconnected or was released. */
	void (*disconnected)(const struct bt_sap_event *event);
};

/** @brief Load a SAP credential from serialized key and certificate bytes. */
int bt_sap_credential_from_bytes(struct bt_sap_device_credential *credential,
				 const uint8_t *private_key, size_t private_key_len,
				 const uint8_t *cert, size_t cert_len);

/** @brief Initialize a SAP context. */
int bt_sap_init(struct bt_sap_context **ctx, enum sap_role role, const struct bt_sap_policy *policy,
		const struct bt_sap_cb *callbacks);

/** @brief Uninitialize a SAP context. */
void bt_sap_uninit(struct bt_sap_context *ctx);

/** @brief Allocate a SAP session for a Bluetooth connection. */
struct bt_sap_session *bt_sap_on_connected(struct bt_sap_context *ctx, struct bt_conn *conn);

/** @brief Release the SAP session associated with a Bluetooth connection. */
void bt_sap_on_disconnected(struct bt_sap_context *ctx, struct bt_conn *conn);

/** @brief Get the SAP session associated with a Bluetooth connection. */
struct bt_sap_session *bt_sap_session_from_conn(struct bt_sap_context *ctx, struct bt_conn *conn);

/** @brief Set application data associated with a SAP session. */
void bt_sap_session_set_user_data(struct bt_sap_session *session, void *user_data);

/** @brief Start SAP v3 authentication as the central.
 *
 * Automatically attempts fast symmetric ratchet resumption if a persisted PQ root
 * key is available and below the periodic rekey epoch limit; otherwise executes a
 * full hybrid X25519 + ML-KEM-768 handshake.
 */
int bt_sap_start(struct bt_sap_session *session);

/** @brief Force a full hybrid X25519 + ML-KEM-768 PQ rekey on the next or current session.
 *
 * If @p session is currently idle (central), immediately initiates a full hybrid
 * handshake bypassing resumption. If @p session is authenticated (central), resets
 * to a fresh full hybrid PQ handshake over the active connection.
 */
int bt_sap_request_pq_rekey(struct bt_sap_session *session);

/** @brief Handle received (reassembled) SAP authentication transport frame. */
int bt_sap_handle_auth_rx(struct bt_sap_session *session, const uint8_t *data, size_t len);

/** @brief Handle received SAP secure transport data. */
int bt_sap_handle_secure_rx(struct bt_sap_session *session, const uint8_t *data, size_t len);

/** @brief Send an authenticated SAP application payload (AES-256-GCM). */
int bt_sap_send_secure(struct bt_sap_session *session, uint8_t msg_type, const uint8_t *payload,
		       size_t len);

/** @brief Read accumulated wolfCrypt PQC timing and call-count diagnostics. */
void bt_sap_get_pq_metrics(struct bt_sap_pq_metrics *out);

/**
 * @}
 */

#endif /* BT_SAP_H_ */
