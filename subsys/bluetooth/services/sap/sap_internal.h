/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef SAP_INTERNAL_H__
#define SAP_INTERNAL_H__

#include <psa/crypto.h>
#include <zephyr/kernel.h>
#include <zephyr/bluetooth/conn.h>

#include <bluetooth/services/sap.h>
#include "sap_pq_crypto.h"
#include "sap_pq_store.h"

struct sap_session_runtime {
	struct bt_sap_context *ctx;
	struct bt_conn *conn;
	void *user_data;
	enum sap_role role;
	enum bt_sap_session_state state;
	uint8_t id;
	bool in_use;
	bool authenticated_notified;
	bool transport_busy;
	bool resumed;
	bool force_full_pq;
	uint32_t epoch;
	int64_t handshake_start_ms;
	uint32_t handshake_ms;
	uint32_t mlkem_calls_start;
	uint32_t mlkem_calls_used;
};

struct sap_session_auth {
	struct sap_certificate peer_cert;
	uint8_t prk[SAP_PQ_HASH_LEN];
	uint8_t transcript_hash[SAP_PQ_HASH_LEN];
	/* Hello frame buffer kept off stack (Central stores CH until PH; Peripheral builds PH). */
	union {
		struct sap_msg_central_hello ch;
		struct sap_msg_peripheral_hello ph;
	} hello_buf;
	/* Resumption state. */
	struct sap_msg_resume_central rc_buf;
	struct sap_pq_bond resume_bond;
	bool resume_use_prev;
};

struct sap_session_secure {
	bool key_ready;
	uint8_t tx_key[SAP_PQ_AEAD_KEY_LEN];
	uint8_t rx_key[SAP_PQ_AEAD_KEY_LEN];
	uint8_t tx_nonce_base[SAP_AEAD_NONCE_BASE_LEN];
	uint8_t rx_nonce_base[SAP_AEAD_NONCE_BASE_LEN];
	uint64_t tx_counter;
	uint64_t rx_counter;
};

struct bt_sap_session {
	struct sap_session_runtime runtime;
	struct sap_session_auth auth;
	struct sap_session_secure secure;
};

struct bt_sap_context {
	struct k_mutex lock;
	enum sap_role role;
	struct bt_sap_policy policy;
	struct bt_sap_cb callbacks;
	struct bt_sap_session sessions[CONFIG_BT_SAP_MAX_PEERS];
	psa_key_id_t local_sign_key_id;
	uint8_t id;
	bool in_use;
};

#endif /* SAP_INTERNAL_H__ */
