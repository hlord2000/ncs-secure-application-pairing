/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef SAP_PQ_STORE_H__
#define SAP_PQ_STORE_H__

/**
 * @file
 * @brief Persistent SAP v3 post-quantum root keys (Zephyr Settings).
 *
 * One bond per peer, identified by peer_id = SHA256(peer certificate, 133 bytes).
 * Stored under "sap_pq/<slot>". Each bond holds the current root key RK_e with
 * its epoch and, on the peripheral only, the previous root key RK_{e-1} so that a
 * lost RF_P (central still at e-1) can be recovered once. Lookups by rid are
 * against rid(RK_e) and rid(RK_{e-1}); rids are cached, never persisted.
 *
 * The root key is stored in plain form in the settings backend (RRAM/ZMS on
 * nRF54L15). Products should place it in KMU/protected storage; out of scope here.
 */

#include <stdbool.h>
#include <stdint.h>

#include "sap_pq_crypto.h"

#ifndef CONFIG_BT_SAP_PQ_MAX_BONDS
#define CONFIG_BT_SAP_PQ_MAX_BONDS 2
#endif

struct sap_pq_bond {
	uint8_t peer_id[SAP_PQ_HASH_LEN];
	uint8_t rk[SAP_PQ_ROOT_KEY_LEN];
	uint8_t rk_prev[SAP_PQ_ROOT_KEY_LEN];
	uint32_t epoch;
	uint8_t has_prev;
	uint8_t reserved[3];
};

/** @brief Load bonds (calls settings_subsys_init + settings_load_subtree). Idempotent. */
int sap_pq_store_init(void);

/** @brief Find a bond by peer id. @retval -ENOENT if none. */
int sap_pq_store_find_peer(const uint8_t peer_id[SAP_PQ_HASH_LEN], struct sap_pq_bond *out);

/**
 * @brief Find a bond by resumption id (peripheral).
 *
 * @param[out] out Bond.
 * @param[out] use_prev true when @p rid matched rid(rk_prev): the central is one
 *                      epoch behind and the resume must use out->rk_prev with epoch-1.
 * @retval -ENOENT if no bond matches.
 */
int sap_pq_store_find_rid(const uint8_t rid[SAP_PQ_RID_LEN], struct sap_pq_bond *out,
			  bool *use_prev);

/** @brief Get the bond in slot @p index (central with a single peer). @retval -ENOENT. */
int sap_pq_store_get(int index, struct sap_pq_bond *out);

/**
 * @brief Insert or replace the bond for bond->peer_id and persist it.
 *
 * When full, the oldest-written slot is evicted.
 */
int sap_pq_store_save(const struct sap_pq_bond *bond);

/** @brief Delete a bond (forces the next connection to a full PQ handshake). */
int sap_pq_store_delete(const uint8_t peer_id[SAP_PQ_HASH_LEN]);

/** @brief Delete all bonds. */
int sap_pq_store_clear(void);

/**
 * @brief Helper: new bond after a full handshake (epoch 0, no previous key).
 */
void sap_pq_bond_new(struct sap_pq_bond *bond, const uint8_t peer_id[SAP_PQ_HASH_LEN],
		     const uint8_t rk0[SAP_PQ_ROOT_KEY_LEN]);

/**
 * @brief Helper: advance the bond one ratchet step after a successful resume
 * that used out->rk at bond->epoch.
 *
 * @param keep_prev true on the peripheral (retain RK_e as rk_prev), false on the
 *                  central (erase RK_e immediately).
 */
int sap_pq_bond_advance(struct sap_pq_bond *bond, bool keep_prev);

/*
 * Peripheral ratchet rule: a resume that matched rid(rk) at epoch e is followed
 * (after RF_C verifies) by sap_pq_bond_advance(keep_prev=true), giving
 * {rk = RK_e+1, rk_prev = RK_e, epoch = e+1}. A resume that matched rid(rk_prev)
 * (central lost RF_P and is still at e) leaves the bond unchanged: after it the
 * central is at e+1, which is already the peripheral state. Forward secrecy on the
 * peripheral therefore lags one epoch.
 */

#endif /* SAP_PQ_STORE_H__ */
