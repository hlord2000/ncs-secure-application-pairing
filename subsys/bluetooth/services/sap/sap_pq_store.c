/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/settings/settings.h>
#include <zephyr/logging/log.h>

#include "sap_pq_store.h"

#ifdef CONFIG_BT_SAP_LOG_LEVEL
LOG_MODULE_REGISTER(sap_pq_store, CONFIG_BT_SAP_LOG_LEVEL);
#else
LOG_MODULE_REGISTER(sap_pq_store, LOG_LEVEL_INF);
#endif

#define STORE_ROOT "sap_pq"
#define N_SLOTS	   CONFIG_BT_SAP_PQ_MAX_BONDS

struct slot {
	struct sap_pq_bond bond;
	uint8_t rid[SAP_PQ_RID_LEN];
	uint8_t rid_prev[SAP_PQ_RID_LEN];
	uint32_t seq; /* write order, for eviction */
	bool used;
};

static struct slot slots[N_SLOTS];
static uint32_t write_seq;
static bool loaded;
K_MUTEX_DEFINE(store_lock);

static void slot_refresh_rids(struct slot *s)
{
	(void)sap_pq_rid(s->bond.rk, s->rid);
	if (s->bond.has_prev) {
		(void)sap_pq_rid(s->bond.rk_prev, s->rid_prev);
	} else {
		memset(s->rid_prev, 0, sizeof(s->rid_prev));
	}
}

static void slot_wipe(struct slot *s)
{
	sap_pq_zeroize(s, sizeof(*s));
}

static int store_set(const char *name, size_t len, settings_read_cb read_cb, void *cb_arg)
{
	const char *next;
	unsigned long idx;
	char *end;
	ssize_t rc;

	if (settings_name_next(name, &next) == 0 || next) {
		return -ENOENT;
	}
	idx = strtoul(name, &end, 10);
	if (end == name || idx >= N_SLOTS || len != sizeof(struct sap_pq_bond)) {
		return 0; /* ignore stale/foreign entries */
	}

	rc = read_cb(cb_arg, &slots[idx].bond, sizeof(struct sap_pq_bond));
	if (rc != sizeof(struct sap_pq_bond)) {
		slot_wipe(&slots[idx]);
		return 0;
	}
	slots[idx].used = true;
	slots[idx].seq = slots[idx].bond.epoch; /* approximate age after reboot */
	slot_refresh_rids(&slots[idx]);
	return 0;
}

SETTINGS_STATIC_HANDLER_DEFINE(sap_pq, STORE_ROOT, NULL, store_set, NULL, NULL);

static int slot_persist(int idx)
{
	char key[sizeof(STORE_ROOT) + 12];

	snprintf(key, sizeof(key), STORE_ROOT "/%d", idx);
	if (!slots[idx].used) {
		return settings_delete(key);
	}
	return settings_save_one(key, &slots[idx].bond, sizeof(struct sap_pq_bond));
}

int sap_pq_store_init(void)
{
	int err = 0;

	k_mutex_lock(&store_lock, K_FOREVER);
	if (!loaded) {
		err = sap_pq_init();
		if (!err) {
			err = settings_subsys_init();
		}
		if (!err) {
			err = settings_load_subtree(STORE_ROOT);
		}
		if (!err) {
			loaded = true;
			for (int i = 0; i < N_SLOTS; i++) {
				if (slots[i].used) {
					LOG_INF("PQ bond slot %d epoch %u%s", i,
						slots[i].bond.epoch,
						slots[i].bond.has_prev ? " (+prev)" : "");
					write_seq = MAX(write_seq, slots[i].seq + 1);
				}
			}
		}
	}
	k_mutex_unlock(&store_lock);
	return err;
}

static int find_peer_locked(const uint8_t peer_id[SAP_PQ_HASH_LEN])
{
	for (int i = 0; i < N_SLOTS; i++) {
		if (slots[i].used && !memcmp(slots[i].bond.peer_id, peer_id, SAP_PQ_HASH_LEN)) {
			return i;
		}
	}
	return -ENOENT;
}

int sap_pq_store_find_peer(const uint8_t peer_id[SAP_PQ_HASH_LEN], struct sap_pq_bond *out)
{
	int idx;

	k_mutex_lock(&store_lock, K_FOREVER);
	idx = find_peer_locked(peer_id);
	if (idx >= 0) {
		*out = slots[idx].bond;
	}
	k_mutex_unlock(&store_lock);
	return idx >= 0 ? 0 : idx;
}

static bool ct_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
	uint8_t acc = 0;

	for (size_t i = 0; i < len; i++) {
		acc |= a[i] ^ b[i];
	}
	return acc == 0;
}

int sap_pq_store_find_rid(const uint8_t rid[SAP_PQ_RID_LEN], struct sap_pq_bond *out,
			  bool *use_prev)
{
	int err = -ENOENT;

	k_mutex_lock(&store_lock, K_FOREVER);
	for (int i = 0; i < N_SLOTS && err; i++) {
		if (!slots[i].used) {
			continue;
		}
		if (ct_equal(slots[i].rid, rid, SAP_PQ_RID_LEN)) {
			*out = slots[i].bond;
			*use_prev = false;
			err = 0;
		} else if (slots[i].bond.has_prev &&
			   ct_equal(slots[i].rid_prev, rid, SAP_PQ_RID_LEN)) {
			*out = slots[i].bond;
			*use_prev = true;
			err = 0;
		}
	}
	k_mutex_unlock(&store_lock);
	return err;
}

int sap_pq_store_get(int index, struct sap_pq_bond *out)
{
	int err = -ENOENT;
	int n = 0;

	k_mutex_lock(&store_lock, K_FOREVER);
	for (int i = 0; i < N_SLOTS; i++) {
		if (slots[i].used && n++ == index) {
			*out = slots[i].bond;
			err = 0;
			break;
		}
	}
	k_mutex_unlock(&store_lock);
	return err;
}

int sap_pq_store_save(const struct sap_pq_bond *bond)
{
	int idx;
	int err;

	k_mutex_lock(&store_lock, K_FOREVER);
	idx = find_peer_locked(bond->peer_id);
	if (idx < 0) {
		uint32_t oldest = UINT32_MAX;

		for (int i = 0; i < N_SLOTS; i++) {
			if (!slots[i].used) {
				idx = i;
				break;
			}
			if (slots[i].seq < oldest) {
				oldest = slots[i].seq;
				idx = i;
			}
		}
	}

	slot_wipe(&slots[idx]);
	slots[idx].bond = *bond;
	slots[idx].used = true;
	slots[idx].seq = write_seq++;
	slot_refresh_rids(&slots[idx]);
	err = slot_persist(idx);
	k_mutex_unlock(&store_lock);

	if (err) {
		LOG_ERR("PQ bond persist failed (%d)", err);
	}
	return err;
}

int sap_pq_store_delete(const uint8_t peer_id[SAP_PQ_HASH_LEN])
{
	int idx;
	int err;

	k_mutex_lock(&store_lock, K_FOREVER);
	idx = find_peer_locked(peer_id);
	if (idx < 0) {
		err = idx;
	} else {
		slot_wipe(&slots[idx]);
		err = slot_persist(idx);
	}
	k_mutex_unlock(&store_lock);
	return err;
}

int sap_pq_store_clear(void)
{
	int err = 0;

	k_mutex_lock(&store_lock, K_FOREVER);
	for (int i = 0; i < N_SLOTS; i++) {
		slot_wipe(&slots[i]);
		err = slot_persist(i) ?: err;
	}
	k_mutex_unlock(&store_lock);
	return err;
}

void sap_pq_bond_new(struct sap_pq_bond *bond, const uint8_t peer_id[SAP_PQ_HASH_LEN],
		     const uint8_t rk0[SAP_PQ_ROOT_KEY_LEN])
{
	sap_pq_zeroize(bond, sizeof(*bond));
	memcpy(bond->peer_id, peer_id, SAP_PQ_HASH_LEN);
	memcpy(bond->rk, rk0, SAP_PQ_ROOT_KEY_LEN);
}

int sap_pq_bond_advance(struct sap_pq_bond *bond, bool keep_prev)
{
	uint8_t next[SAP_PQ_ROOT_KEY_LEN];
	int err;

	if (bond->epoch == UINT32_MAX) {
		return -ERANGE; /* force a full PQ rekey */
	}
	err = sap_pq_ratchet(bond->rk, next);
	if (err) {
		return err;
	}
	if (keep_prev) {
		memcpy(bond->rk_prev, bond->rk, SAP_PQ_ROOT_KEY_LEN);
		bond->has_prev = 1;
	} else {
		sap_pq_zeroize(bond->rk_prev, SAP_PQ_ROOT_KEY_LEN);
		bond->has_prev = 0;
	}
	memcpy(bond->rk, next, SAP_PQ_ROOT_KEY_LEN);
	sap_pq_zeroize(next, sizeof(next));
	bond->epoch++;
	return 0;
}
