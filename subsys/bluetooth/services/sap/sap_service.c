/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <string.h>

#include <zephyr/kernel.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/bluetooth/l2cap.h>
#include <zephyr/logging/log.h>
#include <zephyr/net_buf.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>
#include <psa/crypto.h>

#include "sap_internal.h"
#include "sap_crypto.h"
#include "sap_pq_crypto.h"
#include "sap_pq_store.h"

LOG_MODULE_REGISTER(sap_service, CONFIG_BT_SAP_LOG_LEVEL);

#define SAP_AEAD_COUNTER_MAX ((1ULL << 48) - 1ULL)

BUILD_ASSERT(CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE <= UINT16_MAX,
	     "SAP application payload size must fit GATT transport length fields");
BUILD_ASSERT(SAP_REQUIRED_ATT_MTU <= UINT16_MAX, "SAP ATT MTU requirement must fit uint16_t");
BUILD_ASSERT(CONFIG_BT_L2CAP_TX_MTU >= SAP_REQUIRED_ATT_MTU,
	     "SAP requires CONFIG_BT_L2CAP_TX_MTU >= SAP_REQUIRED_ATT_MTU");
BUILD_ASSERT(BT_L2CAP_RX_MTU >= SAP_REQUIRED_ATT_MTU,
	     "SAP requires CONFIG_BT_BUF_ACL_RX_SIZE large enough for SAP_REQUIRED_ATT_MTU");

#define SAP_TRACE_HEXDUMP_DBG(data, len, msg)                                                      \
	do {                                                                                       \
		if (IS_ENABLED(CONFIG_BT_SAP_UNSAFE_PROTOCOL_TRACE)) {                             \
			LOG_HEXDUMP_DBG(data, len, msg);                                           \
		}                                                                                  \
	} while (false)

struct sap_event_publication {
	struct bt_sap_cb callbacks;
	struct bt_sap_event event;
};

struct sap_event_queue {
	struct sap_event_publication *events;
	size_t capacity;
	size_t count;
};

static struct bt_sap_context sap_contexts[CONFIG_BT_SAP_MAX_CONTEXTS];
static K_MUTEX_DEFINE(sap_context_pool_lock);

static int sap_send_central_hello(struct bt_sap_session *s);

static size_t sap_transport_payload_max(const struct bt_sap_session *session)
{
	uint16_t mtu = 0U;

	if (session->runtime.conn != NULL) {
		mtu = bt_gatt_get_mtu(session->runtime.conn);
	}

	if (mtu == 0U) {
		mtu = CONFIG_BT_L2CAP_TX_MTU;
	}

	if (mtu <= SAP_ATT_VALUE_OVERHEAD) {
		return 0U;
	}

	return (size_t)mtu - SAP_ATT_VALUE_OVERHEAD;
}

static int sap_send_auth_frame(struct bt_sap_session *session, uint8_t msg_type,
			       const uint8_t *frame, size_t frame_len)
{
	int err;

	if (frame_len == 0U || frame_len > SAP_MAX_AUTH_FRAME_LEN) {
		return -EMSGSIZE;
	}

	session->runtime.transport_busy = true;
	err = session->runtime.ctx->callbacks.send_auth(session, msg_type, frame, frame_len);
	session->runtime.transport_busy = false;
	return err;
}

static int sap_send_secure_frame(struct bt_sap_session *session, uint8_t msg_type,
				 const uint8_t *frame, size_t frame_len)
{
	int err;

	if (frame_len == 0U || frame_len > SAP_MAX_SECURE_FRAME_LEN) {
		return -EMSGSIZE;
	}

	if (sap_transport_payload_max(session) < frame_len) {
		return -EMSGSIZE;
	}

	session->runtime.transport_busy = true;
	err = session->runtime.ctx->callbacks.send_secure(session, msg_type, frame, frame_len);
	session->runtime.transport_busy = false;
	return err;
}

static struct bt_sap_event sap_event_snapshot(const struct bt_sap_session *session,
					      enum bt_sap_event_type type, int reason)
{
	return (struct bt_sap_event){
		.type = type,
		.role = session->runtime.role,
		.state = session->runtime.state,
		.session_id = session->runtime.id,
		.user_data = session->runtime.user_data,
		.peer_device_id = session->auth.peer_cert.body.device_id,
		.peer_group_id = session->auth.peer_cert.body.group_id,
		.authenticated = session->runtime.state == BT_SAP_STATE_AUTHENTICATED,
		.resumed = session->runtime.resumed,
		.epoch = session->runtime.epoch,
		.handshake_ms = session->runtime.handshake_ms,
		.mlkem_calls = session->runtime.mlkem_calls_used,
		.reason = reason,
	};
}

static void sap_event_queue_add(struct sap_event_queue *queue, struct bt_sap_session *session,
				enum bt_sap_event_type type, int reason)
{
	struct bt_sap_context *ctx = session->runtime.ctx;
	struct sap_event_publication *publication;

	if (queue == NULL || ctx == NULL) {
		return;
	}

	if (queue->count >= queue->capacity) {
		LOG_WRN("SAP event queue full; dropping event %u", type);
		return;
	}

	publication = &queue->events[queue->count++];
	publication->callbacks = ctx->callbacks;
	publication->event = sap_event_snapshot(session, type, reason);
}

static void sap_publish_event(const struct sap_event_publication *publication)
{
	const struct bt_sap_event *event = &publication->event;
	const struct bt_sap_cb *callbacks = &publication->callbacks;

	switch (event->type) {
	case BT_SAP_EVENT_AUTHENTICATED:
		if (callbacks->authenticated != NULL) {
			callbacks->authenticated(event);
		}
		break;
	case BT_SAP_EVENT_FAILED:
		if (callbacks->failed != NULL) {
			callbacks->failed(event);
		}
		break;
	case BT_SAP_EVENT_DISCONNECTED:
		if (callbacks->disconnected != NULL) {
			callbacks->disconnected(event);
		}
		break;
	default:
		break;
	}
}

static void sap_event_queue_publish(struct sap_event_queue *queue)
{
	for (size_t i = 0U; i < queue->count; i++) {
		sap_publish_event(&queue->events[i]);
	}

	queue->count = 0U;
}

static void sap_wipe_session_secrets(struct bt_sap_session *session)
{
	if (session->runtime.role == SAP_ROLE_CENTRAL &&
	    session->runtime.state == BT_SAP_STATE_WAIT_PERIPHERAL_HELLO) {
		sap_pq_central_abort();
	}

	session->secure.key_ready = false;
	sap_pq_zeroize(session->secure.tx_key, sizeof(session->secure.tx_key));
	sap_pq_zeroize(session->secure.rx_key, sizeof(session->secure.rx_key));
	sap_pq_zeroize(session->secure.tx_nonce_base, sizeof(session->secure.tx_nonce_base));
	sap_pq_zeroize(session->secure.rx_nonce_base, sizeof(session->secure.rx_nonce_base));
	sap_pq_zeroize(session->auth.prk, sizeof(session->auth.prk));
	sap_pq_zeroize(&session->auth.resume_bond, sizeof(session->auth.resume_bond));
}

static void sap_reset_session(struct bt_sap_session *session, struct sap_event_queue *events)
{
	if (session->runtime.in_use) {
		session->runtime.state = BT_SAP_STATE_IDLE;
		sap_event_queue_add(events, session, BT_SAP_EVENT_DISCONNECTED, 0);
	}

	sap_wipe_session_secrets(session);

	if (session->runtime.conn != NULL) {
		bt_conn_unref(session->runtime.conn);
	}

	sap_pq_zeroize(session, sizeof(*session));
}

static void sap_fail(struct bt_sap_session *session, int reason, struct sap_event_queue *events)
{
	if (session->runtime.state == BT_SAP_STATE_FAILED) {
		return;
	}

	sap_wipe_session_secrets(session);
	session->runtime.state = BT_SAP_STATE_FAILED;
	sap_event_queue_add(events, session, BT_SAP_EVENT_FAILED, reason);
}

static void sap_notify_authenticated(struct bt_sap_session *session, const char *debug_msg,
				     struct sap_event_queue *events)
{
	struct sap_pq_metrics m;
	int64_t elapsed;

	sap_pq_metrics_get(&m);
	elapsed = k_uptime_get() - session->runtime.handshake_start_ms;
	session->runtime.handshake_ms = (elapsed > 0) ? (uint32_t)elapsed : 0U;
	session->runtime.mlkem_calls_used = m.mlkem_calls - session->runtime.mlkem_calls_start;
	session->runtime.state = BT_SAP_STATE_AUTHENTICATED;

	if (debug_msg != NULL) {
		LOG_INF("%s (resumed=%u epoch=%u ms=%u mlkem_calls=%u)", debug_msg,
			session->runtime.resumed, session->runtime.epoch,
			session->runtime.handshake_ms, session->runtime.mlkem_calls_used);
	}

	session->runtime.authenticated_notified = true;
	sap_event_queue_add(events, session, BT_SAP_EVENT_AUTHENTICATED, 0);
}

int bt_sap_credential_from_bytes(struct bt_sap_device_credential *credential,
				 const uint8_t *private_key, size_t private_key_len,
				 const uint8_t *cert, size_t cert_len)
{
	if (credential == NULL || private_key == NULL || cert == NULL) {
		return -EINVAL;
	}

	if (private_key_len != sizeof(credential->private_key) ||
	    cert_len != sizeof(credential->cert)) {
		return -EINVAL;
	}

	memset(credential, 0, sizeof(*credential));
	memcpy(credential->private_key, private_key, private_key_len);
	memcpy(&credential->cert, cert, cert_len);

	return 0;
}

static int sap_verify_certificate(struct bt_sap_session *session,
				  const struct sap_certificate *cert, uint8_t expected_role_mask)
{
	if (cert->body.version != SAP_CERT_VERSION) {
		return -EPROTO;
	}

	if ((cert->body.role_mask & expected_role_mask) == 0U) {
		return -EACCES;
	}

	if (cert->body.group_id != session->runtime.ctx->policy.expected_group_id) {
		return -EACCES;
	}

	if ((expected_role_mask == SAP_ROLE_MASK_CENTRAL) &&
	    (cert->body.device_id != session->runtime.ctx->policy.allowed_central_id)) {
		return -EACCES;
	}

	return sap_crypto_verify_identity(session->runtime.ctx->policy.ca_public_key,
					  session->runtime.ctx->policy.ca_public_key_len,
					  (const uint8_t *)&cert->body, sizeof(cert->body),
					  cert->ca_signature, sizeof(cert->ca_signature));
}

static void sap_build_nonce(uint8_t *nonce, const uint8_t *base, uint64_t counter)
{
	struct net_buf_simple buf;

	net_buf_simple_init_with_data(&buf, nonce, SAP_AEAD_NONCE_LEN);
	net_buf_simple_reset(&buf);
	net_buf_simple_add_mem(&buf, base, SAP_AEAD_NONCE_BASE_LEN);
	net_buf_simple_add_le48(&buf, counter);
}

static int sap_handshake_aead(struct bt_sap_session *s, uint8_t stage, bool encrypt,
			      const uint8_t *input, size_t input_len, uint8_t *output,
			      size_t output_size, size_t *output_len)
{
	uint8_t material[SAP_PQ_STAGE_HS_LEN];
	uint8_t aad[2 + SAP_PQ_HASH_LEN];
	int err;

	err = sap_pq_stage(s->auth.prk, stage, s->auth.transcript_hash, material, sizeof(material));
	if (err != 0) {
		goto out;
	}

	aad[0] = SAP_VERSION;
	aad[1] = stage;
	memcpy(&aad[2], s->auth.transcript_hash, SAP_PQ_HASH_LEN);

	if (encrypt) {
		if (output_size < input_len + SAP_AEAD_TAG_LEN) {
			err = -ENOMEM;
			goto out;
		}
		err = sap_pq_aead_seal(material, &material[SAP_PQ_AEAD_KEY_LEN], aad, sizeof(aad),
				       input, input_len, output);
		if (err == 0 && output_len != NULL) {
			*output_len = input_len + SAP_AEAD_TAG_LEN;
		}
	} else {
		if (input_len < SAP_AEAD_TAG_LEN ||
		    output_size < (input_len - SAP_AEAD_TAG_LEN)) {
			err = -EMSGSIZE;
			goto out;
		}
		err = sap_pq_aead_open(material, &material[SAP_PQ_AEAD_KEY_LEN], aad, sizeof(aad),
				       input, input_len, output);
		if (err == 0 && output_len != NULL) {
			*output_len = input_len - SAP_AEAD_TAG_LEN;
		} else if (err == -EBADMSG) {
			err = -EKEYREJECTED;
		}
	}

out:
	sap_pq_zeroize(material, sizeof(material));
	return err;
}

static size_t sap_identity_transcript(struct bt_sap_session *s, bool central,
				      const struct sap_certificate *cert, uint8_t *out)
{
	const char *label = central ? "SAP3 central" : "SAP3 peripheral";
	size_t len = strlen(label);

	memcpy(out, label, len);
	memcpy(out + len, s->auth.transcript_hash, SAP_PQ_HASH_LEN);
	memcpy(out + len + SAP_PQ_HASH_LEN, cert, sizeof(*cert));
	return len + SAP_PQ_HASH_LEN + sizeof(*cert);
}

static int sap_derive_session_keys(struct bt_sap_session *s)
{
	uint8_t material[SAP_PQ_STAGE_APP_LEN];
	int err = 0;

	for (uint8_t direction = SAP_PQ_STAGE_APP_C2P; direction <= SAP_PQ_STAGE_APP_P2C;
	     direction++) {
		bool tx = (direction == SAP_PQ_STAGE_APP_C2P) ==
			  (s->runtime.role == SAP_ROLE_CENTRAL);
		uint8_t *key = tx ? s->secure.tx_key : s->secure.rx_key;
		uint8_t *base = tx ? s->secure.tx_nonce_base : s->secure.rx_nonce_base;

		err = sap_pq_stage(s->auth.prk, direction, s->auth.transcript_hash, material,
				   sizeof(material));
		if (err != 0) {
			break;
		}
		memcpy(key, material, SAP_PQ_AEAD_KEY_LEN);
		memcpy(base, &material[SAP_PQ_AEAD_KEY_LEN], SAP_AEAD_NONCE_BASE_LEN);
	}

	sap_pq_zeroize(material, sizeof(material));
	if (err == 0) {
		s->secure.key_ready = true;
		s->secure.tx_counter = 0U;
		s->secure.rx_counter = 0U;
	}
	return err;
}

static int sap_persist_full_root_key(struct bt_sap_session *s)
{
	uint8_t rk0[SAP_PQ_ROOT_KEY_LEN];
	uint8_t peer_id[SAP_PQ_HASH_LEN];
	struct sap_pq_bond bond;
	int err;

	err = sap_pq_stage(s->auth.prk, SAP_PQ_STAGE_ROOT, s->auth.transcript_hash, rk0,
			   sizeof(rk0));
	if (err != 0) {
		goto out;
	}

	err = sap_pq_sha256((const uint8_t *)&s->auth.peer_cert, sizeof(s->auth.peer_cert), NULL,
			    0U, NULL, 0U, NULL, 0U, peer_id);
	if (err != 0) {
		goto out;
	}

	sap_pq_bond_new(&bond, peer_id, rk0);
	err = sap_pq_store_save(&bond);
	if (err != 0) {
		LOG_WRN("Failed to persist PQ root key (%d)", err);
	} else {
		LOG_INF("Persisted SAP v3 PQ root key RK0 (epoch=0)");
	}

out:
	sap_pq_zeroize(rk0, sizeof(rk0));
	sap_pq_zeroize(&bond, sizeof(bond));
	return err;
}

static int sap_encrypt_internal(struct bt_sap_session *session, uint8_t msg_type, uint64_t counter,
				struct sap_crypto_const_buffer payload,
				struct sap_crypto_buffer output, size_t *out_len)
{
	struct net_buf_simple frame;
	uint8_t nonce[SAP_AEAD_NONCE_LEN];
	uint8_t *ciphertext;
	int err;

	if (!session->secure.key_ready) {
		return -EACCES;
	}

	if (output.len < sizeof(struct sap_secure_header) + payload.len + SAP_AEAD_TAG_LEN) {
		return -ENOMEM;
	}

	if (counter > SAP_AEAD_COUNTER_MAX) {
		return -EOVERFLOW;
	}

	net_buf_simple_init_with_data(&frame, output.data, output.len);
	net_buf_simple_reset(&frame);
	net_buf_simple_add_u8(&frame, SAP_VERSION);
	net_buf_simple_add_u8(&frame, msg_type);
	net_buf_simple_add_le48(&frame, counter);
	sap_build_nonce(nonce, session->secure.tx_nonce_base, counter);

	ciphertext = net_buf_simple_add(&frame, payload.len + SAP_AEAD_TAG_LEN);
	err = sap_pq_aead_seal(session->secure.tx_key, nonce, frame.data,
			       sizeof(struct sap_secure_header), payload.data, payload.len,
			       ciphertext);
	if (err != 0) {
		return -EIO;
	}

	*out_len = sizeof(struct sap_secure_header) + payload.len + SAP_AEAD_TAG_LEN;
	return 0;
}

static int sap_decrypt_internal(struct bt_sap_session *session, const uint8_t *data, size_t len,
				uint8_t *msg_type, uint8_t *out, size_t out_size, size_t *out_len)
{
	uint8_t nonce[SAP_AEAD_NONCE_LEN];
	uint64_t counter;
	size_t ct_len;
	int err;

	if (len < sizeof(struct sap_secure_header) + SAP_AEAD_TAG_LEN) {
		return -EMSGSIZE;
	}

	if (data[0] != SAP_VERSION) {
		return -EPROTO;
	}

	*msg_type = data[1];
	counter = sys_get_le48(&data[2]);

	if (counter != session->secure.rx_counter) {
		return -EACCES;
	}

	ct_len = len - sizeof(struct sap_secure_header);
	if (out_size < ct_len - SAP_AEAD_TAG_LEN) {
		return -ENOMEM;
	}

	sap_build_nonce(nonce, session->secure.rx_nonce_base, counter);
	err = sap_pq_aead_open(session->secure.rx_key, nonce, data,
			       sizeof(struct sap_secure_header),
			       &data[sizeof(struct sap_secure_header)], ct_len, out);
	if (err != 0) {
		return (err == -EBADMSG) ? -EBADMSG : -EIO;
	}

	*out_len = ct_len - SAP_AEAD_TAG_LEN;
	session->secure.rx_counter++;
	return 0;
}

static int sap_policy_validate(enum sap_role role, const struct bt_sap_policy *policy,
			       const struct bt_sap_cb *callbacks)
{
	if (policy == NULL || callbacks == NULL) {
		return -EINVAL;
	}

	if (role != SAP_ROLE_CENTRAL && role != SAP_ROLE_PERIPHERAL) {
		return -EINVAL;
	}

	if (policy->local_credential == NULL || policy->ca_public_key == NULL ||
	    policy->ca_public_key_len != SAP_IDENTITY_PUBLIC_KEY_LEN) {
		return -EINVAL;
	}

	if (callbacks->send_auth == NULL || callbacks->send_secure == NULL) {
		return -EINVAL;
	}

	return 0;
}

int bt_sap_init(struct bt_sap_context **ctx_out, enum sap_role role,
		const struct bt_sap_policy *policy, const struct bt_sap_cb *callbacks)
{
	struct bt_sap_context *ctx = NULL;
	int err;

	if (ctx_out == NULL) {
		return -EINVAL;
	}

	*ctx_out = NULL;

	err = sap_policy_validate(role, policy, callbacks);
	if (err != 0) {
		return err;
	}

	if (psa_crypto_init() != PSA_SUCCESS) {
		return -EIO;
	}

	err = sap_pq_store_init();
	if (err != 0) {
		LOG_ERR("SAP PQ store init failed (%d)", err);
		return err;
	}

	k_mutex_lock(&sap_context_pool_lock, K_FOREVER);
	for (size_t i = 0U; i < ARRAY_SIZE(sap_contexts); i++) {
		if (!sap_contexts[i].in_use) {
			ctx = &sap_contexts[i];
			memset(ctx, 0, sizeof(*ctx));
			ctx->id = (uint8_t)(i + 1U);
			ctx->in_use = true;
			k_mutex_init(&ctx->lock);
			break;
		}
	}
	k_mutex_unlock(&sap_context_pool_lock);

	if (ctx == NULL) {
		return -ENOMEM;
	}

	ctx->role = role;
	ctx->policy = *policy;
	ctx->callbacks = *callbacks;

	err = sap_crypto_import_identity_private(policy->local_credential->private_key,
						 sizeof(policy->local_credential->private_key),
						 &ctx->local_sign_key_id);
	if (err != 0) {
		k_mutex_lock(&sap_context_pool_lock, K_FOREVER);
		memset(ctx, 0, sizeof(*ctx));
		k_mutex_unlock(&sap_context_pool_lock);
		return err;
	}

	*ctx_out = ctx;
	return 0;
}

void bt_sap_uninit(struct bt_sap_context *ctx)
{
	struct sap_event_publication event_storage[CONFIG_BT_SAP_MAX_PEERS];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};

	if (ctx == NULL) {
		return;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);

	for (size_t i = 0U; i < ARRAY_SIZE(ctx->sessions); i++) {
		sap_reset_session(&ctx->sessions[i], &events);
	}

	(void)psa_destroy_key(ctx->local_sign_key_id);
	ctx->local_sign_key_id = 0;

	k_mutex_unlock(&ctx->lock);

	sap_event_queue_publish(&events);

	k_mutex_lock(&sap_context_pool_lock, K_FOREVER);
	ctx->in_use = false;
	k_mutex_unlock(&sap_context_pool_lock);
}

struct bt_sap_session *bt_sap_on_connected(struct bt_sap_context *ctx, struct bt_conn *conn)
{
	if (ctx == NULL || conn == NULL) {
		return NULL;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);
	for (size_t i = 0U; i < ARRAY_SIZE(ctx->sessions); i++) {
		if (!ctx->sessions[i].runtime.in_use) {
			ctx->sessions[i].runtime.ctx = ctx;
			ctx->sessions[i].runtime.conn = bt_conn_ref(conn);
			ctx->sessions[i].runtime.role = ctx->role;
			ctx->sessions[i].runtime.id = (uint8_t)(i + 1U);
			ctx->sessions[i].runtime.in_use = true;
			ctx->sessions[i].runtime.state = BT_SAP_STATE_IDLE;
			LOG_DBG("SAP session allocated: role=%u", ctx->role);
			k_mutex_unlock(&ctx->lock);
			return &ctx->sessions[i];
		}
	}

	k_mutex_unlock(&ctx->lock);
	return NULL;
}

static struct bt_sap_session *sap_session_from_conn_unlocked(struct bt_sap_context *ctx,
							     struct bt_conn *conn)
{
	for (size_t i = 0U; i < ARRAY_SIZE(ctx->sessions); i++) {
		if (ctx->sessions[i].runtime.in_use && (ctx->sessions[i].runtime.conn == conn)) {
			return &ctx->sessions[i];
		}
	}

	return NULL;
}

void bt_sap_on_disconnected(struct bt_sap_context *ctx, struct bt_conn *conn)
{
	struct sap_event_publication event_storage[1];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_session *session;

	if (ctx == NULL || conn == NULL) {
		return;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);
	session = sap_session_from_conn_unlocked(ctx, conn);

	if (session != NULL) {
		LOG_DBG("SAP session released: role=%u peer=%u", session->runtime.role,
			session->auth.peer_cert.body.device_id);
		sap_reset_session(session, &events);
	}
	k_mutex_unlock(&ctx->lock);

	sap_event_queue_publish(&events);
}

struct bt_sap_session *bt_sap_session_from_conn(struct bt_sap_context *ctx, struct bt_conn *conn)
{
	struct bt_sap_session *session;

	if (ctx == NULL || conn == NULL) {
		return NULL;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);
	session = sap_session_from_conn_unlocked(ctx, conn);
	k_mutex_unlock(&ctx->lock);

	return session;
}

void bt_sap_session_set_user_data(struct bt_sap_session *session, void *user_data)
{
	struct bt_sap_context *ctx;

	if (session == NULL || session->runtime.ctx == NULL) {
		return;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);
	if (session->runtime.ctx == ctx) {
		session->runtime.user_data = user_data;
	}
	k_mutex_unlock(&ctx->lock);
}

static int sap_send_central_hello(struct bt_sap_session *s)
{
	struct sap_msg_central_hello *ch = &s->auth.hello_buf.ch;
	int err;

	ch->version = SAP_VERSION;
	ch->type = SAP_MSG_CENTRAL_HELLO;

	err = sap_pq_random(ch->nonce, SAP_NONCE_LEN);
	if (err != 0) {
		return err;
	}

	err = sap_pq_central_keygen(ch->x25519_public_key, ch->mlkem_ek);
	if (err != 0) {
		return err;
	}

	s->runtime.resumed = false;
	s->runtime.epoch = 0U;
	s->runtime.state = BT_SAP_STATE_WAIT_PERIPHERAL_HELLO;

	return sap_send_auth_frame(s, SAP_MSG_CENTRAL_HELLO, (const uint8_t *)ch, sizeof(*ch));
}

static int sap_send_resume_central(struct bt_sap_session *s, const struct sap_pq_bond *bond)
{
	struct sap_msg_resume_central *rc = &s->auth.rc_buf;
	int err;

	rc->version = SAP_VERSION;
	rc->type = SAP_MSG_RESUME_CENTRAL;

	err = sap_pq_rid(bond->rk, rc->rid);
	if (err != 0) {
		return err;
	}

	sys_put_le32(bond->epoch, rc->epoch_le);
	err = sap_pq_random(rc->nonce, SAP_NONCE_LEN);
	if (err != 0) {
		return err;
	}

	s->auth.resume_bond = *bond;
	s->runtime.resumed = true;
	s->runtime.epoch = bond->epoch;
	s->runtime.state = BT_SAP_STATE_WAIT_RESUME_PERIPHERAL;

	LOG_INF("SAP v3 fast symmetric resume start (epoch=%u, 0 ML-KEM)", bond->epoch);
	return sap_send_auth_frame(s, SAP_MSG_RESUME_CENTRAL, (const uint8_t *)rc, sizeof(*rc));
}

static int sap_begin_central_handshake(struct bt_sap_session *s, bool force_full)
{
	struct sap_pq_metrics m;
	struct sap_pq_bond bond;
	int err;

	sap_pq_metrics_get(&m);
	s->runtime.handshake_start_ms = k_uptime_get();
	s->runtime.mlkem_calls_start = m.mlkem_calls;
	s->runtime.force_full_pq = force_full;

	if (!force_full && sap_pq_store_get(0, &bond) == 0) {
		if (bond.epoch < CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS) {
			err = sap_send_resume_central(s, &bond);
			sap_pq_zeroize(&bond, sizeof(bond));
			return err;
		}
		LOG_INF("SAP v3 periodic PQ rekey triggered (epoch=%u >= max=%u)", bond.epoch,
			CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS);
		sap_pq_zeroize(&bond, sizeof(bond));
	}

	LOG_INF("SAP v3 full Hybrid X25519+ML-KEM-768 handshake start");
	return sap_send_central_hello(s);
}

int bt_sap_start(struct bt_sap_session *session)
{
	struct sap_event_publication event_storage[1];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_context *ctx;
	int err;

	if (session == NULL || session->runtime.ctx == NULL) {
		return -EINVAL;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);

	if (session->runtime.ctx != ctx) {
		err = -EINVAL;
		goto out;
	}

	if (session->runtime.transport_busy) {
		err = -EBUSY;
		goto out;
	}

	if (session->runtime.role != SAP_ROLE_CENTRAL) {
		err = -ENOTSUP;
		goto out;
	}

	if (session->runtime.state != BT_SAP_STATE_IDLE) {
		err = -EPROTO;
		goto out;
	}

	err = sap_begin_central_handshake(session, false);
	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	return err;
}

int bt_sap_request_pq_rekey(struct bt_sap_session *session)
{
	struct sap_event_publication event_storage[1];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_context *ctx;
	int err;

	if (session == NULL || session->runtime.ctx == NULL) {
		return -EINVAL;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);

	if (session->runtime.ctx != ctx) {
		err = -EINVAL;
		goto out;
	}

	if (session->runtime.transport_busy) {
		err = -EBUSY;
		goto out;
	}

	if (session->runtime.role != SAP_ROLE_CENTRAL) {
		err = -ENOTSUP;
		goto out;
	}

	if (session->runtime.state != BT_SAP_STATE_IDLE &&
	    session->runtime.state != BT_SAP_STATE_AUTHENTICATED) {
		err = -EPROTO;
		goto out;
	}

	sap_wipe_session_secrets(session);
	session->runtime.state = BT_SAP_STATE_IDLE;
	err = sap_begin_central_handshake(session, true);
	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	return err;
}

static int sap_send_identity(struct bt_sap_session *s, bool central)
{
	struct sap_auth_plaintext plain;
	struct sap_msg_auth frame = {
		.version = SAP_VERSION,
		.type = central ? SAP_MSG_CENTRAL_AUTH : SAP_MSG_PERIPHERAL_AUTH,
	};
	uint8_t transcript[184];
	size_t len, sig_len, cipher_len;
	int err;

	plain.cert = s->runtime.ctx->policy.local_credential->cert;
	len = sap_identity_transcript(s, central, &plain.cert, transcript);
	err = sap_crypto_sign_identity(s->runtime.ctx->local_sign_key_id, transcript, len,
				       plain.signature, sizeof(plain.signature), &sig_len);
	if (err != 0 || sig_len != sizeof(plain.signature)) {
		err = -EIO;
		goto out;
	}

	err = sap_handshake_aead(s, frame.type, true, (const uint8_t *)&plain, sizeof(plain),
				 frame.ciphertext, sizeof(frame.ciphertext), &cipher_len);
	if (err != 0 || cipher_len != sizeof(frame.ciphertext)) {
		err = -EIO;
		goto out;
	}

	err = sap_pq_sha256(s->auth.transcript_hash, SAP_PQ_HASH_LEN, (const uint8_t *)&plain,
			    sizeof(plain), NULL, 0U, NULL, 0U, s->auth.transcript_hash);
	if (err != 0) {
		goto out;
	}

	s->runtime.state = central ? BT_SAP_STATE_WAIT_PERIPHERAL_AUTH
				   : BT_SAP_STATE_WAIT_CENTRAL_FINISHED;
	err = sap_send_auth_frame(s, frame.type, (const uint8_t *)&frame, sizeof(frame));

out:
	sap_pq_zeroize(&plain, sizeof(plain));
	sap_pq_zeroize(transcript, sizeof(transcript));
	return err;
}

static int sap_send_finished(struct bt_sap_session *s, uint8_t type)
{
	struct sap_msg_finished frame = {
		.version = SAP_VERSION,
		.type = type,
	};
	size_t len;
	int err;

	err = sap_handshake_aead(s, type, true, NULL, 0U, frame.tag, sizeof(frame.tag), &len);
	if (err != 0 || len != sizeof(frame.tag)) {
		return -EIO;
	}

	return sap_send_auth_frame(s, type, (const uint8_t *)&frame, sizeof(frame));
}

static int sap_handle_central_hello(struct bt_sap_session *s, const uint8_t *data, size_t len)
{
	const struct sap_msg_central_hello *ch = (const struct sap_msg_central_hello *)data;
	struct sap_msg_peripheral_hello *ph = &s->auth.hello_buf.ph;
	struct sap_pq_metrics m;
	uint8_t ikm[SAP_PQ_IKM_LEN];
	uint8_t t0[SAP_PQ_HASH_LEN];
	int err;

	if (s->runtime.role != SAP_ROLE_PERIPHERAL || len != sizeof(*ch) ||
	    (s->runtime.state != BT_SAP_STATE_IDLE &&
	     s->runtime.state != BT_SAP_STATE_AUTHENTICATED)) {
		return -EPROTO;
	}

	if (s->runtime.state == BT_SAP_STATE_AUTHENTICATED) {
		sap_wipe_session_secrets(s);
	}

	sap_pq_metrics_get(&m);
	s->runtime.handshake_start_ms = k_uptime_get();
	s->runtime.mlkem_calls_start = m.mlkem_calls;
	s->runtime.resumed = false;
	s->runtime.epoch = 0U;

	ph->version = SAP_VERSION;
	ph->type = SAP_MSG_PERIPHERAL_HELLO;

	err = sap_pq_random(ph->nonce, SAP_NONCE_LEN);
	if (err != 0) {
		return err;
	}

	err = sap_pq_peripheral_respond(ch->x25519_public_key, ch->mlkem_ek,
					ph->x25519_public_key, ph->mlkem_ct, ikm);
	if (err != 0) {
		sap_pq_zeroize(ikm, sizeof(ikm));
		return (err == -EBADMSG) ? -EKEYREJECTED : err;
	}

	err = sap_pq_sha256((const uint8_t *)"SAP3", 4U, data, len, (const uint8_t *)ph,
			    sizeof(*ph), NULL, 0U, t0);
	if (err != 0) {
		sap_pq_zeroize(ikm, sizeof(ikm));
		return err;
	}

	err = sap_pq_extract(t0, sizeof(t0), ikm, sizeof(ikm), s->auth.prk);
	sap_pq_zeroize(ikm, sizeof(ikm));
	if (err != 0) {
		return err;
	}

	memcpy(s->auth.transcript_hash, t0, sizeof(t0));
	s->runtime.state = BT_SAP_STATE_WAIT_CENTRAL_AUTH;

	return sap_send_auth_frame(s, SAP_MSG_PERIPHERAL_HELLO, (const uint8_t *)ph, sizeof(*ph));
}

static int sap_handle_peripheral_hello(struct bt_sap_session *s, const uint8_t *data, size_t len)
{
	const struct sap_msg_peripheral_hello *ph = (const struct sap_msg_peripheral_hello *)data;
	uint8_t ikm[SAP_PQ_IKM_LEN];
	uint8_t t0[SAP_PQ_HASH_LEN];
	int err;

	if (s->runtime.role != SAP_ROLE_CENTRAL || len != sizeof(*ph) ||
	    s->runtime.state != BT_SAP_STATE_WAIT_PERIPHERAL_HELLO) {
		return -EPROTO;
	}

	err = sap_pq_central_finish(ph->x25519_public_key, ph->mlkem_ct, ikm);
	if (err != 0) {
		sap_pq_zeroize(ikm, sizeof(ikm));
		return (err == -EBADMSG) ? -EKEYREJECTED : err;
	}

	err = sap_pq_sha256((const uint8_t *)"SAP3", 4U, (const uint8_t *)&s->auth.hello_buf.ch,
			    sizeof(s->auth.hello_buf.ch), data, len, NULL, 0U, t0);
	if (err != 0) {
		sap_pq_zeroize(ikm, sizeof(ikm));
		return err;
	}

	err = sap_pq_extract(t0, sizeof(t0), ikm, sizeof(ikm), s->auth.prk);
	sap_pq_zeroize(ikm, sizeof(ikm));
	if (err != 0) {
		return err;
	}

	memcpy(s->auth.transcript_hash, t0, sizeof(t0));
	return sap_send_identity(s, true);
}

static int sap_handle_identity(struct bt_sap_session *s, uint8_t type, const uint8_t *data,
			       size_t len)
{
	bool central = (s->runtime.role == SAP_ROLE_CENTRAL);
	struct sap_auth_plaintext plain;
	uint8_t transcript[184];
	size_t plain_len, sign_len;
	int err;

	if (len != sizeof(struct sap_msg_auth) ||
	    (central && (type != SAP_MSG_PERIPHERAL_AUTH ||
			 s->runtime.state != BT_SAP_STATE_WAIT_PERIPHERAL_AUTH)) ||
	    (!central &&
	     (type != SAP_MSG_CENTRAL_AUTH || s->runtime.state != BT_SAP_STATE_WAIT_CENTRAL_AUTH))) {
		return -EPROTO;
	}

	err = sap_handshake_aead(s, type, false, data + 2U, len - 2U, (uint8_t *)&plain,
				 sizeof(plain), &plain_len);
	if (err != 0 || plain_len != sizeof(plain)) {
		err = -EKEYREJECTED;
		goto out;
	}

	err = sap_verify_certificate(s, &plain.cert,
				     central ? SAP_ROLE_MASK_PERIPHERAL : SAP_ROLE_MASK_CENTRAL);
	if (err != 0) {
		goto out;
	}

	sign_len = sap_identity_transcript(s, !central, &plain.cert, transcript);
	err = sap_crypto_verify_identity(plain.cert.body.public_key, SAP_IDENTITY_PUBLIC_KEY_LEN,
					 transcript, sign_len, plain.signature,
					 sizeof(plain.signature));
	if (err != 0) {
		goto out;
	}

	s->auth.peer_cert = plain.cert;
	err = sap_pq_sha256(s->auth.transcript_hash, SAP_PQ_HASH_LEN, (const uint8_t *)&plain,
			    sizeof(plain), NULL, 0U, NULL, 0U, s->auth.transcript_hash);
	if (err != 0) {
		goto out;
	}

	if (central) {
		s->runtime.state = BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED;
		err = sap_send_finished(s, SAP_MSG_CENTRAL_FINISHED);
	} else {
		err = sap_send_identity(s, false);
	}

out:
	sap_pq_zeroize(&plain, sizeof(plain));
	sap_pq_zeroize(transcript, sizeof(transcript));
	return err;
}

static int sap_handle_finished(struct bt_sap_session *s, uint8_t type, const uint8_t *data,
			       size_t len, struct sap_event_queue *events)
{
	bool central = (s->runtime.role == SAP_ROLE_CENTRAL);
	uint8_t unused[1];
	size_t plain_len;
	int err;

	if (len != sizeof(struct sap_msg_finished) ||
	    (central && (type != SAP_MSG_PERIPHERAL_FINISHED ||
			 s->runtime.state != BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED)) ||
	    (!central && (type != SAP_MSG_CENTRAL_FINISHED ||
			  s->runtime.state != BT_SAP_STATE_WAIT_CENTRAL_FINISHED))) {
		return -EPROTO;
	}

	err = sap_handshake_aead(s, type, false, data + 2U, len - 2U, unused, sizeof(unused),
				 &plain_len);
	if (err != 0 || plain_len != 0U) {
		return -EKEYREJECTED;
	}

	err = sap_derive_session_keys(s);
	if (err != 0) {
		return err;
	}

	(void)sap_persist_full_root_key(s);

	if (!central) {
		err = sap_send_finished(s, SAP_MSG_PERIPHERAL_FINISHED);
		if (err != 0) {
			return err;
		}
	}

	sap_pq_zeroize(s->auth.prk, sizeof(s->auth.prk));
	sap_notify_authenticated(s, "SAP v3 full Hybrid PQ mutually confirmed", events);
	return 0;
}

static int sap_send_resume_reject(struct bt_sap_session *s, uint8_t reason)
{
	struct sap_msg_resume_reject rej = {
		.version = SAP_VERSION,
		.type = SAP_MSG_RESUME_REJECT,
		.reason = reason,
	};

	LOG_INF("SAP v3 resume rejected (reason=%u); central will fall back to full PQ", reason);
	return sap_send_auth_frame(s, SAP_MSG_RESUME_REJECT, (const uint8_t *)&rej, sizeof(rej));
}

static int sap_handle_resume_central(struct bt_sap_session *s, const uint8_t *data, size_t len)
{
	const struct sap_msg_resume_central *rc = (const struct sap_msg_resume_central *)data;
	struct sap_msg_resume_peripheral rp;
	struct sap_pq_metrics m;
	struct sap_pq_bond bond;
	bool use_prev = false;
	uint32_t rc_epoch;
	uint32_t expected_epoch;
	const uint8_t *rk;
	uint8_t tr[SAP_PQ_HASH_LEN];
	int err;

	if (s->runtime.role != SAP_ROLE_PERIPHERAL || len != sizeof(*rc) ||
	    s->runtime.state != BT_SAP_STATE_IDLE) {
		return -EPROTO;
	}

	sap_pq_metrics_get(&m);
	s->runtime.handshake_start_ms = k_uptime_get();
	s->runtime.mlkem_calls_start = m.mlkem_calls;

	rc_epoch = sys_get_le32(rc->epoch_le);
	err = sap_pq_store_find_rid(rc->rid, &bond, &use_prev);
	if (err != 0) {
		return sap_send_resume_reject(s, SAP_RESUME_REJECT_UNKNOWN_RID);
	}

	expected_epoch = use_prev ? (bond.epoch - 1U) : bond.epoch;
	if (rc_epoch != expected_epoch) {
		sap_pq_zeroize(&bond, sizeof(bond));
		return sap_send_resume_reject(s, SAP_RESUME_REJECT_EPOCH_MISMATCH);
	}

	if (rc_epoch >= CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS) {
		sap_pq_zeroize(&bond, sizeof(bond));
		return sap_send_resume_reject(s, SAP_RESUME_REJECT_REKEY_REQUIRED);
	}

	rp.version = SAP_VERSION;
	rp.type = SAP_MSG_RESUME_PERIPHERAL;
	err = sap_pq_random(rp.nonce, SAP_NONCE_LEN);
	if (err != 0) {
		sap_pq_zeroize(&bond, sizeof(bond));
		return err;
	}

	err = sap_pq_sha256((const uint8_t *)"SAP3-res", 8U, data, len, (const uint8_t *)&rp,
			    sizeof(rp), NULL, 0U, tr);
	if (err != 0) {
		sap_pq_zeroize(&bond, sizeof(bond));
		return err;
	}

	rk = use_prev ? bond.rk_prev : bond.rk;
	err = sap_pq_extract(tr, sizeof(tr), rk, SAP_PQ_ROOT_KEY_LEN, s->auth.prk);
	if (err != 0) {
		sap_pq_zeroize(&bond, sizeof(bond));
		return err;
	}

	memcpy(s->auth.transcript_hash, tr, sizeof(tr));
	s->auth.resume_bond = bond;
	s->auth.resume_use_prev = use_prev;
	sap_pq_zeroize(&bond, sizeof(bond));

	s->runtime.resumed = true;
	s->runtime.epoch = rc_epoch;
	s->runtime.state = BT_SAP_STATE_WAIT_RESUME_CENTRAL_FINISHED;

	return sap_send_auth_frame(s, SAP_MSG_RESUME_PERIPHERAL, (const uint8_t *)&rp, sizeof(rp));
}

static int sap_handle_resume_reject(struct bt_sap_session *s, const uint8_t *data, size_t len)
{
	const struct sap_msg_resume_reject *rej = (const struct sap_msg_resume_reject *)data;

	if (s->runtime.role != SAP_ROLE_CENTRAL || len != sizeof(*rej) ||
	    s->runtime.state != BT_SAP_STATE_WAIT_RESUME_PERIPHERAL) {
		return -EPROTO;
	}

	LOG_INF("SAP v3 resume rejected by peripheral (reason=%u) -> upward fallback to full PQ",
		rej->reason);
	(void)sap_pq_store_delete(s->auth.resume_bond.peer_id);
	sap_pq_zeroize(&s->auth.resume_bond, sizeof(s->auth.resume_bond));

	return sap_send_central_hello(s);
}

static int sap_handle_resume_peripheral(struct bt_sap_session *s, const uint8_t *data, size_t len)
{
	const struct sap_msg_resume_peripheral *rp = (const struct sap_msg_resume_peripheral *)data;
	uint8_t tr[SAP_PQ_HASH_LEN];
	int err;

	if (s->runtime.role != SAP_ROLE_CENTRAL || len != sizeof(*rp) ||
	    s->runtime.state != BT_SAP_STATE_WAIT_RESUME_PERIPHERAL) {
		return -EPROTO;
	}

	err = sap_pq_sha256((const uint8_t *)"SAP3-res", 8U, (const uint8_t *)&s->auth.rc_buf,
			    sizeof(s->auth.rc_buf), data, len, NULL, 0U, tr);
	if (err != 0) {
		return err;
	}

	err = sap_pq_extract(tr, sizeof(tr), s->auth.resume_bond.rk, SAP_PQ_ROOT_KEY_LEN,
			     s->auth.prk);
	if (err != 0) {
		return err;
	}

	memcpy(s->auth.transcript_hash, tr, sizeof(tr));
	s->runtime.state = BT_SAP_STATE_WAIT_RESUME_PERIPHERAL_FINISHED;

	return sap_send_finished(s, SAP_MSG_RESUME_CENTRAL_FINISHED);
}

static int sap_handle_resume_finished(struct bt_sap_session *s, uint8_t type, const uint8_t *data,
				      size_t len, struct sap_event_queue *events)
{
	bool central = (s->runtime.role == SAP_ROLE_CENTRAL);
	uint8_t unused[1];
	size_t plain_len;
	int err;

	if (len != sizeof(struct sap_msg_finished) ||
	    (central && (type != SAP_MSG_RESUME_PERIPHERAL_FINISHED ||
			 s->runtime.state != BT_SAP_STATE_WAIT_RESUME_PERIPHERAL_FINISHED)) ||
	    (!central && (type != SAP_MSG_RESUME_CENTRAL_FINISHED ||
			  s->runtime.state != BT_SAP_STATE_WAIT_RESUME_CENTRAL_FINISHED))) {
		return -EPROTO;
	}

	err = sap_handshake_aead(s, type, false, data + 2U, len - 2U, unused, sizeof(unused),
				 &plain_len);
	if (err != 0 || plain_len != 0U) {
		return -EKEYREJECTED;
	}

	err = sap_derive_session_keys(s);
	if (err != 0) {
		return err;
	}

	if (central) {
		err = sap_pq_bond_advance(&s->auth.resume_bond, false);
		if (err == 0) {
			(void)sap_pq_store_save(&s->auth.resume_bond);
		}
	} else {
		if (!s->auth.resume_use_prev) {
			err = sap_pq_bond_advance(&s->auth.resume_bond, true);
			if (err == 0) {
				(void)sap_pq_store_save(&s->auth.resume_bond);
			}
		}
		err = sap_send_finished(s, SAP_MSG_RESUME_PERIPHERAL_FINISHED);
		if (err != 0) {
			return err;
		}
	}

	sap_pq_zeroize(s->auth.prk, sizeof(s->auth.prk));
	sap_pq_zeroize(&s->auth.resume_bond, sizeof(s->auth.resume_bond));
	sap_notify_authenticated(s, "SAP v3 fast symmetric ratchet resumed", events);
	return 0;
}

int bt_sap_handle_auth_rx(struct bt_sap_session *session, const uint8_t *data, size_t len)
{
	struct sap_event_publication event_storage[2];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_context *ctx;
	int err = -EPROTO;
	uint8_t version;
	uint8_t type;

	if (session == NULL || data == NULL || session->runtime.ctx == NULL) {
		return -EINVAL;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);
	if (session->runtime.ctx != ctx) {
		err = -EINVAL;
		goto out;
	}

	if (session->runtime.transport_busy) {
		err = -EBUSY;
		goto out;
	}

	if (len < 2U || len > SAP_MAX_AUTH_FRAME_LEN) {
		SAP_TRACE_HEXDUMP_DBG(data, len, "SAP auth rx");
		sap_fail(session, -EMSGSIZE, &events);
		err = -EMSGSIZE;
		goto out;
	}

	version = data[0];
	type = data[1];
	SAP_TRACE_HEXDUMP_DBG(data, len, "SAP auth rx");

	if (version != SAP_VERSION) {
		LOG_ERR("SAP rejecting unsupported protocol version %u (require v%u, no downgrade)",
			version, SAP_VERSION);
		sap_fail(session, -EPROTO, &events);
		err = -EPROTO;
		goto out;
	}

	switch (type) {
	case SAP_MSG_CENTRAL_HELLO:
		err = sap_handle_central_hello(session, data, len);
		break;
	case SAP_MSG_PERIPHERAL_HELLO:
		err = sap_handle_peripheral_hello(session, data, len);
		break;
	case SAP_MSG_CENTRAL_AUTH:
	case SAP_MSG_PERIPHERAL_AUTH:
		err = sap_handle_identity(session, type, data, len);
		break;
	case SAP_MSG_CENTRAL_FINISHED:
	case SAP_MSG_PERIPHERAL_FINISHED:
		err = sap_handle_finished(session, type, data, len, &events);
		break;
	case SAP_MSG_RESUME_CENTRAL:
		err = sap_handle_resume_central(session, data, len);
		break;
	case SAP_MSG_RESUME_PERIPHERAL:
		err = sap_handle_resume_peripheral(session, data, len);
		break;
	case SAP_MSG_RESUME_CENTRAL_FINISHED:
	case SAP_MSG_RESUME_PERIPHERAL_FINISHED:
		err = sap_handle_resume_finished(session, type, data, len, &events);
		break;
	case SAP_MSG_RESUME_REJECT:
		err = sap_handle_resume_reject(session, data, len);
		break;
	default:
		err = -EPROTO;
		break;
	}

	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	return err;
}

int bt_sap_send_secure(struct bt_sap_session *session, uint8_t msg_type, const uint8_t *payload,
		       size_t len)
{
	struct sap_event_publication event_storage[1];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_context *ctx;
	uint8_t buffer[SAP_MAX_SECURE_FRAME_LEN];
	size_t out_len;
	uint64_t counter;
	int err;

	if (session == NULL || session->runtime.ctx == NULL || (payload == NULL && len != 0U)) {
		return -EINVAL;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);

	if (session->runtime.ctx != ctx) {
		err = -EINVAL;
		goto out;
	}

	if (session->runtime.transport_busy) {
		err = -EBUSY;
		goto out;
	}

	if (msg_type < SAP_APP_MSG_TYPE_MIN) {
		err = -EPROTO;
		goto out;
	}

	if (session->runtime.state != BT_SAP_STATE_AUTHENTICATED || !session->secure.key_ready) {
		err = -EACCES;
		goto out;
	}

	if (len > CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE) {
		err = -EMSGSIZE;
		goto out;
	}

	counter = session->secure.tx_counter;
	err = sap_encrypt_internal(session, msg_type, counter,
				   (struct sap_crypto_const_buffer){payload, len},
				   (struct sap_crypto_buffer){buffer, sizeof(buffer)}, &out_len);
	if (err != 0) {
		goto out;
	}

	SAP_TRACE_HEXDUMP_DBG(buffer, out_len, "SAP secure tx");

	/* Once handed to a transport, a nonce is consumed even if delivery is uncertain. */
	session->secure.tx_counter = counter + 1U;
	err = sap_send_secure_frame(session, msg_type, buffer, out_len);
	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	return err;
}

int bt_sap_handle_secure_rx(struct bt_sap_session *session, const uint8_t *data, size_t len)
{
	struct sap_event_publication event_storage[2];
	struct sap_event_queue events = {
		.events = event_storage,
		.capacity = ARRAY_SIZE(event_storage),
	};
	struct bt_sap_context *ctx;
	void (*payload_cb)(const struct bt_sap_event *event, uint8_t msg_type,
			   const uint8_t *payload, size_t payload_len) = NULL;
	struct bt_sap_event payload_event = {0};
	uint8_t plaintext[CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE];
	uint8_t msg_type;
	size_t plaintext_len;
	int err;

	if (session == NULL || data == NULL || session->runtime.ctx == NULL) {
		return -EINVAL;
	}

	ctx = session->runtime.ctx;
	k_mutex_lock(&ctx->lock, K_FOREVER);
	if (session->runtime.ctx != ctx) {
		err = -EINVAL;
		goto out;
	}

	if (session->runtime.transport_busy) {
		err = -EBUSY;
		goto out;
	}

	if (len > SAP_MAX_SECURE_FRAME_LEN) {
		sap_fail(session, -EMSGSIZE, &events);
		err = -EMSGSIZE;
		goto out;
	}

	SAP_TRACE_HEXDUMP_DBG(data, len, "SAP secure rx");

	if (session->runtime.state != BT_SAP_STATE_AUTHENTICATED || !session->secure.key_ready) {
		sap_fail(session, -EACCES, &events);
		err = -EACCES;
		goto out;
	}

	err = sap_decrypt_internal(session, data, len, &msg_type, plaintext, sizeof(plaintext),
				   &plaintext_len);
	if (err != 0) {
		LOG_ERR("SAP v3 AES-256-GCM decrypt/auth failed (%d)", err);
		sap_fail(session, err, &events);
		goto out;
	}

	if (msg_type < SAP_APP_MSG_TYPE_MIN) {
		err = -EPROTO;
	} else {
		payload_cb = ctx->callbacks.secure_payload_received;
		payload_event = sap_event_snapshot(session, BT_SAP_EVENT_PAYLOAD_RECEIVED, 0);
		err = 0;
	}

	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	if (err == 0 && payload_cb != NULL) {
		payload_cb(&payload_event, msg_type, plaintext, plaintext_len);
	}
	sap_pq_zeroize(plaintext, sizeof(plaintext));
	return err;
}

void bt_sap_get_pq_metrics(struct bt_sap_pq_metrics *out)
{
	struct sap_pq_metrics m;

	if (out == NULL) {
		return;
	}

	sap_pq_metrics_get(&m);
	out->mlkem_keygen_us = m.mlkem_keygen_us;
	out->mlkem_encaps_us = m.mlkem_encaps_us;
	out->mlkem_decaps_us = m.mlkem_decaps_us;
	out->x25519_keygen_us = m.x25519_keygen_us;
	out->x25519_shared_us = m.x25519_shared_us;
	out->mlkem_calls = m.mlkem_calls;
}
