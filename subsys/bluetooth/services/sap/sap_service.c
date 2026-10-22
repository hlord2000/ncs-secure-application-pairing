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

LOG_MODULE_REGISTER(sap_service, CONFIG_BT_SAP_LOG_LEVEL);

#define SAP_AEAD_COUNTER_MAX  ((1ULL << 48) - 1ULL)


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

static int sap_send_central_auth(struct bt_sap_session *session);

static void sap_memzero(void *mem, size_t size)
{
	volatile uint8_t *p = mem;

	while (size > 0U) {
		*p++ = 0U;
		size--;
	}
}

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

	if (sap_transport_payload_max(session) < SAP_MAX_FRAME_LEN) {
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

	if (sap_transport_payload_max(session) < SAP_MAX_FRAME_LEN) {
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

static void sap_reset_session(struct bt_sap_session *session, struct sap_event_queue *events)
{
	if (session->runtime.in_use) {
		session->runtime.state = BT_SAP_STATE_IDLE;
		sap_event_queue_add(events, session, BT_SAP_EVENT_DISCONNECTED, 0);
	}

	(void)psa_destroy_key(session->auth.local_ecdh_key_id);
	(void)psa_destroy_key(session->secure.aead_key_id);
	(void)psa_destroy_key(session->secure.rx_aead_key_id);

	if (session->runtime.conn != NULL) {
		bt_conn_unref(session->runtime.conn);
	}

	memset(session, 0, sizeof(*session));
}

static void sap_fail(struct bt_sap_session *session, int reason, struct sap_event_queue *events)
{
	if (session->runtime.state == BT_SAP_STATE_FAILED) {
		return;
	}

	session->runtime.state = BT_SAP_STATE_FAILED;
	session->secure.key_ready = false;
	(void)psa_destroy_key(session->secure.aead_key_id);
	(void)psa_destroy_key(session->secure.rx_aead_key_id);
	session->secure.aead_key_id = 0;
	session->secure.rx_aead_key_id = 0;
	sap_memzero(session->auth.secret, sizeof(session->auth.secret));
	(void)psa_destroy_key(session->auth.local_ecdh_key_id);
	session->auth.local_ecdh_key_id = 0;

	sap_event_queue_add(events, session, BT_SAP_EVENT_FAILED, reason);
}

static void sap_notify_authenticated(struct bt_sap_session *session, const char *debug_msg,
				     struct sap_event_queue *events)
{
	session->runtime.state = BT_SAP_STATE_AUTHENTICATED;

	if (debug_msg != NULL) {
		LOG_DBG("%s", debug_msg);
	}

	if (session->runtime.authenticated_notified) {
		return;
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
	int err;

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

	err = sap_crypto_verify_identity(session->runtime.ctx->policy.ca_public_key,
					 session->runtime.ctx->policy.ca_public_key_len,
					 (const uint8_t *)&cert->body, sizeof(cert->body),
					 cert->ca_signature, sizeof(cert->ca_signature));
	return err;
}

static void sap_build_nonce(uint8_t *nonce, const uint8_t *base, uint64_t counter)
{
	struct net_buf_simple buf;

	net_buf_simple_init_with_data(&buf, nonce, SAP_AEAD_NONCE_LEN);
	net_buf_simple_reset(&buf);
	net_buf_simple_add_mem(&buf, base, SAP_AEAD_NONCE_BASE_LEN);
	net_buf_simple_add_le48(&buf, counter);
}

/* Hash chaining uses fixed-size, unambiguous messages. No struct padding is hashed. */
static int sap_hash_pair(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len,
			 uint8_t out[32])
{
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	uint8_t hash[32];
	size_t len;
	psa_status_t status = psa_hash_setup(&op, PSA_ALG_SHA_256);

	if (status == PSA_SUCCESS) {
		status = psa_hash_update(&op, a, a_len);
	}
	if (status == PSA_SUCCESS) {
		status = psa_hash_update(&op, b, b_len);
	}
	if (status == PSA_SUCCESS) {
		status = psa_hash_finish(&op, hash, sizeof(hash), &len);
	}
	(void)psa_hash_abort(&op);
	if (status != PSA_SUCCESS || len != sizeof(hash)) {
		return -EIO;
	}
	memcpy(out, hash, sizeof(hash));
	return 0;
}

static int sap_generate_hello(struct bt_sap_session *s)
{
	int err;

	if (psa_generate_random(s->auth.local_nonce, SAP_NONCE_LEN) != PSA_SUCCESS) {
		return -EIO;
	}
	err = sap_crypto_generate_ecdh_keypair(&s->auth.local_ecdh_key_id);
	if (err != 0) {
		return err;
	}
	if (psa_export_public_key(s->auth.local_ecdh_key_id, s->auth.local_ecdh_public,
		SAP_ECDH_PUBLIC_KEY_LEN, &s->auth.local_ecdh_public_len) != PSA_SUCCESS ||
	    s->auth.local_ecdh_public_len != SAP_ECDH_PUBLIC_KEY_LEN) {
		return -EIO;
	}
	return 0;
}

static void sap_hello_bytes(const struct bt_sap_session *s, bool local, uint8_t type,
			    struct sap_msg_hello *hello)
{
	hello->version = SAP_VERSION;
	hello->type = type;
	memcpy(hello->nonce, local ? s->auth.local_nonce : s->auth.peer_nonce, SAP_NONCE_LEN);
	memcpy(hello->ecdh_public_key, local ? s->auth.local_ecdh_public :
		s->auth.peer_ecdh_public, SAP_ECDH_PUBLIC_KEY_LEN);
}

static int sap_hello_secret(struct bt_sap_session *s)
{
	uint8_t transcript[4 + 2 * sizeof(struct sap_msg_hello)];
	struct sap_msg_hello ch, ph;
	size_t len;
	bool central = s->runtime.role == SAP_ROLE_CENTRAL;
	int err;

	sap_hello_bytes(s, central, SAP_MSG_CENTRAL_HELLO, &ch);
	sap_hello_bytes(s, !central, SAP_MSG_PERIPHERAL_HELLO, &ph);
	memcpy(transcript, "SAP2", 4);
	memcpy(transcript + 4, &ch, sizeof(ch));
	memcpy(transcript + 4 + sizeof(ch), &ph, sizeof(ph));
	if (psa_hash_compute(PSA_ALG_SHA_256, transcript, sizeof(transcript),
		s->auth.hello_hash, 32, &len) != PSA_SUCCESS || len != 32) {
		return -EIO;
	}
	err = psa_raw_key_agreement(PSA_ALG_ECDH, s->auth.local_ecdh_key_id,
		s->auth.peer_ecdh_public, SAP_ECDH_PUBLIC_KEY_LEN, s->auth.secret,
		sizeof(s->auth.secret), &len);
	(void)psa_destroy_key(s->auth.local_ecdh_key_id);
	s->auth.local_ecdh_key_id = 0;
	if (err != PSA_SUCCESS || len != sizeof(s->auth.secret)) {
		return -EIO;
	}
	memcpy(s->auth.transcript_hash, s->auth.hello_hash, 32);
	return 0;
}

/* RFC 5869 extract/expand; each direction/stage has a distinct info label.
 * Use a fresh key+nonce for each of the four single-use handshake AEAD records.
 */
static int sap_stage_material(struct bt_sap_session *s, uint8_t stage, uint8_t material[28])
{
	uint8_t info[37];

	memcpy(info, "SAP2", 4);
	info[4] = stage;
	memcpy(info + 5, s->auth.transcript_hash, 32);
	return sap_crypto_hkdf_sha256(
		(struct sap_crypto_const_buffer){s->auth.secret, 32},
		(struct sap_crypto_const_buffer){s->auth.hello_hash, 32},
		(struct sap_crypto_const_buffer){info, sizeof(info)},
		(struct sap_crypto_buffer){material, stage >= 0x80 ? 22 : 28});
}

static int sap_handshake_aead(struct bt_sap_session *s, uint8_t type, bool encrypt,
			      const uint8_t *input, size_t input_len,
			      uint8_t *output, size_t output_size, size_t *output_len)
{
	uint8_t material[28], aad[34] = {SAP_VERSION, type};
	psa_key_id_t key = 0;
	psa_status_t status;
	int err = sap_stage_material(s, type, material);

	if (err != 0) {
		goto out;
	}
	err = sap_crypto_import_aes_gcm_key(material, SAP_AEAD_KEY_LEN, &key);
	if (err != 0) {
		goto out;
	}
	memcpy(aad + 2, s->auth.transcript_hash, 32);
	if (encrypt) {
		status = psa_aead_encrypt(key, PSA_ALG_GCM, material + 16, 12, aad,
			sizeof(aad), input, input_len, output, output_size, output_len);
	} else {
		status = psa_aead_decrypt(key, PSA_ALG_GCM, material + 16, 12, aad,
			sizeof(aad), input, input_len, output, output_size, output_len);
	}
	err = status == PSA_SUCCESS ? 0 : -EKEYREJECTED;
 out:
	(void)psa_destroy_key(key);
	sap_memzero(material, sizeof(material));
	return err;
}

static size_t sap_identity_transcript(struct bt_sap_session *s, bool central,
				      const struct sap_certificate *cert, uint8_t *out)
{
	const char *label = central ? "SAP2 central" : "SAP2 peripheral";
	size_t len = strlen(label);

	memcpy(out, label, len);
	memcpy(out + len, s->auth.transcript_hash, 32);
	memcpy(out + len + 32, cert, sizeof(*cert));
	return len + 32 + sizeof(*cert);
}

static int sap_derive_session_keys(struct bt_sap_session *s)
{
	uint8_t material[28];
	psa_key_id_t *key;
	uint8_t *base;
	int err = 0;

	for (uint8_t direction = 0x80; direction <= 0x81; direction++) {
		bool tx = (direction == 0x80) == (s->runtime.role == SAP_ROLE_CENTRAL);

		err = sap_stage_material(s, direction, material);
		if (err != 0) {
			break;
		}
		key = tx ? &s->secure.aead_key_id : &s->secure.rx_aead_key_id;
		base = tx ? s->secure.tx_nonce_base : s->secure.rx_nonce_base;
		err = sap_crypto_import_aes_gcm_key(material, 16, key);
		if (err != 0) {
			break;
		}
		memcpy(base, material + 16, SAP_AEAD_NONCE_BASE_LEN);
	}
	sap_memzero(material, sizeof(material));
	if (err == 0) {
		s->secure.key_ready = true;
		s->secure.tx_counter = 0;
		s->secure.rx_counter = 0;
	}
	return err;
}

static int sap_encrypt_internal(struct bt_sap_session *session, uint8_t msg_type, uint64_t counter,
				struct sap_crypto_const_buffer payload,
				struct sap_crypto_buffer output, size_t *out_len)
{
	struct net_buf_simple frame;
	uint8_t nonce[SAP_AEAD_NONCE_LEN];
	size_t cipher_len;
	uint8_t *ciphertext;
	psa_status_t status;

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
	status = psa_aead_encrypt(session->secure.aead_key_id, PSA_ALG_GCM, nonce, sizeof(nonce),
				  frame.data, sizeof(struct sap_secure_header), payload.data,
				  payload.len, ciphertext, payload.len + SAP_AEAD_TAG_LEN,
				  &cipher_len);
	if (status != PSA_SUCCESS || cipher_len != payload.len + SAP_AEAD_TAG_LEN) {
		return -EIO;
	}

	*out_len = sizeof(struct sap_secure_header) + cipher_len;

	return 0;
}

static int sap_decrypt_internal(struct bt_sap_session *session, const uint8_t *data, size_t len,
				uint8_t *msg_type, uint8_t *out, size_t out_size, size_t *out_len)
{
	uint8_t nonce[SAP_AEAD_NONCE_LEN];
	uint64_t counter;
	psa_status_t status;

	if (len < sizeof(struct sap_secure_header) + SAP_AEAD_TAG_LEN) {
		return -EMSGSIZE;
	}

	*msg_type = data[1];
	counter = sys_get_le48(&data[2]);

	if (data[0] != SAP_VERSION) {
		return -EPROTO;
	}

	if (counter != session->secure.rx_counter) {
		return -EACCES;
	}

	sap_build_nonce(nonce, session->secure.rx_nonce_base, counter);
	status = psa_aead_decrypt(session->secure.rx_aead_key_id, PSA_ALG_GCM, nonce, sizeof(nonce),
				  data, sizeof(struct sap_secure_header),
				  &data[sizeof(struct sap_secure_header)],
				  len - sizeof(struct sap_secure_header), out, out_size, out_len);
	if (status != PSA_SUCCESS) {
		return -EIO;
	}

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
	size_t i;

	if (ctx == NULL) {
		return;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);

	for (i = 0; i < ARRAY_SIZE(ctx->sessions); i++) {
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
	size_t i;

	if (ctx == NULL || conn == NULL) {
		return NULL;
	}

	k_mutex_lock(&ctx->lock, K_FOREVER);
	for (i = 0; i < ARRAY_SIZE(ctx->sessions); i++) {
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
	for (size_t i = 0; i < ARRAY_SIZE(ctx->sessions); i++) {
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

	err = sap_send_central_auth(session);
	if (err != 0) {
		sap_fail(session, err, &events);
	}

out:
	k_mutex_unlock(&ctx->lock);
	sap_event_queue_publish(&events);
	return err;
}

static int sap_send_hello(struct bt_sap_session *s, uint8_t type)
{
	struct sap_msg_hello hello;

	sap_hello_bytes(s, true, type, &hello);
	return sap_send_auth_frame(s, type, (const uint8_t *)&hello, sizeof(hello));
}

/* Historical internal name retained for bt_sap_start: v2 starts with a hello. */
static int sap_send_central_auth(struct bt_sap_session *s)
{
	int err = sap_generate_hello(s);

	if (err == 0) {
		s->runtime.state = BT_SAP_STATE_WAIT_PERIPHERAL_HELLO;
		err = sap_send_hello(s, SAP_MSG_CENTRAL_HELLO);
	}
	return err;
}

static int sap_send_identity(struct bt_sap_session *s, bool central)
{
	struct sap_auth_plaintext plain;
	struct sap_msg_auth frame = { .version = SAP_VERSION,
		.type = central ? SAP_MSG_CENTRAL_AUTH : SAP_MSG_PERIPHERAL_AUTH };
	uint8_t transcript[180];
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
	err = sap_handshake_aead(s, frame.type, true, (const uint8_t *)&plain,
		sizeof(plain), frame.ciphertext, sizeof(frame.ciphertext), &cipher_len);
	if (err != 0 || cipher_len != sizeof(frame.ciphertext)) {
		err = -EIO;
		goto out;
	}
	err = sap_hash_pair(s->auth.transcript_hash, 32, (const uint8_t *)&plain,
		sizeof(plain), s->auth.transcript_hash);
	if (err != 0) {
		goto out;
	}
	s->runtime.state = central ? BT_SAP_STATE_WAIT_PERIPHERAL_AUTH :
		BT_SAP_STATE_WAIT_CENTRAL_FINISHED;
	err = sap_send_auth_frame(s, frame.type, (const uint8_t *)&frame, sizeof(frame));
 out:
	sap_memzero(&plain, sizeof(plain));
	sap_memzero(transcript, sizeof(transcript));
	return err;
}

static int sap_handle_hello(struct bt_sap_session *s, uint8_t type, struct net_buf_simple *msg)
{
	bool central = s->runtime.role == SAP_ROLE_CENTRAL;
	int err;

	if (msg->len != sizeof(struct sap_msg_hello) - 2 ||
	    (central && (type != SAP_MSG_PERIPHERAL_HELLO ||
			 s->runtime.state != BT_SAP_STATE_WAIT_PERIPHERAL_HELLO)) ||
	    (!central && (type != SAP_MSG_CENTRAL_HELLO ||
			  s->runtime.state != BT_SAP_STATE_IDLE))) {
		return -EPROTO;
	}
	memcpy(s->auth.peer_nonce, net_buf_simple_pull_mem(msg, SAP_NONCE_LEN), SAP_NONCE_LEN);
	memcpy(s->auth.peer_ecdh_public, net_buf_simple_pull_mem(msg, SAP_ECDH_PUBLIC_KEY_LEN),
		SAP_ECDH_PUBLIC_KEY_LEN);
	s->auth.peer_ecdh_public_len = SAP_ECDH_PUBLIC_KEY_LEN;
	if (!central) {
		err = sap_generate_hello(s);
		if (err != 0) {
			return err;
		}
	}
	err = sap_hello_secret(s);
	if (err != 0) {
		return err;
	}
	if (central) {
		return sap_send_identity(s, true);
	}
	s->runtime.state = BT_SAP_STATE_WAIT_CENTRAL_AUTH;
	return sap_send_hello(s, SAP_MSG_PERIPHERAL_HELLO);
}

static int sap_send_finished(struct bt_sap_session *s, uint8_t type)
{
	struct sap_msg_finished frame = {.version = SAP_VERSION, .type = type};
	size_t len;
	int err = sap_handshake_aead(s, type, true, NULL, 0, frame.tag, sizeof(frame.tag), &len);

	if (err != 0 || len != sizeof(frame.tag)) {
		return -EIO;
	}
	return sap_send_auth_frame(s, type, (const uint8_t *)&frame, sizeof(frame));
}

static int sap_handle_identity(struct bt_sap_session *s, uint8_t type,
			       const uint8_t *data, size_t len)
{
	bool central = s->runtime.role == SAP_ROLE_CENTRAL;
	struct sap_auth_plaintext plain;
	uint8_t transcript[180];
	size_t plain_len, sign_len;
	int err;

	if (len != sizeof(struct sap_msg_auth) ||
	    (central && (type != SAP_MSG_PERIPHERAL_AUTH ||
			 s->runtime.state != BT_SAP_STATE_WAIT_PERIPHERAL_AUTH)) ||
	    (!central && (type != SAP_MSG_CENTRAL_AUTH ||
			  s->runtime.state != BT_SAP_STATE_WAIT_CENTRAL_AUTH))) {
		return -EPROTO;
	}
	err = sap_handshake_aead(s, type, false, data + 2, len - 2, (uint8_t *)&plain,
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
		transcript, sign_len, plain.signature, sizeof(plain.signature));
	if (err != 0) {
		goto out;
	}
	s->auth.peer_cert = plain.cert;
	err = sap_hash_pair(s->auth.transcript_hash, 32, (const uint8_t *)&plain,
		sizeof(plain), s->auth.transcript_hash);
	if (err != 0) {
		goto out;
	}
	if (central) {
		s->runtime.state = BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED;
		err = sap_send_finished(s, SAP_MSG_CENTRAL_FINISHED);
	} else {
		/* Privacy gate: only a fresh, CA-authorized signature reaches this point. */
		err = sap_send_identity(s, false);
	}
 out:
	sap_memzero(&plain, sizeof(plain));
	sap_memzero(transcript, sizeof(transcript));
	return err;
}

static int sap_handle_finished(struct bt_sap_session *s, uint8_t type,
			       const uint8_t *data, size_t len, struct sap_event_queue *events)
{
	bool central = s->runtime.role == SAP_ROLE_CENTRAL;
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
	err = sap_handshake_aead(s, type, false, data + 2, len - 2, unused, sizeof(unused),
		&plain_len);
	if (err != 0 || plain_len != 0) {
		return -EKEYREJECTED;
	}
	err = sap_derive_session_keys(s);
	if (err != 0) {
		return err;
	}
	if (!central) {
		err = sap_send_finished(s, SAP_MSG_PERIPHERAL_FINISHED);
		if (err != 0) {
			return err;
		}
	}
	sap_memzero(s->auth.secret, sizeof(s->auth.secret));
	sap_notify_authenticated(s, "SAP v2 mutually confirmed", events);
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
	struct net_buf_simple msg;
	uint8_t msg_data[SAP_MAX_AUTH_FRAME_LEN];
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

	if (sap_transport_payload_max(session) < SAP_MAX_FRAME_LEN ||
	    len > SAP_MAX_AUTH_FRAME_LEN) {
		SAP_TRACE_HEXDUMP_DBG(data, len, "SAP auth rx");
		sap_fail(session, -EMSGSIZE, &events);
		err = -EMSGSIZE;
		goto out;
	}

	if (len < 2U) {
		SAP_TRACE_HEXDUMP_DBG(data, len, "SAP auth rx");
		sap_fail(session, -EMSGSIZE, &events);
		err = -EMSGSIZE;
		goto out;
	}

	memcpy(msg_data, data, len);
	net_buf_simple_init_with_data(&msg, msg_data, len);
	version = net_buf_simple_pull_u8(&msg);
	type = net_buf_simple_pull_u8(&msg);
	SAP_TRACE_HEXDUMP_DBG(data, len, "SAP auth rx");

	if (version != SAP_VERSION) {
		sap_fail(session, -EPROTO, &events);
		err = -EPROTO;
		goto out;
	}

	switch (type) {
	case SAP_MSG_CENTRAL_HELLO:
	case SAP_MSG_PERIPHERAL_HELLO:
		err = sap_handle_hello(session, type, &msg);
		break;
	case SAP_MSG_CENTRAL_AUTH:
	case SAP_MSG_PERIPHERAL_AUTH:
		err = sap_handle_identity(session, type, data, len);
		break;
	case SAP_MSG_CENTRAL_FINISHED:
	case SAP_MSG_PERIPHERAL_FINISHED:
		err = sap_handle_finished(session, type, data, len, &events);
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
	uint8_t buffer[SAP_MAX_FRAME_LEN];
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

	if (sap_transport_payload_max(session) < SAP_MAX_FRAME_LEN ||
	    len > SAP_MAX_SECURE_FRAME_LEN) {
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
	sap_memzero(plaintext, sizeof(plaintext));
	return err;
}
