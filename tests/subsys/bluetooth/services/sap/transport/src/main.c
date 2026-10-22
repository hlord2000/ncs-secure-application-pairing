/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/conn.h>
#include <zephyr/ztest.h>
#include <zephyr/sys/byteorder.h>
#include <psa/crypto.h>

#include "sap_internal.h"
#include "sap_crypto.h"

BUILD_ASSERT(CONFIG_BT_L2CAP_TX_MTU >= SAP_REQUIRED_ATT_MTU);

static uint8_t sent_frame[SAP_MAX_FRAME_LEN];
static size_t sent_len;
static size_t sent_count;
static uint8_t received_payload[CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE];
static size_t received_len;
static size_t received_count;
static uint8_t received_msg_type;

static void reset_captures(void)
{
	memset(sent_frame, 0, sizeof(sent_frame));
	sent_len = 0U;
	sent_count = 0U;
	memset(received_payload, 0, sizeof(received_payload));
	received_len = 0U;
	received_count = 0U;
	received_msg_type = 0U;
}

static int capture_send_secure(struct bt_sap_session *session, uint8_t msg_type,
			       const uint8_t *data, size_t len)
{
	ARG_UNUSED(session);
	ARG_UNUSED(msg_type);

	zassert_true(len <= sizeof(sent_frame));

	memcpy(sent_frame, data, len);
	sent_len = len;
	sent_count++;

	return 0;
}

static void capture_payload(const struct bt_sap_event *event, uint8_t msg_type, const uint8_t *data,
			    size_t len)
{
	ARG_UNUSED(event);

	zassert_true(len <= sizeof(received_payload));

	received_msg_type = msg_type;
	memcpy(received_payload, data, len);
	received_len = len;
	received_count++;
}

static struct bt_sap_session *init_aead_session(struct bt_sap_context *ctx, enum sap_role role,
						bool receiver,
						const uint8_t nonce_base[SAP_AEAD_NONCE_BASE_LEN])
{
	static const uint8_t key[SAP_AEAD_KEY_LEN] = {
		0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
	};
	struct bt_sap_session *session;

	memset(ctx, 0, sizeof(*ctx));
	k_mutex_init(&ctx->lock);
	ctx->id = 1U;
	ctx->in_use = true;
	ctx->role = role;

	if (receiver) {
		ctx->callbacks.secure_payload_received = capture_payload;
	} else {
		ctx->callbacks.send_secure = capture_send_secure;
	}

	session = &ctx->sessions[0];
	session->runtime.ctx = ctx;
	session->runtime.role = role;
	session->runtime.state = BT_SAP_STATE_AUTHENTICATED;
	session->runtime.id = 1U;
	session->runtime.in_use = true;
	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	zassert_ok(sap_crypto_import_aes_gcm_key(key, sizeof(key), &session->secure.aead_key_id));
	zassert_ok(sap_crypto_import_aes_gcm_key(key, sizeof(key), &session->secure.rx_aead_key_id));
	session->secure.key_ready = true;

	if (receiver) {
		memcpy(session->secure.rx_nonce_base, nonce_base, SAP_AEAD_NONCE_BASE_LEN);
	} else {
		memcpy(session->secure.tx_nonce_base, nonce_base, SAP_AEAD_NONCE_BASE_LEN);
	}

	return session;
}

ZTEST(bt_sap_transport, test_secure_tx_and_rx_single_frame)
{
	struct bt_sap_context tx_ctx;
	struct bt_sap_context rx_ctx;
	struct bt_sap_session *tx_session;
	struct bt_sap_session *rx_session;
	uint8_t payload[100];
	const uint8_t nonce_base[SAP_AEAD_NONCE_BASE_LEN] = {0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5};
	size_t frame_len = sizeof(struct sap_secure_header) + sizeof(payload) + SAP_AEAD_TAG_LEN;
	int err;

	reset_captures();
	tx_session = init_aead_session(&tx_ctx, SAP_ROLE_CENTRAL, false, nonce_base);
	rx_session = init_aead_session(&rx_ctx, SAP_ROLE_PERIPHERAL, true, nonce_base);

	for (size_t i = 0U; i < sizeof(payload); i++) {
		payload[i] = (uint8_t)i;
	}

	err = bt_sap_send_secure(tx_session, SAP_APP_MSG_TYPE_MIN, payload, sizeof(payload));
	zassert_ok(err);
	zassert_equal(sent_count, 1U);
	zassert_equal(sent_len, frame_len);

	err = bt_sap_handle_secure_rx(rx_session, sent_frame, sent_len);
	zassert_ok(err);
	zassert_equal(received_count, 1U);
	zassert_equal(received_msg_type, SAP_APP_MSG_TYPE_MIN);
	zassert_equal(received_len, sizeof(payload));
	zassert_mem_equal(received_payload, payload, sizeof(payload));

	bt_sap_uninit(&tx_ctx);
	bt_sap_uninit(&rx_ctx);
}

ZTEST(bt_sap_transport, test_aead_secure_rx_rejects_replay_and_bad_tag)
{
	struct bt_sap_context tx_ctx;
	struct bt_sap_context rx_ctx;
	struct bt_sap_context bad_tag_ctx;
	struct bt_sap_session *tx_session;
	struct bt_sap_session *rx_session;
	struct bt_sap_session *bad_tag_session;
	const uint8_t nonce_base[SAP_AEAD_NONCE_BASE_LEN] = {0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5};
	const uint8_t payload[] = "aead-payload";
	uint8_t encrypted_frame[SAP_MAX_FRAME_LEN];
	size_t encrypted_len;
	int err;

	reset_captures();
	tx_session = init_aead_session(&tx_ctx, SAP_ROLE_CENTRAL, false, nonce_base);
	rx_session = init_aead_session(&rx_ctx, SAP_ROLE_PERIPHERAL, true, nonce_base);

	err = bt_sap_send_secure(tx_session, SAP_APP_MSG_TYPE_MIN, payload, sizeof(payload) - 1U);
	zassert_ok(err);
	memcpy(encrypted_frame, sent_frame, sent_len);
	encrypted_len = sent_len;

	err = bt_sap_handle_secure_rx(rx_session, encrypted_frame, encrypted_len);
	zassert_ok(err);
	zassert_equal(received_count, 1U);
	zassert_equal(received_msg_type, SAP_APP_MSG_TYPE_MIN);
	zassert_equal(received_len, sizeof(payload) - 1U);
	zassert_mem_equal(received_payload, payload, sizeof(payload) - 1U);

	err = bt_sap_handle_secure_rx(rx_session, encrypted_frame, encrypted_len);
	zassert_equal(err, -EACCES);
	zassert_equal(rx_session->runtime.state, BT_SAP_STATE_FAILED);

	bt_sap_uninit(&rx_ctx);

	reset_captures();
	bad_tag_session = init_aead_session(&bad_tag_ctx, SAP_ROLE_PERIPHERAL, true, nonce_base);
	encrypted_frame[encrypted_len - 1U] ^= 0x01U;
	err = bt_sap_handle_secure_rx(bad_tag_session, encrypted_frame, encrypted_len);
	zassert_equal(err, -EIO);
	zassert_equal(bad_tag_session->runtime.state, BT_SAP_STATE_FAILED);
	zassert_equal(received_count, 0U);

	bt_sap_uninit(&tx_ctx);
	bt_sap_uninit(&bad_tag_ctx);
}

ZTEST(bt_sap_transport, test_send_secure_rejects_failed_session)
{
	struct bt_sap_context ctx;
	struct bt_sap_session *session;
	const uint8_t nonce_base[SAP_AEAD_NONCE_BASE_LEN] = {0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5};
	const uint8_t payload[] = "blocked";
	int err;

	reset_captures();
	session = init_aead_session(&ctx, SAP_ROLE_CENTRAL, false, nonce_base);
	session->runtime.state = BT_SAP_STATE_FAILED;

	err = bt_sap_send_secure(session, SAP_APP_MSG_TYPE_MIN, payload, sizeof(payload) - 1U);

	zassert_equal(err, -EACCES);
	zassert_equal(sent_count, 0U);

	bt_sap_uninit(&ctx);
}

ZTEST(bt_sap_transport, test_auth_rx_rejects_malformed_frame)
{
	struct bt_sap_context ctx;
	struct bt_sap_session *session;
	uint8_t auth[] = {
		SAP_VERSION,
		SAP_MSG_CENTRAL_AUTH,
		0xaa,
		0xbb,
	};
	int err;

	memset(&ctx, 0, sizeof(ctx));
	k_mutex_init(&ctx.lock);
	ctx.id = 1U;
	ctx.in_use = true;
	session = &ctx.sessions[0];
	session->runtime.ctx = &ctx;
	session->runtime.role = SAP_ROLE_PERIPHERAL;
	session->runtime.state = BT_SAP_STATE_IDLE;
	session->runtime.id = 1U;
	session->runtime.in_use = true;

	err = bt_sap_handle_auth_rx(session, auth, sizeof(auth));
	zassert_equal(err, -EPROTO);
	zassert_equal(session->runtime.state, BT_SAP_STATE_FAILED);

	bt_sap_uninit(&ctx);
}


/* Full protocol tests run the real C service/PSA primitives in both roles. */
static struct bt_sap_device_credential central_cred, peripheral_cred;
static uint8_t ca_public[65];
static size_t auth_events[3];
static size_t failure_events;
static uint8_t auth_frame[SAP_MAX_AUTH_FRAME_LEN];
static size_t auth_len, auth_sends;
static int fail_send_type;
static bool probe_reentry;

static void on_failed(const struct bt_sap_event *event)
{
	ARG_UNUSED(event);
	failure_events++;
}

static void on_authenticated(const struct bt_sap_event *event)
{
	auth_events[event->role]++;
}

static int auth_send(struct bt_sap_session *s, uint8_t type, const uint8_t *data, size_t len)
{
	const uint8_t payload = 0x42;

	if (probe_reentry) {
		zassert_equal(bt_sap_handle_auth_rx(s, data, len), -EBUSY);
		zassert_equal(bt_sap_send_secure(s, 0x80, &payload, 1), -EBUSY);
	}
	memcpy(auth_frame, data, len);
	auth_len = len;
	auth_sends++;
	return type == fail_send_type ? -EIO : 0;
}

static void make_credential(struct bt_sap_device_credential *cred, uint8_t scalar,
			    uint8_t role, uint8_t id, psa_key_id_t ca)
{
	psa_key_id_t key;
	size_t len;

	memset(cred, 0, sizeof(*cred));
	cred->private_key[31] = scalar;
	cred->cert.body.version = 1;
	cred->cert.body.role_mask = role;
	cred->cert.body.device_id = id;
	cred->cert.body.group_id = 0x2a;
	zassert_ok(sap_crypto_import_identity_private(cred->private_key, 32, &key));
	zassert_equal(psa_export_public_key(key, cred->cert.body.public_key, 65, &len), PSA_SUCCESS);
	zassert_equal(len, 65);
	psa_destroy_key(key);
	zassert_ok(sap_crypto_sign_identity(ca, (uint8_t *)&cred->cert.body, 69,
		cred->cert.ca_signature, 64, &len));
	zassert_equal(len, 64);
}

static void make_credentials(void)
{
	uint8_t scalar[32] = {0};
	psa_key_id_t ca;
	size_t len;

	zassert_equal(psa_crypto_init(), PSA_SUCCESS);
	scalar[31] = 1;
	zassert_ok(sap_crypto_import_identity_private(scalar, 32, &ca));
	zassert_equal(psa_export_public_key(ca, ca_public, sizeof(ca_public), &len), PSA_SUCCESS);
	make_credential(&central_cred, 2, SAP_ROLE_MASK_CENTRAL, 1, ca);
	make_credential(&peripheral_cred, 3, SAP_ROLE_MASK_PERIPHERAL, 2, ca);
	psa_destroy_key(ca);
	memset(auth_events, 0, sizeof(auth_events));
	auth_sends = 0;
	failure_events = 0;
	fail_send_type = 0;
	probe_reentry = false;
}

/* No controller/connection required: callbacks are an in-memory GATT transport. */
static struct bt_sap_session *handshake_session(struct bt_sap_context *ctx, bool central)
{
	struct bt_sap_session *s;
	struct bt_sap_device_credential *cred = central ? &central_cred : &peripheral_cred;

	memset(ctx, 0, sizeof(*ctx));
	k_mutex_init(&ctx->lock);
	ctx->in_use = true;
	ctx->role = central ? SAP_ROLE_CENTRAL : SAP_ROLE_PERIPHERAL;
	ctx->policy.local_credential = cred;
	ctx->policy.ca_public_key = ca_public;
	ctx->policy.ca_public_key_len = sizeof(ca_public);
	ctx->policy.expected_group_id = 0x2a;
	ctx->policy.allowed_central_id = 1;
	ctx->callbacks.send_auth = auth_send;
	ctx->callbacks.send_secure = capture_send_secure;
	ctx->callbacks.authenticated = on_authenticated;
	ctx->callbacks.failed = on_failed;
	ctx->callbacks.secure_payload_received = capture_payload;
	zassert_ok(sap_crypto_import_identity_private(cred->private_key, 32, &ctx->local_sign_key_id));
	s = &ctx->sessions[0];
	s->runtime.ctx = ctx;
	s->runtime.role = ctx->role;
	s->runtime.in_use = true;
	s->runtime.state = BT_SAP_STATE_IDLE;
	return s;
}

static void deliver(struct bt_sap_session *s)
{
	/* Receive may replace the capture with the reply. */
	uint8_t frame[SAP_MAX_AUTH_FRAME_LEN];
	size_t len = auth_len;

	memcpy(frame, auth_frame, len);
	zassert_ok(bt_sap_handle_auth_rx(s, frame, len));
}

ZTEST(bt_sap_transport, test_v1_recording_reproduces_legacy_or_is_rejected)
{
	struct bt_sap_context c, p;
	struct bt_sap_session *cs, *ps;
	uint8_t recording[280] = {1, 1};

	make_credentials();
	cs = handshake_session(&c, true);
	ps = handshake_session(&p, false);
#if SAP_VERSION == 1
	zassert_ok(bt_sap_start(cs));
	zassert_equal(auth_len, sizeof(recording));
	memcpy(recording, auth_frame, sizeof(recording));
	zassert_ok(bt_sap_handle_auth_rx(ps, recording, sizeof(recording)));
	zassert_equal(auth_events[SAP_ROLE_PERIPHERAL], 1);
	zassert_mem_equal(auth_frame + 2, &peripheral_cred.cert, 133);
	bt_sap_uninit(&p);
	ps = handshake_session(&p, false);
	/* Attacker supplies only recorded bytes: no identity or ephemeral private key. */
	zassert_ok(bt_sap_handle_auth_rx(ps, recording, sizeof(recording)));
	zassert_equal(auth_events[SAP_ROLE_PERIPHERAL], 2);
	zassert_mem_equal(auth_frame + 2, &peripheral_cred.cert, 133);
#else
	zassert_not_equal(bt_sap_handle_auth_rx(ps, recording, sizeof(recording)), 0);
	zassert_equal(auth_sends, 0);
	zassert_equal(auth_events[SAP_ROLE_PERIPHERAL], 0);
#endif
	bt_sap_uninit(&c);
	bt_sap_uninit(&p);
}

#if SAP_VERSION == 2
static void through_peripheral_auth(struct bt_sap_session *cs, struct bt_sap_session *ps)
{
	zassert_ok(bt_sap_start(cs));
	zassert_equal(auth_len, 83);
	deliver(ps); /* PH */
	zassert_equal(auth_len, 83);
	deliver(cs); /* CA */
	zassert_equal(auth_len, 215);
	deliver(ps); /* PA, no auth event */
	zassert_equal(auth_len, 215);
	zassert_equal(auth_events[1] + auth_events[2], 0);
	zassert_false(ps->secure.key_ready);
	zassert_not_equal(memcmp(auth_frame + 2, &peripheral_cred.cert, 133), 0);
}

ZTEST(bt_sap_transport, test_handshake_confirmation_and_directional_records)
{
	struct bt_sap_context c, p;
	struct bt_sap_session *cs, *ps;
	const uint8_t payload[] = "confirmed";

	make_credentials();
	cs = handshake_session(&c, true);
	ps = handshake_session(&p, false);
	probe_reentry = true;
	through_peripheral_auth(cs, ps);
	deliver(cs); /* CF */
	zassert_equal(auth_len, 18);
	zassert_equal(auth_events[1] + auth_events[2], 0);
	zassert_equal(bt_sap_send_secure(ps, 0x80, payload, sizeof(payload)), -EACCES);
	deliver(ps); /* PF */
	zassert_equal(auth_events[2], 1);
	zassert_equal(auth_events[1], 0);
	deliver(cs);
	zassert_equal(auth_events[1], 1);
	reset_captures();
	zassert_ok(bt_sap_send_secure(cs, 0x80, payload, sizeof(payload)));
	zassert_ok(bt_sap_handle_secure_rx(ps, sent_frame, sent_len));
	zassert_mem_equal(received_payload, payload, sizeof(payload));
	zassert_ok(bt_sap_send_secure(ps, 0x81, payload, sizeof(payload)));
	zassert_ok(bt_sap_handle_secure_rx(cs, sent_frame, sent_len));
	/* Reflection uses a different directional key. */
	zassert_not_equal(bt_sap_handle_secure_rx(ps, sent_frame, sent_len), 0);
	bt_sap_uninit(&c);
	bt_sap_uninit(&p);
}

ZTEST(bt_sap_transport, test_central_auth_replay_after_reset_and_on_another_peer)
{
	struct bt_sap_context c, p;
	struct bt_sap_session *cs, *ps;
	uint8_t hello[83], recorded[215], old_ph[83];

	make_credentials();
	cs = handshake_session(&c, true);
	ps = handshake_session(&p, false);
	zassert_ok(bt_sap_start(cs));
	memcpy(hello, auth_frame, 83);
	deliver(ps);
	memcpy(old_ph, auth_frame, 83);
	deliver(cs);
	memcpy(recorded, auth_frame, 215);
	for (int other = 0; other < 2; other++) {
		bt_sap_uninit(&p);
		if (other) {
			peripheral_cred.cert.body.device_id = 77;
		}
		ps = handshake_session(&p, false);
		zassert_ok(bt_sap_handle_auth_rx(ps, hello, 83));
		zassert_not_equal(memcmp(old_ph, auth_frame, 83), 0);
		size_t before = auth_sends;
		zassert_not_equal(bt_sap_handle_auth_rx(ps, recorded, 215), 0);
		zassert_equal(auth_sends, before); /* No certificate response. */
		zassert_equal(auth_events[2], 0);
	}
	bt_sap_uninit(&c);
	bt_sap_uninit(&p);
}

ZTEST(bt_sap_transport, test_finished_rejects_invalid_reflected_duplicate_and_out_of_order)
{
	for (int variant = 0; variant < 6; variant++) {
		struct bt_sap_context c, p;
		struct bt_sap_session *cs, *ps;
		uint8_t finished[18];

		make_credentials();
		cs = handshake_session(&c, true);
		ps = handshake_session(&p, false);
		through_peripheral_auth(cs, ps);
		if (variant == 5) { /* Confirmations missing: no app key/event. */
			zassert_false(ps->secure.key_ready);
		} else {
			deliver(cs);
			memcpy(finished, auth_frame, 18);
			if (variant == 0) finished[17] ^= 1;
			if (variant == 1) finished[1] = SAP_MSG_PERIPHERAL_FINISHED;
			if (variant == 2) {
				ps->runtime.state = BT_SAP_STATE_WAIT_CENTRAL_AUTH;
			}
			if (variant == 3) { /* Valid CF followed by duplicate. */
				deliver(ps);
				zassert_equal(auth_events[2], 1);
			}
			if (variant == 4) fail_send_type = SAP_MSG_PERIPHERAL_FINISHED;
			zassert_not_equal(bt_sap_handle_auth_rx(ps, finished, 18), 0);
			zassert_equal(ps->runtime.state, BT_SAP_STATE_FAILED);
			zassert_false(ps->secure.key_ready);
			zassert_equal(auth_events[2], variant == 3 ? 1 : 0);
		}
		bt_sap_uninit(&c);
		bt_sap_uninit(&p);
	}
}

ZTEST(bt_sap_transport, test_invalid_credential_signature_and_hello_context)
{
	/* Corrupt after CA signing, but before the real central makes its handshake signature. */
	for (int variant = 0; variant < 7; variant++) {
		struct bt_sap_context c, p;
		struct bt_sap_session *cs, *ps;

		make_credentials();
		if (variant == 0) central_cred.cert.body.group_id++;
		if (variant == 1) central_cred.cert.body.role_mask = SAP_ROLE_MASK_PERIPHERAL;
		if (variant == 2) central_cred.cert.ca_signature[0] ^= 1;
		if (variant == 3) central_cred.private_key[31] = 4;
		cs = handshake_session(&c, true);
		ps = handshake_session(&p, false);
		zassert_ok(bt_sap_start(cs));
		deliver(ps);
		if (variant == 4) auth_frame[2] ^= 1; /* Changed P nonce in transit. */
		if (variant == 5) auth_frame[0] = 1;
		if (variant == 6) { /* Different, valid P ephemeral point in transit. */
			memcpy(auth_frame + 18, central_cred.cert.body.public_key, 65);
		}
		if (variant == 5) {
			zassert_not_equal(bt_sap_handle_auth_rx(cs, auth_frame, auth_len), 0);
		} else {
			deliver(cs);
			size_t before = auth_sends;
			zassert_not_equal(bt_sap_handle_auth_rx(ps, auth_frame, auth_len), 0);
			zassert_equal(auth_sends, before);
		}
		zassert_equal(auth_events[1] + auth_events[2], 0);
		bt_sap_uninit(&c);
		bt_sap_uninit(&p);
	}
}
#endif

#if SAP_VERSION == 2
#include "../vectors/sap-v2.h"

static struct bt_sap_session *vector_session(struct bt_sap_context *ctx, bool central,
					    enum bt_sap_session_state state, const uint8_t *th)
{
	struct bt_sap_session *s;
	psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
	psa_key_id_t key;
	uint8_t hello[170];
	size_t len;

	memcpy(&central_cred.cert, v_central_cert, 133);
	memcpy(&peripheral_cred.cert, v_peripheral_cert, 133);
	memcpy(ca_public, v_ca_public, 65);
	s = handshake_session(ctx, central);
	psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_DERIVE);
	psa_set_key_algorithm(&attributes, PSA_ALG_ECDH);
	psa_set_key_type(&attributes, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
	psa_set_key_bits(&attributes, 256);
	zassert_equal(psa_import_key(&attributes, central ? v_central_ephemeral_private :
		v_peripheral_ephemeral_private, 32, &key), PSA_SUCCESS);
	zassert_equal(psa_raw_key_agreement(PSA_ALG_ECDH, key, central ? v_ph + 18 : v_ch + 18,
		65, s->auth.secret, 32, &len), PSA_SUCCESS);
	psa_destroy_key(key);
	zassert_mem_equal(s->auth.secret, v_shared_secret, 32);
	memcpy(hello, "SAP2", 4);
	memcpy(hello + 4, v_ch, 83);
	memcpy(hello + 87, v_ph, 83);
	zassert_equal(psa_hash_compute(PSA_ALG_SHA_256, hello, sizeof(hello),
		s->auth.hello_hash, 32, &len), PSA_SUCCESS);
	zassert_mem_equal(s->auth.hello_hash, v_t0, 32);
	memcpy(s->auth.transcript_hash, th, 32);
	s->runtime.state = state;
	return s;
}

ZTEST(bt_sap_transport, test_independent_full_frame_vectors_and_identity_confidentiality)
{
	struct bt_sap_context c, p;
	struct bt_sap_session *cs, *ps;
	psa_key_id_t key;
	uint8_t plain[197];
	uint8_t aad[34] = {2, 2};
	size_t len;

	make_credentials();
	/* C verifies independent PA, emits exact CF, accepts PF, emits exact app record. */
	cs = vector_session(&c, true, BT_SAP_STATE_WAIT_PERIPHERAL_AUTH, v_tc);
	zassert_ok(bt_sap_handle_auth_rx(cs, v_pa, sizeof(v_pa)));
	zassert_mem_equal(cs->auth.transcript_hash, v_tp, 32);
	zassert_equal(auth_len, sizeof(v_cf));
	zassert_mem_equal(auth_frame, v_cf, sizeof(v_cf));
	zassert_equal(auth_events[1], 0);
	zassert_ok(bt_sap_handle_auth_rx(cs, v_pf, sizeof(v_pf)));
	zassert_equal(auth_events[1], 1);
	zassert_ok(bt_sap_send_secure(cs, 0x80, v_app_payload, sizeof(v_app_payload)));
	zassert_mem_equal(sent_frame, v_app_c, sizeof(v_app_c));
	bt_sap_uninit(&c);
	/* P verifies independent CA and emits encrypted PA; its ECDSA signature may vary. */
	ps = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_AUTH, v_t0);
	zassert_ok(bt_sap_handle_auth_rx(ps, v_ca, sizeof(v_ca)));
	zassert_equal(auth_len, 215);
	memcpy(aad + 2, v_tc, 32);
	zassert_ok(sap_crypto_import_aes_gcm_key(v_pa_material, 16, &key));
	zassert_equal(psa_aead_decrypt(key, PSA_ALG_GCM, v_pa_material + 16, 12, aad, 34,
		auth_frame + 2, 213, plain, sizeof(plain), &len), PSA_SUCCESS);
	psa_destroy_key(key);
	zassert_equal(len, 197);
	zassert_mem_equal(plain, v_peripheral_cert, 133);
	zassert_ok(sap_crypto_verify_identity(v_peripheral_cert + 4, 65,
		v_peripheral_signature_input, sizeof(v_peripheral_signature_input), plain + 133, 64));
	zassert_equal(auth_events[2], 0);
	/* Neither certificate appears on the wire. An unrelated AES key cannot open PA. */
	for (size_t i = 0; i + 133 <= auth_len; i++) {
		zassert_not_equal(memcmp(auth_frame + i, v_peripheral_cert, 133), 0);
		zassert_not_equal(memcmp(v_ca + i, v_central_cert, 133), 0);
	}
	zassert_ok(sap_crypto_import_aes_gcm_key(v_shared_secret, 16, &key));
	zassert_not_equal(psa_aead_decrypt(key, PSA_ALG_GCM, v_pa_material + 16, 12, aad, 34,
		auth_frame + 2, 213, plain, sizeof(plain), &len), PSA_SUCCESS);
	psa_destroy_key(key);
	bt_sap_uninit(&p);
	/* Independent Finished fixture, initialized at its documented transcript boundary. */
	ps = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_FINISHED, v_tp);
	zassert_ok(bt_sap_handle_auth_rx(ps, v_cf, sizeof(v_cf)));
	zassert_equal(auth_events[2], 1);
	zassert_mem_equal(auth_frame, v_pf, sizeof(v_pf));
	zassert_ok(bt_sap_send_secure(ps, 0x81, v_app_payload, sizeof(v_app_payload)));
	zassert_mem_equal(sent_frame, v_app_p, sizeof(v_app_p));
	bt_sap_uninit(&p);
}

ZTEST(bt_sap_transport, test_finished_replay_and_malformed_confirmation)
{
	for (int scenario = 0; scenario < 3; scenario++) {
		struct bt_sap_context p;
		struct bt_sap_session *ps;

		make_credentials();
		ps = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_FINISHED, v_tp);
		if (scenario == 0) ps->auth.transcript_hash[0] ^= 1; /* New session transcript. */
		if (scenario == 2) {
			zassert_ok(bt_sap_handle_auth_rx(ps, v_cf, sizeof(v_cf)));
		} else {
			zassert_not_equal(bt_sap_handle_auth_rx(ps, v_cf,
				sizeof(v_cf) - (scenario == 1 ? 1 : 0)), 0);
		}
		if (scenario != 2) {
			zassert_equal(auth_events[2], 0);
			zassert_false(ps->secure.key_ready);
		} else { /* PF reflected back as a central Finished is invalid. */
			uint8_t reflected[18];
			bt_sap_uninit(&p);
			ps = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_FINISHED, v_tp);
			memcpy(reflected, v_pf, 18);
			reflected[1] = SAP_MSG_CENTRAL_FINISHED;
			zassert_not_equal(bt_sap_handle_auth_rx(ps, reflected, 18), 0);
		}
		bt_sap_uninit(&p);
	}
}

static struct bt_sap_session *uncertain_receiver;

static int uncertain_send(struct bt_sap_session *s, uint8_t type, const uint8_t *data, size_t len)
{
	capture_send_secure(s, type, data, len);
	zassert_ok(bt_sap_handle_secure_rx(uncertain_receiver, data, len));
	return -EIO;
}

ZTEST(bt_sap_transport, test_failed_send_erases_keys_and_cannot_reuse_nonce)
{
	struct bt_sap_context c, p;
	struct bt_sap_session *cs;

	make_credentials();
	cs = vector_session(&c, true, BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED, v_tp);
	zassert_ok(bt_sap_handle_auth_rx(cs, v_pf, sizeof(v_pf)));
	uncertain_receiver = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_FINISHED, v_tp);
	zassert_ok(bt_sap_handle_auth_rx(uncertain_receiver, v_cf, sizeof(v_cf)));
	c.callbacks.send_secure = uncertain_send;
	reset_captures();
	zassert_equal(bt_sap_send_secure(cs, 0x80, v_app_payload, sizeof(v_app_payload)), -EIO);
	zassert_equal(sent_count, 1);
	zassert_equal(received_count, 1);
	zassert_equal(failure_events, 1);
	zassert_equal(cs->runtime.state, BT_SAP_STATE_FAILED);
	zassert_false(cs->secure.key_ready);
	zassert_equal(cs->secure.aead_key_id, 0);
	zassert_equal(cs->secure.rx_aead_key_id, 0);
	zassert_equal(bt_sap_send_secure(cs, 0x80, v_app_payload, 1), -EACCES);
	zassert_equal(sent_count, 1);
	bt_sap_uninit(&c);
	bt_sap_uninit(&p);
}

ZTEST(bt_sap_transport, test_hello_send_failure_publishes_failure_and_destroys_ephemeral)
{
	struct bt_sap_context c;
	struct bt_sap_session *cs;

	make_credentials();
	cs = handshake_session(&c, true);
	fail_send_type = SAP_MSG_CENTRAL_HELLO;
	zassert_equal(bt_sap_start(cs), -EIO);
	zassert_equal(cs->runtime.state, BT_SAP_STATE_FAILED);
	zassert_equal(cs->auth.local_ecdh_key_id, 0);
	zassert_equal(failure_events, 1);
	zassert_equal(auth_events[1], 0);
	zassert_equal(bt_sap_start(cs), -EPROTO);
	bt_sap_uninit(&c);
}

ZTEST(bt_sap_transport, test_secure_input_before_finished_fails_closed)
{
	struct bt_sap_context p;
	struct bt_sap_session *ps;

	make_credentials();
	ps = vector_session(&p, false, BT_SAP_STATE_WAIT_CENTRAL_FINISHED, v_tp);
	zassert_equal(bt_sap_handle_secure_rx(ps, v_app_c, sizeof(v_app_c)), -EACCES);
	zassert_equal(ps->runtime.state, BT_SAP_STATE_FAILED);
	zassert_equal(auth_events[2], 0);
	zassert_equal(bt_sap_handle_auth_rx(ps, v_cf, sizeof(v_cf)), -EPROTO);
	bt_sap_uninit(&p);
}

ZTEST(bt_sap_transport, test_application_counter_exhaustion)
{
	struct bt_sap_context c;
	struct bt_sap_session *cs;

	make_credentials();
	cs = vector_session(&c, true, BT_SAP_STATE_WAIT_PERIPHERAL_FINISHED, v_tp);
	zassert_ok(bt_sap_handle_auth_rx(cs, v_pf, sizeof(v_pf)));
	cs->secure.tx_counter = (1ULL << 48) - 1;
	zassert_ok(bt_sap_send_secure(cs, 0x80, v_app_payload, sizeof(v_app_payload)));
	zassert_equal(sys_get_le48(sent_frame + 2), (1ULL << 48) - 1);
	zassert_equal(bt_sap_send_secure(cs, 0x80, v_app_payload, sizeof(v_app_payload)), -EOVERFLOW);
	bt_sap_uninit(&c);
}
#endif

static void sap_transport_after(void *fixture)
{
	ARG_UNUSED(fixture);

	reset_captures();
}

ZTEST_SUITE(bt_sap_transport, NULL, NULL, NULL, NULL, sap_transport_after);
