/* SPDX-License-Identifier: LicenseRef-Nordic-5-Clause */

#include <stddef.h>
#include <zephyr/ztest.h>
#include <bluetooth/services/sap_protocol.h>

/* Literal protocol values deliberately do not derive from the implementation.
 * These fail if a layout/version change silently breaks external clients.
 */
ZTEST(bt_sap_wire_contract, test_v2_record_sizes_and_offsets)
{
	zassert_equal(SAP_VERSION, 2);
	zassert_equal(SAP_CERT_VERSION, 1);
	zassert_equal(sizeof(struct sap_cert_body), 69);
	zassert_equal(sizeof(struct sap_certificate), 133);
	zassert_equal(offsetof(struct sap_certificate, ca_signature), 69);
	zassert_equal(sizeof(struct sap_msg_hello), 83);
	zassert_equal(offsetof(struct sap_msg_hello, nonce), 2);
	zassert_equal(offsetof(struct sap_msg_hello, ecdh_public_key), 18);
	zassert_equal(sizeof(struct sap_auth_plaintext), 197);
	zassert_equal(sizeof(struct sap_msg_auth), 215);
	zassert_equal(offsetof(struct sap_msg_auth, ciphertext), 2);
	zassert_equal(sizeof(struct sap_msg_finished), 18);
	zassert_equal(offsetof(struct sap_msg_finished, tag), 2);
	zassert_equal(sizeof(struct sap_secure_header), 8);
	zassert_equal(offsetof(struct sap_secure_header, counter_le), 2);
	zassert_equal(SAP_AEAD_COUNTER_LEN, 6);
	zassert_equal(SAP_AEAD_NONCE_LEN, 12);
	zassert_equal(SAP_AEAD_TAG_LEN, 16);
	zassert_equal(SAP_MAX_AUTH_FRAME_LEN, 215);
	zassert_equal(SAP_REQUIRED_ATT_MTU,
		MAX(215, CONFIG_BT_SAP_MAX_APP_PAYLOAD_SIZE + 24) + 3);
}

ZTEST(bt_sap_wire_contract, test_message_discriminants_and_service_uuid)
{
	const struct bt_uuid_128 actual = BT_UUID_INIT_128(BT_UUID_SAP_SERVICE_VAL);
	/* UUID 7a18e2d1-3bd2-4f31-8c4b-b6c5b8f7a001 in Bluetooth LE byte order. */
	const uint8_t expected[] = {0x01, 0xa0, 0xf7, 0xb8, 0xc5, 0xb6, 0x4b, 0x8c,
				    0x31, 0x4f, 0xd2, 0x3b, 0xd1, 0xe2, 0x18, 0x7a};

	zassert_mem_equal(actual.val, expected, sizeof(expected));
	zassert_equal(SAP_MSG_CENTRAL_AUTH, 1);
	zassert_equal(SAP_MSG_PERIPHERAL_AUTH, 2);
	zassert_equal(SAP_MSG_CENTRAL_HELLO, 3);
	zassert_equal(SAP_MSG_PERIPHERAL_HELLO, 4);
	zassert_equal(SAP_MSG_CENTRAL_FINISHED, 5);
	zassert_equal(SAP_MSG_PERIPHERAL_FINISHED, 6);
	zassert_equal(SAP_APP_MSG_TYPE_MIN, 0x80);
}

ZTEST_SUITE(bt_sap_wire_contract, NULL, NULL, NULL, NULL, NULL);
