/* SPDX-License-Identifier: LicenseRef-Nordic-5-Clause */

#include <errno.h>
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/conn.h>
#include <zephyr/bluetooth/gatt.h>
#include <zephyr/sys/atomic.h>
#include <bluetooth/services/sap.h>
#include "testlib/adv.h"
#include "testlib/scan.h"
#include "testlib/conn.h"
#include "testlib/att_read.h"
#include "testlib/att_write.h"
#include "babblekit/sync.h"
#include "babblekit/testcase.h"
#include "sap-v2.h"

/* This adapter uses ATT writes in both directions on a real simulated BLE
 * connection. Backchannels only synchronize test phases; all SAP frames travel
 * through the controllers, simulated radio, L2CAP and ATT. No library internals
 * or hand-built authenticated sessions are used.
 */
enum scenario { SUCCESS, REPLAY, REFLECTION, BAD_FINISHED, DOWNGRADE, EARLY_SECURE, WRONG_GROUP };
enum goal { AUTHENTICATED, FAILED, ATTACK_SENT, PAYLOAD };

struct frame {
	bool secure;
	uint8_t protocol_type;
	uint16_t len;
	uint8_t data[SAP_MAX_FRAME_LEN];
};

K_MSGQ_DEFINE(rx_queue, sizeof(struct frame), 8, 4);
K_MSGQ_DEFINE(tx_queue, sizeof(struct frame), 8, 4);
K_SEM_DEFINE(mtu_done, 0, 1);

static enum scenario scenario;
static bool central;
static struct bt_conn *conn;
static struct bt_sap_context *ctx;
static struct bt_sap_session *session;
static struct bt_sap_device_credential credential;
static uint16_t auth_handle, secure_handle, protected_handle;
static unsigned int auth_events, failures, payload_events, auth_tx, auth_rx;
static atomic_t authorized;
static uint8_t last_sent_auth;
static int last_rx_error;
static bool finished_gate_checked;
static struct frame sent_application, received_application;
static const uint8_t central_payload[] = "central authenticated data";
static const uint8_t peripheral_payload[] = "peripheral authenticated data";
static const uint8_t c_order[] = {3, 1, 5};
static const uint8_t p_order[] = {4, 2, 6};
static struct bt_uuid_128 protected_uuid = BT_UUID_INIT_128(
	BT_UUID_128_ENCODE(0x7a18e2d1, 0x3bd2, 0x4f31, 0x8c4b, 0xb6c5b8f7afff));

static ssize_t receive_write(bool secure, const void *data, uint16_t len, uint16_t offset)
{
	struct frame frame = {.secure = secure, .len = len};

	if (offset != 0) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_OFFSET);
	}
	if (len > sizeof(frame.data)) {
		return BT_GATT_ERR(BT_ATT_ERR_INVALID_ATTRIBUTE_LEN);
	}
	memcpy(frame.data, data, len);
	TEST_ASSERT(k_msgq_put(&rx_queue, &frame, K_NO_WAIT) == 0, "RX queue overflow");
	return len;
}

static ssize_t auth_write(struct bt_conn *c, const struct bt_gatt_attr *a,
			 const void *data, uint16_t len, uint16_t offset, uint8_t flags)
{
	return receive_write(false, data, len, offset);
}

static ssize_t secure_write(struct bt_conn *c, const struct bt_gatt_attr *a,
			   const void *data, uint16_t len, uint16_t offset, uint8_t flags)
{
	return receive_write(true, data, len, offset);
}

static ssize_t protected_read(struct bt_conn *c, const struct bt_gatt_attr *a,
			      void *buf, uint16_t len, uint16_t offset)
{
	const uint8_t value = 0xa5;

	if (!atomic_get(&authorized)) {
		return BT_GATT_ERR(BT_ATT_ERR_AUTHORIZATION);
	}
	return bt_gatt_attr_read(c, a, buf, len, offset, &value, sizeof(value));
}

BT_GATT_SERVICE_DEFINE(sap_test_service,
	BT_GATT_PRIMARY_SERVICE(BT_UUID_SAP_SERVICE),
	BT_GATT_CHARACTERISTIC(BT_UUID_SAP_AUTH, BT_GATT_CHRC_WRITE, BT_GATT_PERM_WRITE,
			       NULL, auth_write, NULL),
	BT_GATT_CHARACTERISTIC(BT_UUID_SAP_SECURE_RX, BT_GATT_CHRC_WRITE, BT_GATT_PERM_WRITE,
			       NULL, secure_write, NULL),
	BT_GATT_CHARACTERISTIC(&protected_uuid.uuid, BT_GATT_CHRC_READ, BT_GATT_PERM_READ,
			       protected_read, NULL, NULL)
);

static void barrier(void)
{
	bk_sync_send();
	bk_sync_wait();
}

static void assert_application_blocked(void)
{
	const uint8_t value = 0x42;

	TEST_ASSERT(bt_sap_send_secure(session, 0x80, &value, 1) == -EACCES,
		    "Application send succeeded before confirmation/after failure");
}

static int send_auth(struct bt_sap_session *s, uint8_t type, const uint8_t *data, size_t len)
{
	const uint8_t *order = central ? c_order : p_order;
	struct frame frame = {.protocol_type = type, .len = len};

	TEST_ASSERT(auth_tx < 3 && type == order[auth_tx++], "Wrong outgoing handshake order");
	TEST_ASSERT(data[0] == 2 && data[1] == type, "Wrong wire version/type");
	TEST_ASSERT(len == ((type == 3 || type == 4) ? 83 : (type < 3 ? 215 : 18)),
		    "Wrong handshake record length");
	memcpy(frame.data, data, len);
	if (central && scenario == BAD_FINISHED && type == 5) {
		frame.data[len - 1] ^= 1;
	} else if (central && scenario == DOWNGRADE && type == 3) {
		frame.data[0] = 1;
	} else if (central && scenario == EARLY_SECURE && type == 3) {
		frame.secure = true;
		frame.len = 24;
		memset(frame.data, 0, frame.len);
		frame.data[0] = 2;
		frame.data[1] = 0x80;
	}
	return k_msgq_put(&tx_queue, &frame, K_NO_WAIT);
}

static int send_secure(struct bt_sap_session *s, uint8_t type, const uint8_t *data, size_t len)
{
	struct frame frame = {.secure = true, .len = len};

	TEST_ASSERT(len <= sizeof(frame.data), "Oversize secure record");
	memcpy(frame.data, data, len);
	sent_application = frame;
	return k_msgq_put(&tx_queue, &frame, K_NO_WAIT);
}

static void authenticated(const struct bt_sap_event *event)
{
	TEST_ASSERT(event->authenticated && event->state == BT_SAP_STATE_AUTHENTICATED,
		    "Incoherent authentication event");
	TEST_ASSERT(event->peer_group_id == 0x2a && event->peer_device_id == (central ? 2 : 1),
		    "Wrong authenticated peer identity");
	auth_events++;
	atomic_set(&authorized, 1);
}

static void failed(const struct bt_sap_event *event)
{
	TEST_ASSERT(!event->authenticated && event->state == BT_SAP_STATE_FAILED && event->reason,
		    "Incoherent failure event");
	failures++;
	atomic_clear(&authorized);
}

static void payload_received(const struct bt_sap_event *event, uint8_t type,
			     const uint8_t *data, size_t len)
{
	const uint8_t *expected = central ? peripheral_payload : central_payload;
	size_t expected_len = central ? sizeof(peripheral_payload) : sizeof(central_payload);

	TEST_ASSERT(auth_events == 1 && failures == 0 && event->authenticated,
		    "Payload delivered without a confirmed session");
	TEST_ASSERT(type == (central ? 0x81 : 0x80) && len == expected_len &&
		    memcmp(data, expected, len) == 0, "Wrong directional application payload");
	payload_events++;
}

static bool reached(enum goal goal)
{
	uint8_t trigger = scenario == BAD_FINISHED ? 5 : (scenario == WRONG_GROUP ? 1 : 3);

	switch (goal) {
	case AUTHENTICATED: return auth_events == 1;
	case FAILED: return failures == 1;
	case ATTACK_SENT: return last_sent_auth == trigger;
	case PAYLOAD: return payload_events == 1;
	}
	return false;
}

static void drive_until(enum goal goal)
{
	int64_t deadline = k_uptime_get() + 7000;
	struct frame frame;

	/* Authentication can enqueue the final reply before reporting success.
	 * Drain it before the phase barrier, so the other peer can finish too.
	 */
	while (!reached(goal) || k_msgq_num_used_get(&tx_queue) != 0) {
		TEST_ASSERT(k_uptime_get() < deadline, "Protocol progress timed out (goal %d)", goal);
		if (k_msgq_get(&tx_queue, &frame, K_NO_WAIT) == 0) {
			if (frame.protocol_type == 5) {
				TEST_ASSERT(auth_events == 0, "Central authenticated before Finished");
				assert_application_blocked();
				finished_gate_checked = true;
			}
			TEST_ASSERT(bt_testlib_att_write(conn, BT_ATT_CHAN_OPT_NONE,
				frame.secure ? secure_handle : auth_handle, frame.data, frame.len) == 0,
				"ATT frame write failed");
			if (frame.protocol_type) {
				last_sent_auth = frame.protocol_type;
			}
		}
		if (k_msgq_get(&rx_queue, &frame, K_NO_WAIT) == 0) {
			int err;

			if (!frame.secure && frame.data[0] == 2) {
				const uint8_t *order = central ? p_order : c_order;

				TEST_ASSERT(auth_rx < 3 && frame.data[1] == order[auth_rx++],
					    "Wrong incoming handshake order");
				if (frame.data[1] == 5) {
					TEST_ASSERT(auth_events == 0, "Peripheral authenticated before Finished");
					assert_application_blocked();
					finished_gate_checked = true;
				}
			}
			if (frame.secure) {
				received_application = frame;
				err = bt_sap_handle_secure_rx(session, frame.data, frame.len);
			} else {
				err = bt_sap_handle_auth_rx(session, frame.data, frame.len);
			}
			if (err) {
				TEST_ASSERT(goal == FAILED && err < 0, "Unexpected SAP RX failure: %d", err);
				last_rx_error = err;
			}
		}
		k_sleep(K_MSEC(1));
	}
}

static uint16_t discover(const struct bt_uuid *uuid)
{
	uint16_t service_start, service_end, value, end;

	TEST_ASSERT(bt_testlib_gatt_discover_primary(&service_start, &service_end, conn,
		BT_UUID_SAP_SERVICE, BT_ATT_FIRST_ATTRIBUTE_HANDLE, BT_ATT_LAST_ATTRIBUTE_HANDLE) == 0,
		"SAP service discovery failed");
	TEST_ASSERT(bt_testlib_gatt_discover_characteristic(&value, &end, NULL, conn, uuid,
		service_start + 1, service_end) == 0, "SAP characteristic discovery failed");
	return value;
}

static void check_remote_gate(bool allow)
{
	NET_BUF_SIMPLE_DEFINE(value, 8);
	uint16_t size, mtu;
	int err = bt_testlib_att_read_by_handle_sync(&value, &size, &mtu, conn,
		BT_ATT_CHAN_OPT_NONE, protected_handle, 0);

	if (allow) {
		TEST_ASSERT(err == 0 && size == 1 && value.data[0] == 0xa5,
			    "Protected service not available after confirmation");
	} else {
		TEST_ASSERT(err == BT_ATT_ERR_AUTHORIZATION, "Protected service opened prematurely");
	}
}

static void exchanged(struct bt_conn *c, uint8_t err, struct bt_gatt_exchange_params *params)
{
	TEST_ASSERT(err == 0, "MTU exchange failed");
	k_sem_give(&mtu_done);
}

static void run(bool is_central, enum scenario selected)
{
	struct bt_sap_cb callbacks = {.send_auth = send_auth, .send_secure = send_secure,
		.authenticated = authenticated, .failed = failed,
		.secure_payload_received = payload_received};
	struct bt_sap_policy policy = {.local_credential = &credential,
		.ca_public_key = v_ca_public, .ca_public_key_len = sizeof(v_ca_public),
		.expected_group_id = 0x2a, .allowed_central_id = 1};
	static struct bt_gatt_exchange_params mtu_params = {.func = exchanged};
	bool negative = selected >= BAD_FINISHED;

	central = is_central;
	scenario = selected;
	TEST_START("SAP security scenario %d role %s", selected, central ? "central" : "peripheral");
	TEST_ASSERT(bk_sync_init() == 0, "Backchannel setup failed");
	TEST_ASSERT(bt_sap_credential_from_bytes(&credential,
		central ? v_central_private : v_peripheral_private, 32,
		central ? v_central_cert : v_peripheral_cert, 133) == 0, "Fixture credential invalid");
	if (!central && selected == WRONG_GROUP) {
		policy.expected_group_id = 0x2b;
	}
	TEST_ASSERT(bt_sap_init(&ctx, central ? SAP_ROLE_CENTRAL : SAP_ROLE_PERIPHERAL,
		&policy, &callbacks) == 0, "SAP init failed");
	TEST_ASSERT(bt_enable(NULL) == 0, "Bluetooth init failed");
	if (central) {
		bt_addr_le_t address;

		TEST_ASSERT(bt_testlib_scan_find_name(&address, CONFIG_BT_DEVICE_NAME) == 0,
			    "Scan failed");
		TEST_ASSERT(bt_testlib_connect(&address, &conn) == 0, "Connect failed");
		TEST_ASSERT(bt_gatt_exchange_mtu(conn, &mtu_params) == 0, "MTU request failed");
		TEST_ASSERT(k_sem_take(&mtu_done, K_SECONDS(3)) == 0, "MTU exchange timed out");
		bk_sync_send();
	} else {
		TEST_ASSERT(bt_testlib_adv_conn(&conn, BT_ID_DEFAULT, bt_get_name()) == 0,
			    "Advertising/connect failed");
		bk_sync_wait();
	}
	TEST_ASSERT(bt_gatt_get_mtu(conn) >= SAP_REQUIRED_ATT_MTU, "Insufficient negotiated MTU");
	session = bt_sap_on_connected(ctx, conn);
	TEST_ASSERT(session != NULL, "Session allocation failed");
	auth_handle = discover(BT_UUID_SAP_AUTH);
	secure_handle = discover(BT_UUID_SAP_SECURE_RX);
	protected_handle = discover(&protected_uuid.uuid);
	barrier();
	check_remote_gate(false);
	assert_application_blocked();
	barrier();
	if (central) {
		TEST_ASSERT(bt_sap_start(session) == 0, "Handshake start failed");
	}
	drive_until(negative ? (central ? ATTACK_SENT : FAILED) : AUTHENTICATED);
	barrier();
	if (negative) {
		TEST_ASSERT(auth_events == 0 && payload_events == 0, "Attack authenticated/delivered data");
		if (!central) {
			TEST_ASSERT(failures == 1 && last_rx_error < 0, "Attack did not fail closed");
		}
		assert_application_blocked();
		check_remote_gate(false);
	} else {
		TEST_ASSERT(auth_events == 1 && failures == 0 && auth_tx == 3 && auth_rx == 3 &&
			finished_gate_checked, "Incoherent six-record handshake");
		check_remote_gate(true);
		TEST_ASSERT(bt_sap_send_secure(session, central ? 0x80 : 0x81,
			central ? central_payload : peripheral_payload,
			central ? sizeof(central_payload) : sizeof(peripheral_payload)) == 0,
			"Secure send failed");
		drive_until(PAYLOAD);
		barrier();
		TEST_ASSERT(payload_events == 1, "Wrong initial payload count");
		if (selected == REPLAY || selected == REFLECTION) {
			if (central) {
				struct frame *attack = selected == REPLAY ? &sent_application : &received_application;

				TEST_ASSERT(bt_testlib_att_write(conn, BT_ATT_CHAN_OPT_NONE, secure_handle,
					attack->data, attack->len) == 0, "Attack write failed");
			} else {
				drive_until(FAILED);
				TEST_ASSERT(failures == 1 && payload_events == 1 && last_rx_error < 0,
					    "Replay/reflection delivered data or did not fail closed");
				assert_application_blocked();
			}
			barrier();
			if (central) {
				check_remote_gate(false);
			}
		}
	}
	barrier();
	bt_sap_on_disconnected(ctx, conn);
	bt_sap_uninit(ctx);
	bt_conn_unref(conn);
	TEST_PASS("SAP scenario %d %s", selected, central ? "central" : "peripheral");
}

#define ROLES(name, mode) \
	static void name##_central(void) { run(true, mode); } \
	static void name##_peripheral(void) { run(false, mode); }
ROLES(success, SUCCESS)
ROLES(replay, REPLAY)
ROLES(reflection, REFLECTION)
ROLES(bad_finished, BAD_FINISHED)
ROLES(downgrade, DOWNGRADE)
ROLES(early_secure, EARLY_SECURE)
ROLES(wrong_group, WRONG_GROUP)

#define ENTRIES(name) \
	{.test_id = #name "_central", .test_main_f = name##_central}, \
	{.test_id = #name "_peripheral", .test_main_f = name##_peripheral},
static const struct bst_test_instance tests[] = {
	ENTRIES(success) ENTRIES(replay) ENTRIES(reflection) ENTRIES(bad_finished)
	ENTRIES(downgrade) ENTRIES(early_secure) ENTRIES(wrong_group)
	BSTEST_END_MARKER
};

static struct bst_test_list *install(struct bst_test_list *list)
{
	return bst_add_tests(list, tests);
}

bst_test_install_t test_installers[] = {install, NULL};

int main(void)
{
	bst_main();
	return 0;
}
