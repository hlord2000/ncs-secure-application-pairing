/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <errno.h>
#include <string.h>

#include <zephyr/bluetooth/att.h>
#include <zephyr/sys/byteorder.h>
#include <zephyr/sys/util.h>

#include <bluetooth/services/sap_gatt_frag.h>
#include <bluetooth/services/sap_protocol.h>

#define SAP_GATT_FRAG_MAX_CHUNK_BUF (BT_ATT_MAX_ATTRIBUTE_LEN)

static void frag_memzero(void *mem, size_t size)
{
	volatile uint8_t *p = mem;

	while (size > 0U) {
		*p++ = 0U;
		size--;
	}
}

void sap_gatt_reassembler_init(struct sap_gatt_reassembler *rx, uint8_t *buf, size_t capacity)
{
	if (rx == NULL) {
		return;
	}

	memset(rx, 0, sizeof(*rx));
	rx->buf = buf;
	rx->capacity = capacity;
}

void sap_gatt_reassembler_reset(struct sap_gatt_reassembler *rx)
{
	if (rx == NULL) {
		return;
	}

	if (rx->buf != NULL && rx->capacity > 0U) {
		frag_memzero(rx->buf, rx->capacity);
	}

	rx->expected_len = 0U;
	rx->received_len = 0U;
	rx->expected_seq = 0U;
	rx->active = false;
}

int sap_gatt_reassembler_feed(struct sap_gatt_reassembler *rx, const uint8_t *chunk,
			      size_t chunk_len, const uint8_t **frame_out, size_t *frame_len)
{
	uint8_t flags;
	uint8_t seq;
	uint16_t total_len;
	size_t payload_len;

	if (frame_out != NULL) {
		*frame_out = NULL;
	}
	if (frame_len != NULL) {
		*frame_len = 0U;
	}

	if (rx == NULL || rx->buf == NULL || chunk == NULL) {
		return -EINVAL;
	}

	if (chunk_len <= SAP_GATT_FRAG_HDR_LEN) {
		sap_gatt_reassembler_reset(rx);
		return -EPROTO;
	}

	flags = chunk[0];
	seq = chunk[1];
	total_len = sys_get_le16(&chunk[2]);
	payload_len = chunk_len - SAP_GATT_FRAG_HDR_LEN;

	if ((flags & ~SAP_GATT_FRAG_FLAGS_MASK) != 0U) {
		sap_gatt_reassembler_reset(rx);
		return -EPROTO;
	}

	if (total_len == 0U || (size_t)total_len > rx->capacity) {
		sap_gatt_reassembler_reset(rx);
		return -EMSGSIZE;
	}

	if ((flags & SAP_GATT_FRAG_FLAG_START) != 0U) {
		if (seq != 0U) {
			sap_gatt_reassembler_reset(rx);
			return -EPROTO;
		}
		rx->active = true;
		rx->expected_len = total_len;
		rx->received_len = 0U;
		rx->expected_seq = 0U;
		rx->last_chunk_count = 0U;
	} else {
		if (!rx->active || seq != rx->expected_seq || total_len != rx->expected_len) {
			sap_gatt_reassembler_reset(rx);
			return -EPROTO;
		}
	}

	if (payload_len > rx->expected_len - rx->received_len) {
		sap_gatt_reassembler_reset(rx);
		return -EMSGSIZE;
	}

	memcpy(&rx->buf[rx->received_len], &chunk[SAP_GATT_FRAG_HDR_LEN], payload_len);
	rx->received_len += payload_len;
	rx->last_chunk_count++;

	if ((flags & SAP_GATT_FRAG_FLAG_END) != 0U) {
		if (rx->received_len != rx->expected_len) {
			sap_gatt_reassembler_reset(rx);
			return -EPROTO;
		}

		rx->active = false;
		if (frame_out != NULL) {
			*frame_out = rx->buf;
		}
		if (frame_len != NULL) {
			*frame_len = rx->received_len;
		}
		return 1;
	}

	if (rx->expected_seq == UINT8_MAX) {
		sap_gatt_reassembler_reset(rx);
		return -EMSGSIZE;
	}

	rx->expected_seq++;
	return 0;
}

int sap_gatt_fragment_send(const uint8_t *frame, size_t frame_len, uint16_t att_mtu,
			   sap_gatt_frag_tx_cb_t tx_cb, void *user_data, uint8_t *chunks_sent)
{
	uint8_t chunk[SAP_GATT_FRAG_MAX_CHUNK_BUF];
	size_t att_payload_max;
	size_t max_payload;
	size_t offset = 0U;
	uint8_t seq = 0U;
	int err;

	if (chunks_sent != NULL) {
		*chunks_sent = 0U;
	}

	if (frame == NULL || frame_len == 0U || frame_len > UINT16_MAX || tx_cb == NULL) {
		return -EINVAL;
	}

	if (att_mtu <= (SAP_ATT_VALUE_OVERHEAD + SAP_GATT_FRAG_HDR_LEN)) {
		return -EINVAL;
	}

	att_payload_max = MIN((size_t)(att_mtu - SAP_ATT_VALUE_OVERHEAD), sizeof(chunk));
	max_payload = att_payload_max - SAP_GATT_FRAG_HDR_LEN;
	if (max_payload == 0U) {
		return -EINVAL;
	}

	if (DIV_ROUND_UP(frame_len, max_payload) > 256U) {
		return -EMSGSIZE;
	}

	while (offset < frame_len) {
		size_t remaining = frame_len - offset;
		size_t payload_len = MIN(remaining, max_payload);
		uint8_t flags = 0U;

		if (offset == 0U) {
			flags |= SAP_GATT_FRAG_FLAG_START;
		}
		if (offset + payload_len == frame_len) {
			flags |= SAP_GATT_FRAG_FLAG_END;
		}

		chunk[0] = flags;
		chunk[1] = seq;
		sys_put_le16((uint16_t)frame_len, &chunk[2]);
		memcpy(&chunk[SAP_GATT_FRAG_HDR_LEN], &frame[offset], payload_len);

		err = tx_cb(user_data, chunk, SAP_GATT_FRAG_HDR_LEN + payload_len);
		if (err != 0) {
			frag_memzero(chunk, sizeof(chunk));
			return err;
		}

		offset += payload_len;
		seq++;
	}

	frag_memzero(chunk, sizeof(chunk));

	if (chunks_sent != NULL) {
		*chunks_sent = seq;
	}

	return 0;
}
