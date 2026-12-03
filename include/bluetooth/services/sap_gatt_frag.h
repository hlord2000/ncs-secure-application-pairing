/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#ifndef BT_SAP_GATT_FRAG_H_
#define BT_SAP_GATT_FRAG_H_

/**
 * @file
 * @defgroup bt_sap_gatt_frag SAP GATT Chunked Framing
 * @{
 * @brief Chunked framing and reassembly over BLE GATT for SAP v3 PQC frames.
 *
 * Wire format per GATT chunk (Write Without Response / Write / Notify / Indicate):
 *
 * | Offset | Size | Field        | Notes |
 * | -----: | ---: | ------------ | ----- |
 * |      0 |    1 | flags        | Bit 0: START (0x01), Bit 1: END (0x02), bits 2..7: 0 |
 * |      1 |    1 | seq          | 0 on START, increments by 1 per chunk |
 * |      2 |    2 | total_len_le | Total reassembled SAP frame length (1..max_frame_len) |
 * |      4 | 1..N | payload      | Slice of the SAP frame (up to ATT_MTU - 3 - 4 bytes) |
 *
 * With 2M PHY + DLE 251 B + ATT MTU 247 B:
 *   4 B L2CAP + 3 B ATT + 4 B frag header + 240 B payload = 251 B (1 LL PDU/chunk).
 *   CENTRAL_HELLO (1234 B) = 6 chunks; PERIPHERAL_HELLO (1138 B) = 5 chunks.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <zephyr/sys/util.h>

/** @brief Size of the SAP GATT chunk header in bytes. */
#define SAP_GATT_FRAG_HDR_LEN 4U

/** @brief Chunk flag: first chunk of a SAP frame. */
#define SAP_GATT_FRAG_FLAG_START BIT(0)
/** @brief Chunk flag: last chunk of a SAP frame. */
#define SAP_GATT_FRAG_FLAG_END	 BIT(1)
/** @brief Mask of all valid chunk flag bits. */
#define SAP_GATT_FRAG_FLAGS_MASK (SAP_GATT_FRAG_FLAG_START | SAP_GATT_FRAG_FLAG_END)

/** @brief Callback invoked to transmit a single GATT chunk.
 *
 * @param[in] user_data Caller-provided context pointer.
 * @param[in] chunk     Chunk buffer (header + payload).
 * @param[in] chunk_len Length of @p chunk in bytes.
 *
 * @retval 0 On success, or negative errno on transport error.
 */
typedef int (*sap_gatt_frag_tx_cb_t)(void *user_data, const uint8_t *chunk, size_t chunk_len);

/** @brief Reassembly context for incoming chunked GATT SAP frames.
 *
 * Caller provides the backing static buffer (zero heap allocation).
 */
struct sap_gatt_reassembler {
	uint8_t *buf;
	size_t capacity;
	size_t expected_len;
	size_t received_len;
	uint8_t expected_seq;
	uint8_t last_chunk_count;
	bool active;
};

/** @brief Initialize a GATT reassembly context with a caller-owned buffer.
 *
 * @param[out] rx       Reassembly context to initialize.
 * @param[in]  buf      Backing buffer for the reassembled frame.
 * @param[in]  capacity Size of @p buf in bytes.
 */
void sap_gatt_reassembler_init(struct sap_gatt_reassembler *rx, uint8_t *buf, size_t capacity);

/** @brief Reset a GATT reassembly context and wipe its buffer.
 *
 * @param[in,out] rx Reassembly context.
 */
void sap_gatt_reassembler_reset(struct sap_gatt_reassembler *rx);

/** @brief Feed one received GATT chunk into the reassembler.
 *
 * @param[in,out] rx         Reassembly context.
 * @param[in]     chunk      Received GATT attribute value bytes.
 * @param[in]     chunk_len  Length of @p chunk in bytes.
 * @param[out]    frame_out  Set to the reassembled frame pointer when complete, else NULL.
 * @param[out]    frame_len  Set to the reassembled frame length when complete, else 0.
 *
 * @retval 1        Complete frame reassembled (@p frame_out and @p frame_len are valid).
 * @retval 0        Chunk accepted; more chunks needed.
 * @retval -EINVAL  Invalid arguments.
 * @retval -EPROTO  Malformed header, bad flags, out-of-order sequence, or length mismatch.
 * @retval -EMSGSIZE Frame total length exceeds @c rx->capacity or chunk overflows total length.
 */
int sap_gatt_reassembler_feed(struct sap_gatt_reassembler *rx, const uint8_t *chunk,
			      size_t chunk_len, const uint8_t **frame_out, size_t *frame_len);

/** @brief Fragment a SAP frame into GATT chunks and emit each via @p tx_cb.
 *
 * @param[in]  frame       Complete SAP frame to fragment.
 * @param[in]  frame_len   Length of @p frame in bytes (1..UINT16_MAX).
 * @param[in]  att_mtu     Negotiated ATT MTU (must be >= 23).
 * @param[in]  tx_cb       Transport callback for each chunk.
 * @param[in]  user_data   Context passed to @p tx_cb.
 * @param[out] chunks_sent Optional; receives the number of chunks transmitted.
 *
 * @retval 0        All chunks transmitted successfully.
 * @retval -EINVAL  Invalid arguments or @p att_mtu too small.
 * @retval -EMSGSIZE Frame too large for chunk sequence space.
 *                  Otherwise, returns the negative error from @p tx_cb.
 */
int sap_gatt_fragment_send(const uint8_t *frame, size_t frame_len, uint16_t att_mtu,
			   sap_gatt_frag_tx_cb_t tx_cb, void *user_data, uint8_t *chunks_sent);

/**
 * @}
 */

#endif /* BT_SAP_GATT_FRAG_H_ */
