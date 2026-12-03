/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

/*
 * SAP v3 hybrid PQ crypto tests: known-answer tests for HKDF-SHA-256 and
 * AES-256-GCM, hybrid X25519 + ML-KEM-768 agreement, validation failures, the
 * full and resume key schedules, the root-key ratchet and the bond store.
 * On nrf54l15dk it also prints timing and peak stack for the handshake roles
 * (PSA Crypto backend, CRACEN driver).
 */

#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/ztest.h>

#include "sap_pq_crypto.h"
#include "sap_pq_store.h"

static void hex_to_bin_str(const char *hex, uint8_t *out, size_t len)
{
	zassert_equal(hex2bin(hex, strlen(hex), out, len), len);
}

static void *setup(void)
{
	zassert_ok(sap_pq_init());
	zassert_ok(sap_pq_store_init());
	return NULL;
}

ZTEST_SUITE(sap_pq_crypto, NULL, setup, NULL, NULL, NULL);

/* RFC 5869 test case 1 (Extract), then Expand checked via wc through sap_pq_stage's
 * underlying primitive is covered by the schedule test; here we check PRK.
 */
ZTEST(sap_pq_crypto, test_hkdf_extract_rfc5869)
{
	uint8_t ikm[22], salt[13], prk[32], exp[32];

	memset(ikm, 0x0b, sizeof(ikm));
	hex_to_bin_str("000102030405060708090a0b0c", salt, sizeof(salt));
	hex_to_bin_str("077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5", exp,
		       sizeof(exp));
	zassert_ok(sap_pq_extract(salt, sizeof(salt), ikm, sizeof(ikm), prk));
	zassert_mem_equal(prk, exp, sizeof(exp));

	uint8_t info[10], okm[42], exp_okm[42];

	hex_to_bin_str("f0f1f2f3f4f5f6f7f8f9", info, sizeof(info));
	hex_to_bin_str("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
		       "34007208d5b887185865", exp_okm, sizeof(exp_okm));
	zassert_ok(sap_pq_expand(prk, sizeof(prk), info, sizeof(info), okm, sizeof(okm)));
	zassert_mem_equal(okm, exp_okm, sizeof(okm));
}

/* RFC 5869 test case 3 (empty salt and info), the form used by rid/ratchet. */
ZTEST(sap_pq_crypto, test_hkdf_empty_salt_rfc5869)
{
	uint8_t ikm[22], prk[32], okm[42], exp_okm[42];

	memset(ikm, 0x0b, sizeof(ikm));
	hex_to_bin_str("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
		       "9d201395faa4b61a96c8", exp_okm, sizeof(exp_okm));
	zassert_ok(sap_pq_extract(NULL, 0, ikm, sizeof(ikm), prk));
	zassert_ok(sap_pq_expand(prk, sizeof(prk), NULL, 0, okm, sizeof(okm)));
	zassert_mem_equal(okm, exp_okm, sizeof(okm));
}

/* NIST GCM spec test cases 13/14 (AES-256, zero key/IV). */
ZTEST(sap_pq_crypto, test_aes256gcm_kat_and_tamper)
{
	uint8_t key[32] = {0}, iv[12] = {0}, pt[16] = {0}, out[32], back[16];
	uint8_t exp_empty[16], exp14[32];

	hex_to_bin_str("530f8afbc74536b9a963b4f1c4cb738b", exp_empty, sizeof(exp_empty));
	hex_to_bin_str("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919", exp14,
		       sizeof(exp14));

	zassert_ok(sap_pq_aead_seal(key, iv, NULL, 0, NULL, 0, out));
	zassert_mem_equal(out, exp_empty, 16);

	zassert_ok(sap_pq_aead_seal(key, iv, NULL, 0, pt, sizeof(pt), out));
	zassert_mem_equal(out, exp14, sizeof(exp14));

	zassert_ok(sap_pq_aead_open(key, iv, NULL, 0, out, sizeof(out), back));
	zassert_mem_equal(back, pt, sizeof(pt));

	/* 1-bit flip in ciphertext, in tag, and in AAD must all be rejected. */
	out[3] ^= 0x01;
	zassert_equal(sap_pq_aead_open(key, iv, NULL, 0, out, sizeof(out), back), -EBADMSG);
	out[3] ^= 0x01;
	out[31] ^= 0x80;
	zassert_equal(sap_pq_aead_open(key, iv, NULL, 0, out, sizeof(out), back), -EBADMSG);
	out[31] ^= 0x80;
	zassert_equal(sap_pq_aead_open(key, iv, (const uint8_t *)"x", 1, out, sizeof(out), back),
		      -EBADMSG);
}

static uint8_t ek[SAP_PQ_MLKEM_EK_LEN];
static uint8_t ct[SAP_PQ_MLKEM_CT_LEN];

ZTEST(sap_pq_crypto, test_hybrid_agreement)
{
	uint8_t xc[32], xp[32], ikm_c[64], ikm_p[64];
	struct sap_pq_metrics m;

	zassert_ok(sap_pq_central_keygen(xc, ek));
	zassert_ok(sap_pq_peripheral_respond(xc, ek, xp, ct, ikm_p));
	zassert_ok(sap_pq_central_finish(xp, ct, ikm_c));
	zassert_mem_equal(ikm_c, ikm_p, sizeof(ikm_c));

	/* Finish consumed the ephemeral keys. */
	zassert_equal(sap_pq_central_finish(xp, ct, ikm_c), -EINVAL);

	sap_pq_metrics_get(&m);
	TC_PRINT("ML-KEM-768 keygen %u us, encaps %u us, decaps %u us; X25519 keygen %u us, "
		 "shared %u us; ML-KEM calls %u\n",
		 m.mlkem_keygen_us, m.mlkem_encaps_us, m.mlkem_decaps_us, m.x25519_keygen_us,
		 m.x25519_shared_us, m.mlkem_calls);
}

ZTEST(sap_pq_crypto, test_tampered_mlkem_ct_diverges)
{
	uint8_t xc[32], xp[32], ikm_c[64], ikm_p[64];

	zassert_ok(sap_pq_central_keygen(xc, ek));
	zassert_ok(sap_pq_peripheral_respond(xc, ek, xp, ct, ikm_p));
	ct[100] ^= 0x04;
	/* Implicit rejection: succeeds but secrets differ, so CF fails later. */
	zassert_ok(sap_pq_central_finish(xp, ct, ikm_c));
	zassert_mem_equal(ikm_c, ikm_p, 32); /* X25519 half still equal */
	zassert_true(memcmp(ikm_c + 32, ikm_p + 32, 32) != 0);
}

ZTEST(sap_pq_crypto, test_invalid_inputs_rejected)
{
	uint8_t xc[32], xp[32], ikm[64], zero[32] = {0};

	/* All-zero X25519 public value -> all-zero shared secret -> reject. */
	zassert_ok(sap_pq_central_keygen(xc, ek));
	zassert_equal(sap_pq_peripheral_respond(zero, ek, xp, ct, ikm), -EBADMSG);

	/* ek with a coefficient >= q fails the FIPS 203 modulus check. */
	memset(ek, 0xff, 384 * 3);
	zassert_equal(sap_pq_peripheral_respond(xc, ek, xp, ct, ikm), -EBADMSG);
	sap_pq_central_abort();
}

/* Two sides derive identical schedules; stages are pairwise distinct. */
ZTEST(sap_pq_crypto, test_key_schedule_and_resume)
{
	uint8_t ikm[64], t0[32], tp[32], prk[32], rk_c[32], rk_p[32];
	uint8_t c2p[SAP_PQ_STAGE_APP_LEN], p2c[SAP_PQ_STAGE_APP_LEN];
	uint8_t cf[SAP_PQ_STAGE_HS_LEN], pf[SAP_PQ_STAGE_HS_LEN];

	memset(ikm, 0x42, sizeof(ikm));
	zassert_ok(sap_pq_sha256((const uint8_t *)"SAP3", 4, ek, sizeof(ek), ct, sizeof(ct), NULL,
				 0, t0));
	zassert_ok(sap_pq_sha256(t0, 32, (const uint8_t *)"auth", 4, NULL, 0, NULL, 0, tp));
	zassert_ok(sap_pq_extract(t0, 32, ikm, sizeof(ikm), prk));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_APP_C2P, tp, c2p, sizeof(c2p)));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_APP_P2C, tp, p2c, sizeof(p2c)));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_CF, tp, cf, sizeof(cf)));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_PF, tp, pf, sizeof(pf)));
	zassert_true(memcmp(c2p, p2c, 32) && memcmp(cf, pf, 32) && memcmp(cf, c2p, 32));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_ROOT, tp, rk_c, 32));
	zassert_ok(sap_pq_stage(prk, SAP_PQ_STAGE_ROOT, tp, rk_p, 32));
	zassert_mem_equal(rk_c, rk_p, 32);

	/* Resume: both sides derive equal RF_C from RK and the resume transcript. */
	uint8_t rc[38] = {3, 7}, rp[18] = {3, 8}, tr[32], prk_r[32], rfc[44], rfc2[44];

	zassert_ok(sap_pq_rid(rk_c, &rc[2]));
	zassert_ok(sap_pq_random(&rc[22], 16));
	zassert_ok(sap_pq_random(&rp[2], 16));
	zassert_ok(sap_pq_sha256((const uint8_t *)"SAP3-res", 8, rc, sizeof(rc), rp, sizeof(rp),
				 NULL, 0, tr));
	zassert_ok(sap_pq_extract(tr, 32, rk_c, 32, prk_r));
	zassert_ok(sap_pq_stage(prk_r, SAP_PQ_STAGE_RF_C, tr, rfc, sizeof(rfc)));
	zassert_ok(sap_pq_extract(tr, 32, rk_p, 32, prk_r));
	zassert_ok(sap_pq_stage(prk_r, SAP_PQ_STAGE_RF_C, tr, rfc2, sizeof(rfc2)));
	zassert_mem_equal(rfc, rfc2, sizeof(rfc));
	zassert_true(memcmp(rfc, cf, 32) != 0);
}

ZTEST(sap_pq_crypto, test_ratchet_and_store)
{
	uint8_t peer_c[32], peer_p[32], rk0[32], rid[16], rid0[16];
	struct sap_pq_bond c, p, got;
	bool prev;

	memset(peer_c, 0xc1, 32);
	memset(peer_p, 0xb2, 32);
	zassert_ok(sap_pq_random(rk0, 32));
	zassert_ok(sap_pq_store_clear());

	/* Peripheral stores the central's bond; central's bond is just in RAM here. */
	sap_pq_bond_new(&p, peer_c, rk0);
	sap_pq_bond_new(&c, peer_p, rk0);
	zassert_ok(sap_pq_store_save(&p));

	/* Resume 1 at epoch 0 matches current. */
	zassert_ok(sap_pq_rid(c.rk, rid0));
	zassert_ok(sap_pq_store_find_rid(rid0, &got, &prev));
	zassert_false(prev);
	zassert_equal(got.epoch, 0);
	zassert_ok(sap_pq_bond_advance(&got, true)); /* after RF_C */
	zassert_ok(sap_pq_store_save(&got));

	/* RF_P lost: central still at epoch 0, finds bond via rid_prev. */
	zassert_ok(sap_pq_store_find_rid(rid0, &got, &prev));
	zassert_true(prev);
	zassert_equal(got.epoch, 1);
	zassert_mem_equal(got.rk_prev, c.rk, 32);

	/* That retry succeeds: central advances; peripheral state unchanged. */
	zassert_ok(sap_pq_bond_advance(&c, false));
	zassert_equal(c.epoch, 1);
	zassert_mem_equal(c.rk, got.rk, 32);
	zassert_false(c.has_prev);

	/* Next resume at epoch 1 matches current, rid rotated. */
	zassert_ok(sap_pq_rid(c.rk, rid));
	zassert_true(memcmp(rid, rid0, 16) != 0);
	zassert_ok(sap_pq_store_find_rid(rid, &got, &prev));
	zassert_false(prev);

	/* Ratchet is one-way and deterministic; old rid stops matching after 2 steps. */
	zassert_ok(sap_pq_bond_advance(&got, true));
	zassert_ok(sap_pq_store_save(&got));
	zassert_equal(sap_pq_store_find_rid(rid0, &got, &prev), -ENOENT);

	zassert_ok(sap_pq_store_delete(peer_c));
	zassert_equal(sap_pq_store_find_peer(peer_c, &got), -ENOENT);
}

/* Peak stack of each handshake role, measured in a dedicated thread. */
#define PROBE_STACK 24576
K_THREAD_STACK_DEFINE(probe_stack, PROBE_STACK);
static struct k_thread probe_thread;
static uint8_t g_xc[32], g_xp[32], g_ikm[64];

static void probe_central_keygen(void *a, void *b, void *c)
{
	zassert_ok(sap_pq_central_keygen(g_xc, ek));
}
static void probe_peripheral(void *a, void *b, void *c)
{
	zassert_ok(sap_pq_peripheral_respond(g_xc, ek, g_xp, ct, g_ikm));
}
static void probe_central_finish(void *a, void *b, void *c)
{
	zassert_ok(sap_pq_central_finish(g_xp, ct, g_ikm));
}

static size_t run_probe(k_thread_entry_t fn)
{
	size_t unused = 0;

	k_thread_create(&probe_thread, probe_stack, PROBE_STACK, fn, NULL, NULL, NULL,
			K_PRIO_PREEMPT(1), 0, K_NO_WAIT);
	k_thread_join(&probe_thread, K_FOREVER);
	(void)k_thread_stack_space_get(&probe_thread, &unused);
	return PROBE_STACK - unused;
}

ZTEST(sap_pq_crypto, test_stack_usage)
{
	size_t kg = run_probe(probe_central_keygen);
	size_t pr = run_probe(probe_peripheral);
	size_t fi = run_probe(probe_central_finish);

	TC_PRINT("peak stack: central keygen %zu B, peripheral encaps %zu B, central decaps "
		 "%zu B\n",
		 kg, pr, fi);
	TC_PRINT("backend: PSA Crypto (volatile keys, no heap in sap_pq)\n");
}
