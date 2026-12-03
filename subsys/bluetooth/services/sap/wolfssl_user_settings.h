/*
 * Copyright (c) 2026 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

/*
 * wolfCrypt-only configuration for SAP v3 (hybrid X25519 + ML-KEM-768).
 * Selected with CONFIG_WOLFSSL_SETTINGS_FILE="wolfssl_user_settings.h".
 *
 * Goals: smallest flash, no heap (WOLFSSL_NO_MALLOC), bounded stack, no TLS.
 */

#ifndef SAP_WOLFSSL_USER_SETTINGS_H__
#define SAP_WOLFSSL_USER_SETTINGS_H__

#ifdef __cplusplus
extern "C" {
#endif

/* Platform. Needs CONFIG_WOLFSSL_NO_HAVE_MIN_MAX=y (wolfCrypt uses its own min/max). */
#ifndef WOLFSSL_ZEPHYR
#define WOLFSSL_ZEPHYR
#endif
#define WOLFCRYPT_ONLY
#define WOLFSSL_USER_IO
#define NO_FILESYSTEM
#define NO_WRITEV
#define NO_MAIN_DRIVER
#define NO_DEV_RANDOM
#define NO_ERROR_STRINGS
#define WOLFSSL_IGNORE_FILE_WARN
#define SIZEOF_LONG_LONG 8
#define WOLFSSL_GENERAL_ALIGNMENT 4
#define WOLFSSL_NO_MALLOC
/* Thumb-2 inline assembly on ARMv8-M mainline (sources added by wolfssl_asm.cmake). */
#if defined(CONFIG_ARMV7_M_ARMV8_M_MAINLINE)
#define WOLFSSL_ARMASM
#define WOLFSSL_ARMASM_THUMB2
#define WOLFSSL_ARMASM_INLINE
#define WOLFSSL_ARMASM_NO_NEON
#define WOLFSSL_ARMASM_NO_HW_CRYPTO
#define WOLFSSL_NO_HASH_RAW
#else
#define WOLFSSL_NO_ASM
#endif
#define TFM_TIMING_RESISTANT
#define WC_NO_HARDEN_WARNING

/* RNG: CRACEN TRNG through PSA, no wolfCrypt DRBG. */
extern int sap_pq_rand_block(unsigned char *output, unsigned int sz);
#define CUSTOM_RAND_GENERATE_BLOCK sap_pq_rand_block
#define CUSTOM_RAND_TYPE unsigned int

/* Hash / KDF */
#define HAVE_HKDF
#define NO_SHA
#define NO_MD5
#define NO_MD4
#define NO_OLD_TLS
#define WOLFSSL_NO_SHA512
#undef WOLFSSL_SHA512
#undef WOLFSSL_SHA384
#define WOLFSSL_SHA3
#define WOLFSSL_SHA3_SMALL
#define WOLFSSL_SHAKE128
#define WOLFSSL_SHAKE256

/* AES-256-GCM only */
#define HAVE_AESGCM
#define GCM_TABLE_4BIT
#define WOLFSSL_AES_256
#define NO_AES_128
#define NO_AES_192
#define NO_AES_CBC
#define NO_DES3
#define NO_RC4

/* X25519 (no Ed25519) */
#define HAVE_CURVE25519

/* ML-KEM-768 (FIPS 203), small memory, static key objects. */
#define WOLFSSL_HAVE_MLKEM
#define WOLFSSL_WC_MLKEM
#define WOLFSSL_NO_ML_KEM_512
#define WOLFSSL_NO_ML_KEM_1024
#define WOLFSSL_MLKEM_NO_LARGE_CODE
#define WOLFSSL_MLKEM_SMALL
#define WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM
#define WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM

/* Everything else off */
#define NO_RSA
#define NO_DH
#define NO_DSA
#define NO_PSK
#define NO_PWDBASED
#define NO_ASN
#define NO_CERTS
#define NO_CODING
#define NO_SIG_WRAPPER
#define NO_HMAC_SHA224
#undef HAVE_ECC
#undef HAVE_CHACHA
#undef HAVE_POLY1305
#define NO_SESSION_CACHE
#define WC_NO_RNG_SIMPLE

#ifdef __cplusplus
}
#endif

#endif /* SAP_WOLFSSL_USER_SETTINGS_H__ */
