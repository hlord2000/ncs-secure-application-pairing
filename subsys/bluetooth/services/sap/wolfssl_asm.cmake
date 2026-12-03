# Copyright (c) 2026 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
#
# Thumb-2 inline assembly for wolfCrypt on ARMv8-M mainline (nRF54L15 Cortex-M33).
# The wolfSSL module only adds these when it owns the settings file, so SAP adds
# them itself; wolfssl_user_settings.h enables WOLFSSL_ARMASM_THUMB2 to match.
# Usage: include(wolfssl_asm.cmake) then sap_wolfssl_asm_sources(<target>).

function(sap_wolfssl_asm_sources target)
  if(CONFIG_ARMV7_M_ARMV8_M_MAINLINE AND DEFINED ZEPHYR_WOLFSSL_MODULE_DIR)
    set(dir ${ZEPHYR_WOLFSSL_MODULE_DIR}/wolfcrypt/src/port/arm)
    target_sources(${target} PRIVATE
      ${dir}/thumb2-curve25519_c.c
      ${dir}/thumb2-mlkem-asm_c.c
      ${dir}/thumb2-sha256-asm_c.c
      ${dir}/thumb2-sha3-asm_c.c
      ${dir}/thumb2-aes-asm_c.c
    )
  endif()
endfunction()
