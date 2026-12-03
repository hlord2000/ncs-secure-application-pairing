#
# Copyright (c) 2026 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
#

zephyr_include_directories(${CMAKE_CURRENT_SOURCE_DIR})

include(${CMAKE_CURRENT_SOURCE_DIR}/wolfssl_asm.cmake)

zephyr_library()
zephyr_library_sources(
  sap_crypto.c
  sap_gatt_frag.c
  sap_pq_crypto.c
  sap_pq_store.c
  sap_service.c
)
sap_wolfssl_asm_sources(${ZEPHYR_CURRENT_LIBRARY})
