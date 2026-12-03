# Copyright (c) 2026 Nordic Semiconductor ASA
#
# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause

cmake_minimum_required(VERSION 3.20.0)

find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(bt_sap_pq_crypto)

set(SAP_DIR ${CMAKE_CURRENT_LIST_DIR}/../../../../../../subsys/bluetooth/services/sap)
target_sources(app PRIVATE
  src/main.c
  ${SAP_DIR}/sap_pq_crypto.c
  ${SAP_DIR}/sap_pq_store.c
)
zephyr_include_directories(${SAP_DIR})
include(${SAP_DIR}/wolfssl_asm.cmake)
sap_wolfssl_asm_sources(app)
