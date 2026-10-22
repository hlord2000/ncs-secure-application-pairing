# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
cmake_minimum_required(VERSION 3.20.0)
find_package(Zephyr REQUIRED HINTS $ENV{ZEPHYR_BASE})
project(bt_sap_bsim)
add_subdirectory(${ZEPHYR_BASE}/tests/bluetooth/common/testlib testlib)
add_subdirectory(${ZEPHYR_BASE}/tests/bsim/babblekit babblekit)
target_link_libraries(app PRIVATE testlib babblekit)
target_sources(app PRIVATE src/main.c)
zephyr_include_directories(
  ${BSIM_COMPONENTS_PATH}/libUtilv1/src
  ${BSIM_COMPONENTS_PATH}/libPhyComv1/src
)
target_include_directories(app PRIVATE
  ${ZEPHYR_NCS_SECURE_APPLICATION_PAIRING_MODULE_DIR}/tests/subsys/bluetooth/services/sap/transport/vectors
)
