#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
set -euo pipefail
: "${ZEPHYR_BASE:?Set ZEPHYR_BASE}"
: "${BSIM_OUT_PATH:?Set BSIM_OUT_PATH}"
source "${ZEPHYR_BASE}/tests/bsim/sh_common.source"
test_exe="${SAP_BSIM_EXE:-${BSIM_OUT_PATH}/bin/bs_${BOARD_TS}_sap_security}"
cd "${BSIM_OUT_PATH}/bin"
for scenario in success replay reflection bad_finished downgrade early_secure wrong_group; do
  _process_ids=""
  simulation_id="sap_security_${scenario}_${$}"
  Execute "$test_exe" -v=2 -s="$simulation_id" -d=0 -rs=23 \
    -testid="${scenario}_central"
  Execute "$test_exe" -v=2 -s="$simulation_id" -d=1 -rs=6 \
    -testid="${scenario}_peripheral"
  Execute ./bs_2G4_phy_v1 -v=2 -s="$simulation_id" -D=2 -sim_length=15e6 "$@"
  wait_for_background_jobs
done
