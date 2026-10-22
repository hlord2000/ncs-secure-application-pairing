Security and protocol tests
###########################

The test metadata uses Zephyr's ``tests.yaml`` convention. Set ``SAP_MODULE``
to this module's actual checkout path. Build from the west workspace configured
with this module; see ``building.rst`` for the manifest and toolchain setup.

native_sim
**********

Run with Twister::

   west twister -T "$SAP_MODULE/tests/subsys/bluetooth/services/sap/transport" \
     -p native_sim/native/64

Or build and execute directly::

   west build -b native_sim/native/64 -d build/sap-transport \
     "$SAP_MODULE/tests/subsys/bluetooth/services/sap/transport"
   build/sap-transport/zephyr/zephyr.exe

The original 15 transport/security tests preserve the local SAP v2 regression
coverage. Two additional wire-contract tests pin the protocol and certificate
versions, field sizes/offsets, message discriminants, service UUID and MTU
formula to literal interoperability values. The independent Python fixture
generator uses deterministic public test keys and validates the full wire
records against the C/PSA implementation.

BabbleSim
*********

Enable the SDK's pinned BabbleSim dependencies in your own west workspace and
build its host tools (requires the host's 32-bit development libraries)::

   west config manifest.group-filter -- +babblesim
   west update
   export BSIM_OUT_PATH="$PWD/tools/bsim"
   export BSIM_COMPONENTS_PATH="$BSIM_OUT_PATH/components"
   make -C "$BSIM_OUT_PATH" -j2 everything

Run the two-device suite with Twister's BabbleSim harness::

   west twister -T "$SAP_MODULE/tests/bsim/bluetooth/sap" \
     -p nrf52_bsim/native --fixture bsim_multi_test

Or build and run directly::

   west build -b nrf52_bsim/native -d build/sap-bsim \
     "$SAP_MODULE/tests/bsim/bluetooth/sap"
   export SAP_BSIM_EXE="$PWD/build/sap-bsim/zephyr/zephyr.exe"
   bash "$SAP_MODULE/tests/bsim/bluetooth/sap/tests_scripts/security.sh"

Seven simulations each run a central and peripheral with the real SAP public
API, PSA implementation, Bluetooth Host, controller and simulated radio.
The test adapter transports SAP frames using ATT writes in both directions;
it does not test the demo application's write/notification adapter.
Backchannels synchronize test phases only and never deliver SAP frames.
Each role has a bounded progress check, and every process has a wall-clock
timeout. Both roles must report success for each scenario.

.. list-table:: Radio scenarios
   :header-rows: 1

   * - Scenario
     - Required behavior
   * - success
     - Six ordered, correctly sized v2 handshake records; no authentication or
       application send before Finished; protected GATT access opens only after
       confirmation; exact bidirectional authenticated payloads.
   * - replay
     - Replaying a previously accepted encrypted application record fails the
       receiving session, delivers no second payload and closes protected access.
   * - reflection
     - Reflecting the receiver's own encrypted record back to it fails, checking
       directional key separation; no extra payload and protected access closes.
   * - bad_finished
     - A corrupted central Finished tag never authenticates either peer or opens
       application access; the receiver fails closed.
   * - downgrade
     - A wire-version-1 hello is rejected without fallback or authorization.
   * - early_secure
     - An application record before authentication fails closed without delivery.
   * - wrong_group
     - Validly signed credentials outside the configured group fail authorization.

The native suite additionally checks authentication replay across resets/peers,
invalid/reflected/duplicate/out-of-order Finished records, malformed input,
credential/signature/hello tampering, send-failure key cleanup, callback reentry,
identity confidentiality, v1 recording rejection and application counter
exhaustion. Simulated tests do not replace independent cryptographic review
or validation on the intended hardware.
