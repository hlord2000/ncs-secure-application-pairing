Building the SAP module
#######################

The west manifest pins nRF Connect SDK v3.5.0-preview4, the first release with
the CRACEN PSA ML-KEM driver that SAP v3 uses. It imports the SDK dependencies;
no SDK checkout is included in this module. Use the matching toolchain. The source snapshot and per-file SHA-256
digests are recorded in ``provenance.json``. Existing source license notices
and the Nordic five-clause license in ``LICENSE`` apply to the imported code.

Workspace setup
***************

From an empty parent workspace, using this local checkout as the manifest
repository (substitute its actual path)::

   west init -l /path/to/ncs-secure-application-pairing
   west update --narrow
   west zephyr-export

The module's logical name is ``ncs-secure-application-pairing``; its actual
folder name can differ.
When adding this checkout to an existing SDK workspace without a west
manifest entry, pass ``-DZEPHYR_EXTRA_MODULES=/path/to/this/checkout`` to CMake.
Use an SDK without another SAP implementation: the source development fork
already defines the same Kconfig symbols and library and must not be loaded
alongside this module.

Sample builds
*************

Set ``SAP_MODULE`` to the actual checkout path. From the west workspace::

   west build -b nrf54l15dk/nrf54l15/cpuapp --sysbuild \
     -d build/sap-central "$SAP_MODULE/samples/bluetooth/sap_demo" -- \
     -DEXTRA_CONF_FILE=central.conf
   west build -b nrf54l15dk/nrf54l15/cpuapp --sysbuild \
     -d build/sap-peripheral "$SAP_MODULE/samples/bluetooth/sap_demo" -- \
     -DEXTRA_CONF_FILE=peripheral.conf

``nrf52840dk/nrf52840`` is also an integration platform. The sample metadata
lists other supported targets. For multiple peripherals, set a distinct
``CONFIG_SAMPLE_BT_SAP_PERIPHERAL_ID`` from 1 through 4 in each build.
The embedded demo identities and vector scalars are public test material;
use product provisioning and secure key storage for real deployments.

Transport tests and vectors
**************************

Run the native transport suite without hardware::

   west build -b native_sim/native/64 -d build/sap-transport \
     "$SAP_MODULE/tests/subsys/bluetooth/services/sap/transport"
   build/sap-transport/zephyr/zephyr.exe

The independent deterministic fixtures can be regenerated with uv::

   uv run --no-project --with 'cryptography>=43' \
     "$SAP_MODULE/tests/subsys/bluetooth/services/sap/transport/vectors/generate.py"

The generator rewrites the adjacent ``sap-v2.json`` and ``sap-v2.h``; an
unchanged diff verifies reproducibility. Tests cover replay, confirmation,
encrypted identity records, directional keys, failure cleanup and counters.
The SAP v2 protocol is specified in
``doc/libraries/bluetooth/services/sap-v2.rst`` and SAP v3 (post-quantum) in
``doc/PQC_SPEC.md``. Each version rejects peers of other versions. Both endpoints must be upgraded together. Independent crypto review
and on-target validation remain necessary before production use.

PQ crypto tests
***************

The SAP v3 crypto tests need PSA ML-KEM from the CRACEN driver, so they run on
the nRF54L15 DK only::

   west build -b nrf54l15dk/nrf54l15/cpuapp -d build/sap-pq-crypto \
     "$SAP_MODULE/tests/subsys/bluetooth/services/sap/pq_crypto"
   west flash -d build/sap-pq-crypto
