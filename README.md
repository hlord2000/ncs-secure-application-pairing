# Secure Application Pairing Add-on for nRF Connect SDK

An application-layer protocol for BLE that authenticates via certificates.
SAP helps mitigate MITM attacks without user interaction by pre-provisioning
certificates at device production.

SAP v3 replaces the P-256 ECDH key exchange with a hybrid of ML-KEM-768
(FIPS 203) and X25519, so a recording of the pairing exchange stays safe from
a future quantum computer ("harvest now, decrypt later"). Application data is
encrypted with AES-256-GCM.

![SAP v2 P-256 ECDH compared with SAP v3 ML-KEM-768](doc/images/sap-ml-kem.png)

# Theory of Operation

Devices receive a private key, certificate signed by a user-generated CA, and this CA's public key.

```mermaid
sequenceDiagram
   participant C as Central
   participant P as Peripheral
   C->>P: CENTRAL_HELLO — nonce, X25519 key, ML-KEM-768 encapsulation key
   P->>C: PERIPHERAL_HELLO — nonce, X25519 key, ML-KEM-768 ciphertext
   Note over C,P: Both derive the hybrid secret, bound to the transcript with HKDF-SHA-256
   C->>P: CENTRAL_AUTH — encrypted certificate and transcript signature
   P->>C: PERIPHERAL_AUTH — encrypted certificate and transcript signature
   Note over C,P: Verify CA signatures, peer policy, and transcript signatures
   C->>P: CENTRAL_FINISHED
   P->>C: PERIPHERAL_FINISHED
   Note over C,P: Persist a 256-bit root key, then exchange AES-256-GCM records
```

The central generates the ML-KEM key pair and decapsulates; the battery-powered
peripheral only encapsulates. Certificates and transcript signatures still use
P-256 ECDSA: they only need to hold at pairing time, while the key exchange
must stay secret for as long as the traffic matters.

## Reconnecting without ML-KEM

After the first pairing, both sides keep a 256-bit root key in Zephyr Settings.
Later connections, including after a reboot, use a short symmetric handshake
(two 1-chunk messages each way) that derives fresh session keys from the root
key and new nonces, then ratchets the root key forward so old keys cannot be
recovered. The resumption ID changes every time. A full ML-KEM pairing runs
again after a configurable number of reconnects
(`CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS`) or on request.

## Transport

The ML-KEM hello messages (1,234 B and 1,138 B) are split into chunks with a
4-byte header, sized so each chunk fills one 251-byte LE data packet on 2M PHY
with an ATT MTU of 247.

## Crypto backend

All SAP v3 primitives go through PSA Crypto. On the nRF54L15 they run on the
CRACEN driver, whose ML-KEM support is experimental in nRF Connect SDK
v3.5.0-preview4. A wolfCrypt backend was built and measured first; the
comparison is in `doc/PQC_SPEC.md`.

## Measured on two nRF54L15 DKs

| | Central | Peripheral |
| --- | ---: | ---: |
| Full hybrid pairing | 333 ms | 236 ms |
| ML-KEM-768 work | keygen 7.1 ms, decaps 19.0 ms | encaps 9.6 ms |
| X25519 (hardware) | 1.1 ms + 1.0 ms | 1.1 ms + 1.0 ms |
| Reconnect from stored root key, no ML-KEM | 220 ms | 131 ms |
| Sample flash / RAM | 236 KB / 103 KB | 220 KB / 101 KB |

The two-board test also checks encrypted traffic, rejection of a tampered
AES-GCM tag, and reconnecting after both boards reset.

## Known limitations

- PSA ML-KEM is experimental in this SDK preview.
- The root key is stored unprotected in the settings backend; products should
  keep it in protected key storage.
- An unauthenticated resume rejection makes the sample central drop its stored
  key and redo a full pairing (a battery cost, not a downgrade).
- The sample central resumes with its first stored bond, so it supports one
  peripheral.
- This is not an independently reviewed protocol.

# Documentation

- `doc/PQC_SPEC.md`: SAP v3 wire format, key schedule, design choices and measurements
- `doc/libraries/bluetooth/services/sap-v2.rst`: the SAP v2 protocol it builds on
- `doc/building.rst` and `doc/testing.rst`: building the sample and running the tests

License
*******

Source files in this repository include SPDX license identifiers.

Most of the files in this repository are licensed under ``LicenseRef-Nordic-5-Clause``.
See the ``LICENSE`` file for the license text.
