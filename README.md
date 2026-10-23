# Secure Application Pairing Add-on for nRF Connect SDK

An application-layer protocol for BLE that authenticates via certificates.
SAP helps mitigate MITM attacks without user interaction by pre-provisioning
certificates at device production.

# Theory of Operation

Devices receive a private key, certificate signed by a user-generated CA, and this CA's public key.

```mermaid
sequenceDiagram
   participant C as Central
   participant P as Peripheral
   C->>P: CENTRAL_HELLO
   P->>C: PERIPHERAL_HELLO
   Note over C,P: Fresh nonces and ephemeral P-256 keys establish session context
   C->>P: CENTRAL_AUTH — encrypted certificate and transcript signature
   P->>C: PERIPHERAL_AUTH — encrypted certificate and transcript signature
   Note over C,P: Verify CA signatures, peer policy, and transcript signatures
   C->>P: CENTRAL_FINISHED
   P->>C: PERIPHERAL_FINISHED
   Note over C,P: Authorize locally after the required Finished processing
```

License
*******

Source files in this repository include SPDX license identifiers.

Most of the files in this repository are licensed under ``LicenseRef-Nordic-5-Clause``.
See the ``LICENSE`` file for the license text.
