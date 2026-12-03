# Post-Quantum Cryptography (PQC) Specification for SAP over BLE GATT (`SAP v3`)

**Target Platform:** Nordic Semiconductor nRF54L15 (`nrf54l15dk/nrf54l15/cpuapp`, Arm Cortex-M33 @ 128 MHz, 1.5 MB RRAM, 256 KB RAM, CRACEN hardware crypto)  
**Branch:** `pqc` (`ncs-secure-application-pairing`)  
**Transport:** Pure BLE GATT (chunked over `BT_UUID_SAP_AUTH`, `BT_UUID_SAP_SECURE_TX`, `BT_UUID_SAP_SECURE_RX`)  
**Crypto Suite:** wolfCrypt v5.9.4-stable (`ML-KEM-768` FIPS 203 + `X25519` + `HKDF-SHA256` + `AES-256-GCM`) + Nordic PSA Crypto (`ECDSA-P256` identity certificates + CRACEN TRNG)

---

## 1. Executive Summary

This specification defines **SAP v3**, a post-quantum upgrade to Nordic's Secure Application Pairing (`ncs-secure-application-pairing`) library operating strictly at the BLE GATT application layer. SAP v3 protects BLE application sessions against **Harvest-Now, Decrypt-Later (HNDL)** adversaries without sacrificing coin-cell battery life on nRF54L15 peripherals:

1. **Hybrid Post-Quantum Initial Pairing:** Replaces SAP v2's classical P-256 ECDH with a hybrid **X25519 + FIPS 203 ML-KEM-768** key establishment combined via an X-Wing-style dual-PRF HKDF-SHA256 combiner bound to the full handshake transcript. The central performs `ML-KEM-768.KeyGen` and `Decaps`, while the battery-powered peripheral performs only `Encaps`.
2. **128-Bit Post-Quantum Symmetric Security:** Upgrades handshake and application record encryption from AES-128-GCM to **AES-256-GCM**, preserving 128-bit post-quantum confidentiality against Grover's algorithm with zero per-packet PQC overhead beyond the standard 16-byte GCM tag.
3. **Battery-Optimized Persistent Root-Key Reconnect Ratchet:** Persists a 256-bit post-quantum root key (`RK`) in Zephyr Settings/NVS. Routine reconnects (including across device reboots) execute a **4-message symmetric HKDF ratchet handshake** with **zero ML-KEM or X25519 radio/CPU cost**, rotating `RK` forward on every session for forward secrecy and rotating the resumption ID (`rid`) to prevent passive tracking.
4. **Pure GATT Chunked Framing:** Adds a lightweight 4-byte GATT fragmentation layer tuned for **BLE 2M PHY + DLE 251 B + ATT MTU ≥ 247 B** (`4 B L2CAP + 3 B ATT + 4 B frag + 240 B payload = 251 B` exact — zero L2CAP fragmentation).
5. **Crypto backend: PSA Crypto (CRACEN) — current.** All SAP v3 primitives (ML-KEM-768, X25519, SHA-256, HMAC/HKDF, AES-256-GCM) go through PSA Crypto, served on nRF54L15 by Nordic's CRACEN driver (`PSA_WANT_ALG_ML_KEM`, experimental in NCS 3.5.0-preview4). PSA key material uses static key slots (no mbed TLS heap), and handshake crypto runs on a 20 KB SAP RX thread, off the BLE RX thread. The first implementation used wolfCrypt v5.9.4-stable; its measurements are kept below (§3.5, §6, §8.1, §8.2) for comparison, and §3.6 / §8.3 give the PSA results. The switch changed no wire format or key schedule (HKDF outputs are identical; RFC 5869 vectors pass on both), so bonds made under wolfCrypt should resume under PSA; that case was not exercised on hardware (both boards were erased).

---

## 2. Existing SAP v2 Architecture Audit

Before upgrading, the baseline `ncs-secure-application-pairing` (`SAP_VERSION = 2`) architecture on `nrf54l15dk/nrf54l15/cpuapp` was audited:

| Aspect | SAP v2 Baseline |
| --- | --- |
| **GATT Service** | `7a18e2d1-3bd2-4f31-8c4b-b6c5b8f7a001` (`BT_UUID_SAP_SERVICE`) |
| **Characteristics** | `AUTH` (`...a002`, Write Without Resp + Notify), `SECURE_TX` (`...a003`, Notify), `SECURE_RX` (`...a004`, Write Without Resp) |
| **Key Exchange** | Ephemeral P-256 ECDH (65 B uncompressed SEC1 public keys) |
| **Authentication** | Mutual CA-signed 133 B P-256 ECDSA certificates (encrypted in `CA`/`PA`) + transcript signatures |
| **AEAD** | AES-128-GCM (16 B key, 12 B nonce = 6 B base ‖ 6 B LE counter, 16 B tag) |
| **Framing** | Unfragmented single-ATT-PDU frames (max 215 B; requires ATT MTU ≥ 218 B; demo uses 283 B) |
| **Reconnect** | Full 6-message handshake on every connection (no persistent root key or resumption) |
| **Baseline Build (Peripheral)** | FLASH `189,776 B` (12.16%), RAM `51,308 B` (19.57%) (`text=187440 data=2316 bss=49008`) |
| **Baseline Build (Central)** | FLASH `204,788 B` (13.12%), RAM `53,372 B` (20.36%) (`text=202664 data=2116 bss=51269`) |

---

## 3. Cryptographic Library & Protocol Evaluation

We evaluated four architectures for bringing FIPS 203 ML-KEM-768 to nRF54L15 over BLE GATT:

### 3.1 Option A: wolfCrypt v5.9.4-stable + Nordic PSA Crypto *(Selected & Integrated)*
- **What it is:** Integrate `wolfSSL/wolfssl` (`v5.9.4-stable`, commit `3c5eead4`) as a Zephyr module in **wolfCrypt-only mode** (`WOLFCRYPT_ONLY`, `WOLFSSL_NO_MALLOC`) providing FIPS 203 ML-KEM-768, X25519, HKDF-SHA256, SHA-256, and AES-256-GCM; keep Nordic PSA Crypto for existing P-256 ECDSA certificate verification/signing and CRACEN TRNG (`CUSTOM_RAND_GENERATE_BLOCK` → `psa_generate_random`).
- **Advantages:**
  - **FIPS 203 compliant ML-KEM-768** out of the box, actively maintained, with commercial FIPS 140-3 certification path.
  - **`WOLFSSL_NO_MALLOC` + small-memory ML-KEM macros** allow deterministic static memory layout with zero dynamic heap fragmentation.
  - **Unified C API** for ML-KEM-768 + X25519 + HKDF-SHA256 + AES-256-GCM with clean Zephyr module support (`zephyr/module.yml`).
  - **Preserves SAP's compact 133 B certificates** and exact state machine semantics without TLS record bloat.
- **Trade-offs:**
  - Duplicates software AES-GCM and SHA-256 alongside Nordic's CRACEN/PSA stack (adds Flash footprint; exact measured delta in Section 8).
  - Software AES-GCM/SHA-256 in wolfCrypt does not use nRF54L15's CRACEN hardware accelerator unless PSA-backed, though BLE GATT throughput (≤ 1.3 Mbps) is radio-bound rather than AES-bound.
  - GPLv3 / commercial dual license requires licensing consideration for proprietary products.

### 3.2 Option B: Full wolfSSL TLS 1.3 (`X25519MLKEM768`) over GATT *(Evaluated, Not Selected)*
- **Advantages:** Standard IETF RFC 8446 + `draft-ietf-tls-ecdhe-mlkem` wire protocol; interoperable with standard TLS 1.3 servers/mobile stacks without custom protocol auditing.
- **Trade-offs on nRF54L15 BLE GATT:**
  - **Wire bloat:** X.509 ASN.1/DER mutual certificates + TLS 1.3 handshake records + extensions add 1.5–3 KB of extra GATT traffic compared to SAP's compact 133 B certificates.
  - **Memory & Flash overhead:** Full `libwolfssl` TLS 1.3 state machine, ASN.1 parser, and I/O buffers typically add +60–100 KB Flash and significant dynamic heap per session.
  - **Battery reconnect mismatch:** TLS 1.3 PSK resumption (`NewSessionTicket`) is heavier to persist/manage on NVS and does not natively provide SAP's ultra-compact 4-packet symmetric ratchet with 1-step lost-ACK recovery (`RK_prev`).

### 3.3 Option C: Standalone `mlkem-native` + Nordic PSA Crypto *(Alternative for Production Footprint)*
- **Advantages:**
  - `mlkem-native` (PQCP) is Apache-2.0/MIT/ISC licensed, formally verified (CBMC/HOL-Light), and has Cortex-M33/M4 assembly optimizations with minimal Flash (~15–25 KB) and stack.
  - Reuses Nordic PSA Crypto / CRACEN hardware acceleration for X25519, SHA-256, HKDF, AES-256-GCM, and ECDSA — **zero duplicate symmetric crypto** in Flash.
- **Trade-offs:**
  - Requires custom Zephyr CMake/module packaging and manual integration with PSA RNG/HKDF.
  - No commercial FIPS 140-3 validated module path today (unlike wolfCrypt).

### 3.4 Option D: NCS 3.5-preview4 Experimental Oberon PSA ML-KEM *(Deprecated driver; superseded by the CRACEN driver, see §3.6)*
- Inspection of `modules/crypto/oberon-psa-crypto/drivers/oberon/oberon_ml_kem.c` in NCS v3.5.0-preview4 reveals that while `PSA_NEED_OBERON_ML_KEM_768` (`ocrypto_ml_kem768`) is present in the tree, line 12 explicitly states:
  > `/* This driver implementation of ML-KEM is deprecated. */`
- Therefore, Nordic's built-in Oberon PSA ML-KEM driver is transitional and not suitable as a stable target today; once Nordic ships a non-deprecated PSA Crypto ML-KEM driver, SAP's `sap_pq_crypto.h` abstraction allows swapping the backend with zero wire-protocol changes.

### 3.5 Decision Summary & Empirical Verdict
For branch `pqc`, **Option A (wolfCrypt v5.9.4-stable + Thumb-2 ASM + PSA ECDSA/TRNG)** is integrated behind `sap_pq_crypto.h`. Real nRF54L15 measurements confirm the trade-off verdict:
- **Flash cost is modest:** `+50.4 KB` (Peripheral) / `+51.3 KB` (Central) total Flash delta — using only **15.4%–16.4%** of nRF54L15's 1.5 MB RRAM.
- **CPU performance is excellent:** With `WOLFSSL_ARMASM_THUMB2` (+6 KB Flash), ML-KEM-768 takes **6.09 ms KeyGen / 6.73 ms Encaps / 8.47 ms Decaps** and X25519 takes **4.97 ms KeyGen / 4.86 ms DH** — **16.6 ms total hybrid crypto** on the battery-powered Peripheral.
- **Zero heap fragmentation:** `WOLFSSL_NO_MALLOC` keeps crypto heap at **0 B**, with deterministic static `.bss` (`+8.6 KB` for key objects) and peak stack **≤ 6,856 B** (cleanly inside the 8 KB SAP worker thread).
- **Production migration path:** If a future product requires minimal Flash (eliminating duplicate AES-GCM/SHA-256) or Apache-2.0/MIT licensing, swapping `sap_pq_crypto.c` to `mlkem-native` + Nordic PSA Crypto (or Nordic's future non-deprecated PSA ML-KEM driver) requires **zero changes** to the SAP v3 wire protocol or GATT layer.

### 3.6 Current backend: PSA Crypto with the CRACEN ML-KEM driver *(Selected, 2026-12-03)*
NCS 3.5.0-preview4 also ships a CRACEN PSA driver for ML-KEM (`nrf_security/src/drivers/cracen/cracenpsa/src/internal/ml_kem/`), which replaces the deprecated Oberon one. `sap_pq_crypto.c` now uses PSA for every primitive and wolfSSL is removed from the build and from `west.yml`.

| nRF54L15 (on target) | PSA / CRACEN (current) | wolfCrypt + Thumb-2 (previous) |
| --- | ---: | ---: |
| ML-KEM-768 KeyGen (generate + export `ek`) | 7.1–7.6 ms | 6.1 ms |
| ML-KEM-768 Encaps (peripheral) | 9.6–9.9 ms | 6.7 ms |
| ML-KEM-768 Decaps (central) | 19.0–19.7 ms | 8.5 ms |
| X25519 KeyGen / DH | 1.1 / 1.0 ms | 5.0 / 4.9 ms |
| Peak handshake stack (central decaps) | 14,840 B | 6,856 B |
| Third-party crypto library flash | 0 (PSA already linked for ECDSA) | ~54 KB |

Notes:
- CRACEN stores an ML-KEM key pair as its 64-byte `(d || z)` seed. `psa_generate_key()` takes ~0.2 ms and the K-PKE key generation runs when `ek` is exported; decapsulation re-expands the seed, which is why it is the slowest step.
- Required configuration (selected by `BT_SAP`): `PSA_WANT_ALG_ML_KEM`, `PSA_WANT_ML_KEM_KEY_SIZE_768`, `PSA_WANT_KEY_TYPE_ML_KEM_KEY_PAIR_GENERATE`/`_EXPORT`, `PSA_WANT_KEY_TYPE_ML_KEM_PUBLIC_KEY`, and **all of** `PSA_WANT_ALG_SHA3_256`, `SHA3_512`, `SHAKE128`, `SHAKE256` (without them the CRACEN ML-KEM driver is not built and the link fails). Exporting `ek` needs `..._KEY_PAIR_EXPORT`.
- CRACEN does not check the `ek` modulus on import; `psa_encapsulate()` performs the FIPS 203 §7.2 check, so an invalid `ek` fails there.
- Key storage: the 1,184-byte ML-KEM public key does not fit the 512-byte mbed TLS heap the Bluetooth build enabled (`PSA_ERROR_INSUFFICIENT_MEMORY` on import). The sample uses `CONFIG_MBEDTLS_PSA_STATIC_KEY_SLOTS=y` with 12 slots and no mbed TLS heap (+~12.7 KB RAM).
- HKDF-SHA-256 is built on PSA HMAC (RFC 5869 test cases 1 and 3 pass on target), so labels and outputs are unchanged.
- ML-KEM is marked experimental in this NCS preview; production use should wait for Nordic to mark it stable.

---

## 4. Normative SAP v3 Cryptographic Protocol

### 4.1 Version & Anti-Downgrade Policy
- `SAP_VERSION` is **`3U`**.
- Every handshake and application frame carries `version = 0x03` in byte 0.
- Any frame with `version != 0x03` (including SAP v1 or v2 frames) is **immediately rejected**, closing the session in `BT_SAP_STATE_FAILED`. There is no version negotiation and no downgrade path.
- `SAP_CERT_VERSION` remains `1U` (133 B CA-signed P-256 ECDSA certificate: 69 B body + 64 B raw `r‖s` signature).

### 4.2 Message Types & Sizes

| Code | Name | Mode | Direction | Payload Layout | Total Bytes | GATT Chunks (MTU ≥ 247) |
| ---: | --- | --- | --- | --- | ---: | ---: |
| `0x03` | `CH` (`CENTRAL_HELLO`) | Full | C → P | `03 03 ‖ Nc(16) ‖ X25519_c(32) ‖ ek_mlkem768(1184)` | **1234** | **6** |
| `0x04` | `PH` (`PERIPHERAL_HELLO`) | Full | P → C | `03 04 ‖ Np(16) ‖ X25519_p(32) ‖ ct_mlkem768(1088)` | **1138** | **5** |
| `0x01` | `CA` (`CENTRAL_AUTH`) | Full | C → P | `03 01 ‖ AES256GCM(certC(133) ‖ sigC(64))` | **215** | **1** |
| `0x02` | `PA` (`PERIPHERAL_AUTH`) | Full | P → C | `03 02 ‖ AES256GCM(certP(133) ‖ sigP(64))` | **215** | **1** |
| `0x05` | `CF` (`CENTRAL_FINISHED`) | Full | C → P | `03 05 ‖ AES256GCM(empty)` | **18** | **1** |
| `0x06` | `PF` (`PERIPHERAL_FINISHED`) | Full | P → C | `03 06 ‖ AES256GCM(empty)` | **18** | **1** |
| `0x07` | `RC` (`RESUME_CLIENT`) | Resume | C → P | `03 07 ‖ rid(16) ‖ epoch_le(4) ‖ Nc(16)` | **38** | **1** |
| `0x08` | `RP` (`RESUME_PERIPHERAL`) | Resume | P → C | `03 08 ‖ Np(16)` | **18** | **1** |
| `0x09` | `RF_C` (`RESUME_FIN_C`) | Resume | C → P | `03 09 ‖ AES256GCM(empty)` | **18** | **1** |
| `0x0A` | `RF_P` (`RESUME_FIN_P`) | Resume | P → C | `03 0A ‖ AES256GCM(empty)` | **18** | **1** |
| `0x0B` | `RR` (`RESUME_REJECT`) | Resume | P → C | `03 0B ‖ reason(1)` | **3** | **1** |
| `0x0C` | `REKEY_REQ` | Control | C ↔ P | `03 0C ‖ flags(1)` (sent inside encrypted app channel or auth ctrl) | **3** | **1** |

*Note: All integers are little-endian unless noted. ASCII domain labels exclude NUL terminators.*

### 4.3 Full Hybrid Handshake (X25519 + ML-KEM-768)

#### Role Asymmetry (Battery Optimization)
- **Central:** Generates ephemeral `X25519` key pair and `ML-KEM-768` key pair (`ek`, `dk`); sends `CH`; upon receiving `PH`, runs `X25519` DH and `ML-KEM-768.Decaps(dk, ct)`.
- **Peripheral:** Upon receiving `CH`, validates `ek`, generates ephemeral `X25519` key pair, runs `X25519` DH and `ML-KEM-768.Encaps(ek) → (ct, ss_mlkem)`, sends `PH`. Peripheral never performs ML-KEM key generation or decapsulation.

#### Mandatory Cryptographic Input Validation
1. **X25519 Contributory Check (RFC 7748 §6.1):** Both peers **MUST** reject an all-zero 32-byte X25519 shared secret (`ss_x25519 == 0^32`) and fail the session.
2. **ML-KEM-768 Encapsulation Key Check (FIPS 203 §7.2):** Peripheral **MUST** validate that all 12-bit coefficients of `ek` are strictly `< 3329` (performed by wolfCrypt `wc_MlKemKey_DecodePublicKey`). Invalid `ek` fails the session immediately.
3. **Implicit Rejection (FIPS 203 §7.3):** Central's `Decaps` uses FIPS 203 implicit rejection; a tampered `ct` yields a pseudorandom `ss_mlkem` that causes `CA`/`PA`/`CF`/`PF` AEAD verification to fail closed.

#### Transcript & Hybrid Combiner (X-Wing Style)
```text
T0 = SHA-256("SAP3" || CH[1234] || PH[1138])

IKM = ss_x25519[32] || ss_mlkem[32]     (64 bytes)
PRK = HKDF-Extract(salt = T0[32], IKM = IKM[64])
```
Because `T0` commits to `Nc`, `Np`, `X25519_c`, `X25519_p`, `ek_mlkem768`, and `ct_mlkem768`, hashing `T0` as the HKDF-Extract salt binds both classical and PQ public inputs into `PRK`, providing an IND-CCA2-preserving dual-PRF hybrid combiner.

#### Stage Key Derivation (`M`)
For every handshake and application stage `s` (1 byte), transcript hash `TH` (32 bytes), and output length `L`:
```text
M(PRK, s, TH, L) = HKDF-Expand(
    PRK  = PRK[32],
    info = "SAP3" || s[1] || TH[32],
    len  = L)
```
- **Handshake AEAD (`CA`, `PA`, `CF`, `PF`):** `L = 44` bytes → `aes256_key = M[0:32]`, `nonce = M[32:44]`.  
  `AAD = 0x03 || msg_type[1] || TH[32]` (34 bytes).
  - `CA`: `s = 0x01`, `TH = T0`
  - `PA`: `s = 0x02`, `TH = TC`
  - `CF`: `s = 0x05`, `TH = TP`
  - `PF`: `s = 0x06`, `TH = TP`

#### Signatures & Transcript Progression
```text
sigC   = ECDSA-P256-SHA256(idC, "SAP3 central" || T0 || certC[133])
plainC = certC[133] || sigC[64]
TC     = SHA-256(T0 || plainC[197])

sigP   = ECDSA-P256-SHA256(idP, "SAP3 peripheral" || TC || certP[133])
plainP = certP[133] || sigP[64]
TP     = SHA-256(TC || plainP[197])
```

#### Application Traffic Keys (AES-256-GCM)
`L = 38` bytes → `aes256_key = M[0:32]`, `nonce_base = M[32:38]`.
- Central → Peripheral: `s = 0x80`, `TH = TP`
- Peripheral → Central: `s = 0x81`, `TH = TP`

Application record wire format (unchanged header layout, upgraded version & 256-bit key):
```text
header[8] = 0x03 || app_msg_type[1] || counter_le[6]
nonce[12] = directional_nonce_base[6] || counter_le[6]
record    = header[8] || AES-256-GCM(key[32], nonce[12], plaintext, AAD = header[8])
```
Each direction starts at `counter = 0`, accepts only its exact next monotonic counter (`counter_max = 2^48 - 1`), and fails the session closed on any tag failure, replay, or counter mismatch.

---

### 4.4 Persistent Root Key & Battery-Optimized Fast Symmetric Ratchet

#### Initial Root Key Derivation & Persistence
Upon completing a Full Hybrid Handshake (after verifying `CF`/`PF`), both peers derive the initial 256-bit post-quantum root key `RK_0` using stage `0x90` and persist it in Zephyr Settings/ZMS (on nRF54L15 RRAM under `"sap_pq/<slot>"`):
```text
RK_0    = M(PRK, 0x90, TP, 32) = HKDF-Expand(PRK, info = "SAP3" || 0x90 || TP[32], len = 32)
peer_id = SHA-256(peer_cert[133])          // 32-byte peer identifier
epoch   = 0
```
Persisted bond record (`struct sap_pq_bond` in `sap_pq_store.h`):
- `peer_id[32]` (`SHA-256(peer_cert)`)
- `rk[32]`, `epoch` (`uint32_t`)
- `rk_prev[32]`, `has_prev` (`uint8_t`) — *Peripheral 1-step recovery slot (`rid` values are cached in RAM, never persisted)*

*Production note:* In this reference implementation, `rk` is stored in Zephyr Settings/ZMS on RRAM; production devices should wrap or store `rk` in nRF54L15 KMU / protected storage.

#### Rotating Resumption Identifier (`rid`)
For any root key `RK_e`, its resumption identifier is:
```text
rid(RK_e) = HKDF(IKM = RK_e, salt = empty, info = "SAP3 rid", len = 16)
```
Because `RK_e` ratchets on every resumed session, `rid` **rotates on every reconnect**, preventing passive over-the-air linkability across connections.

#### Fast Symmetric Resume Handshake (Zero ML-KEM / Zero X25519)
When Central reconnects to a peer with a stored `(RK_e, epoch)` and `epoch < CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS` (and no on-demand PQ rekey is pending):

1. **Central → Peripheral (`RC`, 38 B, 1 chunk):**  
   `03 07 || rid(RK_e)[16] || epoch_le[4] || Nc[16]`
2. **Peripheral lookup (`sap_pq_store_find_rid`):**
   - Searches stored bonds for `(rid == rid(rk) && epoch == bond.epoch)` **OR** `(has_prev && rid == rid(rk_prev) && epoch == bond.epoch - 1)` (1-step recovery if previous `RF_P` was lost in transit).
   - Enforces `epoch < CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS`.
   - If not found or expired: Peripheral sends `RR` (`03 0B || reason`), and Central **falls back upward** to a Full Hybrid X25519 + ML-KEM-768 handshake (`CH`).
3. **Peripheral → Central (`RP`, 18 B, 1 chunk):**  
   `03 08 || Np[16]`
4. **Resume Key Schedule:**
   ```text
   TR      = SHA-256("SAP3-res" || RC[38] || RP[18])
   PRK_res = HKDF-Extract(salt = TR[32], IKM = RK_matched[32])
   ```
   Stage derivation reuses the exact same `M(PRK_res, s, TR, L) = HKDF-Expand(PRK_res, "SAP3" || s[1] || TR[32], L)`:
   - `RF_C` key/nonce: `M(PRK_res, 0x09, TR, 44)`, `AAD = 0x03 || 0x09 || TR`
   - `RF_P` key/nonce: `M(PRK_res, 0x0A, TR, 44)`, `AAD = 0x03 || 0x0A || TR`
   - App C→P key/base: `M(PRK_res, 0x80, TR, 38)`
   - App P→C key/base: `M(PRK_res, 0x81, TR, 38)`
5. **Key Confirmation & Forward-Secret Ratchet:**
   - Central sends `RF_C` (`03 09 || AES256GCM(empty)`).
   - Peripheral verifies `RF_C`. On success:
     - If `RC` matched `rid(rk)` at epoch `e`: Peripheral calls `sap_pq_bond_advance(keep_prev=true)`, saving `rk_prev = RK_e`, ratcheting `rk = HKDF(IKM = RK_e, salt = empty, info = "SAP3 ratchet", len = 32)`, incrementing `epoch = e + 1`, and persisting to Settings/ZMS.
     - If `RC` matched `rid(rk_prev)` (Central had lost the previous `RF_P` and remained at `e`): Peripheral leaves the bond unchanged (`rk` is already `RK_{e+1}` at `epoch = e + 1`).
     - Peripheral sends `RF_P` (`03 0A || AES256GCM(empty)`) and enters `BT_SAP_STATE_AUTHENTICATED`.
   - Central verifies `RF_P`. On success, Central calls `sap_pq_bond_advance(keep_prev=false)`, ratcheting `rk = HKDF(IKM = RK_e, salt = empty, info = "SAP3 ratchet", len = 32)`, incrementing `epoch = e + 1`, zeroizing `RK_e`, persisting to Settings/ZMS, and entering `BT_SAP_STATE_AUTHENTICATED`.

#### Periodic & On-Demand PQC Rekey
- **Periodic:** Controlled by `CONFIG_BT_SAP_PQ_MAX_RESUME_EPOCHS` (default `64`). Once `epoch >= MAX`, both sides reject resume and force a fresh Full Hybrid X25519 + ML-KEM-768 handshake, resetting `epoch = 0` with a new `RK_0`.
- **On-Demand:** Applications may call `bt_sap_request_pq_rekey(session)` (or start a session with forced full handshake), which invalidates the cached resume epoch / signals `SAP_MSG_REKEY_REQ` so the next handshake executes full Hybrid X25519 + ML-KEM-768.

---

## 5. Pure GATT Chunked Transport Specification (`sap_gatt_frag`)

SAP v2 assumed every frame fit in a single ATT PDU (≤ 215 B). Because `CH` is 1234 B and `PH` is 1138 B, SAP v3 introduces a deterministic, zero-allocation GATT fragmentation layer over `BT_UUID_SAP_AUTH`.

### 5.1 Link Layer & ATT MTU Alignment
Target BLE link parameters negotiated immediately after connection:
- **PHY:** LE 2M PHY (`BT_CONN_LE_PHY_PARAM_2M`)
- **DLE:** 251 B LL Data PDU (`CONFIG_BT_AUTO_DATA_LEN_UPDATE=y`)
- **ATT MTU:** ≥ 247 B (demo retains `CONFIG_BT_L2CAP_TX_MTU=247` or `283`, using `max_chunk_payload = min(mtu - 3 - 4, 240)`)

At ATT MTU = 247 B and DLE = 251 B:
```text
  4 B  L2CAP Header
+ 3 B  ATT Write Command / Notification Header
+ 4 B  SAP Fragmentation Header
+ 240 B Chunk Payload
-------
= 251 B exact LL PDU  (ZERO L2CAP fragmentation per GATT chunk!)
```

### 5.2 Chunk Wire Header (4 Bytes)
```text
Byte 0: flags         (bit 0 = START [0x01], bit 1 = END [0x02], bits 2..7 = 0 [MUST be 0])
Byte 1: seq           (0-based monotonically increasing chunk sequence number: 0, 1, 2, ...)
Byte 2..3: total_len  (uint16_t little-endian total reassembled SAP message length in bytes)
Byte 4..N: payload    (1 .. 240 bytes)
```

### 5.3 Reassembly & Error Handling Rules
- **Static reassembly buffer:** `SAP_FRAG_MAX_MSG_LEN = 1280` bytes per session (fits `CH` = 1234 B with headroom; zero `malloc`).
- **Single-chunk messages** (e.g. `CA`, `PA`, `CF`, `PF`, `RC`, `RP`, `RF_C`, `RF_P`) set `flags = START | END (0x03)`, `seq = 0`, `total_len = payload_len`.
- **Multi-chunk messages:**
  - First chunk MUST have `START` set, `seq == 0`, `0 < total_len <= SAP_FRAG_MAX_MSG_LEN`.
  - Subsequent chunks MUST have `START == 0`, `seq == expected_seq`, and `total_len` matching the started message.
  - Reserved flag bits (`flags & ~0x03`) MUST be 0.
  - Overflow check: `rx_offset + chunk_payload_len > total_len` → abort & reset reassembler, return `-EMSGSIZE`.
  - On `END` chunk: `rx_offset + chunk_payload_len` MUST equal `total_len`, else abort & return `-EBADMSG`.
- **TX Flow Control:** Uses `CONFIG_BT_CONN_TX_MAX=10` and bounded retry on `-ENOMEM` so 6-chunk `CH` and 5-chunk `PH` bursts transmit back-to-back over 2M PHY without dropping packets.

---

## 6. Cortex-M33 Memory, Stack & Concurrency Budget

ML-KEM-768 polynomial matrices (`k=3`, 256-coeff `int16_t` polynomials) are notorious for blowing embedded stacks if configured carelessly. SAP v3 enforces strict memory hygiene on nRF54L15:

1. **Zero Heap Fragmentation:** wolfCrypt is compiled with `WOLFCRYPT_ONLY`, `WOLFSSL_NO_MALLOC`, `TFM_TIMING_RESISTANT`, `GCM_TABLE_4BIT`, `WOLFSSL_SHA3_SMALL` (no `WOLFSSL_SMALL_STACK`, no `MLKEM_DYNAMIC_KEYS`). On Arm Cortex-M33, `WOLFSSL_ARMASM_THUMB2` (wired via `wolfssl_asm.cmake`) enables Thumb-2 inline assembly for Curve25519, ML-KEM NTT, SHA-3, SHA-256, and AES for only +6 KB Flash. All `MlKemKey` (`×2`) and `curve25519_key` (`×3`) objects live in static `.bss` inside `sap_pq_crypto.c`, serialized by a mutex and zeroized via `sap_pq_zeroize()` immediately after each operation.
2. **Low-Stack ML-KEM Algorithms:** Enabled via `WOLFSSL_MLKEM_NO_LARGE_CODE`, `WOLFSSL_MLKEM_SMALL`, `WOLFSSL_MLKEM_MAKEKEY_SMALL_MEM`, and `WOLFSSL_MLKEM_ENCAPSULATE_SMALL_MEM` (with ML-KEM-512 and ML-KEM-1024 disabled). Measured standalone nRF54L15 crypto footprint: **wolfCrypt ~54.2 KB Flash** (48.2 KB C-only + 6.0 KB Thumb-2 ASM), **sap_pq 3.2 KB Flash + 8.6 KB static RAM, 0 B heap**.
3. **Unit & KAT Verification (`native_sim` & nRF54L15 DK `1057720622`):** `tests/subsys/bluetooth/services/sap/pq_crypto` passes **8/8 ztest suites** on both `native_sim` and real nRF54L15 hardware (0.209 s total with Thumb-2 ASM vs. 6.976 s C-only) covering RFC 5869 HKDF & NIST AES-256-GCM KATs, 1-bit ciphertext/tag/AAD flips (`-EBADMSG`), hybrid agreement, all-zero X25519 & invalid ML-KEM `ek` modulus rejection, tampered ML-KEM `ct` implicit rejection, resume schedule, ratchet/lost-`RF_P` lookback, and Zephyr Settings/ZMS persistence.
4. **Measured On-Target Peak Stack & CPU (nRF54L15 Cortex-M33 @ 128 MHz):**

| Operation | C-only (`CURVE25519_SMALL`) | Thumb-2 ASM (`WOLFSSL_ARMASM_THUMB2`, +6 KB Flash) | Peak Stack (Thumb-2) |
| --- | ---: | ---: | ---: |
| `ML-KEM-768 KeyGen` | 11.89 ms (11,889 µs) | **6.22 ms** (6,222 µs) — *1.9× faster* | **2,680 B** |
| `ML-KEM-768 Encaps` | 13.25 ms (13,249 µs) | **6.77 ms** (6,771 µs) — *2.0× faster* | **5,816 B** |
| `ML-KEM-768 Decaps` | 16.82 ms (16,815 µs) | **8.47 ms** (8,469 µs) — *2.0× faster* | **6,856 B** |
| `X25519 KeyGen` | 452.10 ms (452,103 µs) | **5.07 ms** (5,065 µs) — *89× faster* | *(shared)* |
| `X25519 Shared Secret` | 449.95 ms (449,952 µs) | **4.88 ms** (4,880 µs) — *92× faster* | *(shared)* |
| **Total Peripheral Hybrid Crypto** | ~915.3 ms | **16.72 ms** (`X25519 keygen+DH + ML-KEM encaps`) | **5,816 B** |

5. **Thread Isolation:** Handshake crypto (`bt_sap_start()` / `bt_sap_handle_auth_rx()`) NEVER executes inside the BLE RX thread (`BT_RX_STACK_SIZE`). All auth frames are queued to a dedicated SAP worker/RX thread with an **8,192 B** stack (leaving >1.3 KB margin above the measured 6,856 B peak on Central decaps).
6. **Hardware Entropy:** wolfCrypt's RNG is wired via `CUSTOM_RAND_GENERATE_BLOCK` (`sap_pq_rand_block`) directly to `psa_generate_random()` backed by nRF54L15's CRACEN TRNG.

7. **PSA backend (current):** the SAP RX thread stack is **20,480 B** in both roles (measured CRACEN peak 14,840 B on central decapsulation, 10,472 B on peripheral encapsulation, 7,336 B central key generation). PSA keys are volatile and destroyed after each operation; the central's ephemeral ML-KEM/X25519 keys live only between CH and PH. `tests/subsys/bluetooth/services/sap/pq_crypto` passes 9/9 on nRF54L15 (native_sim is no longer a target: its PSA has no ML-KEM).

---

## 7. Security Analysis & Threat Model

| Security Property | SAP v3 Mechanism | Notes / Residual Limits |
| --- | --- | --- |
| **Harvest-Now, Decrypt-Later (HNDL)** | Hybrid `X25519 + ML-KEM-768` + `AES-256-GCM` | Passive adversary recording BLE traffic today cannot decrypt past sessions even with a future CRQC. |
| **Hybrid Resilience** | Dual-PRF HKDF-Extract (`IKM = ss_x25519 ‖ ss_mlkem`, `salt = T0`) | Session confidentiality holds as long as *either* X25519 *or* ML-KEM-768 remains secure. |
| **MITM & Identity Binding** | Encrypted P-256 ECDSA certs + transcript signatures (`T0`, `TC`, `TP`) + `CF`/`PF` | Active MITM without CA-signed cert cannot forge `CA`/`PA`. *Scope note:* ECDSA-P256 authentication is classical; an active real-time CRQC breaking P-256 *during the live handshake* is out of scope until ML-DSA-44/65 certificates are added in a future SAP v4. |
| **Downgrade Protection** | Fixed `SAP_VERSION = 3`; v1/v2 rejected; resume failure falls back *upward* to full PQ | No classical-only fallback exists. |
| **Forward Secrecy on Reconnect** | One-way HKDF ratchet `RK_{e+1} = HKDF(RK_e, "SAP3 ratchet")` + fresh `Nc`, `Np` | Compromise of `RK_e` cannot recover traffic keys from epochs `< e` (once `RK_prev` is overwritten). Post-compromise security is restored on periodic or on-demand ML-KEM rekey. |
| **Passive Tracking Resistance** | Rotating `rid_e = HKDF(RK_e, "SAP3 rid")` + encrypted certs + BLE Privacy | Passive observer sees fresh random `rid_e` and nonces on each reconnect. |
| **Ciphertext Integrity & Replay** | AES-256-GCM 128-bit tag + strict monotonic 48-bit counter | Any 1-bit flip, wrong tag, or replayed counter fails the session closed immediately. |

### 7.1 Implementation Security Notes & Known Demo Limitations
- **Unauthenticated `RR` (`SAP_MSG_RESUME_REJECT`) Battery-DoS Consideration:** Because `RR` is sent before mutual authentication, deleting the Central's cached bond upon receiving `RR` allows an active in-range spoofing attacker to force a fresh full Hybrid X25519 + ML-KEM-768 handshake on reconnect (a battery/CPU DoS vector only — *never* a cryptographic downgrade). Production deployments should retain the existing bond on `RR` and overwrite it only after a newly authenticated full handshake completes for the same `peer_id`.
- **Multi-Peripheral Slot Selection:** The 1:1 demo Central resumes using `sap_pq_store_get(0)` (slot 0). Multi-peripheral Centrals should map the connected peer's BLE identity address (or application peer handle) to the corresponding `peer_id` bond slot.

---

## 8. Measured nRF54L15 Footprint & Live Two-Board HIL Results

*Measurements below are captured on `nrf54l15dk/nrf54l15/cpuapp` (Board 1 SNR `1057720622` Peripheral ↔ Board 2 SNR `1057736298` Central) on branch `pqc`.*

### 8.1 Flash & RAM Comparison (Baseline SAP v2 vs. SAP v3 wolfCrypt)

| Build Target | FLASH (Bytes) | FLASH Δ | RAM (Bytes) | RAM Δ | `text / data / bss` |
| --- | ---: | ---: | ---: | ---: | --- |
| Peripheral — SAP v2 Baseline | 189,776 (12.16%) | — | 51,308 (19.57%) | — | `187440 / 2316 / 49008` |
| Central — SAP v2 Baseline | 204,788 (13.12%) | — | 53,372 (20.36%) | — | `202664 / 2116 / 51269` |
| Peripheral — SAP v3 (wolfCrypt + Thumb-2 ASM) | **240,164 (15.39%)** | **+50,388 B (+3.23%)** | **86,468 (32.98%)** | **+35,160 B (+13.41%)** | `237560 / 2584 / 83896` |
| Central — SAP v3 (wolfCrypt + Thumb-2 ASM) | **256,108 (16.41%)** | **+51,320 B (+3.29%)** | **88,572 (33.79%)** | **+35,200 B (+13.43%)** | `253716 / 2384 / 86208` |

*Crypto heap allocation: **0 B** (`WOLFSSL_NO_MALLOC`). Peak ML-KEM stack: `2,680 B` (KeyGen), `5,816 B` (Encaps), `6,856 B` (Decaps).*

### 8.2 Live Over-the-Air BLE Timing & Verification Matrix

Captured live over BLE OTA between Board 1 (`1057720622`, Peripheral, `/dev/ttyACM4`) and Board 2 (`1057736298`, Central, `/dev/ttyACM1`) on commit `71ca553`:

| Test Stage | Metric / Check | Measured Live OTA Result | Status |
| --- | --- | --- | --- |
| **1. Full Hybrid Pairing** | Negotiated Link (PHY / DLE / MTU) | **2M PHY** (`tx=2 rx=2`), **DLE `251/2120`**, **ATT MTU `247`** | **PASS** |
| **1. Full Hybrid Pairing** | ML-KEM-768 + X25519 CPU (Thumb-2 ASM) | Central: `keygen=6.09 ms`, `decaps=8.47 ms`, `x25519=4.97/4.87 ms` (`mlkem_calls=2`); Peripheral: `encaps=6.73 ms`, `x25519=4.97/4.86 ms` (`mlkem_calls=1`) | **PASS** |
| **1. Full Hybrid Pairing** | GATT Chunks & Total Handshake ms | Central TX `8` (`CH=6, CA=1, CF=1`), Peripheral TX `7` (`PH=5, PA=1, PF=1`); **Central `330 ms` / Peripheral `233 ms`**; `RK_0 (epoch=0)` persisted to ZMS | **PASS** |
| **2. Encrypted App Traffic** | AES-256-GCM Round-Trip (`SECURE_RX`/`TX`) | Central TX `pqc-full-epoch-0` ↔ Peripheral `ack:pqc-full-epoch-0` verified | **PASS** |
| **3. Fast Symmetric Ratchet** | Disconnect + Reconnect (`epoch=0`) | **`mlkem_calls=0`**, `tx_chunks=2 rx_chunks=2` (`RC/RP/RF_C/RF_P` = 1 chunk each); **Peripheral `126 ms` / Central `217 ms`**; `pqc-resume-epoch-0` ↔ `ack:pqc-resume-epoch-0` | **PASS** |
| **4. Negative Tamper Test** | 1-bit flipped AES-256-GCM tag (43 B) | Peripheral: `SAP v3 AES-256-GCM decrypt/auth failed (-77)` → `[HIL] TAMPER_REJECTED ... (-EBADMSG)` & immediate disconnect (`reason 0x05`) | **PASS** |
| **5. Cross-Reboot ZMS Resume** | `nrfutil device reset` both DKs (no erase) | Booted directly from ZMS (`slot 0 epoch 1` + `+prev` on Peripheral); resumed at **`epoch=1`**, **`mlkem_calls=0`**, all ML-KEM/X25519 timers **`0 us`**, **Peripheral `127 ms` / Central `217 ms`**, `pqc-resume-epoch-1` round-trip + Stage 4 tamper rejection verified | **PASS** |

### 8.3 PSA Crypto (CRACEN) backend — live two-board results

Same boards and demo (both erased, then flashed), PSA backend in place of wolfCrypt:

| Build | FLASH | RAM |
| --- | ---: | ---: |
| Peripheral — SAP v3 (PSA/CRACEN, static key slots) | 220,432 B (−19.7 KB vs wolfCrypt) | 101,052 B (+14.6 KB vs wolfCrypt) |
| Central — SAP v3 (PSA/CRACEN, static key slots) | 236,388 B (−19.7 KB vs wolfCrypt) | 103,172 B (+14.6 KB vs wolfCrypt) |

| Test Stage | Measured | Status |
| --- | --- | --- |
| 1. Full hybrid pairing | Central 333 ms (`keygen 7.08 ms`, `decaps 18.98 ms`, X25519 1.11/1.02 ms, `mlkem_calls=2`); Peripheral 236 ms (`encaps 9.61 ms`, X25519 1.12/1.02 ms, `mlkem_calls=1`); chunks C→P 8, P→C 7; RK0 persisted | PASS |
| 2. Encrypted app traffic | `pqc-full-epoch-0` ↔ `ack:pqc-full-epoch-0` | PASS |
| 3. Disconnect + resume (epoch 0) | `mlkem_calls=0`; Central 220 ms / Peripheral 131 ms; `pqc-resume-epoch-0` round trip | PASS |
| 4. Tampered GCM tag | Peripheral `decrypt/auth failed (-77)` → `TAMPER_REJECTED (-EBADMSG)` | PASS |
| 5. Reset both boards (no erase) | Bonds loaded from ZMS (`epoch 1`, peripheral `+prev`); resumed at epoch 1 with `mlkem_calls=0`, Central 220 ms / Peripheral 131 ms; round trip + tamper rejection again | PASS |

Pairing time is unchanged (~333 ms central) because the radio exchange of the 1,234 B / 1,138 B hellos dominates; the slower CRACEN ML-KEM is offset by the faster hardware X25519.
