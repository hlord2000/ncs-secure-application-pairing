.. _bt_sap_v2:

SAP wire version 2
##################

This is the local security revision of SAP, with an incompatible handshake.
It is a SAP-specific signed ephemeral Diffie-Hellman exchange using existing
PSA P-256, ECDSA-SHA-256, HKDF-SHA-256 and AES-128-GCM primitives. It is not a
standard TLS implementation or an independently audited protocol. Independent
cryptographic and implementation review remains necessary before production.

Version and credentials
***********************

``SAP_VERSION`` is 2 for every handshake and application record. Every other
wire version is rejected, with no negotiation, retry as v1, or downgrade mode.
Both peers must be upgraded together. The UUIDs are unchanged; encountering
an old peer fails authentication. Applications must disconnect on failure.

``SAP_CERT_VERSION`` remains 1. The CA key, 69-byte certificate body, 64-byte
CA signature and 133-byte certificate encoding are unchanged. Raw public keys
are SEC1 uncompressed P-256 points (65 bytes). ECDH returns the 32-byte,
big-endian shared X coordinate; signatures are raw big-endian ``r || s``
(32 bytes each), over SHA-256 of the specified message. No DER appears on wire.
The PSA implementation validates imported points and rejects invalid ECDH.

Wire messages and transcript
****************************

All concatenations below are raw bytes, without lengths, terminators, padding
or hexadecimal text. Fields have the fixed lengths stated here. ASCII labels
exclude the terminating NUL. SHA-256 outputs are 32 raw bytes. C and P denote
central and peripheral; Nc and Np are fresh independent random 16-byte nonces,
and Xc and Xp are freshly generated ephemeral public keys. Freshness relies on
PSA's cryptographic RNG across connections and boots; there is no replay cache.

.. list-table:: Authentication characteristic messages, in strict order
   :header-rows: 1

   * - Name
     - Direction
     - Serialized bytes
     - Length
   * - CH (central hello)
     - C to P
     - ``02 03 || Nc16 || Xc65``
     - 83
   * - PH (peripheral hello/challenge)
     - P to C
     - ``02 04 || Np16 || Xp65``
     - 83
   * - CA (central authentication)
     - C to P
     - ``02 01 || GCM(certC133 || sigC64)``
     - 215
   * - PA (peripheral authentication)
     - P to C
     - ``02 02 || GCM(certP133 || sigP64)``
     - 215
   * - CF (central Finished)
     - C to P
     - ``02 05 || GCM(empty)``
     - 18
   * - PF (peripheral Finished)
     - P to C
     - ``02 06 || GCM(empty)``
     - 18

Each GCM output ends with its 16-byte tag. Hellos contain no stable identities.
The transcript definitions are::

    T0 = SHA256(ASCII("SAP2") || CH83 || PH83)
    sigC = ECDSA-SHA256(identityC, ASCII("SAP2 central") || T0 || certC133)
    plainC = certC133 || sigC64
    TC = SHA256(T0 || plainC197)
    sigP = ECDSA-SHA256(identityP, ASCII("SAP2 peripheral") || TC || certP133)
    plainP = certP133 || sigP64
    TP = SHA256(TC || plainP197)

The central signature binds the protocol, direction, both nonces and ephemeral
keys, and its full credential. The peripheral signature additionally binds
both full credentials and the central signature. The central cannot sign a
previously unknown peripheral identity before learning it; its signature binds
the specific fresh peripheral ephemeral contribution instead. Both Finished
records and all application keys bind TP, which includes both identities and
both signatures. An intended device identity beyond CA/group policy must be
checked by the application; v2 does not add a new peripheral-ID allowlist API.

Key schedule and AEAD
*********************

Let Z be the raw ephemeral P-256 ECDH secret. For each stage s, derive::

    M(s, TH, L) = HKDF-SHA256(
        IKM = Z32,
        salt = T0,
        info = ASCII("SAP2") || s1 || TH32,
        length = L)

This is RFC 5869 Extract followed by Expand, not an expand-only operation.
The info field is 37 bytes, within the existing CRACEN 128-byte constraint.
The fixed v2 suite has no negotiable cipher options; both hello headers bind
its wire version and role ordering into every later key/signature context.

For handshake AEAD, L=28, AES key=M[0:16], nonce=M[16:28], and
AAD=``02 || message_type1 || TH32``. The stage is the literal message type:
CA uses s=0x01 and TH=T0; PA uses s=0x02 and TH=TC; CF uses s=0x05 and TH=TP;
PF uses s=0x06 and TH=TP. Each stage key and nonce is used once. CF and PF
are explicit AEAD key confirmations with empty plaintext, authenticating the
entire identity/signature transcript. Distinct stages prevent reflection.

For application traffic, L=22 and TH=TP. Stage 0x80 is C to P, and stage 0x81
is P to C (hexadecimal byte values, independent of application message type).
AES key=M[0:16], nonce base=M[16:22]. Thus traffic directions have distinct
keys and bases, separate from every handshake stage. The application record
layout is unchanged except for its wire version::

    header = 02 || application_type1 || counter_le48
    nonce = directional_nonce_base6 || counter_le48
    record = header8 || AES128GCM(key, nonce, plaintext, AAD=header8)

Application types are 0x80..0xff. Each direction starts at counter 0 and only
accepts its exact next counter. Counter wrap is rejected (maximum 2^48-1).
An invalid tag, replay, wrong counter or malformed incoming record fails the
session closed. Products must also set an appropriate session lifetime/data
limit for their GCM usage; the counter width is a format bound, not a security
claim about unlimited data under one key.

State, callbacks and transport
******************************

A peripheral accepts CH only in IDLE, creates fresh PH, and accepts CA only
while waiting for it. It verifies the central certificate CA/group/role/ID
policy and its transcript signature before constructing or sending PA.
It remains unauthenticated while waiting for CF. Only after successfully
verifying CF, deriving application keys and accepting PF into the transport
send callback does it enter AUTHENTICATED and publish that event.
A failed PF send leaves a FAILED session, destroys keys and publishes no
authenticated event. The central accepts PA only after CA and enters
AUTHENTICATED only after verifying PF. Neither role accepts application data
before its authenticated state, including from reentrant send callbacks.

There are no handshake retries within a session. Wrong length/version/type,
reflected, duplicate or out-of-order frames fail closed, including duplicates
after authentication. Missing messages leave the peer unauthenticated. The
application must enforce a connection authentication deadline and disconnect
on timeout; it must not cancel that deadline, activate owner streams, or
expose a protected service on PA transmission or certificate receipt. Only the
AUTHENTICATED callback may authorize these actions. This library does not own
a timer. The demo's protected-service/initial-payload behavior uses this event.

Transport callbacks must copy/enqueue their frame and return quickly. Same
session start/receive/send reentry returns -EBUSY. Do not disconnect/release a
session or uninitialize a context inside a send callback. Event callbacks run
after unlocking. A successful send callback means the frame was accepted by
the transport, not proof of radio delivery; PF loss can leave the peripheral
authenticated while the central times out, as in other final-message handshakes.
Applications must handle disconnects and enforce their operational timeouts.

All six handshake messages use the existing authentication characteristic,
with central writes and peripheral notifications. GATT must preserve order.
No fragmentation or long-write assembly is added. At the default 128-byte
application payload, the maximum frame is 215 bytes and the minimum ATT MTU
is 218. The demo retains its existing MTU 283 buffers, so all new frames fit.
For larger configured application payloads SAP_REQUIRED_ATT_MTU grows as before.
AVP and DFU payload semantics remain opaque application data under the record
API; clients must migrate handshake and directional record keys together.
Application send counters are consumed before handing ciphertext to the
transport. A failed or uncertain send destroys the session; reconnect rather
than retrying under the same GCM key/nonce.

Privacy and trust limits
************************

A passive observer sees fresh hellos and encrypted fixed-size authentication
records, not either certificate or identity public key. A party with its own
ephemeral private key can derive initial encryption keys, but cannot obtain a
peripheral certificate without a CA-authorized central signature bound to
that peripheral's fresh challenge. Recorded CA bytes fail under fresh hello
keys/transcripts, even after reset or at another compatible peripheral.

An active fake peripheral can decrypt a central's certificate because the
central authenticates first. This is an explicit asymmetric privacy limit;
mutual active identity hiding would need additional provisioned trust or a
different reviewed construction. Authorized centrals can identify peripherals.
Live forwarding/relay, traffic analysis, BLE address/timing metadata, denial of
service, compromised authorized credentials, RNG failure, and endpoint memory
compromise are not solved. Certificate encryption does not make device IDs
secret from an authorized peer.

The v1 replay did not demonstrate session-key recovery, clinical ciphertext
decryption or encrypted-command forgery. This revision addresses replayable
authentication, early authorization and passive certificate disclosure.

Fixtures and regression evidence
********************************

``tests/subsys/bluetooth/services/sap/transport/vectors/sap-v2.json`` contains
complete CH/PH/CA/PA/CF/PF frames, plaintexts, signature inputs, transcript
hashes, ECDH secret, every HKDF output, and both directional counter-zero
application records. All private scalars (1 through 5) are PUBLIC TEST KEYS.
``generate.py`` independently generates fixtures using Python cryptography
with deterministic RFC 6979 ECDSA; normal PSA/JCA signatures need not be
byte-identical, but must verify and advance the transcript using their actual
signature bytes. Never copy fixture scalars into production credentials.

C/PSA verifies independent frames and exact Finished/application bytes, while
full C sessions exercise fresh randomness in both roles. Kotlin/JCA verifies
the same fixture bytes and drives a live central state machine against a test
peer. The native legacy control compiles the archived b083c738d2 service and
replays one valid CENTRAL_AUTH across two peripheral sessions: both return the
same clear certificate and publish authentication. The v2 regression rejects
v1 frames and captured v2 CA/Finished under fresh contexts.

Construction references: `HKDF (RFC 5869) <https://www.rfc-editor.org/rfc/rfc5869>`_
and `TLS 1.3 transcript and Finished design (RFC 8446)
<https://www.rfc-editor.org/rfc/rfc8446>`_. SAP uses these primitives/design
principles with its own wire format and asymmetric identity release policy;
these references do not constitute a review or proof of this protocol.
