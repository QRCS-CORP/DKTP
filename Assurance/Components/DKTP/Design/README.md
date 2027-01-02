# DKTP protocol design and composition assessment

## Architecture and security objectives

The Dual Key Tunneling Protocol (DKTP) lets two previously paired endpoints authenticate one another and exchange binary messages. QRCS compared the specification with the native code at three points in the session.

| Stage | What the reviewers traced |
|---|---|
| Connect | Each peer starts with a local credential and a confidential record for the other peer. The initiator signs a request that identifies the intended responder. |
| Exchange | The peers accumulate the exchange in a SHA3-512 digest. Each combines fresh key encapsulation material with persistent secrets through cSHAKE512 to derive matching transmit and receive states. |
| Confirm and update | Each peer checks the protected transcript using its RCS channel state. Later, a ratchet updates one direction. The [runtime tests](../Results/README.md) check that subsequent messages arrive intact. |

The [six-message trace](../Analysis/README.md#message-correspondence) identifies the matching sender and receiver checks. The design review supports eight specific mappings. It also identifies an important application responsibility. Neither endpoint can infer from a successful send that the other has saved its new credentials.

## Source correspondence inventory

| Mechanism | Implementation location | Verification objective |
|---|---|---|
| Peer pairing and credential metadata | dktp.c: dktp_peer_keys_validate, dktp_credential_metadata_validate | Identity, configuration and expiry binding |
| Signed connect and exchange messages | kex.c: client/server connect and exchange functions | Authentication, freshness and session agreement |
| Directional derivation and persistent secret evolution | kex.c: kex_client_establish_request, kex_server_exchange_response | Directional separation, compromise containment and state consistency |
| Transcript confirmation | kex.c: client/server establish functions | Explicit key confirmation |
| Authenticated packet processing | dktp.c: packet encrypt/decrypt and header validation | Integrity, replay rejection and bounds |
| State disposal and synchronization | dktp.c: dktp_connection_state_dispose, dktp_send_message | Secret lifecycle and ownership |

## Implementation correspondence · December 27, 2026

The [specification](../../../../docs/pdf/dktp_specification.pdf) and [formal analysis](../../../../Documentation/dktp_formal.pdf) describe the following contracts. The register preserves its observations on the July 2025 edition.

| Contract | Evidence and interpretation |
|---|---|
| Paired credentials | Each peer keeps a local record and imports the other peer’s remote record. The independently provisioned directional secrets may differ. Protect both records during transfer and storage. |
| M1 authentication | [Key exchange](../../../../DKTP/kex.c) signs the digest of the serialized header, intended responder’s 16-byte key identifier and full 36-byte configuration, in that order. The responder uses the preselected initiator verification key. |
| Framing | [Header serialization](../../../../DKTP/dktp.c) emits flag, length, sequence and UTC time in 1, 4, 8 and 8 bytes. Multibyte integers use little-endian order. Each receive stage supplies its expected message type. |
| Directional state | The exchange uses cSHAKE512 with the corresponding persistent secret and fresh KEM material. Peers must agree on the RCS round policy separately from the wire name. |
| Record bounds | [Core definitions](../../../../DKTP/dktp.h) allow up to 65,472 plaintext bytes plus a 64-byte tag for an application body. The 21-byte header is separate. Control capacities depend on the profile. |
| Operational scope | [Native TCP transport](../../../../DKTP/client.c) supports IPv4 and IPv6. Applications manage trust, durable record replacement, rollback protection, recovery and reprovisioning. A local send cannot confirm remote persistence. |

These observations establish source correspondence for the listed contracts. The formal analysis describes a model with explicit assumptions. The [engineering decision](../../../README.md#engineering-acceptance) credits eight limited design correspondences. The [technical review](../Analysis/README.md#pa-02-review-decisions) identifies the boundaries on state recovery, freshness and composition.

## Threat model and verification

The assessment includes active network interference, replay, peer and profile substitution, credential and session compromise, persistent-state rollback, malformed input, concurrent lifecycle operations, resource exhaustion and timing observation. The register distinguishes symbolic proof objectives from implementation checks and native regression.

## QSC inheritance

The seven [wire profiles](../Configurations/profiles.json) share the protocol architecture. QSC evidence is inherited per exact revision, configuration and property. The Native Linux qualification selects QSC commit 022145f53b96213353856b753f03fdccd5ca6945; the ordinary CMake build selects master. The [dependency register](../../../dependency-map.json) records the QSC catalogue revision used for comparison and the verified RCS source-tree match. The observed master revision at the earlier review was afa3f060f58397181ecb115b35e7ce38d414e0d4. The audited top-level job logs do not identify their resolved commit. The historical archive and hosted pin differ. Per-component assurance applicability remains open. The [source inventory](../../../../Release/manifest.json) records the pinned configuration.

## Evidence and disposition

[Machine-readable security objectives, threats and provenance](pa01-register.json) · [Native results](../Results/results.json) · [QSC assurance catalogue](https://github.com/QRCS-CORP/QSC/tree/master/Assurance)

The PA-01 identifier refers to the original design review. Its specification observations belong to the July 2025 edition. The [current campaign record](../../../campaign.json) reports the subsequent source assessment and the remaining acceptance limits.
