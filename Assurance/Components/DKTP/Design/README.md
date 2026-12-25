# DKTP protocol design and composition assessment

## Architecture and security objectives

DKTP establishes authenticated bidirectional communication between explicitly paired peers. Its implementation combines signed ephemeral post-quantum encapsulation exchanges, SHA3-512 transcript accumulation, cSHAKE512 directional derivation using persistent peer secrets, and independent authenticated RCS channel states. The establishment messages confirm the accumulated transcript using the derived channel states.

## Source correspondence inventory

| Mechanism | Implementation location | Verification objective |
|---|---|---|
| Peer pairing and credential metadata | dktp.c: dktp_peer_keys_validate, dktp_credential_metadata_validate | Identity, configuration and expiry binding |
| Signed connect and exchange messages | kex.c: client/server connect and exchange functions | Authentication, freshness and session agreement |
| Directional derivation and persistent secret evolution | kex.c: kex_client_establish_request, kex_server_exchange_response | Directional separation, compromise containment and state consistency |
| Transcript confirmation | kex.c: client/server establish functions | Explicit key confirmation |
| Authenticated packet processing | dktp.c: packet encrypt/decrypt and header validation | Integrity, replay rejection and bounds |
| State disposal and synchronization | dktp.c: dktp_connection_state_dispose, dktp_send_message | Secret lifecycle and ownership |

The original [specification and formal analysis](../References/README.md) are the authoritative design references. This inventory identifies source mechanisms; clause-level correspondence with those documents is a separate open review item.

## Threat model and verification

The assessment includes active network interference, replay, peer and profile substitution, credential and session compromise, persistent-state rollback, malformed input, concurrent lifecycle operations, resource exhaustion and timing observation. Tamarin will evaluate symbolic authentication, secrecy, agreement and state evolution. Runtime instrumentation and targeted analytical verification will evaluate implementation contracts.

## QSC inheritance

The seven [wire profiles](../Configurations/profiles.json) share the protocol architecture. QSC evidence is inherited per exact revision, configuration and property. The Native Linux qualification selects QSC commit 022145f53b96213353856b753f03fdccd5ca6945; the ordinary CMake build selects master. The observed QSC master at review was afa3f060f58397181ecb115b35e7ce38d414e0d4. Historical archive equivalence and per-component assurance applicability require reconciliation. No primitive requalification is proposed here.

## Evidence and disposition

[Machine-readable security objectives, threats and provenance](pa01-register.json) · [Native results](../Results/results.json) · [QSC assurance catalogue](https://github.com/QRCS-CORP/QSC/tree/master/Assurance)

The source inventory and proposed verification objectives are recorded. PA-01 acceptance requires clause-level specification correspondence and exact dependency evidence reconciliation.
