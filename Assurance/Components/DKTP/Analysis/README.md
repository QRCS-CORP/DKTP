# DKTP public qualification assessment

**Evidence review of 29 December 2026 · [Engineering acceptance of 30 December 2026](../../../README.md#engineering-acceptance)**

The Dual Key Tunneling Protocol authenticates provisioned peers and updates each direction of their connection separately. All ten [hosted regression executions](../Results/README.md#audited-revision) passed. The tests checked that the endpoints could exchange data after key updates. The source review followed the same exchange through the six handshake messages, the receive worker and the point where updated credentials return to the application.

**What that means.** A successful local exchange establishes agreement in the measured session. A process could stop before both applications save the latest credentials. The application must protect both records and arrange trusted recovery when the peer's state is uncertain.

The [decision table](#pa-02-review-decisions) explains which claims those observations support. The [model review](#dktp-key-exchange-theory) distinguishes parser acceptance from proof. The [qualification limits](#limits-on-full-qualification) identify the open requirements.

## Recovered native evidence

| Record | Verified scope | Reuse decision |
|---|---|---|
| DKTP-10A and DKTP-10C | All four [primary transcripts](../Results/Archives/core-release-logs.zip) matched the archived originals. The 63 scalar and 189 accelerated group records matched all 252 native execution IDs. | Retain the original historical counts once. The consolidated index, branch copies and per-test reports refer to the same runs. |
| DKTP-10D and DKTP-10D-R1 | The original and retry binary manifests match. Five of seven historical profiles have complete instrumented verdicts. | Retain 45 historical group passes. No transfer to the audited sanitizer matrix. |
| Audited extraction | The [commit record](https://github.com/QRCS-CORP/DKTP/commit/894eed4bc2163364b3d0cea212e1de3e5427f355) identifies the public tree, the QSC pin and the inventory digest. All 169 listed file hashes match the extraction. | The commit reports nine local group passes. The engineering assessment reports matching GCC Release preprocessing output for four public translation units across seven profiles. The underlying local outputs were unavailable for verification. Neither report changes the measured totals. |
| Earlier source review | The [repair parent](https://github.com/QRCS-CORP/DKTP/commit/47892be038c125136ff1e5289b71de796a471f18) has a local 63-group verdict extract and a separate [seven-profile hosted result](https://github.com/QRCS-CORP/DKTP/actions/runs/52220344523/job/161484538357). The extract identifies its source log by digest. | The descriptions match the nine native groups across seven profiles. The full local log was unavailable for rehashing. Editorial changes preserve functional context. Use direct hosted evidence for the audited revision. |
| Dependency provenance | The [QSC inventory](../../../dependency-map.json) matched all 355 original files, including the 353 build inputs. Earlier Linux workflow receipts confirm the same hosted pin as the audited native job. | The archive and the hosted pin differ. Keep the exact archive and checkout identities separate. |

### Historical instrumentation

The original Linux x86-64 scalar configuration used GCC 14.2 with ASan, UBSan and leak detection enabled. All 17 recorded DKTP inputs matched the historical digest list. Nine of those inputs changed before the audited revision. The original and follow-up transcripts contain the following native results.

| Native profiles | Completed groups | Disposition |
|---|---:|---|
| ML-KEM, HQC and FrodoKEM with ML-DSA | 27 | Original passes. The repeated HQC result is counted once. |
| HQC and FrodoKEM with SLH-DSA | 18 | Additional completed profiles in the selective follow-up. |
| Classic McEliece with ML-DSA | 0 | The exchange ended without a final summary. The result is inconclusive and its cause remains unconfirmed. |
| Classic McEliece with SLH-DSA | 0 | A launch record exists without a completed result. The original register records no accepted run. |

The two incomplete profiles account for 18 historical groups without a completed verdict. The separate connection failure was recorded in an ABI executable outside the public native matrix. The historical gap alone does not determine which current properties need further evidence.

## PA-02 review decisions

The [applicability register](../../../applicability.json) reconciles the evidence retained at [f3d4d45](https://github.com/QRCS-CORP/DKTP/tree/f3d4d4573af8e7f6cb5826ebb4da6e0a935481ae/Assurance). **30 of 70 criteria support a limited conclusion.** Seven already had credit. The additional 23 comprise one recovery contract, eight design correspondences, 13 source observations and one profile-import result. The [campaign register](../../../campaign.json) identifies the prior decisions and the added scope under `evidence_decisions.reconciliation`.

Each scoped decision applies only to the named observation. A gap can remain within the same criterion. The remaining 40 submissions supply insufficient evidence for credit. No criterion was removed, no measured result changed and no test or proof ran during this reconciliation.

| Review area | Scoped acceptance | Insufficient evidence | Decision |
|---|---:|---:|---|
| Threat model | 4 | 5 | TM-01, TM-02 and TM-09 retain their prior scope. TM-08 identifies who withholds an uncertain pair and coordinates recovery. Durable rollback and restart behavior remain open. |
| Design | 8 | 3 | DR-01 through DR-06, DR-09 and DR-11 cover the [documented mappings](../Design/README.md), ordinary exchange, local handoff and individual allocation bounds. Update recovery, combined freshness and composition remain open under DR-07, DR-08 and DR-10. |
| Production source | 15 | 0 | Each category supports a specific source observation. Complete path coverage, compiled behavior and independent security sign-off remain open. |
| Protocol test groups | 3 | 12 | AT-01 covers measured cases. AT-06 covers profile mismatches at credential import only. AT-13 covers the native validation and recovery contract. |
| Formal properties | 0 | 20 | The [paper](../../../../Documentation/dktp_formal.pdf) supplies conditional arguments. The [key-exchange theory](../Formal/Tamarin/DKTP_KEX.spthy) passed native parsing. All proof obligations remain open. |
| **Total** | **30** | **40** | **All 70 decisions are recorded. The full qualification criteria retain their original ratings.** |

The [engineering record](../../../campaign.json) retains 13 public or shared decisions. Ten have 52 earlier citations across 20 finding and file pairs. Seven native files changed after that review. The two unchanged logger files have no direct citation in this subset. The other three decisions address native configuration policy, dependency identity and snapshot integrity. D07 retains the deployment sizing limitation. D16 accepts an exact checkout only for the pinned native Linux job.

### Message correspondence

The earlier engineering review identified a sender and receiver for each of six messages. The [D01 repair](https://github.com/QRCS-CORP/DKTP/commit/4ed1a1cd6e7225ecc184d7b64cf7526ad0f7793c) changed each of those receiver references. The retained [source trace](../../../campaign.json) connects the original lines to the repair and the audited revision. The linked locations create and validate the header. The source register lists socket sends and reads separately. Each pair uses the same named type. This supports the source correspondence for D01. AT-04 still lacks a runtime verdict on message ordering.

| Message | Type | Header creation | Header validation |
|---|---|---:|---:|
| M1 | `dktp_flag_connect_request` | [228](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L228) | [1257](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1257) |
| M2 | `dktp_flag_connect_response` | [691](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L691) | [1074](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1074) |
| M3 | `dktp_flag_exchange_request` | [346](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L346) | [1283](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1283) |
| M4 | `dktp_flag_exchange_response` | [828](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L828) | [1102](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1102) |
| M5 | `dktp_flag_establish_request` | [499](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L499) | [1311](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1311) |
| M6 | `dktp_flag_establish_response` | [971](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L971) | [1129](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1129) |

### Formal evidence

The [original H-10 archive](../../../Toolchain/Archives/17741393680.zip) and the [replacement run](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927025) contain the same two control models, verified by SHA-256. The replacement archive also contains a SATP model. None of these supplies a DKTP product witness or lemma verdict. The [earlier paper](https://github.com/QRCS-CORP/DKTP/blob/10e11916acecc906eefd2807be8112c0614c22d8/Documentation/dktp_formal.pdf) differs from the audited edition. The two current copies have the same digest and represent one analysis.

## Manual source assessment

The retained review covers all nine production files, 100 function definitions and 58 header declarations. Fifty-seven declarations have matching definitions. The external logger test accounts for the other declaration. The [manual assessment](../../../campaign.json) cites 129 ranges across 64 file and category pairs. Seven challenge conclusions distinguish ordinary source behavior from exceptional paths and deployment assumptions.

At the source review, all 158 name and line references resolved. Six files match the audited revision directly. Only the three documented SR-15 header comments differ in the other files. The earlier receipt search describes what was available before this manual assessment. The current decisions credit the cited contracts and retain the limits on full security acceptance.

| Source categories | Conclusion and boundary |
|---|---|
| SR-01–03 | The [checked decoder](../../../../DKTP/dktp.c#L1637) validates a temporary packet before assigning caller output. The driver owns the two exchange allocations. The receive callback borrows plaintext until return. Legacy codecs rely on the caller’s storage contract. |
| SR-04–06 | [Credential generation](../../../../DKTP/dktp.c#L485) requires a usable clock and successful entropy and key generation. The caller checks expiration. Each role stages the updated secret pair in local and remote order. The source establishes specific erasure requests. |
| SR-07–09 | Header acceptance and body verification are separate. The ordinary handshake advances transmit state after full send. The [application writer](../../../../DKTP/dktp.c#L1037) advances on successful transformation before checking the send count. Shutdown handling distinguishes an interrupted record from a boundary wake. |
| SR-10–11 | The worker wait precedes caller handoff under the documented callback and synchronization assumptions. The handshake drivers request both timeout resets on success. Their return values do not confirm restoration. |
| SR-12 | The [remote-record comparison](../../../../DKTP/dktp.c#L1368) checks public metadata first and tests 32-byte secret equality using zero. [Six KEX digest sites](../../../../DKTP/kex.c#L316) use Boolean equality. The [two client sites](../../../../DKTP/client.c#L350) use zero on equality. Both digest paths compare 64 bytes. [Diagnostic text](../../../../DKTP/logger.h#L52) must exclude secrets. Credit covers the named API calls and result contracts only. Complete observable equivalence and timing remain open. |
| SR-13–14 | The frame bounds below apply to individual allocations. Caller stack sizing, OS synchronization and exclusive handle ownership remain prerequisites. |
| SR-15 | **Resolved for the approved scope.** [client.h](../../../../DKTP/client.h#L51), [dktpcommon.h](../../../../DKTP/dktpcommon.h#L51) and [kex.h](../../../../DKTP/kex.h#L51) now document their guards. The owner approved the six existing lowercase callable aliases across the [seven profile branches](../../../../DKTP/dktp.h#L380). The [exact list](../../../../Release/manifest.json) excludes new macros. Notices, directives, declarations, targets and line numbers are unchanged. |

## DKTP key-exchange theory

[DKTP_KEX.spthy](../Formal/Tamarin/DKTP_KEX.spthy) covers M1 through M6 and initiator verification. The [register](../../../campaign.json) binds each statement to the model, its formula digest and the existing FP identifiers. Nineteen identifiers have a KEX mapping. FP-15 remains outside the theory.

**Local syntax and structure checks passed.** The [SPTHY Tree-sitter grammar from Tamarin 1.12.0](https://github.com/tamarin-prover/tamarin-prover/tree/82780bbaf3328a45f624ddb41e51bf75425f851c/tree-sitter/tree-sitter-spthy) consumed all 13,597 bytes with zero errors and zero missing tokens. A separate traversal checked 11 rules, 53 let bindings, 37 action references, one restriction and all nine lemmas. Two comments changed since the first draft. The formal statements are unchanged.

**[Native parser validation passed](https://github.com/QRCS-CORP/DKTP/actions/runs/52672109736/job/163005620067).** The isolated Ubuntu job ran Tamarin 1.12.0 with Maude 3.5.1 once in `--parse-only` mode. It returned zero. The [original archive](../Results/Archives/hosted-163005620067.zip) contains the exact theory, command, exit status, tool identities, checksums and both output streams. Its SHA-256 matches the hosted artifact.

The [register](../../../campaign.json) links this receipt under `design_review.tamarin.validation.hosted_receipt`. The native output preserves all 11 rules, one restriction, two existential lemmas and seven universal lemmas. All nine proof bodies are placeholders. Semantic well-formedness, reachability and proof execution remain deferred.

| Statements | Intended evidence |
|---|---|
| Two existence statements | Both require M6 receipt. The first requires ordered completion without disclosure. The second places starting-pair disclosure before initiator start and both signing disclosures after both completions. |
| Two agreement statements | An initiator completion corresponds to a prior responder send. A responder confirmation corresponds to an initiator proposal. Both compare peers, profile, transcript points and the ordered key schedule under the stated exposure conditions. |
| Unique completion and session isolation | Distinguish duplicate completion from concurrent role instances |
| Channel secrecy and directional separation | Relate key knowledge to signing disclosure before the local channel event and distinguish the two directional keys and nonces. |
| Confirmation uniqueness | Limit each key and initial nonce pair to one modeled confirmation operation |

The theory keeps local session identifiers off the wire. It allows concurrent sessions from a common provisioning snapshot. The responder constructs M6 before the driver sends it. Successful send does not establish remote delivery. Each endpoint retains its own evolved pair. Application writeback, subsequent storage generations, record traffic and FP-15 ratchets remain outside this theory. These limits preserve the existing property inventory and AT-15 execution scope.

## Native source and paper correspondence

The review covers [the audited revision](https://github.com/QRCS-CORP/DKTP/tree/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP) and the [pinned QSC sources](https://github.com/QRCS-CORP/QSC/tree/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC). Separate AI-assisted readings covered the exchange, the record layer, the endpoint and the logger. A further pass challenged the conclusions against the source and the retained fixture. The [campaign register](../../../campaign.json) identifies the reviewed functions, source hashes, dependency contracts and limits. The original functional reading and the subsequent manual assessment have distinct scopes. Full SR acceptance remains open.

| Source | Definitions | Header declarations | Reviewed responsibility |
|---|---:|---:|---|
| [Endpoint](../../../../DKTP/client.c) and [API](../../../../DKTP/client.h) | 25 | 5 | Peer state, four entry paths, callback lifetime, updates and join |
| [Record layer](../../../../DKTP/dktp.c) and [API](../../../../DKTP/dktp.h) | 44 | 39 | Credential and frame formats, checked operations, send, delivery and disposal |
| [Exchange](../../../../DKTP/kex.c) and [internal API](../../../../DKTP/kex.h) | 13 | 3 | Initialization, six messages, local confirmation and cleanup |
| [Logger](../../../../DKTP/logger.c) and [API](../../../../DKTP/logger.h) | 18 | 11 | File operations, session ownership, writer serialization and reset |
| [Common header](../../../../DKTP/dktpcommon.h) | 0 | 0 | Platform imports, visibility and assertion definitions |

Of 100 definitions, 97 occur in the recorded default build. Two SDK adapters and one in-memory exchange helper are conditional. Reading them adds no execution credit. Of 58 header declarations, 57 correspond to definitions, including the guarded exchange helper. The logger header reserves the other declaration for an external manual test. The error-description declaration and definition use different parameter names for the same type.

### Assets and trust boundaries

TM-01 and TM-02 cover the documented public native boundary in [specification 1.0c](../../../../docs/pdf/dktp_specification.pdf) §§2.1–2.4, 5.1–5.7 and 8.5–8.6. The [formal paper](../../../../Documentation/dktp_formal.pdf) §§1.4, 2.1–2.7 and 3.5 supplies the pairing and environment assumptions.

| Asset or boundary | Native responsibility | External responsibility |
|---|---|---|
| Long-term keys and relationship records | The local record contains the signing key. Both record types carry identity, configuration, expiry, verification material and a relationship secret. Checked imports validate representation and metadata. The local peer ID must match the remote key ID. | Enrollment supplies the preselected peer verification key as the trust anchor. The peer identifier binds metadata. The owner provides matching records, protects each copy and authorizes the peer. Metadata equality alone cannot authenticate provisioning. |
| Exchange and live channel state | The two roles copy their inputs, hold ephemeral keys and shared secrets, maintain the transcript and initialize live session keys for separate transmit and receive contexts. The endpoint stages the updated pair before resetting exchange state. | The application provides exclusive ownership for the session. The operating system and selected QSC build provide memory, time, entropy, scheduling and primitive services. |
| Transport, metadata and plaintext | TCP supplies bytes. Framing uses a visible type, length, sequence and UTC time. A successful checked transform precedes application delivery. The receive callback borrows its buffer until return. | Clock quality, availability, traffic observability and application authorization are deployment concerns. The application owns any retained plaintext or metadata, including log files. |
| State after completion | The owner receives a local in-memory update at the successful join boundary. Explicit erase and disposal calls cover the named native objects. | The owner protects backups, coordinates persistence, revocation and rollback policy, and withholds an uncertain pair until recovery or replacement. Local success cannot attest remote persistence. |

The dependency comparison covers the pinned Linux source. Other root builds that track a moving checkout retain their original identity limits. The asset and trust decisions cover the inventory and allocation of responsibilities only.

### Frame and credential identities

**Checked frame round trip.** Assume an admissible packet with payload length equal to its declared length L and live disjoint buffers. Give the encoder room for 21 + L bytes, pass the exact returned span to the decoder and provide at least L writable payload bytes. The encoder places flag, length, sequence and UTC at offsets 0, 1, 5 and 13. For a 32- or 64-bit unsigned field, little-endian encoding selects octet i by shifting right by 8i and retaining eight bits. Decoding shifts each octet back and combines disjoint bit ranges. Every original bit occurs once. Copying L bytes at offset 21 therefore restores the four fields and body, while preserving the caller’s destination payload pointer. Pointer values and structure padding are outside the identity. See [header operations](../../../../DKTP/dktp.c#L1108), [checked streams](../../../../DKTP/dktp.c#L1607) and [QSC conversions](https://github.com/QRCS-CORP/QSC/blob/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC/intutils.c#L696).

**Credential round trip.** The remote representation consists of 36 configuration bytes, eight expiry bytes, 16 identifier bytes, 32 secret bytes and V verification-key bytes. The local form adds a 16-byte peer identifier and S signing-key bytes. The lengths are 92 + V and 108 + S + V. For disjoint exact-sized inputs and outputs, the fixed slices and inverse conversion recover the named fields. Checked acceptance also requires the active 36-byte configuration and a positive UTC sample no later than expiry. The [checked imports](../../../../DKTP/dktp.c#L1297) require the exact length and erase a writable destination on a returned import error. The [pair check](../../../../DKTP/dktp.c#L1235) is a separate operation.

**Exchange capacities.** Let D equal the selected signature length plus the 64-byte digest, E the encapsulation public-key length and C the ciphertext length. From the [message definitions](../../../../DKTP/dktp.h#L863), the request bodies have lengths 52 + D, C + E + D and 128. The response bodies have lengths D + E, C + D and 128. Adding 21 bytes to each direction’s maximum gives the allocation sizes used by [both exchange drivers](../../../../DKTP/kex.c#L1021). For all seven selections the first two candidates in each direction already cover 128 bytes.

| Profile | Signature | Public key E | Ciphertext C | Request bytes | Response bytes |
|---|---:|---:|---:|---:|---:|
| ML-KEM-1024 / ML-DSA-87 | 4,627 | 1,568 | 1,568 | 7,848 | 6,280 |
| McEliece-6688128pc / ML-DSA-87 | 4,627 | 1,044,992 | 240 | 1,049,944 | 1,049,704 |
| McEliece-6688128pc / SLH-DSA-SHAKE-256s | 29,792 | 1,044,992 | 240 | 1,075,109 | 1,074,869 |
| HQC-5 / ML-DSA-87 | 4,627 | 7,237 | 14,421 | 26,370 | 19,133 |
| HQC-5 / SLH-DSA-SHAKE-256s | 29,792 | 7,237 | 14,421 | 51,535 | 44,298 |
| FrodoKEM-1344-SHAKE / ML-DSA-87 | 4,627 | 21,520 | 21,696 | 47,928 | 26,408 |
| FrodoKEM-1344-SHAKE / SLH-DSA-SHAKE-256s | 29,792 | 21,520 | 21,696 | 73,093 | 51,573 |

The largest of these frames is 1,075,109 bytes. Each body fits the 32-bit length field. Application plaintext uses a separate limit of 65,472 bytes. With the 64-byte tag and header, its maximum frame is 65,557 bytes. These calculations concern representation and capacity. They give no target stack or peak memory measurement.

### Conditional exchange derivation

**Claim.** Under the following assumptions the two roles described by Algorithms 1–7 in paper §4.8 admit a matching six-message path. The roles agree on the rolling transcript at corresponding message boundaries, initialize complementary channel parameters and end the three completed turns with matching counters. This is a hand derivation of functional correspondence. It gives no universal authentication, secrecy or replay verdict.

**Assumptions.** Use one honestly provisioned reciprocal pair, a common fixed profile and round policy, valid clocks and credentials, fresh state, adequate storage, successful allocation and socket timeout setup. Deliver the ordinary bytes unchanged and in order, with complete sends and reads. Assume valid randomness, correct signed-message recovery, matching KEM outputs, deterministic hashing and derivation, and correct associated-data transforms on matching contexts. These are operation contracts. Neither endpoint completion nor equality of the final state is assumed.

**Sequence induction.** Each endpoint starts with transmit and receive counters at zero. At the start of turn k + 1 both directions have completed k transfers. The request is stamped k. A full send increments the sender’s count, and the ordinary header check accepts the expected phase, type, size, time and sequence before incrementing the receiver’s count. The response has its own direction, also starting at k. Applying the same rule returns both roles to matching counts k + 1 after that completed turn. For k equal to 0, 1 and 2, the six header sequences are 0, 0, 1, 1, 2, 2. At successful completion each counter is 3. The first application header carries 4 if no control record intervenes. This comparison is between completed prefixes. Raw counters may differ during delivery, and a header increment alone says nothing about body acceptance.

**Transcript induction.** Write hᵢ for the digest of the serialized header and the signed fields in message i. For M1 both endpoints use the responder identifier and the complete configuration field. Successful verification with the preselected peer key and equality of the recomputed digest give the same h₁. Both set T₁ = H(h₁). For M2, M3 and M4 the additional fields are respectively the responder encapsulation key, the first ciphertext followed by the initiator encapsulation key, and the second ciphertext. The same delivered fields and header give matching hᵢ. If the preceding copies agree, both operations Tᵢ = H(Tᵢ₋₁ ∥ hᵢ) give equal results. This proves prefix equality through M4 using determinism alone. The [source register](../../../campaign.json) records each pair of completion lines.

**Directional parameters.** Let A be the initiator’s local secret and B its remote secret. The responder holds B locally and A remotely. They need not be equal. The matching first KEM outputs, TX label and B give identical first output streams. The peers install corresponding transmit and receive parameters and update their respective copies of A from the same first 32 output bytes. The second derivation uses the matching second KEM outputs, RX label and updated A. It consequently gives matching reverse-direction parameters and the same update to B. Each directional derivation produces two 72-byte blocks. The first 64 bytes supply the key and the next 32 the nonce. The 13-byte labels exclude their terminators. The [initiator](../../../../DKTP/kex.c#L451) and [responder](../../../../DKTP/kex.c#L813) install opposite endpoint roles. Parameter agreement does not imply identical context memory or prove key independence.

**Confirmation.** With the M5 header as associated data, the responder recovers T₄. Both sides hash T₄ followed by the complete protected M5 body, including its tag. The responder protects that updated digest with the reverse context and M6 header. The initiator’s local verification recovers its own updated digest. The responder sets its internal established flag while constructing M6, before checking the full send. The initiator verifies M6 locally. Neither event is an acknowledgement of durable state at the other peer. No seventh wire message is implied.

### Publication of application state

A successful checked record transform precedes the [receive callback](../../../../DKTP/client.c#L810). The worker owns the message and erases and releases it when the callback returns. On the transmit side the counter advances on successful transformation, before the local socket byte count is known. A transform result alone cannot confirm peer receipt.

For a valid, exclusively owned pair, returning callbacks and a successful worker join, the [endpoint](../../../../DKTP/client.c#L955) first uses the joined worker’s result. A local shutdown request selects the local result only for the documented boundary wake or a successful worker result. With ratchets enabled, a pending update overrides success. The only caller-record copies are inside the resulting success branch. Therefore both assignments share a local success condition. This proves neither crash atomicity nor simultaneous peer commit. The socket and connection remain subject to their documented owner’s lifetime.

The [session logger](../../../../DKTP/logger.c#L362) distinguishes explicit ownership from session references. Under successful locking, last session release respects explicit ownership, and explicit disposal respects remaining sessions. A write checks the formatted line, flush and close. These are local file operations with no cross-process or crash-durability conclusion.

### Separate review of the claims

The second reading distinguished the socket reads from the header validations, compared transcript values at matching prefixes and checked the two local completion points. It also narrowed AT-09. The [connected fixtures](../../../../Tests/dktptest.c#L699) set up their own state and directly enter the exchange drivers. They check established flags, reciprocal evolved secrets, timeout restoration, binary transfers and sequential directional updates. The [worker fixture](../../../../Tests/dktptest_client.c#L261) requests non-notifying shutdown, joins both workers and checks that the handles remain assigned. These results establish neither an authenticated peer close nor the top-level caller handoff or reconnect.

The constructive path supports the paper’s ordinary functional flow. No native DKTP proof run, verified reachability lemma or proof receipt is recorded. All 20 formal security criteria retain their prior dispositions. The supplemental manual assessment above covers specific implementation obligations. Full security acceptance and independent approval remain open.

## Limits on full qualification

| Area | Evidence and limit |
|---|---|
| Instrumentation and analysis | Retain the historical sanitizer passes at their original scope. Current instrumentation, concurrency, fault evidence and reviewed diagnostics remain incomplete. The 21 historical Clang logs report 42 occurrences at six locations across three files and seven profiles. Those counts carry no current finding verdict. The three audited CodeQL uploads leave alert counts and triage unconfirmed. |
| Coverage and fuzzing | [Production line and branch measurements](../Results/coverage.json) are absent. The records lack support for the 95% line and 90% branch targets, feasibility exclusions and completion of applicable predeclared fuzz budgets. |
| Bounded, timing and binary evidence | Tool controls establish capability within their recorded environments. No accepted product verdict transfers to the audited configuration. |
| Platforms and interoperability | The 648 recorded accelerated compile commands match the three historical Linux flag sets. Both McEliece executables passed in the [pinned Linux job](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638485/job/161498310471) with an 8192 KiB shell stack limit. Target margins remain unmeasured. Windows, macOS ARM64 and the root Ubuntu job cover the default profile. Earlier independent-process records use older inputs. The current [loopback fixture](../../../../Tests/README.md#test-coverage) uses one process. The current separate-process fixture has no runtime verdict for either address family. |
| Shared capabilities and QSC | The [recorded controls](../../../Toolchain/README.md#reuse-and-closure) retain their original scope. H-09 lacks a confirmed backend. H-10 covers a synthetic control. The four functional jobs agree on 181 QSC source names. Only the Linux native job verifies its checkout. An earlier [QSC offline run](https://github.com/QRCS-CORP/QSC/actions/runs/49474615679) matches all 25 selected ML-KEM and ML-DSA files, including the three differences from the component baselines. The [comparison](../../../dependency-map.json) also covers the single editorial SLH-DSA difference. The [Ubuntu](../Results/Archives/qsc-152303219695-pq-results.json) and [Windows](../Results/Archives/qsc-152303219536-pq-results.json) records establish offline functional results only. The [consolidated record](../Results/Archives/qsc-49474615679-consolidated.json) retains its coverage limits. The RCS reference has matching source and restricted scope. The QSC catalogue defers the dedicated Classic McEliece campaign. |

The [credential](../Results/Tests/QSA-DKTP-CORE-004.json) and [profile](../Results/Tests/QSA-DKTP-CORE-005.json) groups each passed 28 times. The [four original logs](../Results/Archives/core-release-logs.zip) record both import APIs rejecting all six other identifiers for each profile. AT-06 and AT-13 share these profile records. They are included in the original 252 group results. No peer identity, role mismatch or live negotiation verdict follows. Storage, rollback prevention and recovery remain application responsibilities.

The [AT-15 fixture](../Runners/endpoint.c) compiled and linked against pinned QSC. Its [manual workflow](../../../../.github/workflows/assurance-pa02-endpoint.yml) has no execution verdict. The [campaign register](../../../campaign.json) fixes the residual scope at this one job with two address families. The 13 full-qualification headings overlap the 70 criteria. Six have partial credit and seven have insufficient evidence. The public plan defers AT-15 and proof execution. Its dispatch set is empty. Commercial SDK tests have a separate record.


## Conclusion

The accepted observations cover the ordinary paired exchange, the measured packet and credential checks, and the local state transitions described above. The evidence supports engineering acceptance within those bounds. Full qualification remains open. The [campaign record](../../../campaign.json) preserves the criteria, revisions and responsible reviewers.
