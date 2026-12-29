# DKTP public qualification assessment

**28 December 2026 · QRCS-PSAAS 1.1 · Scoped acceptance**

All ten hosted CTest executions passed on [the audited revision](../Results/README.md#audited-revision). Full public qualification remains blocked. The [campaign record](../../../campaign.json) separates the measurements by revision and records the source, toolchain and dependency comparisons. The [applicability register](../../../applicability.json) records 70 review decisions. Each criterion can cite several observations from the same execution.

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

The [individual decisions](../../../applicability.json) cover the evidence available at [revision R6](https://github.com/QRCS-CORP/DKTP/tree/8149691a3ce81927ba09aed3cd21fd4567599bdd/Assurance) and the source and artifact comparisons below. Each entry identifies the evidence, its applicability to the audited revision and any remaining gap. A rejected submission means the evidence is insufficient for the claim. All recorded test results retain their original verdicts.

| Review area | Scoped acceptance | Insufficient evidence | Decision |
|---|---:|---:|---|
| Threat model | 1 | 8 | TM-09 establishes the objectives, prerequisites and exclusions. The other assumptions lack a complete assessment against native behavior. |
| Design | 0 | 11 | The [profile, framing and identity comparisons](../Design/README.md) stand. Broader design acceptance remains blocked. |
| Production source | 0 | 15 | The inventory covers all nine files. The retained reviews do not cover every function and interaction or include a distinct source challenge. |
| Protocol test groups | 2 | 13 | AT-01 covers measured lifecycle and size cases. AT-13 covers the native credential contract. |
| Formal properties | 0 | 20 | The [paper](../../../../Documentation/dktp_formal.pdf) supplies conditional arguments. The records lack accepted product proofs with non-vacuity and implementation correspondence. |
| **Total** | **3** | **67** | **All 70 evidence decisions are recorded. Full PA-02 acceptance is blocked.** |

The [engineering record](../../../campaign.json) retains 13 public or shared decisions. Ten have 52 earlier citations across 20 finding and file pairs. Seven native files changed after that review. The two unchanged logger files have no direct citation in this subset. The other three decisions address native configuration policy, dependency identity and snapshot integrity. D07 retains the deployment sizing limitation. D16 accepts an exact checkout only for the pinned native Linux job.

### Message correspondence

The earlier engineering review identified a sender and receiver for each of six messages. The [D01 repair](https://github.com/QRCS-CORP/DKTP/commit/4ed1a1cd6e7225ecc184d7b64cf7526ad0f7793c) changed each of those receiver references. The retained [source trace](../../../campaign.json) connects the original lines to the repair and the audited revision. Both locations use the same named type for each message. This supports the source correspondence for D01. AT-04 still lacks a runtime verdict on message ordering.

| Message | Type | Audited sender | Audited receiver |
|---|---|---:|---:|
| M1 | `dktp_flag_connect_request` | [228](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L228) | [1257](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1257) |
| M2 | `dktp_flag_connect_response` | [691](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L691) | [1074](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1074) |
| M3 | `dktp_flag_exchange_request` | [346](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L346) | [1283](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1283) |
| M4 | `dktp_flag_exchange_response` | [828](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L828) | [1102](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1102) |
| M5 | `dktp_flag_establish_request` | [499](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L499) | [1311](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1311) |
| M6 | `dktp_flag_establish_response` | [971](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L971) | [1129](https://github.com/QRCS-CORP/DKTP/blob/894eed4bc2163364b3d0cea212e1de3e5427f355/DKTP/kex.c#L1129) |

### Formal evidence

The [original H-10 archive](../../../Toolchain/Archives/17741393680.zip) and the [replacement run](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927025) contain the same two control models, verified by SHA-256. The replacement archive also contains a SATP model. None of these supplies a DKTP product witness or lemma verdict. The [earlier paper](https://github.com/QRCS-CORP/DKTP/blob/10e11916acecc906eefd2807be8112c0614c22d8/Documentation/dktp_formal.pdf) differs from the audited edition. The two current copies have the same digest and represent one analysis.

## Limits on full qualification

| Area | Evidence and limit |
|---|---|
| Instrumentation and analysis | Retain the historical sanitizer passes at their original scope. Current instrumentation, concurrency, fault evidence and reviewed diagnostics remain incomplete. The 21 historical Clang logs report 42 occurrences at six locations across three files and seven profiles. Those counts carry no current finding verdict. The three audited CodeQL uploads leave alert counts and triage unconfirmed. |
| Coverage and fuzzing | [Production line and branch measurements](../Results/coverage.json) are absent. The records lack support for the 95% line and 90% branch targets, feasibility exclusions and completion of applicable predeclared fuzz budgets. |
| Bounded, timing and binary evidence | Tool controls establish capability within their recorded environments. No accepted product verdict transfers to the audited configuration. |
| Platforms and interoperability | The 648 recorded accelerated compile commands match the three historical Linux flag sets. Both McEliece executables passed in the [pinned Linux job](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638485/job/161498310471) with an 8192 KiB shell stack limit. Target margins remain unmeasured. Windows, macOS ARM64 and the root Ubuntu job cover the default profile. Earlier independent-process records use older inputs. The current [loopback fixture](../../../../Tests/README.md#test-coverage) uses one process. The current separate-process fixture has no runtime verdict for either address family. |
| Shared capabilities and QSC | The [recorded controls](../../../Toolchain/README.md#reuse-and-closure) retain their original scope. H-09 lacks a confirmed backend. H-10 covers a synthetic control. The four functional jobs agree on 181 QSC source names. Only the Linux native job verifies its checkout. An earlier [QSC offline run](https://github.com/QRCS-CORP/QSC/actions/runs/49474615679) matches all 25 selected ML-KEM and ML-DSA files, including the three differences from the component baselines. The [comparison](../../../dependency-map.json) also covers the single editorial SLH-DSA difference. The [Ubuntu](../Results/Archives/qsc-152303219695-pq-results.json) and [Windows](../Results/Archives/qsc-152303219536-pq-results.json) records establish offline functional results only. The [consolidated record](../Results/Archives/qsc-49474615679-consolidated.json) retains its coverage limits. The RCS reference has matching source and restricted scope. The QSC catalogue defers the dedicated Classic McEliece campaign. |

The [credential](../Results/Tests/QSA-DKTP-CORE-004.json) and [profile](../Results/Tests/QSA-DKTP-CORE-005.json) groups each passed 28 times in the archived matrix. The application remains responsible for durable storage, rollback prevention and recovery.

The [AT-15 fixture](../Runners/endpoint.c) compiled and linked against pinned QSC. Its [manual workflow](../../../../.github/workflows/assurance-pa02-endpoint.yml) has no execution verdict. The [campaign register](../../../campaign.json) fixes the residual scope at this one job with two address families. All 13 remaining mandatory headings lack full acceptance. Four carry partial credit and nine have insufficient evidence for the heading. None authorizes dispatch. Public and private execution remain deferred.
