# DKTP public qualification assessment

**28 December 2026 · QRCS-PSAAS 1.1 · Scoped functional acceptance**

All ten hosted CTest executions passed on [the audited revision](../Results/README.md#audited-revision). Full public qualification remains open. The [campaign record](../../../campaign.json) separates the measurements by revision and records the source, toolchain and dependency comparisons. The [applicability register](../../../applicability.json) maps the original 70 TM, DR, SR, AT and FP identifiers to evidence and unresolved decisions. Those identifiers describe review criteria. They do not specify 70 tests.

## Recovered native evidence

| Record | Verified scope | Reuse decision |
|---|---|---|
| DKTP-10A and DKTP-10C | All four [primary transcripts](../Results/Archives/core-release-logs.zip) matched the archived originals. The 63 scalar and 189 accelerated group records matched all 252 native execution IDs. | Retain the original historical counts once. The consolidated index, branch copies and per-test reports refer to the same runs. |
| DKTP-10D and DKTP-10D-R1 | The original and retry binary manifests match. Five of seven historical profiles have complete instrumented verdicts. | Retain 45 historical group passes. No transfer to the audited sanitizer matrix. |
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

## Remaining public acceptance decisions

| Area | Outstanding evidence or decision |
|---|---|
| Source, design and findings | Retain the [engineering repairs](../../../../Release/manifest.json) and [source correspondence](../Design/README.md). Complete the production-file dispositions, threat and design review, challenge review, required adversarial group mapping and finding dispositions. |
| Instrumentation and analysis | Retain the historical sanitizer passes at their original scope. Current instrumentation, concurrency, fault evidence and reviewed diagnostics remain incomplete. Historical Clang logs cover three source files across seven profiles. The three audited CodeQL uploads leave alert counts and triage unconfirmed. |
| Coverage and fuzzing | [Production line and branch measurements](../Results/coverage.json) are absent. Reconcile the 95% line and 90% branch targets, feasibility exclusions and applicable predeclared fuzz budgets. |
| Bounded, timing, binary and formal evidence | Resolve applicable protocol-specific properties under their documented assumptions. Required formal results need non-vacuity and implementation correspondence. Tool controls and the design paper supply supporting evidence only. |
| Platforms and interoperability | The 648 recorded accelerated compile commands match the three historical Linux flag sets. Both McEliece executables passed in the [pinned Linux job](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638485/job/161498310471) with an 8192 KiB shell stack limit. Target margins remain unmeasured. Windows, macOS ARM64 and the root Ubuntu job cover the default profile. Earlier independent-process records use older inputs. The current [loopback fixture](../../../../Tests/README.md#test-coverage) uses one process. Establish equivalent authenticated endpoint evidence covering integrity and state transitions. Distinct processes suffice for compatibility. |
| Shared capabilities and QSC | Apply the [recorded control limits](../../../Toolchain/README.md#reuse-and-closure) and reconcile component properties for each relevant configuration. The four functional jobs agree on 181 QSC source names. Only the Linux native job verifies its checkout. An earlier [QSC offline run](https://github.com/QRCS-CORP/QSC/actions/runs/49474615679) matches all 25 selected ML-KEM and ML-DSA files, including the three differences from the component baselines. The [comparison](../../../dependency-map.json) also covers the single editorial SLH-DSA difference. The [Ubuntu](../Results/Archives/qsc-152303219695-pq-results.json) and [Windows](../Results/Archives/qsc-152303219536-pq-results.json) records establish offline functional results only. The [consolidated record](../Results/Archives/qsc-49474615679-consolidated.json) retains its coverage limits. The RCS reference has matching source and restricted scope. The QSC catalogue defers the dedicated Classic McEliece campaign. |

The [applicability register](../../../applicability.json) accepts TM-09 for the documented operating scope, AT-01 for the measured lifecycle and boundary cases, and AT-13 for the native credential contract. The [credential](../Results/Tests/QSA-DKTP-CORE-004.json) and [profile](../Results/Tests/QSA-DKTP-CORE-005.json) groups each passed 28 times in the archived matrix. The application remains responsible for durable storage, rollback prevention and recovery.

The [AT-15 fixture](../Runners/endpoint.c) compiled and linked against pinned QSC. Its [manual workflow](../../../../.github/workflows/assurance-pa02-endpoint.yml) has no execution verdict. The [campaign register](../../../campaign.json) fixes the residual scope at this one job with two address families. Thirteen mandatory headings retain limits on acceptance. The full campaign is not ready for dispatch. Public and private execution remain deferred.
