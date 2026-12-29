# DKTP public qualification assessment

**28 December 2026 · QRCS-PSAAS 1.1 · Scoped functional acceptance**

The [audited revision](../Results/README.md#audited-revision) passed ten CTest executable runs. The [source assessment](../Design/README.md) and [repair inventory](../../../../Release/manifest.json) describe the reviewed implementation. The [historical matrix](../Results/README.md#archived-linux-matrix) retains its own revision and execution counts.

## Evidence boundaries

| Discipline | Recorded evidence and decision |
|---|---|
| Source and design | The December 27 review documents the repaired implementation and specification correspondence. The [historical register](../Design/pa01-register.json) lists ten objectives and twelve threats. Complete PSAAS review dispositions and full analytical acceptance remain open. |
| Instrumentation and concurrency | The functional suite includes concurrent logging and loopback sessions. The historical instrumented series is incomplete, including an unresolved connection observation. Complete sanitizer, concurrency and fault-handling dispositions remain open. |
| Static analysis | Three CodeQL 2.27.7 uploads completed on the audited revision. The public job logs leave alert disposition and analyzer acceptance unresolved. |
| Production coverage | The [coverage record](../Results/coverage.json) counts functional observations. No line or branch measurement supports either production coverage target. |
| Protocol analysis | PA-00 records tool controls. The catalogue lacks accepted DKTP-specific fuzzing, bounded verification, timing, binary and formal evidence for the required properties. |
| Platforms and interoperability | The default profile passed on macOS ARM64, Windows and Ubuntu. Pinned Linux x64 covered all seven profiles. Broader platform coverage and independent endpoint interoperability remain open. The [fixture](../../../../Tests/README.md#test-coverage) bypasses the fixed-port listener. |
| Dependencies | The [QSC comparison](../../../dependency-map.json) establishes the current Linux pin and its source relationship to specific component records. Historical archive equivalence, unpinned build identities and full property-level inheritance remain unresolved. |

The [applicability register](../Results/applicability.json) and [campaign record](../../../campaign.json) preserve these distinctions. This assessment adds no executions, changes no acceptance thresholds and grants no commercial release authorization.
