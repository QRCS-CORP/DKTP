# Hosted assurance toolchain qualification (PA-00)

## Qualification disposition

All 26 hosted jobs completed successfully. QRCS retained all 26 archives and verified them against their registered SHA-256 digests. Configuration and analytical acceptance remain separate decisions.

[Hosted execution and artifact register](hosted-evidence.json)

The register identifies seven successful hosted runs, comprising 26 successful jobs and 26 artifact records. The December 28 check matched all 26 archives to GitHub artifact metadata, verified ZIP integrity and checked 64 member digests across nine internal manifests. These counts measure infrastructure execution. Run 51525540171 checked the initial 18 archives. The [evidence seal](https://github.com/QRCS-CORP/DKTP/actions/runs/51694721938) covers the [complete register](archive-verification.json). The December 27 review matched each archive to its hosted metadata and checked every ZIP member.

| ID | Capability | Disposition | Evidence run |
|---|---|---|---|
| H-01 | Native build and CTest | Hosted Linux, Windows and macOS execution established | 51510382485 |
| H-02 | ASan, UBSan, LSan | Synthetic clean and defect controls executed | 51516242439 |
| H-03 | TSan | Race and clean controls executed; synchronized fixture equivalence to review | 51516242439 |
| H-04 | Static analysis | Clang analyzer control and CodeQL execution established; CodeQL known-defect control evidence to reconcile | 51516242439, 51527609273 |
| H-05 | Coverage | Exercised and unexercised fixture controls executed | 51516242439 |
| H-06 | Fuzzing | Seeded and crashing fixture controls executed | 51516242439 |
| H-07 | CBMC | Bounded safe and unsafe controls executed; unwinding evidence to reconcile | 51518957973 |
| H-08 | dudect | Expected functional outcomes verified in three repetitions of each synthetic control | 51663611556 |
| H-09 | BINSEC | Secure and insecure ELF32 outcomes verified | 51663611556 |
| H-10 | Tamarin | Reachability, secrecy and counterexample controls executed | 51522765023 |
| H-11 | ProVerif | Not selected; Tamarin is primary | — |
| H-12 | Hosted platform | Native platform execution established; capability inventory to reconcile | 51510382485 |
| H-13 | Evidence pipeline | 26 archives retained with verified digests and ZIP integrity | 51694721938 |

## Analytical controls

The [final execution](https://github.com/QRCS-CORP/DKTP/actions/runs/51663611556) used isolated synthetic computations, independent of QSC primitives.

| Trial | Deliberately leaking maximum t | Fixed workload peak t |
|---|---:|---:|
| 1 | 23545.24 | 2.77 |
| 2 | 26704.59 | 2.69 |
| 3 | 27771.16 | 2.70 |

The timing detector distinguished the two fixture classes in all three repetitions. The fixture uses GCC -O2 and a bounded 20 batches of 100000 measurements per clean trial. The exact upstream revision, sample-floor reconciliation and optimized-code inspection remain to be recorded for reproducible acceptance.

BINSEC 0.11.3 with OCaml 4.14.2 evaluated the ELF32 synthetic pair. The fixed control returned secure, with one completed path and no pending paths. The deliberately secret-dependent control returned insecure, identifying a control-flow leak and completing two paths. The qualified binary architecture is Intel 80386 ELF32.

## Reuse and closure

Reuse equivalent accepted evidence rather than repeat controls. QSC primitive assurance belongs to the QSC campaign. The [campaign register](../campaign.json) separates earlier native fixtures from the audited revision. The [protocol assessment](../Components/DKTP/Analysis/README.md) records the limits of analytical and interoperability evidence.

Analytical acceptance requires reconciliation of the remaining control details against A01 and identification of the tool, action, solver and fixture revisions.
