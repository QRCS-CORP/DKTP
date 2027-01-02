# Hosted assurance toolchain qualification (PA-00)

The hosted checks establish whether the build, analysis and evidence collection tools behave as expected. A deliberately faulty example should trigger the intended diagnostic. A clean example should complete under its specified conditions. These observations let reviewers interpret an instrumented run of the protocol. The [DKTP product assessment](../Components/DKTP/Analysis/README.md#limits-on-full-qualification) records the separate product conclusions.

## Qualification disposition

All 26 hosted jobs completed successfully. QRCS retained all 26 archives and verified them against their registered SHA-256 digests. The [campaign record](../campaign.json) links five shared synthetic control references and records runner images, workflow revisions and resolved actions. The original job and archive counts are unchanged.

[Hosted execution and artifact register](hosted-evidence.json)

The register identifies seven successful hosted runs, comprising 26 successful jobs and 26 artifact records. The December 28 check matched all 26 archives to GitHub artifact metadata, verified ZIP integrity and checked 64 member digests across nine internal manifests. These counts measure infrastructure execution. Run 51525540171 checked the initial 18 archives. The [evidence seal](https://github.com/QRCS-CORP/DKTP/actions/runs/51694721938) covers the [complete register](archive-verification.json). The December 27 review matched each archive to its hosted metadata and checked every ZIP member.

| ID | Capability | Disposition | Evidence run |
|---|---|---|---|
| H-01 | Native build and CTest | Hosted Linux, Windows and macOS execution established | 51510382485 |
| H-02 | ASan, UBSan, LSan | Synthetic clean and defect controls executed | 51516242439 |
| H-03 | TSan | Original expected race plus the SATP synchronized clean control, Clang 18.1.3 | 51516242439, 52162003615 |
| H-04 | Static analysis | Clang analyzer and CodeQL extraction supplemented by the SATP CodeQL 2.27.7 known-result control | 51516242439, 51527609273, 52162003615 |
| H-05 | Coverage | Exercised and unexercised fixture controls executed | 51516242439 |
| H-06 | Fuzzing | Seeded and crashing fixture controls executed | 51516242439 |
| H-07 | CBMC | Unwinding verified in both original results. HKDS supplies the scoped negative trace for CBMC 6.6.0 | 51518957973, 52167139929 |
| H-08 | dudect | Original observations retained. HKDS supplies six accepted trials within its recorded configuration | 51663611556, 52167139929 |
| H-09 | BINSEC | Secure and insecure ELF32 outcomes verified | 51663611556 |
| H-10 | Tamarin | Original results retained. Supported replacement pair verified for synthetic controls | 51522765023, 52162003615 |
| H-11 | ProVerif | Not selected; Tamarin is primary | — |
| H-12 | Hosted platform | Native execution on three OS classes. Linux x86-64 inventory verified for the observed runner | 51510382485 |
| H-13 | Evidence pipeline | 26 archives retained with verified digests and ZIP integrity | 51694721938 |

## Analytical controls

The [final execution](https://github.com/QRCS-CORP/DKTP/actions/runs/51663611556) used isolated synthetic computations, independent of QSC primitives.

| Trial | Deliberately leaking maximum t | Fixed workload peak t |
|---|---:|---:|
| 1 | 23545.24 | 2.77 |
| 2 | 26704.59 | 2.69 |
| 3 | 27771.16 | 2.70 |

The timing detector distinguished the two fixture classes in all three repetitions. The fixture uses GCC -O2 and a bounded 20 batches of 100000 measurements per clean trial. The [original archive](Archives/17799801787.zip) identifies revision `dc269651fb2567e46755cfb2a13d3875592968b5`. The shared control below has its own trial criteria and optimized-code review. Those criteria do not apply retroactively to the observations above.

BINSEC 0.11.3 with OCaml 4.14.2 evaluated the ELF32 synthetic pair. The fixed control returned secure, with one completed path and no pending paths. The deliberately secret-dependent control returned insecure, identifying a control-flow leak and completing two paths. The qualified binary architecture is Intel 80386 ELF32.

## Reuse and closure

Reuse equivalent accepted evidence rather than repeat controls. QSC primitive assurance belongs to the QSC campaign. The [campaign register](../campaign.json) separates earlier native fixtures from the audited revision. The [protocol assessment](../Components/DKTP/Analysis/README.md) records the limits of analytical and interoperability evidence.

The five shared archives matched their registered SHA-256 digests. ZIP checks and all 52 internal member digests passed. The [campaign record](../campaign.json) retains the decisions, job IDs, digests and configuration limits. Shared archives remain subject to GitHub retention.

| Capability | Scope of inheritance |
|---|---|
| H-03 and H-04 | The [SATP record](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/campaign.json) and [job index](https://github.com/QRCS-CORP/SATP/blob/391c333385f197dfcf42281d9df176c64f796324/Assurance/index.json) supply the synchronized Clang 18.1.3 counter and CodeQL 2.27.7 C/C++ control. The original DKTP clean fixture had no worker threads. |
| H-07 and H-08 | The [HKDS control record](https://github.com/QRCS-CORP/HKDS/blob/ad6fac98e06da5fee8167340e68dfce886f76b48/Assurance/Results/52167139929.json) supplies a CBMC 6.6.0 negative trace and six accepted timing trials with matching tool revision and GCC 13.3.0. No proof credit is assigned to the separate UNKNOWN assertion. |
| H-10 | [SATP job 161296927025](https://github.com/QRCS-CORP/SATP/actions/runs/52162003615/job/161296927025) supplied the three synthetic control outcomes for Tamarin 1.12.0 with Maude 3.5.1. The archive and all 13 member hashes matched. SATP protocol findings are outside this decision. |
| H-12 | The [inventory](Archives/17737521776.zip) records Ubuntu 24.04.5 x86-64, Intel Xeon 6975P-C, Clang 18.1.3, CMake 3.31.6 and Ninja 1.13.2. CPU capabilities belong to this runner only. |

One configuration limit remains for broader reuse. The [BINSEC job](https://github.com/QRCS-CORP/DKTP/actions/runs/51663611556/job/159698600216) installed Z3 4.8.12, but the retained record does not identify the selected backend. The [Tamarin archive](Archives/17741393680.zip) reports Maude 3.2 as unsupported while recording a successful installation check. That warning stays with the original tool pair. Use the supported replacement controls for H-10. H-11 was unselected.
