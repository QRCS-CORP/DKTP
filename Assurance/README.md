# DKTP engineering assurance

**10/10 hosted CTest executions passed** on [the audited implementation](https://github.com/QRCS-CORP/DKTP/commit/894eed4bc2163364b3d0cea212e1de3e5427f355). The seven-profile Linux x64 job verified the QSC checkout. Three platform builds each exercised the default profile.

[Implementation](../README.md) · [Job records](Components/DKTP/Results/README.md#audited-revision) · [Campaign](campaign.json) · [Applicability](applicability.json) · [Index](index.json) · [Checksums](SHA256SUMS)

## Engineering acceptance

**Closed by the QRCS project owner on 30 December 2026 under scoped engineering acceptance.** The decision covers the integrated repairs, documented source and design observations, functional results in their measured configurations and reconciliation of the retained evidence. No further execution is scheduled under this decision.

| Decision | Scope and evidence |
|---|---|
| Engineering audit | The [13 public or shared dispositions](campaign.json) stand. D07 leaves McEliece stack sizing to each deployment. D16 confirms the exact QSC revision for the pinned Linux build only. |
| Assurance reconciliation | The [70 criterion decisions](applicability.json) include 30 with scoped support and 40 with insufficient evidence. The 40 decisions limit the claims that the evidence supports. They carry no test verdict. |
| Full public qualification | The [PA-02 assessment](Components/DKTP/Analysis/README.md#limits-on-full-qualification) retains 13 overlapping headings, six with partial support and seven with insufficient evidence. Full qualification remains blocked. The owner granted no waiver or release authorization. |
| Deferred work | AT-15 for IPv4 and IPv6, product proofs and private execution remain deferred. The [original manifest](https://github.com/QRCS-CORP/DKTP/blob/681dff458cad0b3ed661cdececc0341de95d8ccc/Assurance/campaign.json) has an empty dispatch set. |

The owner’s decision applies to [the 29 December evidence package](https://github.com/QRCS-CORP/DKTP/commit/681dff458cad0b3ed661cdececc0341de95d8ccc), `DKTP-source-2026.12.29.4`. OpenAI Codex reconciled the documentation on 30 December against QRCS-PSAAS 1.1 and the QRCS Assurance Project Template. The [campaign register](campaign.json) preserves the prior register digest, the AT-15 scope digest and the source, review and execution dates.

## Audited implementation

The [source inventory](../Release/manifest.json) identifies the four repairs and the later SR-15 documentation changes. The regression suite exercised packet handling, credentials, logging, binary messages and directional ratchets. The IPv4 and IPv6 fixtures use the same native implementation in one process and bypass the fixed-port listener.

| Evidence at `894eed4b` | Recorded result | Scope |
|---|---:|---|
| [Native Linux](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638485) | 7/7 passed | Ubuntu 24.04 x64, GCC 13.3.0, QSC [`022145f5`](https://github.com/QRCS-CORP/QSC/tree/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC) |
| [Platform builds](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638500) | 3/3 passed | One ML-DSA-87 / ML-KEM-1024 executable on each platform, QSC selected from `master` |
| [CodeQL](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638519) | 3/3 uploads completed | C/C++ analysis on all three platforms. The logs establish upload completion. Alert counts and review remain unconfirmed. |

The [execution records](Components/DKTP/Results/README.md#audited-revision) link the seven jobs to their retained log excerpts. The [technical assessment](Components/DKTP/Analysis/README.md) maps these records to the supported claims. The commercial SDK and gateway have separate qualification records.

## Evidence by revision

| Record | Counting unit | Recorded result |
|---|---|---:|
| [Archived Linux matrix](Components/DKTP/Results/results.json), inputs reconciled at [`9586b3a3`](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6) | Nine named groups in each of 28 executable runs | 252/252 groups passed |
| [Earlier hosted regression](Components/DKTP/Results/hosted-results.json) at [`99cea0d0`](https://github.com/QRCS-CORP/DKTP/commit/99cea0d066253b541ef4b0f7c78a67d5b955fc14) | CTest executable runs | 10/10 passed |
| [Audited revision](campaign.json) at [`894eed4b`](https://github.com/QRCS-CORP/DKTP/commit/894eed4bc2163364b3d0cea212e1de3e5427f355) | CTest executable runs | 10/10 passed |
| [Shared toolchain](Toolchain/README.md) | Hosted jobs and archived outputs | 26 successful jobs, 26 verified archives |

The records describe different revisions and purposes. The 252 group verdicts belong to the historical matrix of four instruction-set configurations. The two hosted sets report executable verdicts. Infrastructure controls have their own register. Each execution contributes to its original record only.

## Review and applicability

The [implementation review](Components/DKTP/Analysis/README.md#manual-source-assessment) covers all nine production files, 100 definition sites and 58 header declarations. A separate internal challenge examined seven conclusions. The 15 source categories refer to specific contracts and observations. The [evidence decisions](Components/DKTP/Analysis/README.md#pa-02-review-decisions) also support four trust and recovery boundaries, eight design correspondences and portions of AT-01, AT-06 and AT-13. Shared observations count once.

The [historical instrumented matrix](Components/DKTP/Analysis/README.md#historical-instrumentation) records 45 completed native groups and 18 without a verdict across the two McEliece profiles. The [coverage record](Components/DKTP/Results/coverage.json) reports functional group counts. Production line and branch measurements are unavailable. The full qualification targets remain 95% and 90%, respectively.

The [hosted parser receipt](Components/DKTP/Results/Archives/hosted-163005620067.zip) records one [Tamarin 1.12.0 parser invocation](https://github.com/QRCS-CORP/DKTP/actions/runs/52672109736/job/163005620067). It accepted the [DKTP model](Components/DKTP/Formal/Tamarin/DKTP_KEX.spthy) with two existence statements and seven universal statements. No proof ran. The [model review](Components/DKTP/Analysis/README.md#dktp-key-exchange-theory) records its assumptions and source correspondence.

## Protocol security architecture

[Design and composition assessment](Components/DKTP/Design/README.md) · [Security objectives, threat model and dependency provenance register](Components/DKTP/Design/pa01-register.json)

| Security objective | DKTP mechanism |
|---|---|
| Peer authentication | Explicitly paired identities and signed asymmetric key establishment |
| Post-quantum key establishment | Fixed cryptographic profiles using QSC key encapsulation and signature implementations |
| Communication confidentiality and integrity | Authenticated RCS communications |
| Directional state separation | Independently maintained directional secrets |
| Key evolution | Directional ratchets and authenticated communication following state transitions |
| Profile consistency | Compile-time profile selection and credential profile validation |
| Credential protection | Sensitive local and remote credential records, managed by the owning application |

Both credential records carry confidential material. Applications control trusted provisioning, exclusive use, durable replacement and rollback prevention. When peer state is uncertain, applications must withhold the pair until trusted recovery or reprovisioning. The [design assessment](Components/DKTP/Design/README.md) maps the specification and paper to the native interfaces.

## Archived regression methodology

The archived campaign used GCC 14.2.0, CMake 3.31.6 and an AMD EPYC 9V74 Linux x86-64 environment. Release builds used optimization flags `-O3 -DNDEBUG`, an 8192 KiB stack and serial CTest execution with a 600-second timeout per executable. Randomized disposable credentials and local IPv4/IPv6 loopback connections exercised the native implementation.

Each of the seven cryptographic profiles was executed under each of the four instruction-set configurations. Each executable exercised nine named functional groups, yielding 28 executable runs and 252 group executions.

[Configuration register](Components/DKTP/Configurations/profiles.json) · [Test methodology and reproduction](Components/DKTP/Runners/README.md) · [Original execution transcripts](Components/DKTP/Results/Archives/core-release-logs.zip)

## Archived cryptographic profile qualification

| Key encapsulation | Digital signature | Scalar | AVX-AESNI | AVX2-AESNI | AVX512-AESNI |
|---|---|---:|---:|---:|---:|
| ML-KEM-1024 | ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| McEliece-6688128pc | ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| McEliece-6688128pc | SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| HQC-5 | ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| HQC-5 | SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| FrodoKEM-1344-SHAKE | ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| FrodoKEM-1344-SHAKE | SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| **Total passed** | | **63/63** | **63/63** | **63/63** | **63/63** |

All profiles use the DKTP native protocol and authenticated RCS communication. Both endpoints must use the same wire profile. Compatible instruction-set configurations and dependency revisions must be selected for each endpoint.

## Archived functional security verification

| Test record | Verified behavior | Result |
|---|---|---:|
| [QSA-DKTP-CORE-001](Components/DKTP/Results/Tests/QSA-DKTP-CORE-001.json) | Canonical 21-byte header serialization | 28/28 PASS |
| [QSA-DKTP-CORE-002](Components/DKTP/Results/Tests/QSA-DKTP-CORE-002.json) | Eight profile-specific control packet capacities | 28/28 PASS |
| [QSA-DKTP-CORE-003](Components/DKTP/Results/Tests/QSA-DKTP-CORE-003.json) | Minimum and maximum application packet boundaries | 28/28 PASS |
| [QSA-DKTP-CORE-004](Components/DKTP/Results/Tests/QSA-DKTP-CORE-004.json) | Randomized credential round trip, metadata and erasure | 28/28 PASS |
| [QSA-DKTP-CORE-005](Components/DKTP/Results/Tests/QSA-DKTP-CORE-005.json) | Rejection of all six alternate profile identifiers by both import APIs | 28/28 PASS |
| [QSA-DKTP-CORE-006](Components/DKTP/Results/Tests/QSA-DKTP-CORE-006.json) | Logger lifecycle, ownership and bounded writes | 28/28 PASS |
| [QSA-DKTP-CORE-007](Components/DKTP/Results/Tests/QSA-DKTP-CORE-007.json) | Concurrent logger writers and 64 complete messages | 28/28 PASS |
| [QSA-DKTP-CORE-008](Components/DKTP/Results/Tests/QSA-DKTP-CORE-008.json) | IPv4 randomized key exchange, bidirectional binary transfer and ratchets | 28/28 PASS |
| [QSA-DKTP-CORE-009](Components/DKTP/Results/Tests/QSA-DKTP-CORE-009.json) | IPv6 randomized key exchange, bidirectional binary transfer and ratchets | 28/28 PASS |

The complete test matrix demonstrates consistent packet handling, credential processing, logging and authenticated communication behavior across the evaluated profiles and instruction-set configurations. The IPv4 and IPv6 tests exercise key establishment, bidirectional binary transfer and directional state evolution.

[Detailed test index](Components/DKTP/Results/README.md) · [Structured results](Components/DKTP/Results/results.json) · [Functional coverage record](Components/DKTP/Results/coverage.json)

## Earlier hosted platform qualification

The following GitHub Actions executions are associated with [source commit 99cea0d066253b541ef4b0f7c78a67d5b955fc14](https://github.com/QRCS-CORP/DKTP/commit/99cea0d066253b541ef4b0f7c78a67d5b955fc14). Both workflow conclusions and the CTest verdicts were inspected.

| Platform | Executed profiles | CTest result | Evidence |
|---|---|---:|---|
| Ubuntu | ML-KEM-1024 / ML-DSA-87 | 1/1 PASS | [Job](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737008/job/159142085425) |
| macOS | ML-KEM-1024 / ML-DSA-87 | 1/1 PASS | [Job](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737008/job/159142085597) |
| Windows | ML-KEM-1024 / ML-DSA-87 | 1/1 PASS | [Job](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737008/job/159142085685) |
| Linux x64 | All seven profiles | 7/7 PASS | [Job](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737011/job/159142085476) |
| **Total** | | **10/10 PASS** | |

[Build workflow](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737008) · [Native Linux qualification](https://github.com/QRCS-CORP/DKTP/actions/runs/51495737011)

The hosted executions supplement the archived Linux matrix. Their [machine-readable execution register](Components/DKTP/Results/hosted-results.json) links retained CTest verdict excerpts and original GitHub Actions jobs. The archived 252-execution totals retain their original campaign scope.

## Hosted security verification infrastructure

The hosted assurance toolchain campaign (PA-00) established the execution environment for runtime instrumentation, static analysis, coverage, fuzzing, bounded verification, statistical timing analysis, relational binary verification and symbolic protocol modelling. Seven registered qualification workflows completed 26/26 jobs. The [evidence seal](https://github.com/QRCS-CORP/DKTP/actions/runs/51694721938) verified and retained 26 artifact archives against their original SHA-256 digests.

The table identifies the original tool controls. The [shared control decisions](Toolchain/README.md#reuse-and-closure) document five supplementary archive references and their limits. DKTP-specific properties require corresponding primary protocol evidence.

| Verification discipline | Method and observed outcome | Primary evidence |
|---|---|---|
| AddressSanitizer (ASan) | Clean fixture and intentional memory-access defect controls | [Archive](Toolchain/Archives/17740111716.zip) |
| UndefinedBehaviorSanitizer (UBSan) | Clean and intentionally undefined arithmetic/operation controls | [Archive](Toolchain/Archives/17739546505.zip) |
| LeakSanitizer (LSan) | Clean and intentionally leaking allocation controls | [Archive](Toolchain/Archives/17738693250.zip) |
| ThreadSanitizer (TSan) | Original race fixture and shared synchronized control | [Archive](Toolchain/Archives/17739907195.zip) |
| Clang Static Analyzer | Known-defect diagnostic control | [Archive](Toolchain/Archives/17739257916.zip) |
| CodeQL | C/C++ database construction, analysis and SARIF generation on DKTP | [Archive](Toolchain/Archives/17744985192.zip) |
| LLVM coverage | Measurement of exercised and unexercised fixture paths | [Archive](Toolchain/Archives/17739576541.zip) |
| libFuzzer | Seeded execution and deliberate crash detection | [Archive](Toolchain/Archives/17740235184.zip) |
| CBMC 6.6.0 | Bounded safe buffer control and unsafe out-of-bounds counterexample | [Archive](Toolchain/Archives/17740611889.zip) |
| dudect | Three repetitions each of fixed-workload and deliberately leaking synthetic controls | [Archive](Toolchain/Archives/17799801787.zip) |
| BINSEC 0.11.3 | Relational analysis of secure and deliberately secret-dependent ELF32 binaries | [Archive](Toolchain/Archives/17799679433.zip) |
| Tamarin 1.10.0 | Reachable honest trace, verified secrecy lemma and deliberate disclosure counterexample | [Archive](Toolchain/Archives/17741393680.zip) |
| Native platform qualification | CMake/CTest execution on Linux, Windows and macOS | [Execution](https://github.com/QRCS-CORP/DKTP/actions/runs/51510382485) |
| Evidence integrity | 26 registered archives retrieved, digest checked and ZIP integrity verified | [Verification register](Toolchain/archive-verification.json) |

### Statistical timing verification — dudect

dudect uses statistical comparison of execution-time distributions to detect secret-dependent timing behavior. The hosted control campaign used GCC -O2 and synthetic computations with a fixed workload or a deliberately input-dependent workload. The fixed workload was exercised with up to 20 batches of 100,000 measurements per trial.

| Trial | Deliberately leaking maximum t | Fixed workload peak t | Observed discrimination |
|---|---:|---:|---|
| 1 | 23545.24 | 2.77 | Expected |
| 2 | 26704.59 | 2.69 | Expected |
| 3 | 27771.16 | 2.70 | Expected |

All three leaking controls produced a leakage verdict. The fixed-workload controls completed without a leakage verdict. These establish detector functionality for the recorded fixtures. The [applicability record](applicability.json) tracks the separate protocol requirement.

### Relational machine-code verification — BINSEC

BINSEC 0.11.3, using OCaml 4.14.2, analyzed two synthetic Intel 80386 ELF32 binaries. The fixed control returned secure, completing one path and three instructions. The secret-dependent control returned insecure, identifying a control-flow leak and completing two paths and five instructions. Both controls completed without pending paths. This establishes relational verifier functionality for the qualified architecture.

### Tamarin tool controls

Tamarin evaluates security properties over symbolic protocol traces and adversarial interactions. The synthetic PA-00 models demonstrated reachability, a secrecy proof and detection of a deliberate disclosure counterexample. These controls qualify the tool. The [DKTP parser record](Components/DKTP/Analysis/README.md#dktp-key-exchange-theory) covers syntax only.

### Bounded implementation verification — CBMC

CBMC checks C-model assertions over bounded executions and produces counterexamples for violated properties. The hosted controls exercised a safe bounded buffer operation and an intentional out-of-bounds access. These two controls establish tool behavior on the recorded C fixtures.

[Detailed toolchain assessment](Toolchain/README.md) · [Machine-readable execution register](Toolchain/hosted-evidence.json) · [Verified archive register](Toolchain/archive-verification.json)

## Cryptographic dependencies

DKTP uses the QSC Cryptographic Library for its cryptographic and platform primitives.

| Dependency family | Protocol role |
|---|---|
| RCS | Authenticated communication |
| SHA-3, SHAKE, cSHAKE and KMAC | Hashing and cryptographic derivation/authentication functions |
| ML-KEM, Classic McEliece, HQC, FrodoKEM | Asymmetric key establishment |
| ML-DSA, SLH-DSA | Digital signatures |
| Random generation | Cryptographic randomness |
| Memory and platform primitives | Native execution and sensitive-state handling |

The [dependency register](dependency-map.json) distinguishes three sources. The historical Linux matrix identifies QSC by archive digest. The seven-profile hosted Linux job verifies a specific Git revision. The top-level Build and CodeQL workflows select `master` and leave the exact resolved revision unrecorded in their logs.

The pinned [QSC tree](https://github.com/QRCS-CORP/QSC/tree/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC) matches the complete `Source/QSC` tree at the [RCS qualification reference](https://github.com/QRCS-CORP/QSC/tree/6b9f223b84b0614557d4051892786a0fcdbaa914/Source/QSC). The [QSC status register](https://github.com/QRCS-CORP/QSC/blob/afa3f060f58397181ecb115b35e7ce38d414e0d4/Assurance/qualification-status.json) retains its limits on broader RCS acceptance and records the dedicated Classic McEliece campaign as deferred. The comparison establishes source identity for the RCS reference. Configuration and property limits still apply.

## Technical security assessment

The [correspondence review](Components/DKTP/Analysis/README.md#native-source-and-paper-correspondence) uses the December specification and formal analysis. The [PA-01 inventory](Components/DKTP/Design/pa01-register.json) records the earlier specification. For the current decisions, use the top-level [claims](claims.json) and [applicability](applicability.json) registers. The copies under `Components/DKTP/Results/` preserve the previous publication.

## Evidence catalogue

| Evidence | Human-readable record | Machine-readable record |
|---|---|---|
| Assurance inventory | This document | [Catalogue](index.json) |
| Audited revision | [Job records](Components/DKTP/Results/README.md#audited-revision) | [Campaign](campaign.json) |
| Security claims | [Component assessment](Components/DKTP/README.md) | [Claims](claims.json) |
| Functional execution | [Test index](Components/DKTP/Results/README.md) | [Results](Components/DKTP/Results/results.json) |
| Coverage | [Test index](Components/DKTP/Results/README.md) | [Coverage](Components/DKTP/Results/coverage.json) |
| Applicability | [Analysis](Components/DKTP/Analysis/README.md) | [Applicability](applicability.json) |
| Configurations | [Reproduction](Components/DKTP/Runners/README.md) | [Profiles](Components/DKTP/Configurations/profiles.json) |
| Dependencies | [QSC Assurance](https://github.com/QRCS-CORP/QSC/tree/master/Assurance) | [Dependency map](dependency-map.json) |
| Primary artifacts | [Original logs](Components/DKTP/Results/Archives/core-release-logs.zip) | [Artifact register](artifacts.json) |
| Integrity | [Source digest register](Components/DKTP/Configurations/source-sha256.txt) | [SHA-256 manifest](SHA256SUMS) |

## Independent reproduction and evidence integrity

The archived native campaign is reconciled to the retained library and test sources at [commit 9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6). All 17 input digests match the historical revision. Eight match the audited revision byte for byte. The [campaign register](campaign.json) lists the nine changed paths. All 355 QSC archive files matched their manifest. Against the hosted pin, 293 matched exactly, 49 matched after CRLF normalization and 13 remained different. The archive’s original Git commit is unknown. The [recovery assessment](Components/DKTP/Analysis/README.md#recovered-native-evidence) separates the historical instrumented results and the repair-parent evidence from the audited regression.

Use the [reproduction instructions](Components/DKTP/Runners/README.md), [configuration register](Components/DKTP/Configurations/profiles.json) and matching QSC dependency. The archived transcripts retain the original execution verdicts.

Verify the package from the `Assurance` directory. The manifest covers every file in that directory except itself. The [source verification guide](../Release/README.md) covers the entire public extraction, including this manifest.

```sh
sha256sum -c SHA256SUMS
```

## Technical references

- [DKTP protocol specification](../Documentation/DKTP%20Specification.docx)
- [DKTP formal analysis](../Documentation/dktp_formal.pdf)
- [Assurance references](Components/DKTP/References/README.md)
- [QSC assurance programme](https://github.com/QRCS-CORP/QSC/tree/master/Assurance)

---

[QRCS Corporation](https://www.qrcscorp.ca) · [DKTP repository](../README.md) · [QRCS Public Research and Evaluation License](../License.txt)
