# DKTP Cryptographic Assurance and Verification

**Dual Key Tunneling Protocol | QRCS Corporation | December 2026**

[Protocol implementation](../README.md) · [Technical assessment](Components/DKTP/README.md) · [Test results](Components/DKTP/Results/README.md) · [Machine-readable catalogue](index.json) · [QSC Assurance](https://github.com/QRCS-CORP/QSC/tree/master/Assurance)

## Executive assurance summary

The Dual Key Tunneling Protocol (DKTP) provides authenticated post-quantum tunneling between explicitly provisioned peers. Its security architecture combines signed asymmetric key establishment, independently evolving directional secrets, authenticated RCS communications and directional ratchets.

The native regression campaign successfully exercised all seven cryptographic profiles across four Linux x86-64 instruction-set configurations. Subsequent hosted qualification established successful default-profile regression execution on Linux, macOS and Windows, together with all seven profiles in the hosted Linux native qualification workflow.

| Assurance metric | Recorded result |
|---|---:|
| Archived functional group executions | **252/252 PASS** |
| Archived CTest executable runs | **28/28 PASS** |
| Cryptographic profiles | 7 |
| Archived instruction-set configurations | 4 |
| Named functional test groups | 9 |
| Supplemental hosted CTest executions | **10/10 PASS** |
| Hosted build and qualification jobs | **4/4 PASS** |

The tables identify the original campaigns. For the December 27 implementation, consult the [source inventory](../Release/README.md) and [pinned Linux regression](https://github.com/QRCS-CORP/DKTP/actions/runs/52220344523).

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

The protocol specification and formal analysis describe the design and its security assumptions. The implementation evidence demonstrates the corresponding native behavior in the tested configurations.

## Assurance methodology

The archived campaign used GCC 14.2.0, CMake 3.31.6 and an AMD EPYC 9V74 Linux x86-64 environment. Release builds used optimization flags `-O3 -DNDEBUG`, an 8192 KiB stack and serial CTest execution with a 600-second timeout per executable. Randomized disposable credentials and local IPv4/IPv6 loopback connections exercised the native implementation.

Each of the seven cryptographic profiles was executed under each of the four instruction-set configurations. Each executable exercised nine named functional groups, yielding 28 executable runs and 252 group executions.

[Configuration register](Components/DKTP/Configurations/profiles.json) · [Test methodology and reproduction](Components/DKTP/Runners/README.md) · [Original execution transcripts](Components/DKTP/Results/Archives/core-release-logs.zip)

## Cryptographic profile qualification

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

## Functional security verification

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

## Hosted platform qualification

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

The table identifies the tool controls and the fixtures on which they ran. DKTP-specific properties require corresponding primary protocol evidence.

| Verification discipline | Method and observed outcome | Primary evidence |
|---|---|---|
| AddressSanitizer (ASan) | Clean fixture and intentional memory-access defect controls | [Archive](Toolchain/Archives/17740111716.zip) |
| UndefinedBehaviorSanitizer (UBSan) | Clean and intentionally undefined arithmetic/operation controls | [Archive](Toolchain/Archives/17739546505.zip) |
| LeakSanitizer (LSan) | Clean and intentionally leaking allocation controls | [Archive](Toolchain/Archives/17738693250.zip) |
| ThreadSanitizer (TSan) | Clean and intentional data-race controls | [Archive](Toolchain/Archives/17739907195.zip) |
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

All three leaking controls produced a leakage verdict. The fixed-workload controls completed without a leakage verdict. These establish detector functionality for the recorded fixtures. Protocol-specific timing analysis is assigned to PA-03.

### Relational machine-code verification — BINSEC

BINSEC 0.11.3, using OCaml 4.14.2, analyzed two synthetic Intel 80386 ELF32 binaries. The fixed control returned secure, completing one path and three instructions. The secret-dependent control returned insecure, identifying a control-flow leak and completing two paths and five instructions. Both controls completed without pending paths. This establishes relational verifier functionality for the qualified architecture.

### Symbolic protocol verification — Tamarin

Tamarin evaluates security properties over symbolic protocol traces and adversarial interactions. The hosted qualification established honest-trace reachability, verification of a secrecy lemma and detection of a deliberate disclosure counterexample. The DKTP [design register](Components/DKTP/Design/pa01-register.json) tracks the separate protocol objectives.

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

The archived campaign identifies its QSC dependency by archive and SHA-256 digest in the [dependency register](dependency-map.json). Inherited assurance evidence is evaluated against the applicable source revision, configuration and security property.

[QSC cryptographic assurance catalogue](https://github.com/QRCS-CORP/QSC/tree/master/Assurance)

## Technical security assessment

The completed functional matrix supports DKTP's authenticated tunneling and directional state-evolution behavior across the seven evaluated wire profiles. The supplemental hosted results establish successful default-profile regression execution on three operating systems and all-profile execution on Linux x64.

| Assessment discipline | Evidence disposition |
|---|---|
| Native functional regression | 252/252 archived group executions passed |
| Hosted platform regression | 10/10 CTest executions passed |
| Protocol design | [Implementation correspondence](Components/DKTP/Design/README.md) documented. Stateful composition and analytical acceptance remain open |
| Instrumented execution | Complete sanitizer qualification and disposition of the recorded instrumented connection failure remain outstanding |
| Source and branch coverage | Measurement outstanding |
| Side-channel analysis | Statistical timing and semantic machine-code assessment outstanding |
| Extended platform qualification | ARM64 and broader Windows/macOS profile qualification outstanding |
| Dependency assurance | Historical archive identified; exact Git revision equivalence and inherited evidence reconciliation outstanding |

[Component assessment](Components/DKTP/README.md) · [Design evidence](Components/DKTP/Design/README.md) · [Analytical obligations](Components/DKTP/Analysis/README.md)

## Consolidated technical assessment

The retained native protocol evidence establishes successful authenticated IPv4 and IPv6 key establishment, bidirectional binary transfer, ratcheting, credential serialization and profile rejection across the seven profiles and four recorded ISA configurations. Source inspection confirms directional cSHAKE derivation, transcript confirmation under RCS, authenticated serialized headers, credential identity validation and explicit secret disposal. The configuration field is 36 bytes, the packet header 21 bytes and the timestamp tolerance 60 seconds.

DKTP draws on the component-level cryptographic assurance evidence maintained in the [QSC assurance catalogue](https://github.com/QRCS-CORP/QSC/tree/master/Assurance). This evidence complements DKTP's protocol-specific qualification. Dependency provenance and evidence applicability are maintained in the [design register](Components/DKTP/Design/pa01-register.json), with applicability determined by the technical impact of implementation changes on the assessed security properties.

The hosted toolchain campaign retained 26 verified archives. Its Tamarin, CBMC, dudect and BINSEC control results establish tool operation on the recorded fixtures. Protocol design analysis is separately documented in the [formal analysis](../Documentation/dktp_formal.pdf). The paper states its model assumptions. The tool controls establish results for their own fixtures.

The native functional evidence and hosted archive retention are accepted for their recorded scope. This consolidation introduces no new test execution and does not require repetition of accepted evidence. Protocol-specific analytical acceptance is recorded only against identified primary results.

## Evidence catalogue

| Evidence | Human-readable record | Machine-readable record |
|---|---|---|
| Assurance inventory | This document | [Catalogue](index.json) |
| Security claims | [Component assessment](Components/DKTP/README.md) | [Claims](claims.json) |
| Functional execution | [Test index](Components/DKTP/Results/README.md) | [Results](Components/DKTP/Results/results.json) |
| Coverage | [Test index](Components/DKTP/Results/README.md) | [Coverage](Components/DKTP/Results/coverage.json) |
| Applicability | [Analysis](Components/DKTP/Analysis/README.md) | [Applicability](applicability.json) |
| Configurations | [Reproduction](Components/DKTP/Runners/README.md) | [Profiles](Components/DKTP/Configurations/profiles.json) |
| Dependencies | [QSC Assurance](https://github.com/QRCS-CORP/QSC/tree/master/Assurance) | [Dependency map](dependency-map.json) |
| Primary artifacts | [Original logs](Components/DKTP/Results/Archives/core-release-logs.zip) | [Artifact register](artifacts.json) |
| Integrity | [Source digest register](Components/DKTP/Configurations/source-sha256.txt) | [SHA-256 manifest](SHA256SUMS) |

## Independent reproduction and evidence integrity

The archived native campaign is reconciled to the retained library and test sources at [commit 9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6). Seventeen historical source and build inputs match the retained source identities. The dependency register identifies the historical QSC archive. Its exact Git revision remains unresolved. The current Linux pin applies to the new build only.

Use the [reproduction instructions](Components/DKTP/Runners/README.md), [configuration register](Components/DKTP/Configurations/profiles.json) and matching QSC dependency. The archived transcripts retain the original execution verdicts.

Run the following check from the Assurance directory. The December 27 review traced three outdated digests to catalogue edits after the [previous inventory](https://github.com/QRCS-CORP/DKTP/commit/9e48a944a6fca61fa9aeb56d3a6581541910829a). The refreshed manifest covers the catalogue, archived evidence and original source identities.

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
