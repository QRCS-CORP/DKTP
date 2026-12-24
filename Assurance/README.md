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

The archived and hosted results are separately identified below, with direct links to their evidence.

## Protocol security architecture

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

## Hosted assurance toolchain qualification

The PA-00 hosted capability assessment establishes the infrastructure for protocol security analysis. Synthetic timing and relational controls produced their expected outcomes in the [final hosted execution](https://github.com/QRCS-CORP/DKTP/actions/runs/51663611556). The [qualification assessment](Toolchain/README.md) and [execution register](Toolchain/hosted-evidence.json) identify the demonstrated capabilities, evidence and remaining archival and reproducibility obligations. These infrastructure controls are distinct from DKTP product verification.

## Cryptographic dependencies

DKTP uses the Quantum Secure Cryptographic library (QSC) for its cryptographic and platform primitives.

| Dependency family | Protocol role |
|---|---|
| RCS | Authenticated communication |
| SHA-3, SHAKE and KMAC | Hashing and cryptographic derivation/authentication functions |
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
| Protocol design | Original specification and formal analysis available; stateful composition and source-to-model correspondence remain under assessment |
| Instrumented execution | Complete sanitizer qualification and disposition of the recorded instrumented connection timing finding remain outstanding |
| Source and branch coverage | Measurement outstanding |
| Side-channel analysis | Statistical timing and semantic machine-code assessment outstanding |
| Extended platform qualification | ARM64 and broader Windows/macOS profile qualification outstanding |
| Dependency assurance | Historical archive identified; exact Git revision equivalence and inherited evidence reconciliation outstanding |

[Component assessment](Components/DKTP/README.md) · [Design evidence](Components/DKTP/Design/README.md) · [Analytical obligations](Components/DKTP/Analysis/README.md)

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

The archived native campaign is reconciled to the retained library and test sources at [commit 9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6). Seventeen historical source and build inputs match the retained source identities. The historical QSC archive is identified in the dependency register; its exact Git commit equivalence has not been established.

Use the [reproduction instructions](Components/DKTP/Runners/README.md), [configuration register](Components/DKTP/Configurations/profiles.json) and matching QSC dependency. The archived transcripts retain the original execution verdicts.

Verify the assurance package from the Assurance directory:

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
