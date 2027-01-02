# DKTP — Dual Key Tunneling Protocol

[![Build](https://github.com/QRCS-CORP/DKTP/actions/workflows/build.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/DKTP/actions/workflows/build.yml)
[![CodeQL](https://github.com/QRCS-CORP/DKTP/actions/workflows/codeql-analysis.yml/badge.svg?branch=main)](https://github.com/QRCS-CORP/DKTP/actions/workflows/codeql-analysis.yml)
[![CodeFactor](https://www.codefactor.io/repository/github/qrcs-corp/dktp/badge)](https://www.codefactor.io/repository/github/qrcs-corp/dktp)
[![Platforms](https://img.shields.io/static/v1?label=Platforms&message=Linux%20%7C%20macOS%20%7C%20Windows&color=blue)](#evaluate-dktp)
[![Security](https://img.shields.io/static/v1?label=Security&message=Policy&color=blue)](https://github.com/QRCS-CORP/DKTP/security/policy)
[![License](https://img.shields.io/static/v1?label=License&message=QRCS%20PREL&color=blue)](License.txt)
[![Language](https://img.shields.io/static/v1?label=Language&message=C&color=blue)](#key-capabilities)
[![Docs](https://img.shields.io/static/v1?label=Docs&message=Protocol%20literature&color=brightgreen)](#technical-literature)
[![GitHub Last Commit](https://img.shields.io/github/last-commit/QRCS-CORP/DKTP.svg)](https://github.com/QRCS-CORP/DKTP/commits/main)
[![Security Standard](https://img.shields.io/static/v1?label=Security%20Standard&message=MISRA%20Target&color=blue)](https://misra.org.uk/)
[![Target Industry](https://img.shields.io/static/v1?label=Target%20Industry&message=Secure%20Communications&color=brightgreen)](#applications)

**Public research and evaluation edition**

The Dual Key Tunneling Protocol (DKTP) establishes an authenticated, bidirectional channel between two provisioned peers. Each direction has its own evolving secret and RCS-512 state. This repository contains the native C implementation and regression harness.

**All 10 hosted CTest executions passed** on [the audited revision](https://github.com/QRCS-CORP/DKTP/commit/894eed4bc2163364b3d0cea212e1de3e5427f355). Linux x64 passed all seven wire profiles with a pinned QSC checkout. The default profile also passed on Ubuntu, Windows and macOS ARM64.

QRCS closed the [engineering audit and assurance reconciliation](Assurance/README.md#engineering-acceptance) on **30 December 2026** under scoped engineering acceptance.

[Evaluation guide](#evaluate-dktp) · [Tests and results](#security-assurance) · [Assurance report](Assurance/README.md) · [Technical literature](#technical-literature) · [License](License.txt) · [QRCS Corporation](https://www.qrcscorp.ca)

## Overview

Each endpoint authenticates its peer through the provisioned credential pair. The key exchange combines fresh encapsulation material with persistent directional secrets. Applications control provisioning, credential storage and recovery. The separately licensed DKTP Extended SDK (DKTPE) supplies the integration interfaces.

## Key capabilities

- Mutually authenticated key establishment using post-quantum asymmetric cryptography.
- Independent directional secret evolution and authenticated directional ratchets.
- Authenticated binary application messages and authenticated connection closure.
- Seven selectable asymmetric cryptographic profiles.
- IPv4 and IPv6 transport over TCP.
- Native C implementation using the QSC Cryptographic Library.

## Applications

DKTP is designed for secure application communications, protected network services, device-to-device connections and proprietary communications infrastructure. Use the public harness to evaluate the protocol. QRCS licenses the DKTPE integration interfaces separately.

## Protocol architecture

DKTP endpoints establish authenticated sessions using provisioned credential pairs. Each endpoint retains its own local record and imports its peer’s remote record. The two independently generated secrets can differ. Directional cSHAKE derivations combine the corresponding provisioned secrets with fresh encapsulation material to establish separate RCS-512 states. Directional ratchets permit subsequent key evolution within an established session. Authenticated closure provides a protocol-level termination operation.

Credential pairs contain confidential material and must be provisioned through an authenticated, confidential mechanism. Applications must coordinate durable updates, prevent rollback and arrange trusted recovery or reprovisioning after uncertain transitions.

The initiator signs the first Connect Request (M1) with its own signing key. The request carries the intended responder's 16-byte key identifier from the initiator's remote peer record. The responder uses its preselected initiator verification key to verify the signed digest covering the serialized header, responder identifier and configuration field.

## Cryptographic profiles

Each build selects one wire profile. Both endpoints must use the same profile and compatible current credentials. The selectors below retain their established source names. Match the QSC revision and RCS round policy at both endpoints. The wire name alone does not identify the round policy.

| Build selector | Key encapsulation | Digital signature |
|---|---|---|
| `DILITHIUM_KYBER` (default) | ML-KEM-1024 | ML-DSA-87 |
| `DILITHIUM_MCELIECE` | McEliece-6688128pc | ML-DSA-87 |
| `SPHINCS_MCELIECE` | McEliece-6688128pc | SLH-DSA-SHAKE-256s |
| `DILITHIUM_HQC` | HQC-5 | ML-DSA-87 |
| `SPHINCS_HQC` | HQC-5 | SLH-DSA-SHAKE-256s |
| `DILITHIUM_FRODO` | FrodoKEM-1344-SHAKE | ML-DSA-87 |
| `SPHINCS_FRODO` | FrodoKEM-1344-SHAKE | SLH-DSA-SHAKE-256s |

### McEliece thread stacks

For both McEliece profiles, size the thread calling `dktp_send_asymmetric_ratchet_request` for request generation. The native receive thread processes incoming requests on its own stack. Check the default stack size used by QSC for that thread on each target.

In a Linux x86-64 scalar build with GCC 14.2 and `-O3 -fstack-usage`, the request function alone used just over 2 MiB and the response function alone used over 1 MiB. Allow additional stack space for the rest of each call chain and the runtime. Verify ratchets in both directions and subsequent application traffic with the intended thread settings.

## Security assurance

QRCS tested whether paired endpoints could establish a session, exchange exact binary messages and keep communicating after each direction changed keys. The [native suite](Tests/README.md#test-coverage) also checks how the implementation handles invalid input before a session begins.

| What the harness checks | Expected behavior |
|---|---|
| Packet encoding and limits | The 21-byte header matches a reference vector. Eight control formats fit their declared capacities. The decoder rejects short or overlong records and leaves the checked output intact. |
| Credential import | Both import functions accept a matching record and reject each of the six other profile identifiers. The suite checks metadata and erasure of the disposable records. |
| Logging | Writes respect the buffer limit and ownership rules. Concurrent writers produce 64 complete messages. |
| IPv4 and IPv6 sessions | Peers agree on updated secrets and deliver 1-byte and 65,472-byte messages exactly in both directions. Each peer then initiates a key update, called a ratchet, and the fixture checks subsequent traffic. |

**Results.** At [revision `894eed4b`](Assurance/Components/DKTP/Results/README.md#audited-revision), all seven Linux x64 profiles passed with a fixed QSC revision. Three separate builds passed the default ML-KEM-1024 and ML-DSA-87 profile on Ubuntu, Windows and macOS ARM64. These are **10 executable passes in four jobs**. The [earlier Linux matrix](Assurance/Components/DKTP/Results/README.md#archived-linux-matrix) records **252 of 252 group passes** across 28 profile and processor combinations. Each executable ran nine groups.

**Conclusion.** The results support the tested packet, credential and session behavior. Both endpoints ran in one process on the same host. The separate-process IPv4 and IPv6 exercise remains deferred. Tamarin parsed the [key-exchange model](Assurance/Components/DKTP/Analysis/README.md#dktp-key-exchange-theory). Its nine statements await proof. QRCS accepted the [documented engineering scope](Assurance/README.md#engineering-acceptance) and retains the [limits on full qualification](Assurance/Components/DKTP/Analysis/README.md#limits-on-full-qualification).

[Read the assurance report](Assurance/README.md) · [Inspect the test records](Assurance/Components/DKTP/Results/README.md) · [Verify the source inventory](Release/README.md)

## Evaluate DKTP

### Requirements

- Linux requires GCC, Git and CMake 3.21 or later.
- Windows requires Visual Studio 2022 with the C++ desktop development tools.
- The seven-profile Linux harness uses [QSC revision `022145f53b96`](https://github.com/QRCS-CORP/QSC/tree/022145f53b96213353856b753f03fdccd5ca6945/Source/QSC). Match the QSC and DKTP architecture settings and use disposable test credentials.

### Linux — native regression harness

First [verify the source inventory](Release/README.md) in a clean extraction. From the DKTP root, prepare a separate QSC checkout. The [dependency check](scripts/verify-qsc.cmake) verifies the revision and clean working tree. The native test build reads the QSC project manifest directly.

```sh
git clone https://github.com/QRCS-CORP/QSC.git ../QSC-pinned
git -C ../QSC-pinned checkout --detach 022145f53b96213353856b753f03fdccd5ca6945
QSC_SOURCE_DIR="$(cd ../QSC-pinned/Source/QSC && pwd)"
cmake -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR" -P scripts/verify-qsc.cmake
cmake -S Tests -B build/dktptest -DCMAKE_BUILD_TYPE=Release \
  -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR"
cmake --build build/dktptest --parallel
ctest --test-dir build/dktptest --no-tests=error --output-on-failure
```

The default test configuration exercises all seven profiles. To evaluate only the default profile, add `-DDKTP_TEST_PROFILE=DILITHIUM_KYBER` to the configuration command.

### Windows — native regression harness

The supplied Visual Studio solution uses the `QSC 2026-12-10.zip` archive layout. Place the matching QSC project at `../QSC/QSC/QSC.vcxproj`. Open `DKTP.sln` in Visual Studio 2022, select x64 and the desired build configuration, set `DKTPTest` as the startup project, then build and run the test harness.

See [native test instructions](Tests/README.md) for profile selection and test requirements. The archived matrix covers Linux. The Windows instructions apply to the supplied Visual Studio projects.

## Technical literature

| Document | Description |
|---|---|
| [Protocol summary](docs/pdf/dktp_summary.pdf) | Deployment model and security assumptions |
| [DKTP specification](docs/pdf/dktp_specification.pdf) · [Editable source](Documentation/DKTP%20Specification.docx) | Wire format, key exchange and state transitions |
| [Native API reference](docs/index.html) | Searchable offline guide to the native headers |
| [DKTP formal analysis](Documentation/dktp_formal.pdf) | Formal security analysis and its assumptions |
| [Native test documentation](Tests/README.md) | Evaluation harness and regression coverage |
| [Assurance catalogue](Assurance/README.md) | Technical assessment and reproducible evidence |

## Repository organization

| Directory | Contents |
|---|---|
| `DKTP/` | Native protocol source and headers |
| `Tests/` | Native regression harness |
| `Documentation/` | Protocol specification and formal analysis |
| `Assurance/` | Public assurance evidence |
| `scripts/` | Pinned dependency verification |
| `docs/` | Offline API reference and protocol PDFs |
| [Release/](Release/README.md) | Versioned source inventory, SHA-256 verification and SPDX bill of materials |

## Commercial SDK — DKTP Extended (DKTPE)

DKTPE provides the commercial developer distribution for integrating DKTP into proprietary software and communications products. It includes a native C SDK, a versioned C ABI, C++, C#, Rust, Python, Go and Java bindings, reference applications and developer integration documentation.

Commercial deployment, source access, modification, OEM integration, redistribution and support are governed by the applicable QRCS commercial agreement. Contact [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca) for SDK access and licensing arrangements.

## License

DKTP is distributed under the **QRCS Public Research and Evaluation License (QRCS-PREL), Version 1.0**. The public distribution is provided for non-commercial research, cryptographic analysis, technical evaluation, interoperability testing, benchmarking and feasibility assessment.

Commercial use, production deployment, product integration and commercial redistribution require a separate written agreement executed with QRCS. See [License.txt](License.txt) for the complete terms. The commercial SDK is licensed under the QRCS Commercial Application Software License (QRCS-CASL) and the applicable commercial agreement.

## About QRCS

Quantum Resistant Cryptographic Solutions Corporation develops cryptographic libraries, post-quantum protocols and secure communications technology.

[www.qrcscorp.ca](https://www.qrcscorp.ca) · [licensing@qrcscorp.ca](mailto:licensing@qrcscorp.ca)

Copyright © 2025–2026 Quantum Resistant Cryptographic Solutions Corporation. All rights reserved.
