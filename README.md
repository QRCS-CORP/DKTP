# DKTP | Dual Key Tunneling Protocol

DKTP is QRCS's authenticated post-quantum tunneling protocol. It combines mutual key establishment with independently evolved directional secrets and authenticated RCS communications. This repository is the native public evaluation edition, intended for research, analysis and interoperability evaluation under the existing source notices. It is not the DKTP Secure Gateway application or the separately licensed extended SDK.

**Distribution status:** staging candidate; owner publication approval, authorized full license and final literature export remain required. The source notices have not been replaced. See [licensing status](LICENSE-NOTICE.md).

## Cryptographic assurance and verification

[DKTP Assurance catalogue](Assurance/README.md) provides the native design assessment, nine stable test identifiers, 252 historical functional group executions, original logs, reproducible configurations and scoped claims. The evidence is specific to the tested source and dependency; full design and platform acceptance remains open.

## Repository layout

- `DKTP/`: native C implementation and headers, existing Visual Studio project, standalone Linux static-library CMake definition.
- `Tests/`: core regression suite, nine groups per profile, and native qualification instructions.
- `Documentation/`: the revised original specification (editable Word source) and formal paper PDF, included for owner review before publication. Do not treat the editable specification as a final typeset release.
- `scripts/`: pinned dependency checks and Linux build runner.
- `Source/`: historical demonstrations and source tree; excluded from the supported root build pending compatibility reconciliation.

## Cryptographic configurations

Both endpoints must select the same wire profile and valid current credential pair. Each build uses one fixed profile; the selector names are retained for compatibility with the implementation. The two endpoints may use different compatible CPU configurations, but QSC and DKTP within an endpoint must have matching ISA settings.

| Selector | KEM / signature |
|---|---|
| `DILITHIUM_KYBER` | ML-KEM-1024 / ML-DSA-87 (default) |
| `DILITHIUM_MCELIECE` | McEliece-6688128pc / ML-DSA-87 |
| `SPHINCS_MCELIECE` | McEliece-6688128pc / SLH-DSA-SHAKE-256s |
| `DILITHIUM_HQC` | HQC-5 / ML-DSA-87 |
| `SPHINCS_HQC` | HQC-5 / SLH-DSA-SHAKE-256s |
| `DILITHIUM_FRODO` | FrodoKEM-1344-SHAKE / ML-DSA-87 |
| `SPHINCS_FRODO` | FrodoKEM-1344-SHAKE / SLH-DSA-SHAKE-256s |

## Build and test

QSC is the only third-party native library dependency. The hosted and local build use the public QSC commit `022145f53b96213353856b753f03fdccd5ca6945`, the dependency used in the December 14 engineering review. This is distinct from the historical December 10 archive; historical source hashes are retained with their original evidence. Use a clean Git checkout.

Linux, with GCC, Git and CMake 3.21+ (from the repository root):

```sh
git clone https://github.com/QRCS-CORP/QSC.git ../QSC-pinned
git -C ../QSC-pinned checkout --detach 022145f53b96213353856b753f03fdccd5ca6945
bash scripts/run-linux.sh "$(cd ../QSC-pinned/Source/QSC && pwd)" "$PWD/build/native" ALL
```

Use `DILITHIUM_KYBER` instead of `ALL` for a quick default-profile run. The root build compiles the qualified `DKTP/` sources and existing test suite, and checks consumer linkage. Native archives are under `build/native/DKTP/`; use the matching `dktp_<selector-in-lowercase>` CMake target and its propagated profile definition. Manually linking requires matching QSC and platform libraries. The legacy Listener and Sender are not part of the supported build until compatibility is verified. The Windows/macOS root build checks canonical native linkage only, not full protocol execution.

Windows: keep the QSC project at `../QSC/QSC/QSC.vcxproj`, open `DKTP.sln` in Visual Studio 2022 and use the existing project settings. See [native tests](Tests/README.md). Windows execution and ARM64 remain unqualified. Do not claim support solely because a project file or CI definition exists.

The prior Linux x64 native core regression passed 63 groups on each of Scalar, AVX-AESNI, AVX2-AESNI and AVX512-AESNI. These are historical qualification results for the unchanged implementation, not new CI results or a commercial certification. Keep compiler features consistent across the dependency and library; accelerated builds require compatible CPU and OS support. The staged default-profile Linux build was checked independently. The native Linux CI uses the same pinned checkout and runner; hosted qualification of this repair candidate is pending.

## Literature and contact

See [protocol specification](Documentation/DKTP%20Specification.docx) and [formal analysis](Documentation/dktp_formal.pdf). These are the existing revised originals, not new companion papers. Publication requires owner review and the final Word-derived PDF export. The formal analysis describes security under its stated assumptions and is not a certification of every implementation or deployment.

Quantum Resistant Cryptographic Solutions Corporation | https://www.qrcscorp.ca | contact@qrcscorp.ca
