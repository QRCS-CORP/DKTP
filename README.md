# DKTP | Dual Key Tunneling Protocol

DKTP is QRCS's authenticated post-quantum tunneling protocol. It combines mutual key establishment with independently evolved directional secrets and authenticated RCS communications. This repository is the native public evaluation edition, intended for research, analysis and interoperability evaluation under the existing source notices. It is not the DKTP Secure Gateway application or the separately licensed extended SDK.

**Distribution status:** staging candidate; owner publication approval, authorized full license and final literature export remain required. The source notices have not been replaced. See [licensing status](LICENSE-NOTICE.md).

## Cryptographic assurance and verification

[DKTP Assurance catalogue](Assurance/README.md) provides the native design assessment, nine stable test identifiers, 252 historical functional group executions, original logs, reproducible configurations and scoped claims. The evidence is specific to the tested source and dependency; full design and platform acceptance remains open.

## Repository layout

- `DKTP/`: native C implementation and headers, existing Visual Studio project, standalone Linux static-library CMake definition.
- `Tests/`: core regression suite, nine groups per profile, and native qualification instructions.
- `Documentation/`: the revised original specification (editable Word source) and formal paper PDF, included for owner review before publication. Do not treat the editable specification as a final typeset release.
- `Build/`: pinned dependency checks and Linux build runner.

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

QSC is the only third-party native library dependency. Use the authorized QSC snapshot corresponding to `QSC 2026-12-10.zip` (SHA-256 `fa46687ab7dad22a6135d126c446ffa38b651a3972b17cc2a162fd524207e88f`). No dependency is bundled or automatically downloaded. The source directory containing `QSC.vcxproj` must match `Build/QSC-SHA256.txt` (353 compilation inputs, including `.inc` files). IDE-local user settings and filter metadata are not required by this build. Obtain the pinned snapshot from QRCS; the corresponding repository commit must be confirmed by the owner before CI activation.

Linux, with GCC, CMake 3.20+ and Python 3 for source hash verification:

```sh
bash Build/run-linux.sh /absolute/path/to/QSC/QSC "$PWD/build/native" ALL
```

Use `DILITHIUM_KYBER` instead of `ALL` for a quick default-profile run. The runner builds QSC and the existing tests, runs CTest, then builds the actual native static archives under `build/native/native/` from `client.c`, `dktp.c`, `kex.c` and `logger.c`, without the test bridge or SDK build definition. For CMake consumers use the matching `dktp_<selector-in-lowercase>` target and its propagated profile definition. Manually linking a static archive also requires the matching QSC archive and platform libraries. No new ABI or compatibility guarantee is introduced for the native C interface.

Windows: keep the QSC project at `../QSC/QSC/QSC.vcxproj`, open `DKTP.sln` in Visual Studio 2022 and use the existing project settings. See [native tests](Tests/README.md). Windows execution and ARM64 remain unqualified. Do not claim support solely because a project file or CI definition exists.

The prior Linux x64 native core regression passed 63 groups on each of Scalar, AVX-AESNI, AVX2-AESNI and AVX512-AESNI. These are historical qualification results for the unchanged implementation, not new CI results or a commercial certification. Keep compiler features consistent across the dependency and library; accelerated builds require compatible CPU and OS support. The staged default-profile Linux build was checked independently. The provided CI workflow requires repository variable `QSC_COMMIT` containing an exact 40-character commit and rejects mismatching QSC source hashes. Hosted workflow execution is not yet verified.

## Literature and contact

See [protocol specification](Documentation/DKTP%20Specification.docx) and [formal analysis](Documentation/dktp_formal.pdf). These are the existing revised originals, not new companion papers. Publication requires owner review and the final Word-derived PDF export. The formal analysis describes security under its stated assumptions and is not a certification of every implementation or deployment.

Quantum Resistant Cryptographic Solutions Corporation | https://www.qrcscorp.ca | contact@qrcscorp.ca
