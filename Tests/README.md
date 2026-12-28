# DKTP native qualification tests

Use the [pinned QSC checkout](../README.md) for the Linux harness. Use disposable test credentials only.

## Windows / Visual Studio 2022

Open `DKTP.sln`, select Debug or Release and x64, set `DKTPTest` as the startup project, build and run. The solution retains the existing DKTP and QSC projects and DKTPTest. The legacy Sender and Listener demonstration projects are not part of this staged distribution. The default profile is DILITHIUM_KYBER. From a VS developer command prompt, at the DKTP repository root:

```bat
msbuild Tests\DKTPTest.vcxproj /m /p:Configuration=Release /p:Platform=x64 /p:DKTPTestProfile=DILITHIUM_KYBER
Tests\bin\x64\Release\DILITHIUM_KYBER\DKTPTest.exe
```

The supplied Visual Studio solution uses the `QSC 2026-12-10.zip` archive layout. The QSC project must be at `..\QSC\QSC\QSC.vcxproj` relative to the DKTP root. The test project uses matching QSC static CRT configurations and a test-only 16 MiB stack reservation. Separate output and intermediate directories are used for each DKTP profile. Production project flags are not changed. Use an external process timeout for automated Windows execution. Windows builds are not yet executed qualification evidence.

## Linux / CMake and CTest

From the DKTP repository root, using GCC and the pinned QSC source directory:

```sh
QSC_SOURCE_DIR="$(cd ../QSC-pinned/Source/QSC && pwd)"
cmake -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR" -P scripts/verify-qsc.cmake
cmake -S Tests -B build/dktptest -DCMAKE_BUILD_TYPE=Release -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR"
cmake --build build/dktptest --parallel
ctest --test-dir build/dktptest --output-on-failure
```

Use an absolute `QSC_SOURCE_DIR` if the sibling directory layout differs. The CMake test build obtains its QSC source list from the supplied QSC Visual Studio manifest; it does not alter QSC. Optionally set `DKTP_TEST_QSC_LIBRARY` to an absolute path to the pinned, scalar, compatible QSC static library. Do not mix incompatible ISA or build definitions. The default is to build all profiles; set `-DDKTP_TEST_PROFILE=DILITHIUM_KYBER` for just the default profile. CTest runs each profile serially with a 600-second process timeout. Direct binary-transfer checks use 30-second socket inactivity timeouts. The fixture verifies that KEX restores blocking I/O, then restores and verifies blocking I/O again before starting the native receive workers. This matches the production session behavior; an idle receive must not expire while the other endpoint prepares a randomized ratchet. The existing callback and post-send ratchet polling budgets remain unchanged. CTest supplies the outer process limit; use an external process timeout for standalone runs. The ordinary DKTP KEX timeout is unchanged; slow or overloaded hosts can fail that timeout, particularly for randomized McEliece key generation. Record failures rather than silently retrying or extending the product timeout. The Linux test environment should have an 8 MiB or larger thread stack for the McEliece profiles; additional platform/ISA stack qualification remains required.

## Profiles

| Selector value | KEM / signature |
| --- | --- |
| DILITHIUM_KYBER | ML-KEM-1024 / ML-DSA-87 |
| DILITHIUM_MCELIECE | McEliece-6688128pc / ML-DSA-87 |
| SPHINCS_MCELIECE | McEliece-6688128pc / SLH-DSA-SHAKE-256s |
| DILITHIUM_HQC | HQC-5 / ML-DSA-87 |
| SPHINCS_HQC | HQC-5 / SLH-DSA-SHAKE-256s |
| DILITHIUM_FRODO | FrodoKEM-1344-SHAKE / ML-DSA-87 |
| SPHINCS_FRODO | FrodoKEM-1344-SHAKE / SLH-DSA-SHAKE-256s |

## Test contracts

The executable runs nine named test groups in direct sequence, emits individual results and a final summary, and exits with zero only if every group passes. No console pause is used. Header encoding uses an independent fixed vector; actual key generation and KEX use randomized disposable test keys. Each test profile compiles the same native core with a single explicit selector. The test-only bridge includes `client.c` once instead of compiling it as a separate test translation unit, allowing the actual internal receive workers to be exercised without modifying the production core or binding the production listener's wildcard/fixed port. This bridge is not shipped in production DKTP binaries. Connections are loopback-only, use ephemeral ports, and own all test allocations and temporary state. Tests do not log credentials or retain test files after normal teardown.

Coverage: canonical header, profile-specific packet capacities, application boundaries, credential metadata/length/erasure, all other profile identifier rejections, logger lifecycle and concurrent writes, real IPv4/IPv6 KEX, minimum/maximum binary transfers, both sequential directional ratchets, receive callbacks, and orderly shutdown. Cross-profile identifier rejection is a credential metadata test, not live cross-profile interoperability. Full public connect/listen success-path coverage, transport fault injection, concurrent application writer stress, historical interoperability, end-to-end deadline/cancellation, accelerated ISA, ARM64 and full dependency-instrumented sanitizer qualification remain separate work. Native network group failures include operation diagnostic IDs and numeric DKTP KEX status values, directional ratchet request timings and distinct send/completion/callback failures; retain the full CTest output for investigation.
