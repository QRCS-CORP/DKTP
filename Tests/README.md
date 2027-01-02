# DKTP native qualification tests

DKTP tests the channel between two paired peers, including how the connection behaves after either peer changes keys. The [audited Linux job](../Assurance/Components/DKTP/Results/README.md#audited-revision) passed all seven profiles.

The native suite runs nine groups per profile. The seven-profile Linux build exercises 63 groups. It uses disposable credentials, ephemeral loopback ports and a noninteractive runner. Expect a per-group result, a final summary and zero exit status only when every group passes.

## Windows and Visual Studio 2022

The solution expects `..\QSC\QSC\QSC.vcxproj` relative to the repository root. Open `DKTP.sln`, select x64 and either Debug or Release, then build and run `DKTPTest` as the startup project. Run these commands from a Visual Studio developer prompt at the repository root.

```bat
msbuild Tests\DKTPTest.vcxproj /m /p:Configuration=Release /p:Platform=x64 /p:DKTPTestProfile=DILITHIUM_KYBER
Tests\bin\x64\Release\DILITHIUM_KYBER\DKTPTest.exe
```

The test project uses matching static CRT configurations and reserves 16 MiB of stack. Each profile has separate intermediate and output directories. Supply a process timeout for automated runs. Record Windows results independently of the Linux suite.

## Linux with CMake and CTest

Use GCC and the [pinned QSC checkout](../README.md) from the repository root. Adjust `QSC_SOURCE_DIR` if the checkout is elsewhere.

```sh
QSC_SOURCE_DIR="$(cd ../QSC-pinned/Source/QSC && pwd)"
cmake -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR" -P scripts/verify-qsc.cmake
cmake -S Tests -B build/dktptest -DCMAKE_BUILD_TYPE=Release -DQSC_SOURCE_DIR="$QSC_SOURCE_DIR"
cmake --build build/dktptest --parallel
ctest --test-dir build/dktptest --no-tests=error --output-on-failure
```

CMake reads the QSC source list from `QSC.vcxproj`. For a prebuilt scalar QSC archive, set `DKTP_TEST_QSC_LIBRARY` to its absolute path. Match the pinned headers, compiler options and instruction set. The default builds all seven profiles. Append `-DDKTP_TEST_PROFILE=DILITHIUM_KYBER` to the configure command to select only the default profile.

CTest runs one profile at a time with a 600-second process timeout. For McEliece, allow at least 8 MiB of Linux thread stack for the tests. Verify stack space for both the caller and receive worker on each target.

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

## Test coverage

| Groups | Checks |
|---|---|
| 1–3 | Independent 21-byte header vector, eight profile-specific control capacities and minimum and maximum application sizes |
| 4–5 | Credential round trip, length and metadata checks, erasure and rejection of the other six profile identifiers by both import APIs |
| 6–7 | Logger ownership, lifecycle, bounded writes and 64 complete messages from concurrent writers |
| 8–9 | IPv4 and IPv6 TCP loopback, key exchange, binary transfers, sequential ratchets in both directions, callbacks and orderly shutdown |

The [test bridge](dktptest_client.c) includes `client.c` once to exercise native receive workers on the fixture's connected loopback sockets. These sessions bypass the fixed-port public listener. Credential profile rejection checks imported metadata. Live cross-profile and public connect/listen interoperability require independent tests.

The key exchange sets 30-second socket inactivity limits, or 120 seconds for McEliece. The fixture verifies that it restores blocking I/O. Direct transfers use 30-second limits. Before starting receive workers, the fixture restores and verifies blocking I/O so an idle peer can wait for a ratchet. Retain the full output on failure, including operation IDs, key exchange status and directional ratchet timings.
