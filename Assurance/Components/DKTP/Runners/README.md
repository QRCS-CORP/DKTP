# Native regression reproduction

For the [audited revision](../Results/README.md#audited-revision), follow the [pinned Linux instructions](../../../../Tests/README.md#linux-with-cmake-and-ctest). The expected result is seven passing profile executables. Compare like configurations and retain each executable summary.

## Historical four-configuration matrix

The archived Linux run produced 28 executable passes and 252 individual group passes. Its original dependency came from a source archive. Substituting a later checkout changes the experiment.

The permanent test harness is [Tests/dktptest.c](https://github.com/QRCS-CORP/DKTP/blob/9586b3a37c9040e015f8496d38576f38588ac9d6/Tests/dktptest.c); the [original CMake test runner](https://github.com/QRCS-CORP/DKTP/blob/9586b3a37c9040e015f8496d38576f38588ac9d6/Tests/CMakeLists.txt) and [test bridge](https://github.com/QRCS-CORP/DKTP/blob/9586b3a37c9040e015f8496d38576f38588ac9d6/Tests/dktptest_client.c) are retained at the reconciled commit. The historical execution used a local source archive. All 17 retained historical library/test files match. Use the [source digest register](../Configurations/source-sha256.txt), the QSC archive identity in [dependencies](../../../dependency-map.json), and the exact [configuration register](../Configurations/profiles.json).

Run the following commands from the historical checkout at `9586b3a37c9040e015f8496d38576f38588ac9d6` with the historical QSC directory containing QSC.vcxproj. Replace the digest-list path with the absolute path in the current catalogue. For a current build use the [current test guide](../../../../Tests/README.md) and [current file inventory](../../../../Release/README.md).

```sh
sha256sum -c /path/to/current-DKTP/Assurance/Components/DKTP/Configurations/source-sha256.txt
ulimit -s 8192
cmake -S Tests -B build/core -DCMAKE_BUILD_TYPE=Release -DCMAKE_POSITION_INDEPENDENT_CODE=ON -DQSC_SOURCE_DIR="/absolute/path/to/QSC" -DDKTP_TEST_PROFILE=ALL
cmake --build build/core --parallel 2
ctest --test-dir build/core -V -j1
```

Use separate clean build directories and set CMAKE_C_FLAGS to the corresponding ISA flags in the configuration register for compatible hardware. Confirm CPU and OS support before accelerated execution. Do not mix library ISA settings. The archive digest identifies the original QSC input. All 355 archived files match the manifest. The hosted pin differs from this archive. The archive’s original Git commit is unknown.

[Primary execution logs](../Results/Archives/core-release-logs.zip) contain the four original core-only CTest transcripts. The normalized catalogue preserves the original verdicts and group identities.

## Independent process check

The [AT-15 fixture](endpoint.c) is separate from the archived suite. It uses the default profile in two processes on isolated Linux loopback. Each selected address family includes an initial exchange, directional updates, closure and a reconnect with the updated records. The [manual workflow](../../../../.github/workflows/assurance-pa02-endpoint.yml) builds only the QSC dependency from the test project. It collects coverage from the new scenario without invoking CTest. The fixture compiled and linked. The [owner’s decision](../../../README.md#engineering-acceptance) deferred execution for both address families. The [campaign register](../../../campaign.json) preserves the inputs, limits and empty dispatch set.
