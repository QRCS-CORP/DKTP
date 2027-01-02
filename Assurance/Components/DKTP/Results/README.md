# DKTP native regression test index

The [engineering acceptance](../../../README.md#engineering-acceptance) covers the recorded configurations. The [current claims](../../../claims.json) and [current applicability decisions](../../../applicability.json) govern interpretation. This directory retains the [prior claims](claims.json), [prior applicability register](applicability.json) and [artifact snapshot](artifacts.json) for provenance.

**Ten of ten executables passed on the audited implementation.** Each DKTP executable runs a named set of checks for one cryptographic profile. CTest records the executable outcome. The archived Linux transcripts also report each individual group, so their totals use a different unit.

## Audited revision

The [December 27 source assessment](https://github.com/QRCS-CORP/DKTP/commit/894eed4bc2163364b3d0cea212e1de3e5427f355) identifies the implementation. GitHub recorded the following results on December 28 UTC. The [campaign register](../../../campaign.json) records the workflow, runner image version, job ID and source identity. Each job link opens GitHub Actions. The last column links to the retained excerpt.

| Runner image | C compiler | Result | Job log excerpt |
|---|---|---|---|
| [ubuntu-24.04](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638485/job/161498310471) | GNU 13.3.0 | 7/7 CTest passed | [`161498310471`](Archives/hosted-161498310471.log) |
| [macos-15-arm64](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638500/job/161498310445) | AppleClang 17.0.0.17000013 | 1/1 CTest passed | [`161498310445`](Archives/hosted-161498310445.log) |
| [windows-2025-vs2026](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638500/job/161498310788) | MSVC 19.52.37032.0 | 1/1 CTest passed | [`161498310788`](Archives/hosted-161498310788.log) |
| [ubuntu-26.04](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638500/job/161498310904) | GNU 15.2.0 | 1/1 CTest passed | [`161498310904`](Archives/hosted-161498310904.log) |
| [macos-15-arm64](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638519/job/161498310536) | AppleClang 17.0.0.17000013 | CodeQL upload complete | [`161498310536`](Archives/hosted-161498310536.log) |
| [windows-2025-vs2026](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638519/job/161498311006) | MSVC 19.52.37032.0 | CodeQL upload complete | [`161498311006`](Archives/hosted-161498311006.log) |
| [ubuntu-26.04](https://github.com/QRCS-CORP/DKTP/actions/runs/52224638519/job/161498311626) | GNU 15.2.0 | CodeQL upload complete | [`161498311626`](Archives/hosted-161498311626.log) |

The [pinned build](../../../../.github/workflows/native-linux.yml) verified QSC `022145f53b96213353856b753f03fdccd5ca6945` and produced seven native libraries. Each CTest executable selected a different [wire profile](../../../../Tests/README.md#profiles). The [top-level build](../../../../CMakeLists.txt) exercised `DILITHIUM_KYBER` on three platforms. Those builds and the CodeQL workflow fetched QSC `master`. Their exact resolved dependency revisions are unknown.

The three workflows published no downloadable Actions artifacts. The [artifact register](../../../artifacts.json) identifies the retained log lines and SHA-256 values. The CodeQL records establish successful upload only. The [parent regression](https://github.com/QRCS-CORP/DKTP/actions/runs/52220344523) remains associated with `47892be0` and contributes no additional executions to the audited revision.

## How to interpret a pass

The [native harness](../../../../Tests/dktptest.c) uses a fresh credential pair and local sockets. Each group has its own failure message. The executable returns success only when all nine groups pass.

| Groups | What constitutes a pass |
|---|---|
| 001–003 · Packet format | Match the independent 21-byte header vector. Encode and decode the six handshake and two ratchet formats at exact capacity. Reject truncated records, trailing bytes, insufficient capacity, empty plaintext and an oversized body. |
| 004–005 · Credentials | Round-trip both records. Reject wrong lengths, clear the affected outputs and detect identity or expiry errors. Check all six incompatible identifiers through each import function. |
| 006–007 · Logger | Respect ownership across open and close operations, enforce write bounds and recover all 64 complete messages from concurrent writers. |
| 008–009 · Connections | Establish both endpoint roles on IPv4 and IPv6. Compare the updated secrets and the exact payloads at both size limits. Request each directional key update in turn and verify subsequent delivery. |

The [worker review](../Analysis/README.md#separate-review-of-the-claims) explains why the local shutdown check cannot answer whether a remote peer authenticated closure. The [separate-process exercise](../Runners/README.md#independent-process-check) has no runtime result.

## Archived Linux matrix

All 252 group executions passed in 28 archived CTest runs. The nine catalogue identifiers link the original test descriptions and verdicts to their transcripts.

| Test ID | Original named group | Result |
|---|---|---|
| [QSA-DKTP-CORE-001](Tests/QSA-DKTP-CORE-001.json) | Canonical 21-byte header serialization. | 28/28 PASS |
| [QSA-DKTP-CORE-002](Tests/QSA-DKTP-CORE-002.json) | Eight profile-specific control packet capacities. | 28/28 PASS |
| [QSA-DKTP-CORE-003](Tests/QSA-DKTP-CORE-003.json) | Minimum and maximum application packet boundaries. | 28/28 PASS |
| [QSA-DKTP-CORE-004](Tests/QSA-DKTP-CORE-004.json) | Randomized disposable credential round trip, metadata and erasure. | 28/28 PASS |
| [QSA-DKTP-CORE-005](Tests/QSA-DKTP-CORE-005.json) | All six other profile identifiers rejected by both import APIs. | 28/28 PASS |
| [QSA-DKTP-CORE-006](Tests/QSA-DKTP-CORE-006.json) | Logger lifecycle, ownership and bounded writes. | 28/28 PASS |
| [QSA-DKTP-CORE-007](Tests/QSA-DKTP-CORE-007.json) | Concurrent logger writers and all 64 complete messages. | 28/28 PASS |
| [QSA-DKTP-CORE-008](Tests/QSA-DKTP-CORE-008.json) | IPv4 randomized KEX, bidirectional binary transfer and ratchets. | 28/28 PASS |
| [QSA-DKTP-CORE-009](Tests/QSA-DKTP-CORE-009.json) | IPv6 randomized KEX, bidirectional binary transfer and ratchets. | 28/28 PASS |

[Machine-readable results](results.json) | [Coverage](coverage.json) | [Claims](../../../claims.json) | [Applicability](../../../applicability.json) | [Artifact index](../../../artifacts.json) | [Primary CTest logs](Archives/core-release-logs.zip).

| Profile | Scalar | AVX-AESNI | AVX2-AESNI | AVX512-AESNI |
|---|---:|---:|---:|---:|
| ML-KEM-1024 / ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| McEliece-6688128pc / ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| McEliece-6688128pc / SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| HQC-5 / ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| HQC-5 / SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| FrodoKEM-1344-SHAKE / ML-DSA-87 | 9/9 | 9/9 | 9/9 | 9/9 |
| FrodoKEM-1344-SHAKE / SLH-DSA-SHAKE-256s | 9/9 | 9/9 | 9/9 | 9/9 |
| Total | 63/63 | 63/63 | 63/63 | 63/63 |

Each per-test JSON links its campaign, profile, ISA and exact original log archive member. The CTest executable elapsed time belongs to the entire group of nine and must not be summed as independent group durations. The archived matrix retains its original execution scope.

## Earlier hosted regression at `99cea0d0`

| Platform | CTest verdict |
|---|---:|
| Ubuntu | 1/1 PASS |
| macOS | 1/1 PASS |
| Windows | 1/1 PASS |
| Linux x64, all profiles | 7/7 PASS |

[Hosted execution register](hosted-results.json) links each job to its retained CTest verdict excerpt and original workflow. These ten executable runs are recorded separately from the archived 252 group executions.


## Conclusion

All seven profiles completed the pinned Linux regression. The other three platform builds exercised only the default profile. The archived results establish the additional processor coverage for the older inputs. The [dependency map](../../../dependency-map.json) identifies the differences between those builds.
