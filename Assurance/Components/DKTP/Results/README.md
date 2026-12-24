# DKTP native regression test index

Nine stable catalogue identifiers, 28 CTest executable runs, 252 named group executions; all passed. The identifiers were assigned during evidence consolidation; the original test descriptions and verdicts remain unchanged.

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

[Machine-readable results](results.json) | [Coverage](coverage.json) | [Claims](claims.json) | [Applicability](applicability.json) | [Artifact index](artifacts.json) | [Primary CTest logs](Archives/core-release-logs.zip).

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

## Supplemental hosted regression

| Platform | CTest verdict |
|---|---:|
| Ubuntu | 1/1 PASS |
| macOS | 1/1 PASS |
| Windows | 1/1 PASS |
| Linux x64, all profiles | 7/7 PASS |

[Hosted execution register](hosted-results.json) links each job to its retained CTest verdict excerpt and original workflow. These ten executable runs are recorded separately from the archived 252 group executions.
