# DKTP native protocol assurance

[Assurance catalogue](../../README.md) · [Test index](Results/README.md) · [Hosted results](Results/hosted-results.json) · [Reproduction](Runners/README.md)

DKTP combines explicitly paired peer identities, signed asymmetric key establishment, independently evolving directional secrets and authenticated RCS communication.

## Technical security assessment

| Discipline | Recorded result |
|---|---|
| Native functional regression | 252/252 groups across seven profiles and four Linux x86-64 ISA tiers |
| Archived executable runs | 28/28 passed |
| Hosted regression | 10/10 executables passed across four jobs |
| Design | [Current source correspondence](Design/README.md) and model assumptions documented. Stateful composition remains open |
| Extended analysis | See [qualification obligations](Analysis/README.md) |

The functional evidence supports packet handling, credential processing, authenticated bidirectional communication and directional ratchet behavior across the evaluated configurations. Hosted execution establishes default-profile regression on Linux, macOS and Windows and all-profile execution on Linux.

## Evidence provenance

The archived campaign is reconciled to 17 historical source and build inputs at [commit 9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6). The QSC archive identity is recorded in the [dependency register](../../dependency-map.json). Hosted results identify their own source commit and workflow jobs.

[Design](Design/README.md) · [References](References/README.md) · [Claims](Results/claims.json) · [Coverage](Results/coverage.json) · [Artifacts](Results/artifacts.json)
