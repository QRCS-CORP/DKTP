# DKTP native protocol assurance

[Assurance catalogue](../../README.md) · [Test index](Results/README.md) · [Campaign register](../../campaign.json) · [Reproduction](Runners/README.md)

DKTP combines explicitly paired peer identities, signed asymmetric key establishment, independently evolving directional secrets and authenticated RCS communication.

The [owner’s decision](../../README.md#engineering-acceptance) closed the engineering audit and assurance reconciliation on 30 December 2026. The [current applicability register](../../applicability.json) retains the scope of each observation.

## Technical security assessment

| Discipline | Recorded result |
|---|---|
| Native functional regression | 252/252 groups across seven profiles and four Linux x86-64 ISA tiers |
| Archived executable runs | 28/28 passed |
| Earlier hosted regression | [10/10 executables](Results/hosted-results.json) at `99cea0d0` |
| Audited revision | [10/10 executables](Results/README.md#audited-revision) at `894eed4b` across four jobs |
| DKTP model | The [native parser](Analysis/README.md#dktp-key-exchange-theory) accepted nine declarations. No proof ran. |
| Static analysis | Three CodeQL uploads completed. The log excerpts do not report an alert count. |
| Design | [Eight design correspondences](Design/README.md) have scoped support. The wider composition argument remains inconclusive. |
| Extended analysis | [Scoped decisions and qualification limits](Analysis/README.md) |

The functional evidence supports packet handling, credential processing, authenticated bidirectional communication and directional ratchet behavior across the evaluated configurations. On the audited revision, the pinned Linux x64 workflow exercised all seven profiles. The three default-profile builds selected QSC master. The [test guide](../../../Tests/README.md) identifies the limits of the loopback fixtures. The separate AT-15 endpoint exercise and formal proofs remain deferred.

## Evidence provenance

The archived campaign is reconciled to 17 historical source and build inputs at [commit 9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6). The QSC archive identity is recorded in the [dependency register](../../dependency-map.json). Hosted results identify their own source commit and workflow jobs.

[Design](Design/README.md) · [References](References/README.md) · [Claims](../../claims.json) · [Coverage](Results/coverage.json) · [Artifacts](../../artifacts.json)
