# Dual Key Tunneling Protocol (DKTP) | Native design evidence

**Status: scoped historical implementation evidence integrated; full design acceptance held.**

[Assurance catalogue](../../README.md) | [Test index](Results/README.md) | [Original logs](Results/Archives/core-release-logs.zip) | [Configuration register](Configurations/profiles.json) | [Reproduction](Runners/README.md)

DKTP provides authenticated post-quantum tunneling between explicitly provisioned peers. Its design combines independent directional secrets, asymmetric key establishment, authenticated RCS communications and directional ratchets. The seven fixed build profiles are defined in the configuration register. Both endpoints use the same wire profile; compatible ISA builds do not imply identical cryptographic source revisions. Both local and remote credential records are sensitive and must be protected by their owning application.

## Final technical security assessment

| Assessment dimension | Evidence-led conclusion |
|---|---|
| Design correctness | The design has a coherent separation of peer authentication, key establishment, and evolving directional state. [Design evidence](Design/README.md) identifies remaining formal obligations. |
| Implementation correctness | All 252 native group executions passed: packet serialization and capacities, credential round trip and profile rejection, logger lifecycle, and IPv4/IPv6 authenticated transfer with ratchets. [Test index](Results/README.md). |
| Security engineering | Local randomized synthetic fixtures, exact original logs and source hashes support reproducibility. [Analysis](Analysis/README.md) retains unfinished instrumentation and platform obligations. |
| Security strength | Conditional on applicable QSC primitive security and deployment assumptions. [Dependencies](../../dependency-map.json) are not accepted by name alone. |

**Overall assessment.** The accumulated evidence supports DKTP's intended authenticated tunneling and directional state-evolution behavior for the tested Linux native configurations. The architecture is coherent and the functional matrix is consistent across the seven wire profiles and four ISA tiers. This is a scoped positive implementation assessment, not final formal-design acceptance, proof of race freedom, certification, or a claim of all-platform support.

## Scope and provenance

The local test baseline predates repository separation. At the reconciled repository commit [9586b3a37c9040e015f8496d38576f38588ac9d6](https://github.com/QRCS-CORP/DKTP/commit/9586b3a37c9040e015f8496d38576f38588ac9d6), all 19 staged common library/test files match their staged Git blob identities; 17 are unchanged historical source/build inputs (one added library CMake file and one revised test README are not historical qualification inputs). [SHA-256 source register](Configurations/source-sha256.txt). The historical QSC input is the archive identified in the dependency register, not a verified Git commit. No fresh hosted result is asserted. The private SDK, ABI, language bindings and internal engineering artifacts are outside this public package.

[References](References/README.md) | [Analysis](Analysis/README.md) | [Design](Design/README.md) | [Claims](Results/claims.json) | [Coverage](Results/coverage.json) | [Artifacts](Results/artifacts.json).
