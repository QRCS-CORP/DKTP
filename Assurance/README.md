# DKTP Cryptographic Assurance and Verification Evidence

QRCS Corporation | Dual Key Tunneling Protocol | December 2026

The assurance catalogue records scoped historical native implementation evidence and its limitations. It follows the component-oriented QSC publication organization. The public record excludes private SDK source, wrapper and ABI qualification, and internal commercial engineering records.

[Machine-readable catalogue](index.json) | [Claim register](claims.json) | [Applicability](applicability.json) | [Dependencies](dependency-map.json) | [Artifact register](artifacts.json) | [SHA-256 manifest](SHA256SUMS)

## Qualified technology catalogue

| Component | Evaluated scope | Recorded outcome | Detailed evidence |
|---|---|---|---|
| DKTP native protocol | Seven cryptographic profiles, Linux x64 Scalar, AVX-AESNI, AVX2-AESNI, AVX512-AESNI | 252/252 named functional group executions; 28/28 CTest executables | [Component assessment](Components/DKTP/README.md) / [Test index](Components/DKTP/Results/README.md) |

## Interpretation and reproduction

Nine stable named test IDs resolve to 252 execution records. They are not 252 unique test definitions. The four original transcripts are durably retained in the [primary archive](Components/DKTP/Results/Archives/core-release-logs.zip). Use the [reproduction instructions](Components/DKTP/Runners/README.md) and [configurations](Components/DKTP/Configurations/profiles.json). Verify the catalogue from the Assurance directory using `sha256sum -c SHA256SUMS`.

The original local test baseline is reconciled to retained public library/test files at commit 9586b3a37c9040e015f8496d38576f38588ac9d6; the historical QSC Git identity remains unestablished. Historical runs are not current CI verdicts. Full design, security and platform acceptance remains held; [technical assessment](Components/DKTP/README.md#final-technical-security-assessment) and [open obligations](Components/DKTP/Analysis/README.md). See the [QSC Assurance programme](https://github.com/QRCS-CORP/QSC/tree/master/Assurance).
