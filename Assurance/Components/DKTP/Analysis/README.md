# Technical analysis and qualification obligations

This register covers the original qualification campaigns. The [updated source correspondence](../Design/README.md) and [inventory](../../../../Release/README.md) describe the December 27 implementation.

The archived native regression passed 252/252 functional group executions. Supplemental hosted regression passed 10/10 CTest executions, including default-profile execution on Windows, macOS and Linux.

| Discipline | Remaining activity |
|---|---|
| Instrumented qualification | Complete ASan/UBSan cases and investigate the recorded instrumented connection failure |
| Coverage | Measure source line and branch coverage |
| Extended platforms | ARM64-specific qualification and all-profile Windows/macOS execution |
| Protocol design | Stateful composition, source-to-model correspondence and compromise recovery bounds |
| Side-channel assessment | Statistical timing and semantic machine-code analysis |
| Dependencies | Establish historical QSC Git equivalence and reconcile inherited evidence |

[Design assessment](../Design/README.md) · [Applicability](../Results/applicability.json) · [Hosted results](../Results/hosted-results.json)
