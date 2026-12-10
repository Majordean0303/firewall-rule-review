# Firewall review work tracker

## Scope

The active application is the .NET 10 Avalonia desktop project with a shared C# analysis engine and CLI. Work is local on `improve/review-logic` in the GitHub checkout. The parallel ChatGPT folder holds local previews. The checkout already contained uncommitted application, report and legacy packaging changes at the start of this review.

## Steps and evidence

| Step | State | Verification or next action |
| --- | --- | --- |
| Trace import, analysis, compliance, desktop and export paths | Complete | Source-level review of both vendor parsers, tabular intake, rule grouping, report assembly and both entry points. Priorities are in [reporting and review](reporting-and-review.md). |
| Redesign the five review tabs | Complete | Rendered Rules, Compliance, Evidence guide, Review alerts and Reports with the Palo Alto fixture in light and dark themes. Corrected the blank category selector and narrow table headers. |
| Revise alert names and types | Complete | The original 18 definitions have revised names and six types. IDs are preserved. The type, severity and status filters compose. |
| Align export scope | Complete | PDF and Word use the same 60-row, severity-first register. The workbook contains the full inventory. Empty filtered CSV export produces headers only. |
| Evaluate additional checks | Complete | Added ALT-HYG-006 for disabled-rule retention and ALT-EVD-001 for unavailable usage counters. Seven alert types now cover 20 checks. A regression test exercises known, zero, disabled and missing counter cases. |
| Make the report easier to triage | Complete | Added check totals to both narrative reports, ordered checks by status and severity, and limited PDF action guidance to open items. Confirmed every alert ID in both document formats. Moved coverage earlier in the reports, widened the Word findings column and restricted the technical collection appendix to the imported vendor after reviewing rendered pages. |
| Validate the finished build | Complete | Release build passed with zero warnings. All 56 core and 3 UI tests passed. The self-contained Windows x64 executable opened its main window. |

## Final verification

- The bundled eight-rule Palo Alto CSV produced 20 checks across seven alert types. The sample contained 14 triggered checks, one evidence gap and five passed checks.
- Verified all 20 IDs in the generated PDF and Word. The Excel alert sheet matched JSON on IDs, types, names, severity, status and affected counts.
- Rendered both PDF pages. Opened the Word report in desktop Microsoft Word, saved a change to a table cell in a test copy and inspected five rendered pages. Used Word’s page renderer because the LibreOffice renderer is unavailable on this Windows host.
- Visually checked all five main tabs at 1320 × 820 in light mode and 980 × 660 in dark mode. The release package passed a separate launch check on this machine. Clean-machine installation and production-scale capture testing remain open.
- The self-contained application, sample PDF, sample Word document and alert-view screenshot are in the supplied workspace’s `outputs` folder. Source changes are uncommitted in the GitHub checkout.

## Reproducing the review

1. Run `dotnet test FirewallRuleReview.sln -c Release`.
2. Start `FirewallReview.Desktop` and import `FirewallReview.Tests/Fixtures/palo.csv`. Confirm the rule filter, selection, evidence pane and CSV scope. On Review alerts, combine type, status and severity filters.
3. Export PDF, Word and Excel from Reports. Compare the alert IDs, statuses, affected counts, names and types. Use the Word and Markdown preview to inspect the technical report.
4. Run `scripts/package.ps1 -Runtime win-x64` to create a local Windows package. Check that the application window opens. Release publishing is a separate operation.

## Handoff

Use the current working tree as the source of truth. The legacy Python executable under `dist` predates this desktop interface. For analysis changes, use synthetic fixtures and inspect coverage notes before interpreting a clean check. Track follow-up priorities in [reporting and review](reporting-and-review.md).
