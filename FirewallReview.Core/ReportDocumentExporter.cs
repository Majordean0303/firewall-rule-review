using System.Text;
using System.Text.RegularExpressions;
using DocumentFormat.OpenXml;
using DocumentFormat.OpenXml.Packaging;
using QuestPDF.Fluent;
using QuestPDF.Helpers;
using QuestPDF.Infrastructure;
using W = DocumentFormat.OpenXml.Wordprocessing;

namespace FirewallReview.Core;

public static class ReportDocumentExporter
{
    static ReportDocumentExporter()
    {
        QuestPDF.Settings.License = LicenseType.Community;
        QuestPDF.Settings.UseSystemFonts = true;

        var extractionDir = Path.GetDirectoryName(System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName);
        if (!string.IsNullOrEmpty(extractionDir))
        {
            var nativeRuntime = Path.Combine(extractionDir, "runtimes", "win-x64", "native");
            if (Directory.Exists(nativeRuntime))
                Environment.SetEnvironmentVariable("PATH", nativeRuntime + ";" + Environment.GetEnvironmentVariable("PATH"));
        }
    }

    // Keep the executive register bounded. Full category sheets are available in the workbook.
    private const int RegisterLimit = 60;

    private static (List<PolicyRule> Rows, string Scope) PriorityRegister(ReviewResult report)
    {
        var eligible = report.Rules.Where(r => report.Risk.GetValueOrDefault(r.Position) is "High" or "Medium")
            .OrderBy(r => report.Risk[r.Position] == "High" ? 0 : 1)
            .ThenBy(r => r.Position)
            .ToList();
        var rows = eligible.Take(RegisterLimit).ToList();
        return (rows, $"Showing {rows.Count} of {eligible.Count} high and medium risk rules, ordered by risk then policy position. The Excel workbook contains the full inventory.");
    }

    private static string RegisterFindings(ReviewResult report, PolicyRule rule)
    {
        var findings = report.RuleFindings.GetValueOrDefault(rule.Position, []);
        return findings.Count == 0 ? report.Risk[rule.Position] :
            string.Join("; ", findings.Select(finding => finding.Split(": ", 2, StringSplitOptions.None)[0]));
    }

    private static string AlertSummary(ReviewResult report)
    {
        var alerts = report.Alerts;
        return $"Checks evaluated: {alerts.Count}. Triggered: {alerts.Count(a => a.Status == "Triggered")}. " +
            $"Needs evidence: {alerts.Count(a => a.Status == "Needs evidence")}. Passed: {alerts.Count(a => a.Status == "Pass")}.";
    }

    public static string Markdown(ReviewResult report)
    {
        var sb = new StringBuilder();
        var sc = report.Scorecard;
        bool pa = report.Vendor == FirewallVendor.PaloAlto;

        sb.AppendLine($"# Enterprise Firewall Policy & Security Compliance Audit — {report.Site}");
        sb.AppendLine($"> **Vendor:** {report.Vendor} | **Assessed (UTC):** {report.AssessedAtUtc:yyyy-MM-dd HH:mm:ss} | **Security Grade:** **{sc.Grade} ({sc.OverallScore}/100 — {sc.PostureRating})**");
        sb.AppendLine();

        sb.AppendLine("## Review summary");
        sb.AppendLine(AlertSummary(report));
        sb.AppendLine("The priority register lists high and medium risk rules. Review the supporting policy fields and coverage notes before approving changes.");
        sb.AppendLine();
        if (report.CoverageNotes.Count > 0)
        {
            sb.AppendLine("## Audit Scope & Coverage Notes");
            foreach (var note in report.CoverageNotes)
                sb.AppendLine($"- {note}");
            sb.AppendLine();
        }

        sb.AppendLine("## Posture scorecard");
        sb.AppendLine("| Security Domain | Score | Key Telemetry |");
        sb.AppendLine("| :--- | :--- | :--- |");
        sb.AppendLine($"| **Overall Security Posture** | **{sc.OverallScore}/100 (Grade {sc.Grade})** | {sc.PostureRating} |");
        sb.AppendLine($"| **Least Privilege & Access Control** | {sc.LeastPrivilegeScore}% | Quad-Any: {report.Tables.GetValueOrDefault("Quad-Any Rules")?.Count ?? 0}, Source Any: {report.Metrics.GetValueOrDefault("source_any", 0)}, Destination Any: {report.Metrics.GetValueOrDefault("destination_any", 0)}, Service Any: {report.Metrics.GetValueOrDefault("service_any", 0)} |");
        sb.AppendLine($"| **Threat Prevention & Encryption** | {sc.ThreatPreventionScore}% | Missing Profiles: {report.Metrics.GetValueOrDefault("profile_issue", 0)}, Cleartext Rules: {report.Tables.GetValueOrDefault("Cleartext Protocols")?.Count ?? 0}, App-ID Bypass: {report.Tables.GetValueOrDefault("App-ID Bypass")?.Count ?? 0} |");
        sb.AppendLine($"| **Policy Hygiene & Optimization** | {sc.PolicyHygieneScore}% | Shadowed: {report.Metrics.GetValueOrDefault("shadowed_rules", 0)}, Zero-Hit: {report.Metrics.GetValueOrDefault("zero_hit_rules", 0)}, Bi-Directional: {report.Tables.GetValueOrDefault("Bi-Directional Duplicates")?.Count ?? 0} |");
        sb.AppendLine($"| **Logging & Forensic Visibility** | {sc.LoggingScore}% | Unlogged Active Rules: {report.Metrics.GetValueOrDefault("logs_none", 0)} / {report.Metrics.GetValueOrDefault("active_rules", 0)} |");
        sb.AppendLine($"| **Device Control-Plane Hardening** | {report.DeviceHardeningAssessment} | CIS/NIST management plane, authentication, ACLs, and flood protection |");
        sb.AppendLine($"| **Evidence Confidence** | {sc.EvidenceCompletenessScore}% | Completeness of rulebase, hit counters, profiles, and device config |");
        sb.AppendLine();

        sb.AppendLine("## Rulebase Inventory & Risk Distribution");
        sb.AppendLine("| Metric | Count | Notes |");
        sb.AppendLine("| :--- | :--- | :--- |");
        sb.AppendLine($"| Total Imported Policies | {report.Metrics.GetValueOrDefault("total_rules", 0)} | Evaluated in top-down rulebase order |");
        sb.AppendLine($"| Active Policies | {report.Metrics.GetValueOrDefault("active_rules", 0)} | Currently enabled rules |");
        sb.AppendLine($"| Disabled Policies | {report.Metrics.GetValueOrDefault("disabled_rules", 0)} | Candidate for cleanup if obsolete |");
        sb.AppendLine($"| High Risk Policies | {report.Metrics.GetValueOrDefault("high_risk", 0)} | Broad any/all selectors, missing profiles, cleartext, or lateral/DB exposure |");
        sb.AppendLine($"| Medium Risk Policies | {report.Metrics.GetValueOrDefault("medium_risk", 0)} | Zero-hit, missing session logging, exposed admin ports, or negated selectors |");
        sb.AppendLine($"| Low Risk Policies | {report.Metrics.GetValueOrDefault("low_risk", 0)} | Scoped policies meeting baseline checks |");
        sb.AppendLine($"| Shadowed Policies | {report.Metrics.GetValueOrDefault("shadowed_rules", 0)} | Covered by an earlier terminal rule |");
        sb.AppendLine($"| Zero-Hit Active Policies | {report.Metrics.GetValueOrDefault("zero_hit_rules", 0)} | 0 hits recorded in supplied counter telemetry |");
        sb.AppendLine();

        if (report.Cis is { Count: > 0 } || report.Nist is { Count: > 0 })
        {
            sb.AppendLine("## Device Control-Plane Hardening & Telemetry");
            if (report.Nist is { Count: > 0 })
            {
                foreach (var (k, v) in report.Nist)
                {
                    var valText = v is IEnumerable<string> list ? (list.Any() ? string.Join(", ", list) : "None") : v?.ToString() ?? "Unknown";
                    sb.AppendLine($"- **{k}:** `{SecretRedactor.Redact(valText)}`");
                }
                sb.AppendLine();
            }
            if (report.Cis is { Count: > 0 })
            {
                sb.AppendLine("| Benchmark Control | Status | Captured Value |");
                sb.AppendLine("| :--- | :--- | :--- |");
                foreach (var c in report.Cis.Values)
                    sb.AppendLine($"| {EscapeMd(c.Desc)} | **{c.Status}** | `{EscapeMd(SecretRedactor.Redact(c.Value))}` |");
                sb.AppendLine();
            }
        }

        sb.AppendLine("## Review alerts");
        sb.AppendLine("| ID | Severity | Alert type | Alert | Status | Affected |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- |");
        foreach (var a in report.Alerts)
            sb.AppendLine($"| `{a.Id}` | **{a.Severity}** | {EscapeMd(a.Category)} | {EscapeMd(a.Title)} | **{a.Status}** | {a.AffectedCount} |");
        sb.AppendLine();

        foreach (var a in report.Alerts.Where(x => x.Status is "Triggered" or "Needs evidence"))
        {
            sb.AppendLine($"### [{a.Severity.ToUpperInvariant()}] {a.Id} — {a.Title} ({a.Status})");
            sb.AppendLine($"- **Observation:** {a.Observation}");
            sb.AppendLine($"- **Security Impact:** {a.Impact}");
            sb.AppendLine($"- **Affected Scope:** {a.AffectedPolicies}");
            sb.AppendLine($"- **Recommendation:** {a.Recommendation}");
            sb.AppendLine($"- **Required Data Points:** `{a.RequiredDataPoints}`");
            sb.AppendLine("```text");
            sb.AppendLine(a.VerificationCli);
            sb.AppendLine("```");
            sb.AppendLine();
        }

        sb.AppendLine("## Multi-Framework Standards Compliance Summary");
        sb.AppendLine($"> {Compliance.Scope}");
        sb.AppendLine();
        sb.AppendLine("| Standard / Framework | Findings | No Finding | Needs Evidence | Manual Review |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");
        foreach (var f in Compliance.Summarize(report.Compliance))
            sb.AppendLine($"| **{EscapeMd(f.Framework)}** | {f.Findings} | {f.NoFinding} | {f.NeedsEvidence} | {f.ManualReview} |");
        sb.AppendLine();

        var (highMedRules, registerScope) = PriorityRegister(report);
        if (highMedRules.Count > 0)
        {
            sb.AppendLine("## Prioritized High & Medium Risk Policy Register");
            sb.AppendLine(registerScope);
            sb.AppendLine("| # | Policy Name | Risk | Action | Source | Destination | Service | Key Findings |");
            sb.AppendLine("| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |");
            var srcCol = pa ? "Source Address" : "Source";
            var dstCol = pa ? "Destination Address" : "Destination";
            foreach (var r in highMedRules)
            {
                var rRisk = report.Risk.GetValueOrDefault(r.Position, "Low");
                var summaryFinding = RegisterFindings(report, r);
                sb.AppendLine($"| {r.Position} | `{EscapeMd(r.Name)}` | **{rRisk}** | {EscapeMd(r.Get("Action"))} | `{EscapeMd(r.Get(srcCol))}` | `{EscapeMd(r.Get(dstCol))}` | `{EscapeMd(r.Get("Service"))}` | {EscapeMd(summaryFinding)} |");
            }
            sb.AppendLine();
        }

        sb.AppendLine("## Required CLI Collection & Backup Data Requirements");
        sb.AppendLine("| Vendor | Category | CLI Command / Collection Step | Mode | Backup Data Points |");
        sb.AppendLine("| :--- | :--- | :--- | :--- | :--- |");
        foreach (var req in EvidenceGuide.CommandsFor(report.Vendor))
            sb.AppendLine($"| {EscapeMd(req.Vendor)} | {EscapeMd(req.Category)} | `{EscapeMd(req.Command)}` | {EscapeMd(req.Mode)} | {EscapeMd(req.DataPoints)} |");
        sb.AppendLine();

        return sb.ToString();
    }

    public static void WriteWord(ReviewResult report, string path, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var markdown = Markdown(report);
        var destination = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".docx";
        try
        {
            using (var doc = WordprocessingDocument.Create(temporary, WordprocessingDocumentType.Document))
            {
                doc.PackageProperties.Title = $"Firewall Security & Compliance Audit — {report.Site}";
                doc.PackageProperties.Creator = "Yash Nalawde";
                doc.PackageProperties.Subject = $"Enterprise Firewall Audit ({report.Vendor})";
                var main = doc.AddMainDocumentPart();
                var body = new W.Body();
                main.Document = new W.Document(body);
                AddWordStyles(main);

                var lines = markdown.Replace("\r\n", "\n").Split('\n');
                bool inCode = false;
                for (int i = 0; i < lines.Length; i++)
                {
                    token.ThrowIfCancellationRequested();
                    var line = lines[i];
                    if (line.StartsWith("```", StringComparison.Ordinal))
                    {
                        inCode = !inCode;
                        continue;
                    }
                    if (inCode)
                    {
                        body.Append(WordParagraph(line, "Code", literal: true));
                        continue;
                    }
                    if (line.StartsWith('|') && i + 1 < lines.Length && Regex.IsMatch(lines[i + 1], @"^\|[\s:|\-]+\|$"))
                    {
                        var rows = new List<string[]> { SplitMarkdownCells(line) };
                        i += 2;
                        while (i < lines.Length && lines[i].StartsWith('|'))
                            rows.Add(SplitMarkdownCells(lines[i++]));
                        i--;
                        body.Append(WordTable(rows));
                        continue;
                    }
                    if (string.IsNullOrWhiteSpace(line))
                        continue;
                    var trimmed = line.TrimStart();
                    string style = "Normal";
                    if (trimmed.StartsWith("# "))
                    {
                        style = "Title";
                        trimmed = trimmed[2..];
                    }
                    else if (trimmed.StartsWith("## "))
                    {
                        style = "Heading1";
                        trimmed = trimmed[3..];
                    }
                    else if (trimmed.StartsWith("### "))
                    {
                        style = "Heading2";
                        trimmed = trimmed[4..];
                    }
                    else if (trimmed.StartsWith("> "))
                    {
                        style = "Quote";
                        trimmed = trimmed[2..];
                    }
                    if (trimmed.StartsWith("- "))
                        trimmed = "• " + trimmed[2..];
                    body.Append(WordParagraph(trimmed, style));
                }

                var footer = main.AddNewPart<FooterPart>();
                footer.Footer = new W.Footer(new W.Paragraph(
                    new W.ParagraphProperties(new W.Justification { Val = W.JustificationValues.Right }),
                    new W.Run(new W.Text($"Firewall Rule Review Audit ({report.Site}) • By Yash Nalawde • Page ") { Space = SpaceProcessingModeValues.Preserve }),
                    new W.SimpleField { Instruction = "PAGE" }));
                body.Append(new W.SectionProperties(
                    new W.FooterReference { Type = W.HeaderFooterValues.Default, Id = main.GetIdOfPart(footer) },
                    new W.PageSize { Width = 11906, Height = 16838 },
                    new W.PageMargin { Top = 720, Bottom = 720, Left = 720, Right = 720, Header = 360, Footer = 360, Gutter = 0 }));
                main.Document.Save();
            }
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    public static void WritePdf(ReviewResult report, string path, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var destination = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
        var temporary = destination + "." + Guid.NewGuid().ToString("N") + ".pdf";
        var sc = report.Scorecard;
        bool pa = report.Vendor == FirewallVendor.PaloAlto;

        try
        {
            var doc = Document.Create(container =>
            {
                container.Page(page =>
                {
                    page.Size(PageSizes.A4);
                    page.Margin(1.4f, Unit.Centimetre);
                    page.PageColor(Colors.White);
                    page.DefaultTextStyle(x => x.FontSize(8.5f).FontColor(Colors.Grey.Darken3));

                    page.Header().BorderBottom(0.5f).BorderColor(Colors.Grey.Lighten2).PaddingBottom(4).Row(row =>
                    {
                        row.RelativeItem().Text($"Enterprise Firewall Policy & Compliance Audit — {report.Site} ({report.Vendor})").FontSize(8f).FontColor(Colors.Grey.Medium);
                        row.RelativeItem().AlignRight().Text($"Assessed: {report.AssessedAtUtc:yyyy-MM-dd HH:mm} UTC").FontSize(8f).FontColor(Colors.Grey.Medium);
                    });

                    page.Content().PaddingVertical(8).Column(col =>
                    {
                        col.Spacing(10);

                        // Cover Header Block
                        col.Item().ShowEntire().Background("#0F172A").Padding(12).Row(r =>
                        {
                            r.RelativeItem().Column(c =>
                            {
                                c.Item().Text("FIREWALL POLICY & NETWORK SECURITY AUDIT").Bold().FontSize(15).FontColor(Colors.White);
                                c.Item().Text($"Site: {report.Site}  |  Platform: {report.Vendor}  |  Active Policies: {report.Metrics.GetValueOrDefault("active_rules", 0)} / {report.Metrics.GetValueOrDefault("total_rules", 0)}")
                                    .FontSize(9f).FontColor("#94A3B8");
                            });
                            r.ConstantItem(135).AlignRight().Column(c =>
                            {
                                c.Item().Text("SECURITY GRADE").FontSize(7.5f).Bold().FontColor("#94A3B8");
                                c.Item().Text($"Grade {sc.Grade} ({sc.OverallScore}/100)").Bold().FontSize(14).FontColor(Colors.White);
                                c.Item().Text(sc.PostureRating).FontSize(8f).FontColor("#CBD5E1");
                            });
                        });

                        // Section 1: 6-Domain Posture Cards
                        col.Item().ShowEntire().Column(sec =>
                        {
                            sec.Spacing(5);
                            sec.Item().Text("1. Security Posture Scorecard & Domain Index").Bold().FontSize(11.5f).FontColor("#0F172A");
                            sec.Item().Row(row =>
                            {
                                row.Spacing(5);
                                void Card(string title, int? score, string sub)
                                {
                                    string fg = score is null ? "#475569" : score >= 80 ? "#15803D" : score >= 60 ? "#B45309" : "#B91C1C";
                                    string bg = score is null ? "#F1F5F9" : score >= 80 ? "#F0FDF4" : score >= 60 ? "#FFFBEB" : "#FEF2F2";
                                    string border = score is null ? "#CBD5E1" : score >= 80 ? "#BBF7D0" : score >= 60 ? "#FDE68A" : "#FECACA";
                                    row.RelativeItem().Border(0.5f).BorderColor(border).Background(bg).Padding(6).Column(c =>
                                    {
                                        c.Item().Text(title).Bold().FontSize(7f).FontColor(Colors.Grey.Darken2);
                                        c.Item().Text(score.HasValue ? $"{score}%" : "Needs evidence").Bold().FontSize(score.HasValue ? 13f : 8f).FontColor(fg);
                                        c.Item().Text(sub).FontSize(6.5f).FontColor(Colors.Grey.Darken1);
                                    });
                                }
                                Card("LEAST PRIVILEGE", sc.LeastPrivilegeScore, "Any/All & Lateral ports");
                                Card("THREAT DPI", sc.ThreatPreventionScore, "Profiles & Cleartext");
                                Card("POLICY HYGIENE", sc.PolicyHygieneScore, "Shadowed & Zero-hit");
                                Card("SIEM LOGGING", sc.LoggingScore, "Session end logs");
                                Card("DEVICE HARDENING", report.HasDeviceHardeningEvidence ? sc.DeviceHardeningScore : null, "CIS / Control plane");
                                Card("EVIDENCE DEPTH", sc.EvidenceCompletenessScore, "Backup completeness");
                            });
                        });

                        col.Item().Text("Evidence coverage").Bold().FontSize(11.5f);
                        foreach (var note in report.CoverageNotes)
                            col.Item().Text(note).FontSize(8);

                        // Section 2: Security Alerts Table
                        col.Item().Column(sec =>
                        {
                            sec.Spacing(4);
                            sec.Item().Text("2. Review alerts").Bold().FontSize(11.5f).FontColor("#0F172A");
                            sec.Item().Text(AlertSummary(report)).FontSize(8);
                            sec.Item().Table(table =>
                            {
                                table.ColumnsDefinition(columns =>
                                {
                                    columns.ConstantColumn(62);
                                    columns.ConstantColumn(48);
                                    columns.RelativeColumn(1.8f);
                                    columns.ConstantColumn(62);
                                    columns.ConstantColumn(42);
                                    columns.RelativeColumn(2.2f);
                                });
                                table.Header(header =>
                                {
                                    foreach (var h in new[] { "Alert ID", "Severity", "Alert / Type", "Status", "Affected", "Next step" })
                                        header.Cell().Background("#F1F5F9").BorderBottom(0.5f).BorderColor("#CBD5E1").Padding(4).Text(h).Bold().FontSize(7.5f).FontColor("#0F172A");
                                });
                                foreach (var a in report.Alerts)
                                {
                                    string statusBg = a.Status == "Triggered" ? "#FEF2F2" : a.Status == "Needs evidence" ? "#FFFBEB" : "#F0FDF4";
                                    string statusFg = a.Status == "Triggered" ? "#DC2626" : a.Status == "Needs evidence" ? "#D97706" : "#15803D";
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(a.Id).FontSize(7.5f);
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(a.Severity).Bold().FontSize(7.5f);
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text($"{a.Title}\n{a.Category}").FontSize(7.5f);
                                    table.Cell().Background(statusBg).BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(a.Status).Bold().FontSize(7.5f).FontColor(statusFg);
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).AlignRight().Text(a.AffectedCount.ToString()).FontSize(7.5f);
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(a.Status switch { "Pass" => "—", "Needs evidence" => a.RequiredDataPoints, _ => a.Recommendation }).FontSize(7f);
                                }
                            });
                        });

                        // Section 3: Multi-Framework Compliance Summary
                        col.Item().ShowEntire().Column(sec =>
                        {
                            sec.Spacing(4);
                            sec.Item().Text("3. Multi-Framework Standards Compliance Summary").Bold().FontSize(11.5f).FontColor("#0F172A");
                            sec.Item().Text(Compliance.Scope).FontSize(7f).FontColor(Colors.Grey.Darken1);
                            sec.Item().Table(table =>
                            {
                                table.ColumnsDefinition(columns =>
                                {
                                    columns.RelativeColumn(3f);
                                    columns.ConstantColumn(65);
                                    columns.ConstantColumn(65);
                                    columns.ConstantColumn(75);
                                    columns.ConstantColumn(75);
                                });
                                table.Header(header =>
                                {
                                    foreach (var h in new[] { "Standard / Framework", "Findings", "No Finding", "Needs Evidence", "Manual Review" })
                                        header.Cell().Background("#F1F5F9").BorderBottom(0.5f).BorderColor("#CBD5E1").Padding(4).Text(h).Bold().FontSize(7.5f).FontColor("#0F172A");
                                });
                                foreach (var f in Compliance.Summarize(report.Compliance))
                                {
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(f.Framework).Bold().FontSize(7.5f);
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(f.Findings.ToString()).FontSize(7.5f).FontColor(f.Findings > 0 ? "#DC2626" : "#0F172A");
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(f.NoFinding.ToString()).FontSize(7.5f).FontColor("#15803D");
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(f.NeedsEvidence.ToString()).FontSize(7.5f).FontColor(f.NeedsEvidence > 0 ? "#D97706" : "#0F172A");
                                    table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(4).Text(f.ManualReview.ToString()).FontSize(7.5f);
                                }
                            });
                        });

                        // Section 4: High & Medium Risk Policy Register
                        var (riskyRules, registerScope) = PriorityRegister(report);
                        if (riskyRules.Count > 0)
                        {
                            col.Item().Column(sec =>
                            {
                                sec.Spacing(4);
                                sec.Item().Text("4. High & Medium Risk Policy Register").Bold().FontSize(11.5f).FontColor("#0F172A");
                                sec.Item().Text(registerScope).FontSize(8);
                                var srcCol = pa ? "Source Address" : "Source";
                                var dstCol = pa ? "Destination Address" : "Destination";
                                sec.Item().Table(table =>
                                {
                                    table.ColumnsDefinition(columns =>
                                    {
                                        columns.ConstantColumn(24);
                                        columns.RelativeColumn(1.4f);
                                        columns.ConstantColumn(44);
                                        columns.ConstantColumn(40);
                                        columns.RelativeColumn(1.2f);
                                        columns.RelativeColumn(1.2f);
                                        columns.RelativeColumn(1.0f);
                                        columns.RelativeColumn(2.2f);
                                    });
                                    table.Header(header =>
                                    {
                                        foreach (var h in new[] { "#", "Name", "Risk", "Action", "Source", "Destination", "Service", "Triggered Risk Findings" })
                                            header.Cell().Background("#F1F5F9").BorderBottom(0.5f).BorderColor("#CBD5E1").Padding(4).Text(h).Bold().FontSize(7.5f).FontColor("#0F172A");
                                    });
                                    foreach (var r in riskyRules)
                                    {
                                        var rRisk = report.Risk.GetValueOrDefault(r.Position, "Low");
                                        var fText = RegisterFindings(report, r);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Position.ToString()).FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Name).Bold().FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(rRisk).Bold().FontSize(7f).FontColor(rRisk == "High" ? "#DC2626" : "#D97706");
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Get("Action")).FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Get(srcCol)).FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Get(dstCol)).FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(r.Get("Service")).FontSize(7f);
                                        table.Cell().BorderBottom(0.5f).BorderColor("#E2E8F0").Padding(3).Text(fText).FontSize(6.5f);
                                    }
                                });
                            });
                        }
                    });

                    page.Footer().BorderTop(0.5f).BorderColor(Colors.Grey.Lighten2).PaddingTop(4).Row(row =>
                    {
                        row.RelativeItem().Text("Firewall Rule Review — By Yash Nalawde").FontSize(7.5f).FontColor(Colors.Grey.Medium);
                        row.RelativeItem().AlignRight().Text(txt =>
                        {
                            txt.Span("Page ").FontSize(7.5f).FontColor(Colors.Grey.Medium);
                            txt.CurrentPageNumber().FontSize(7.5f).FontColor(Colors.Grey.Medium);
                            txt.Span(" of ").FontSize(7.5f).FontColor(Colors.Grey.Medium);
                            txt.TotalPages().FontSize(7.5f).FontColor(Colors.Grey.Medium);
                        });
                    });
                });
            });

            doc.GeneratePdf(temporary);
            token.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: true);
        }
        finally
        {
            if (File.Exists(temporary))
                File.Delete(temporary);
        }
    }

    public static async Task WriteCsvAsync(IEnumerable<PolicyRule> rules, string path, CancellationToken token = default, IReadOnlyList<string>? columns = null)
    {
        var list = rules.ToList();
        var headers = columns ?? list.SelectMany(r => r.Fields.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",", headers.Select(EscapeCsv)));
        foreach (var r in list)
        {
            token.ThrowIfCancellationRequested();
            sb.AppendLine(string.Join(",", headers.Select(h => EscapeCsv(r.Get(h)))));
        }
        await AtomicFile.WriteAsync(path, sb.ToString(), new UTF8Encoding(true), token);
    }

    private static string EscapeCsv(string value)
    {
        // A cell starting with =, +, - or @ runs as a formula when the CSV is opened in a spreadsheet.
        // Plain numbers such as -1 are left alone.
        if (value.Length > 0 && (value[0] is '=' or '+' or '@' or '\t' or '\r' || (value[0] == '-' && value.Length > 1 && !decimal.TryParse(value, System.Globalization.NumberStyles.Number, System.Globalization.CultureInfo.InvariantCulture, out _))))
            value = "'" + value;
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        return value;
    }

    private static string EscapeMd(string text) => text.Replace("|", @"\|").Replace("\r", " ").Replace("\n", " ");

    private static string[] SplitMarkdownCells(string line) =>
        Regex.Split(line.Trim().Trim('|'), @"(?<!\\)\|").Select(c => c.Trim().Replace(@"\|", "|")).ToArray();

    private static W.Paragraph WordParagraph(string text, string style, bool literal = false)
    {
        var p = new W.Paragraph(new W.ParagraphProperties(new W.ParagraphStyleId { Val = style }));
        if (literal)
        {
            p.Append(WordRun(text, monospace: true));
            return p;
        }
        // Italic needs a word character right inside the asterisks, so rule names like allow-*-web keep their asterisks.
        foreach (var segment in Regex.Split(text, @"(\*\*[^*]+\*\*|`[^`]*`|(?<![\w*-])\*(?=\w)[^*]+(?<=\w)\*(?![\w*-]))"))
        {
            if (segment.StartsWith("**") && segment.EndsWith("**") && segment.Length > 4)
                p.Append(WordRun(segment[2..^2], bold: true));
            else if (segment.StartsWith('`') && segment.EndsWith('`') && segment.Length >= 2)
                p.Append(WordRun(segment[1..^1], monospace: true));
            else if (segment.StartsWith('*') && segment.EndsWith('*') && segment.Length > 2)
                p.Append(WordRun(segment[1..^1], italic: true));
            else
                p.Append(WordRun(segment));
        }
        return p;
    }

    private static W.Run WordRun(string text, bool bold = false, bool monospace = false, bool italic = false)
    {
        var props = new W.RunProperties();
        if (monospace)
            props.Append(new W.RunFonts { Ascii = "Consolas", HighAnsi = "Consolas" });
        if (bold)
            props.Append(new W.Bold());
        if (italic)
            props.Append(new W.Italic());
        text = Regex.Replace(text, @"[\x00-\x08\x0B\x0C\x0E-\x1F]", "");
        return new W.Run(props, new W.Text(text) { Space = SpaceProcessingModeValues.Preserve });
    }

    private static W.Table WordTable(List<string[]> rows)
    {
        int columns = Math.Max(1, rows.Max(r => r.Length));
        // Widths are in twentieths of a point across the usable A4 page.
        var widths = rows[0] switch
        {
            ["#", "Policy Name", "Risk", "Action", "Source", "Destination", "Service", "Key Findings"] =>
                new[] { 420, 1300, 700, 800, 1350, 1350, 1050, 3496 },
            ["Vendor", "Category", "CLI Command / Collection Step", "Mode", "Backup Data Points"] =>
                new[] { 1250, 1450, 3100, 1250, 3416 },
            _ => Enumerable.Repeat(10466 / columns, columns).ToArray()
        };
        var table = new W.Table(new W.TableProperties(
            new W.TableWidth { Width = "5000", Type = W.TableWidthUnitValues.Pct },
            new W.TableBorders(
                new W.TopBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" },
                new W.LeftBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" },
                new W.BottomBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" },
                new W.RightBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" },
                new W.InsideHorizontalBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" },
                new W.InsideVerticalBorder { Val = W.BorderValues.Single, Size = 4, Color = "D1D5DB" }),
            new W.TableLayout { Type = W.TableLayoutValues.Fixed }));
        table.Append(new W.TableGrid(widths.Select(width => new W.GridColumn { Width = width.ToString() })));
        for (int i = 0; i < rows.Count; i++)
        {
            var row = new W.TableRow();
            if (i == 0)
                row.Append(new W.TableRowProperties(new W.TableHeader()));
            for (int j = 0; j < columns; j++)
            {
                var props = new W.TableCellProperties(new W.TableCellWidth
                {
                    Width = widths[j].ToString(),
                    Type = W.TableWidthUnitValues.Dxa
                });
                if (i == 0)
                    props.Append(new W.Shading { Fill = "E8EFF7", Val = W.ShadingPatternValues.Clear });
                row.Append(new W.TableCell(props, WordParagraph(j < rows[i].Length ? rows[i][j] : "", i == 0 ? "TableHeader" : "TableText")));
            }
            table.Append(row);
        }
        return table;
    }

    private static void AddWordStyles(MainDocumentPart main)
    {
        var styles = main.AddNewPart<StyleDefinitionsPart>();
        styles.Styles = new W.Styles();
        foreach (var (id, size, color, bold) in new[]
        {
            ("Normal", "20", "1E293B", false),
            ("Title", "36", "0F172A", true),
            ("Heading1", "26", "0F172A", true),
            ("Heading2", "22", "1E3A8A", true),
            ("Quote", "19", "475569", false),
            ("Code", "16", "0F172A", false),
            ("TableText", "16", "1E293B", false),
            ("TableHeader", "16", "0F172A", true)
        })
        {
            var props = new W.StyleParagraphProperties();
            if (id is "Title" or "Heading1" or "Heading2")
                props.Append(new W.KeepNext());
            if (id is "Quote" or "Code")
                props.Append(new W.Shading { Fill = "F1F5F9", Val = W.ShadingPatternValues.Clear });
            props.Append(new W.SpacingBetweenLines { After = id == "Code" ? "0" : "100" });
            if (id == "Heading1")
                props.Append(new W.OutlineLevel { Val = 0 });
            if (id == "Heading2")
                props.Append(new W.OutlineLevel { Val = 1 });
            var run = new W.StyleRunProperties(new W.RunFonts { Ascii = "Calibri", HighAnsi = "Calibri" });
            if (bold)
                run.Append(new W.Bold());
            run.Append(new W.Color { Val = color }, new W.FontSize { Val = size });
            styles.Styles.Append(new W.Style(new W.StyleName { Val = id }, props, run)
            {
                Type = W.StyleValues.Paragraph,
                StyleId = id,
                Default = id == "Normal"
            });
        }
    }
}
