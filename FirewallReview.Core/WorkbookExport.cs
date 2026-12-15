using ClosedXML.Excel;
using System.Text.Json;
namespace FirewallReview.Core;

public static class WorkbookExport
{
    // Excel cells hold at most 32,767 characters; a long address group must not stop the whole workbook from saving.
    private static string Fit(string text) => text.Length > 32767 ? text[..32700] + " [truncated; see JSON]" : text;

    public static string Json(ReviewResult report) => JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
    public static void Write(ReviewResult report, string path, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        var temporary = full + "." + Guid.NewGuid().ToString("N") + ".xlsx";
        try
        {
            using var workbook = new XLWorkbook();
            var dashboard = workbook.AddWorksheet("Dashboard");
            var summaryRows = new object?[][] {
new object?[] {report.Site.ToUpperInvariant(),"",""},
new object?[] {"Total Rules","Disabled Rules","Active Rules"},
new object?[] {report.Metrics.GetValueOrDefault("total_rules",0),report.Metrics.GetValueOrDefault("disabled_rules",0),report.Metrics.GetValueOrDefault("active_rules",0)},
new object?[] {"High Risk","Medium Risk","Low Risk"},
new object?[] {report.Metrics.GetValueOrDefault("high_risk",0),report.Metrics.GetValueOrDefault("medium_risk",0),report.Metrics.GetValueOrDefault("low_risk",0)},
new object?[] {"Active Rules","Zero Hit Review","Active Hit Rules"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("zero_hit_rules",0),report.Metrics.GetValueOrDefault("active_hit_rules",0)},
new object?[] {"Active Rules","Source Any","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("source_any",0),report.Metrics.GetValueOrDefault("source_any",0)},
new object?[] {"Active Rules","Destination Any","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("destination_any",0),report.Metrics.GetValueOrDefault("destination_any",0)},
new object?[] {"Active Rules","Service Any","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("service_any",0),report.Metrics.GetValueOrDefault("service_any",0)},
new object?[] {"Active Rules","Cleartext Protocols","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Tables.GetValueOrDefault("Cleartext Protocols")?.Count ?? report.Metrics.GetValueOrDefault("cleartext_ports",0),report.Tables.GetValueOrDefault("Cleartext Protocols")?.Count ?? report.Metrics.GetValueOrDefault("cleartext_ports",0)},
new object?[] {"Active Rules","Admin Mgmt Ports","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Tables.GetValueOrDefault("Admin Ports")?.Count ?? report.Metrics.GetValueOrDefault("admin_ports",0),report.Tables.GetValueOrDefault("Admin Ports")?.Count ?? report.Metrics.GetValueOrDefault("admin_ports",0)},
new object?[] {"Active Rules","Bi-Directional Duplicates","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Tables.GetValueOrDefault("Bi-Directional Duplicates")?.Count ?? report.Metrics.GetValueOrDefault("bidirectional_rules",0),report.Tables.GetValueOrDefault("Bi-Directional Duplicates")?.Count ?? report.Metrics.GetValueOrDefault("bidirectional_rules",0)},
new object?[] {"Active Rules","Shadowed Rules (Phase 3)","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("shadowed_rules",0),report.Metrics.GetValueOrDefault("shadowed_rules",0)},
new object?[] {"Active Rules","NIST Violations (Undoc)","To be reviewed"},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("undocumented_rules",0),report.Metrics.GetValueOrDefault("undocumented_rules",0)},
new object?[] {"Active Rules","Profile Issue",""},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("profile_issue",0),""},
new object?[] {"Active Rules","Logs None",""},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("logs_none",0),""},
new object?[] {"Active Rules","Tags None",""},
new object?[] {report.Metrics.GetValueOrDefault("active_rules",0),report.Metrics.GetValueOrDefault("tags_none",0),""}
};
            int row = 1;
            foreach (var cells in summaryRows)
            {
                for (int c = 0; c < cells.Length; c++)
                {
                    if (cells[c] is int number)
                        dashboard.Cell(row, c + 1).Value = number;
                    else
                        dashboard.Cell(row, c + 1).Value = Fit(cells[c]?.ToString() ?? "");
                }
                row++;
            }
            row++;
            dashboard.Cell(row, 1).Value = "ENTERPRISE SECURITY AUDIT SCORECARD";
            dashboard.Cell(row, 1).Style.Font.Bold = true;
            var sc = report.Scorecard;
            var scorecardRows = new (string Label, string Value, string Detail)[]
            {
                ("Overall Security Grade", $"{sc.Grade} ({sc.OverallScore}/100)", sc.PostureRating),
                ("Least Privilege & Access Control", $"{sc.LeastPrivilegeScore}%", $"Quad-Any: {report.Tables.GetValueOrDefault("Quad-Any Rules")?.Count ?? 0}, Lateral/DB: {report.Tables.GetValueOrDefault("Lateral & DB Ports")?.Count ?? 0}"),
                ("Threat Prevention & Encryption", $"{sc.ThreatPreventionScore}%", $"Missing Profiles: {report.Metrics.GetValueOrDefault("profile_issue", 0)}, Cleartext: {report.Tables.GetValueOrDefault("Cleartext Protocols")?.Count ?? 0}"),
                ("Policy Hygiene & Optimization", $"{sc.PolicyHygieneScore}%", $"Shadowed: {report.Metrics.GetValueOrDefault("shadowed_rules", 0)}, Zero-Hit: {report.Metrics.GetValueOrDefault("zero_hit_rules", 0)}"),
                ("Logging & Forensic Visibility", $"{sc.LoggingScore}%", $"Unlogged Active Rules: {report.Metrics.GetValueOrDefault("logs_none", 0)}"),
                ("Device Control-Plane Hardening", report.DeviceHardeningAssessment, "Management timeout, password complexity, ACLs, zone/DoS protection"),
                ("Evidence Completeness & Confidence", $"{sc.EvidenceCompletenessScore}%", "Completeness of rulebase, hit counters, profiles, and device config")
            };
            foreach (var item in scorecardRows)
            {
                row++;
                dashboard.Cell(row, 1).Value = item.Label;
                dashboard.Cell(row, 2).Value = item.Value;
                dashboard.Cell(row, 3).Value = Fit(item.Detail);
            }
            row++;
            foreach (var note in report.CoverageNotes)
            {
                dashboard.Cell(++row, 1).Value = Fit(note);
            }
            if (report.Nist is not null)
            {
                dashboard.Cell(++row, 1).Value = "NIST 800-41 & DEVICE TELEMETRY";
                dashboard.Cell(row, 1).Style.Font.Bold = true;
                foreach (var (key, value) in report.Nist)
                {
                    dashboard.Cell(++row, 1).Value = key;
                    dashboard.Cell(row, 2).Value = Fit(value is IEnumerable<string> list ? string.Join(", ", list) : value?.ToString() ?? "Unknown");
                }
            }
            if (report.Cis is not null)
            {
                dashboard.Cell(++row, 1).Value = "CAPTURED CONFIGURATION CHECKS";
                dashboard.Cell(row, 1).Style.Font.Bold = true;
                foreach (var c in report.Cis.Values)
                {
                    dashboard.Cell(++row, 1).Value = c.Desc;
                    dashboard.Cell(row, 2).Value = c.Status;
                    dashboard.Cell(row, 3).Value = Fit(c.Value);
                }
            }
            dashboard.Column(1).Width = 58;
            dashboard.Column(2).Width = 40;
            dashboard.Column(3).Width = 45;
            dashboard.Style.Alignment.WrapText = true;
            dashboard.Range(1, 1, 2, 3).Style.Fill.BackgroundColor = XLColor.FromHtml("#173E65");
            dashboard.Range(1, 1, 2, 3).Style.Font.FontColor = XLColor.White;
            dashboard.Range(1, 1, 2, 3).Style.Font.Bold = true;

            var headers = report.Rules.SelectMany(r => r.Fields.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            foreach (var (name, rules) in report.Tables)
            {
                token.ThrowIfCancellationRequested();
                var sheet = workbook.AddWorksheet(name);
                for (int c = 0; c < headers.Length; c++)
                    sheet.Cell(1, c + 1).Value = headers[c];
                for (int i = 0; i < rules.Count; i++)
                {
                    token.ThrowIfCancellationRequested();
                    for (int c = 0; c < headers.Length; c++)
                        sheet.Cell(i + 2, c + 1).Value = Fit(rules[i].Get(headers[c]));
                }
                if (headers.Length > 0)
                {
                    sheet.Range(1, 1, 1, headers.Length).Style.Font.Bold = true;
                    sheet.Range(1, 1, 1, headers.Length).Style.Fill.BackgroundColor = XLColor.FromHtml("#E8EEF6");
                    sheet.SheetView.FreezeRows(1);
                    sheet.Columns(1, headers.Length).Width = 24;
                    sheet.RangeUsed()?.SetAutoFilter();
                }
            }

            // Security Alerts Worksheet
            var alertsSheet = workbook.AddWorksheet("Security Alerts");
            alertsSheet.Cell(1, 1).InsertData(new[] { new[] { "Alert ID", "Severity", "Alert type", "Alert name", "Status", "Affected Count", "Affected Policies", "Observation", "Impact", "Recommendation", "Verification CLI", "Required Data Points" } });
            int alRow = 2;
            foreach (var alert in report.Alerts)
            {
                token.ThrowIfCancellationRequested();
                var cells = new object[] { alert.Id, alert.Severity, alert.Category, alert.Title, alert.Status, alert.AffectedCount, alert.AffectedPolicies, alert.Observation, alert.Impact, alert.Recommendation, alert.VerificationCli, alert.RequiredDataPoints };
                for (int c = 0; c < cells.Length; c++)
                {
                    if (cells[c] is int num)
                        alertsSheet.Cell(alRow, c + 1).Value = num;
                    else
                    {
                        var text = cells[c]?.ToString() ?? "";
                        alertsSheet.Cell(alRow, c + 1).Value = text.Length > 32767 ? text[..32700] + " [truncated]" : text;
                    }
                }
                alertsSheet.Cell(alRow, 5).Style.Fill.BackgroundColor = alert.Status switch
                {
                    "Triggered" => XLColor.LightSalmon,
                    "Pass" => XLColor.LightGreen,
                    "Needs evidence" => XLColor.LightYellow,
                    _ => XLColor.LightGray
                };
                alRow++;
            }
            alertsSheet.Range(1, 1, 1, 12).Style.Font.Bold = true;
            alertsSheet.Range(1, 1, 1, 12).Style.Fill.BackgroundColor = XLColor.FromHtml("#E8EEF6");
            alertsSheet.Columns().Width = 28;
            alertsSheet.Style.Alignment.WrapText = true;
            alertsSheet.SheetView.FreezeRows(1);
            alertsSheet.RangeUsed()?.SetAutoFilter();

            var summary = workbook.AddWorksheet("Compliance Summary");
            summary.Cell(1, 1).Value = $"Assessed {report.AssessedAtUtc:O}. " + Compliance.Scope;
            summary.Cell(2, 1).InsertData(new[] { new[] { "Framework", "Findings", "No finding", "Needs evidence", "Manual review" } });
            int sr = 3;
            foreach (var item in Compliance.Summarize(report.Compliance))
            {
                summary.Cell(sr, 1).Value = item.Framework;
                summary.Cell(sr, 2).Value = item.Findings;
                summary.Cell(sr, 3).Value = item.NoFinding;
                summary.Cell(sr, 4).Value = item.NeedsEvidence;
                summary.Cell(sr++, 5).Value = item.ManualReview;
            }
            var audit = workbook.AddWorksheet("Compliance Evidence");
            audit.Cell(1, 1).InsertData(new[] { new[] { "Framework", "Reference", "Check", "Status", "Evidence", "Recommendation", "Required evidence", "Affected rules", "Source" } });
            int ar = 2;
            foreach (var item in report.Compliance)
            {
                token.ThrowIfCancellationRequested();
                var cells = new[] { item.Framework, item.Reference, item.Check + " — " + item.Title, item.Status, item.Evidence, item.Recommendation, item.RequiredEvidence, item.AffectedRules, item.Source };
                for (int c = 0; c < cells.Length; c++)
                    audit.Cell(ar, c + 1).Value = cells[c].Length > 32767 ? cells[c][..32700] + " [truncated; see JSON]" : cells[c];
                audit.Cell(ar++, 4).Style.Fill.BackgroundColor = item.Status switch
                {
                    "Finding" => XLColor.LightSalmon,
                    "No finding" => XLColor.LightGreen,
                    "Needs evidence" => XLColor.LightYellow,
                    _ => XLColor.LightGray
                };
            }
            foreach (var sheet in new[] { summary, audit })
            {
                sheet.Columns().Width = 32;
                sheet.Style.Alignment.WrapText = true;
                sheet.SheetView.FreezeRows(sheet == summary ? 2 : 1);
            }
            audit.RangeUsed()?.SetAutoFilter();

            // Command Requirements Worksheet
            var cmdSheet = workbook.AddWorksheet("Command Requirements");
            cmdSheet.Cell(1, 1).InsertData(new[] { new[] { "Vendor", "Category", "CLI Command / Collection Step", "Execution Mode", "Backup Data Points Collected", "Audit Use Cases Enabled" } });
            int cr = 2;
            foreach (var req in EvidenceGuide.CommandRequirements)
            {
                cmdSheet.Cell(cr, 1).Value = req.Vendor;
                cmdSheet.Cell(cr, 2).Value = req.Category;
                cmdSheet.Cell(cr, 3).Value = req.Command;
                cmdSheet.Cell(cr, 4).Value = req.Mode;
                cmdSheet.Cell(cr, 5).Value = req.DataPoints;
                cmdSheet.Cell(cr++, 6).Value = req.AuditUseCases;
            }
            cmdSheet.Range(1, 1, 1, 6).Style.Font.Bold = true;
            cmdSheet.Range(1, 1, 1, 6).Style.Fill.BackgroundColor = XLColor.FromHtml("#E8EEF6");
            cmdSheet.Columns().Width = 32;
            cmdSheet.Style.Alignment.WrapText = true;
            cmdSheet.SheetView.FreezeRows(1);
            cmdSheet.RangeUsed()?.SetAutoFilter();

            var guide = workbook.AddWorksheet("Required Evidence");
            guide.Cell(1, 1).Value = EvidenceGuide.Text;
            guide.Column(1).Width = 110;
            guide.Style.Alignment.WrapText = true;
            workbook.SaveAs(temporary);
            token.ThrowIfCancellationRequested();
            File.Move(temporary, full, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
