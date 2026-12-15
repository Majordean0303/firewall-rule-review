using System.IO.Compression;
using ClosedXML.Excel;
using FirewallReview.Core;
using Xunit;

namespace FirewallReview.Tests;

/// <summary>
/// Regression tests from the 2026-12-15 whole-codebase review. Each one failed on 2ed3473.
/// Theme: missing evidence is never a pass, and imports never rewrite what the firewall exported.
/// </summary>
public class DeepReviewRegressionTests
{
    private const string FortiHeader = "Name,Policy,Status,From,Source,To,Destination,Service,Action,Security Profiles,Log,Hit Count";
    private const string PaloCoreHeader = "Name,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count";

    private static async Task<T> WithFile<T>(string ext, string content, Func<string, Task<T>> body)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ext);
        await File.WriteAllTextAsync(path, content);
        try { return await body(path); } finally { File.Delete(path); }
    }

    private static Task<PolicyInput> ReadCsv(string text) => WithFile(".csv", text, p => PolicyReader.ReadAsync(p));
    private static SecurityAlert Alert(ReviewResult r, string id) => r.Alerts.Single(a => a.Id == id);
    private static string Check(ReviewResult r, string id) => r.Compliance.First(c => c.Check == id).Status;

    [Fact]
    public async Task A_fortinet_rule_with_a_blank_or_unknown_status_is_still_reviewed()
    {
        var input = await ReadCsv(FortiHeader + "\n" +
            "clean,1,enable,lan,192.0.2.1,wan,198.51.100.1,HTTPS,accept,av,all,5\n" +
            "open,2,on,lan,all,wan,all,ALL,accept,,disable,5");
        var report = ReviewEngine.Analyze(input, "status");

        Assert.Equal("Triggered", Alert(report, "ALT-NET-001").Status);
        Assert.Contains(2, Alert(report, "ALT-NET-001").AffectedPositions);
        Assert.Equal("Triggered", Alert(report, "ALT-LOG-001").Status);
        Assert.Equal("Finding", Check(report, "NET-01"));
        Assert.Equal("Unknown status", report.Risk[2]);
        Assert.Contains(report.CoverageNotes, n => n.Contains("unrecognized status") && n.Contains("reviewed as active"));
    }

    private const string FortiV6 = """
        config firewall policy
            edit 1
                set name "v4-deny"
                set srcintf "lan"
                set dstintf "wan"
                set srcaddr "all"
                set dstaddr "all"
                set action deny
                set schedule "always"
                set service "ALL"
            next
            edit 2
                set name "dual-open"
                set srcintf "lan"
                set dstintf "wan"
                set srcaddr "all"
                set dstaddr "all"
                set srcaddr6 "all"
                set dstaddr6 "all"
                set action accept
                set schedule "always"
                set service "ALL"
                set logtraffic all
            next
            edit 3
                set name "v6-only-open"
                set srcintf "dmz"
                set dstintf "wan"
                set srcaddr6 "all"
                set dstaddr6 "all"
                set action accept
                set schedule "always"
                set service "ALL"
                set logtraffic all
            next
        end
        """;

    [Fact]
    public void FortiOS_IPv6_addresses_are_reviewed_and_never_shadowed_by_an_IPv4_only_rule()
    {
        var report = ReviewEngine.Analyze(FortiConfigParser.Parse(FortiV6), "v6");

        // The IPv6-only open rule is broad access, not an unseen rule.
        Assert.Contains(3, Alert(report, "ALT-NET-001").AffectedPositions);
        Assert.Equal("all", report.Rules[2].Get("Source"));
        // Policy 1 denies IPv4 only; policy 2's IPv6 traffic never reaches it.
        Assert.False(report.ShadowedBy.ContainsKey(2));
    }

    [Fact]
    public void FortiOS_users_and_groups_are_both_kept()
    {
        var input = FortiConfigParser.Parse("""
            config firewall policy
                edit 1
                    set name "ug"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set users "alice"
                    set groups "engineering"
                    set action accept
                    set service "HTTPS"
                next
            end
            """);
        Assert.Equal("alice, engineering", input.Rules[0].Get("Source User"));
    }

    private const string PanosRuleTypes = """
        config {
         rulebase {
          security {
           rules {
            "inter-deny" {
             from any;
             to any;
             source any;
             destination any;
             application any;
             service any;
             category any;
             rule-type interzone;
             action deny;
            }
            "intra-allow" {
             from trust;
             to trust;
             source 192.0.2.0/24;
             destination 192.0.2.10;
             application ssl;
             service tcp-443;
             category any;
             rule-type intrazone;
             action allow;
            }
           }
          }
         }
        }
        """;

    [Fact]
    public void An_interzone_rule_never_shadows_an_intrazone_rule()
    {
        var report = ReviewEngine.Analyze(PanosParser.Parse(PanosRuleTypes), "rule type");
        Assert.Equal("intrazone", report.Rules[1].Get("Rule Type"));
        Assert.False(report.ShadowedBy.ContainsKey(2));
    }

    [Fact]
    public async Task Missing_negation_and_zone_columns_are_missing_evidence_not_a_pass()
    {
        // No Negate columns, no zone columns, no Application column: nothing to pass on.
        var input = await ReadCsv("Name,Source Address,Destination Address,Service,Action,Profile,Options,Rule Usage Hit Count\n" +
            "web,192.0.2.1,198.51.100.1,tcp-443,allow,Configured,fwd,5");
        var report = ReviewEngine.Analyze(input, "gaps");

        Assert.Equal("unknown", input.Rules[0].Get("Negate Source"));
        Assert.Equal("Needs evidence", Alert(report, "ALT-NET-007").Status);
        Assert.Equal("Needs evidence", Alert(report, "ALT-NET-008").Status);
        Assert.Equal("Needs evidence", Alert(report, "ALT-THR-003").Status);
        Assert.Equal("Needs evidence", Alert(report, "ALT-HYG-001").Status);
        Assert.Equal("Needs evidence", Check(report, "NET-07"));
    }

    [Fact]
    public async Task A_palo_alto_export_without_negation_columns_imports_without_a_notice()
    {
        var input = await ReadCsv(PaloCoreHeader + "\nweb,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5");
        Assert.Empty(input.ImportWarnings);
    }

    [Fact]
    public async Task Application_default_with_any_application_is_a_broad_service_finding()
    {
        var input = await ReadCsv(PaloCoreHeader + ",Negate Source,Negate Destination\n" +
            "appdef,trust,192.0.2.1,untrust,198.51.100.1,any,application-default,any,allow,Configured,fwd,Configured,5,no,no");
        var report = ReviewEngine.Analyze(input, "app-default");
        Assert.Equal("Triggered", Alert(report, "ALT-NET-004").Status);
        Assert.Equal("Finding", Check(report, "NET-02"));
    }

    [Fact]
    public async Task A_csv_vsys_counter_never_fills_the_same_rule_name_in_another_vsys()
    {
        var input = await ReadCsv("Name,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,VSYS\n" +
            "allow-web,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,0,vsys1\n" +
            "allow-dns,trust,192.0.2.1,untrust,198.51.100.53,dns,udp-53,any,allow,Configured,fwd,Configured,0,vsys1");
        var merged = await WithFile(".csv", "Name,Vsys,Hit Count\nallow-web,vsys2,500\nallow-dns,vsys1,7",
            p => HitCounterMerge.ApplyAsync(input, p));

        Assert.Equal("unknown", merged.Input.Rules[0].Get("Rule Usage Hit Count"));
        Assert.Equal("7", merged.Input.Rules[1].Get("Rule Usage Hit Count"));
    }

    [Fact]
    public async Task A_rule_the_counter_file_does_not_cover_becomes_unknown_not_a_stale_zero()
    {
        var input = await ReadCsv(FortiHeader + "\n" +
            "a,1,enable,lan,192.0.2.1,wan,198.51.100.1,HTTPS,accept,av,all,0\n" +
            "b,2,enable,lan,192.0.2.2,wan,198.51.100.2,HTTPS,accept,av,all,0");
        var merged = await WithFile(".csv", "Policy,Hit Count\n1,50", p => HitCounterMerge.ApplyAsync(input, p));
        var report = ReviewEngine.Analyze(merged.Input, "counters");

        Assert.Equal("unknown", merged.Input.Rules[1].Get("Hit Count"));
        Assert.DoesNotContain(2, Alert(report, "ALT-HYG-003").AffectedPositions);
    }

    [Fact]
    public async Task Blank_selector_cells_are_unknown_and_reported_not_a_narrow_rule()
    {
        var input = await ReadCsv(PaloCoreHeader + "\nblank,trust,,untrust,,,,any,allow,Configured,fwd,Configured,5");
        var report = ReviewEngine.Analyze(input, "blank");

        Assert.Equal("unknown", input.Rules[0].Get("Source Address"));
        Assert.Equal("unknown", input.Rules[0].Get("Service"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("blank") && w.Contains("rows 1"));
        Assert.Equal("Needs evidence", Alert(report, "ALT-NET-004").Status);
        Assert.Equal("Needs evidence", Check(report, "NET-01"));
    }

    [Fact]
    public async Task Rule_names_and_selectors_are_never_redacted_but_descriptions_are()
    {
        var input = await ReadCsv(PaloCoreHeader + ",Description\n" +
            "Password reset portal,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,break-glass password=s3cret-value");
        Assert.Equal("Password reset portal", input.Rules[0].Name);
        Assert.DoesNotContain("s3cret-value", input.Rules[0].Get("Description"));
    }

    [Fact]
    public async Task A_utf16_csv_is_read_without_a_latin1_notice()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(path, PaloCoreHeader + "\nZürich-web,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5", System.Text.Encoding.Unicode);
        try
        {
            var input = await PolicyReader.ReadAsync(path);
            Assert.Equal("Zürich-web", input.Rules[0].Name);
            Assert.DoesNotContain(input.ImportWarnings, w => w.Contains("Latin-1"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task A_merged_action_cell_applies_to_every_rule_it_spans()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".xlsx");
        try
        {
            using (var wb = new XLWorkbook())
            {
                var ws = wb.AddWorksheet("Policies");
                var headers = PaloCoreHeader.Split(',');
                for (int c = 0; c < headers.Length; c++)
                    ws.Cell(1, c + 1).Value = headers[c];
                for (int r = 0; r < 3; r++)
                {
                    var values = $"r{r + 1},trust,192.0.2.{r + 1},untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5".Split(',');
                    for (int c = 0; c < values.Length; c++)
                        ws.Cell(r + 2, c + 1).Value = values[c];
                }
                int action = Array.IndexOf(headers, "Action") + 1;
                ws.Range(2, action, 4, action).Merge();
                wb.SaveAs(path);
            }
            var input = await PolicyReader.ReadAsync(path);
            Assert.All(input.Rules, r => Assert.Equal("allow", r.Get("Action")));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task A_field_longer_than_an_excel_cell_still_exports()
    {
        var huge = string.Join(" ", Enumerable.Range(0, 3000).Select(i => $"host-{i:D5}.ex"));
        Assert.True(huge.Length > 32767);
        var input = await ReadCsv(PaloCoreHeader + $"\nbig,trust,\"{huge}\",untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5");
        var report = ReviewEngine.Analyze(input, "long");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".xlsx");
        try
        {
            WorkbookExport.Write(report, path);
            using var wb = new XLWorkbook(path);
            Assert.Contains(wb.Worksheet("Master Sheet").CellsUsed(), c => c.GetString().EndsWith("[truncated; see JSON]"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task The_csv_export_starts_with_a_byte_order_mark_for_excel()
    {
        var input = await ReadCsv(PaloCoreHeader + "\nZürich-web,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await ReportDocumentExporter.WriteCsvAsync(input.Rules, path);
            var bytes = await File.ReadAllBytesAsync(path);
            Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, bytes[..3]);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Asterisks_in_rule_names_survive_the_word_report()
    {
        var input = await ReadCsv(PaloCoreHeader + "\n" +
            "allow-*-web,trust,any,untrust,any,any,any,any,allow,,fwd,Configured,5\n" +
            "deny-*-db,trust,any,untrust,any,any,any,any,allow,,fwd,Configured,5");
        var report = ReviewEngine.Analyze(input, "asterisks");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".docx");
        try
        {
            ReportDocumentExporter.WriteWord(report, path);
            using var zip = ZipFile.OpenRead(path);
            using var reader = new StreamReader(zip.GetEntry("word/document.xml")!.Open());
            var xml = await reader.ReadToEndAsync();
            var text = string.Concat(System.Text.RegularExpressions.Regex.Matches(xml, "<w:t[^>]*>([^<]*)</w:t>").Select(m => m.Groups[1].Value));
            // Names appear alone in register cells and together in alert scopes; the shared line is where italics ate them.
            Assert.DoesNotContain("allow--web", text);
            Assert.DoesNotContain("deny--db", text);
            Assert.Contains("allow-*-web, ", text);
        }
        finally { File.Delete(path); }
    }
}
