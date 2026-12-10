using ClosedXML.Excel;
using FirewallReview.Core;
namespace FirewallReview.Tests;

public class ComplianceTests
{
    private static string Fixture(string name) => Path.Combine(AppContext.BaseDirectory, "Fixtures", name);
    private const string Forti = """
    config system global
        set admintimeout 0
    end
    config system password-policy
        set status enable
        set minimum-length 8
    end
    config vdom
        edit "customer-a"
            config firewall policy
                edit 10
                    set name "internet access"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set service "ALL"
                    set action accept
                    set status enable
                    set logtraffic disable
                    set utm-status disable
                    set comments "Approved exception"
                next
            end
        next
        edit "customer-b"
            config firewall policy
                edit 10
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set service "ALL"
                    set action deny
                next
            end
        next
    end
    """;
    [Fact]
    public void Forti_parser_keeps_vdom_scope_and_reports_explicit_bad_settings()
    {
        var input = FortiConfigParser.Parse(Forti);
        Assert.Equal(2, input.Rules.Count);
        Assert.Equal("customer-a", input.Rules[0].Get("VDOM"));
        Assert.Equal("customer-b", input.Rules[1].Get("VDOM"));
        Assert.Equal("unknown", input.Rules[0].Get("Hit Count"));
        Assert.Equal("Fail", input.Cis!["idle_timeout"].Status);
        Assert.Equal("Fail", input.Cis["pwd_complexity"].Status);
        var report = ReviewEngine.Analyze(input, "Forti");
        Assert.Empty(report.Tables["Shadowed Rules"]);
        Assert.Equal(0, report.Metrics["zero_hit_rules"]);
        Assert.Equal(9, report.Compliance.Select(r => r.Framework).Distinct().Count());
        Assert.All(report.Compliance.Where(r => r.Check == "NET-01"), r => Assert.Equal("Finding", r.Status));
        Assert.All(report.Compliance.Where(r => r.Check == "REV-01"), r => Assert.Equal("Needs evidence", r.Status));
        Assert.All(report.Compliance.Where(r => r.Check == "LOG-01"), r => Assert.Equal("Finding", r.Status));
    }
    [Fact]
    public void Forti_incomplete_structure_is_rejected()
    {
        Assert.Throws<InvalidDataException>(() => FortiConfigParser.Parse("config firewall policy\nedit 1\nset action accept"));
        Assert.Throws<InvalidDataException>(() => FortiConfigParser.Parse("config firewall policy\nedit 1\nend\nnext"));
    }
    [Fact]
    public void Forti_sections_with_omitted_settings_cannot_pass()
    {
        var input = FortiConfigParser.Parse(Forti.Replace("set admintimeout 0", "").Replace("set minimum-length 8", ""));
        Assert.Equal("Unknown", input.Cis!["idle_timeout"].Status);
        Assert.Equal("Unknown", input.Cis["pwd_complexity"].Status);
    }
    [Fact]
    public void Scoped_bad_settings_cannot_be_overwritten_by_later_good_settings()
    {
        var input = FortiConfigParser.Parse(Forti + "\nconfig system global\nset admintimeout 5\nend\n");
        Assert.Equal("Fail", input.Cis!["idle_timeout"].Status);
    }
    [Fact]
    public async Task Policy_only_evidence_does_not_claim_configuration_or_organization_compliance()
    {
        var report = ReviewEngine.Analyze(await PolicyReader.ReadAsync(Fixture("palo.csv")), "Test");
        Assert.All(report.Compliance.Where(r => r.Check.StartsWith("CFG-")), r => Assert.Equal("Needs evidence", r.Status));
        Assert.All(report.Compliance.Where(r => r.Check == "MAN-01"), r => Assert.Equal("Manual review", r.Status));
        Assert.DoesNotContain(report.Compliance, r => r.Status is "Compliant" or "Pass");
        Assert.All(report.Compliance, r => { Assert.NotEmpty(r.Source); Assert.NotEmpty(r.Recommendation); Assert.NotEmpty(r.RequiredEvidence); });
    }
    [Fact]
    public async Task Logging_and_profile_unknown_values_are_evidence_gaps()
    {
        var input = await PolicyReader.ReadAsync(Fixture("palo.csv"));
        foreach (var rule in input.Rules)
        {
            rule.Fields["Options"] = "unknown";
            rule.Fields["Profile"] = "unknown";
        }
        var report = ReviewEngine.Analyze(input, "Test");
        Assert.All(report.Compliance.Where(r => r.Check is "LOG-01" or "NET-03"), r => Assert.Equal("Needs evidence", r.Status));
    }
    [Fact]
    public async Task Invalid_counter_and_unknown_justification_are_not_clean_evidence()
    {
        var input = await PolicyReader.ReadAsync(Fixture("palo.csv"));
        foreach (var rule in input.Rules) { rule.Fields["Rule Usage Hit Count"] = "not-a-number"; rule.Fields["NIST Documented"] = "unknown"; }
        var report = ReviewEngine.Analyze(input, "Test");
        Assert.All(report.Compliance.Where(r => r.Check is "REV-01" or "REV-02"), r => Assert.Equal("Needs evidence", r.Status));
    }
    [Fact]
    public async Task Export_contains_framework_summary_evidence_and_collection_guide()
    {
        var report = ReviewEngine.Analyze(await PolicyReader.ReadAsync(Fixture("palo.csv")), "Test");
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".xlsx");
        try
        {
            WorkbookExport.Write(report, path);
            using var book = new XLWorkbook(path);
            Assert.Equal(11, book.Worksheet("Compliance Summary").LastRowUsed()!.RowNumber());
            Assert.Equal(report.Compliance.Count + 1, book.Worksheet("Compliance Evidence").LastRowUsed()!.RowNumber());
            Assert.True(book.Worksheets.Contains("Security Alerts"));
            Assert.True(book.Worksheets.Contains("Command Requirements"));
            Assert.Contains("show full-configuration", book.Worksheet("Required Evidence").Cell(1, 1).GetString());
            Assert.Contains("Compliance", WorkbookExport.Json(report));
            Assert.Contains("Scorecard", WorkbookExport.Json(report));
        }
        finally { File.Delete(path); }
    }
    [Fact]
    public async Task Pdf_Word_Markdown_and_CSV_exports_produce_valid_audit_dossiers()
    {
        var report = ReviewEngine.Analyze(await PolicyReader.ReadAsync(Fixture("palo.csv")), "HQ-Firewall");
        var pdfPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".pdf");
        var docxPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".docx");
        var csvPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            var md = ReportDocumentExporter.Markdown(report);
            Assert.Contains("Enterprise Firewall Policy & Security Compliance Audit", md);
            Assert.Contains("HQ-Firewall", md);
            Assert.Contains("ALT-NET-001", md);

            ReportDocumentExporter.WritePdf(report, pdfPath);
            var pdfBytes = await File.ReadAllBytesAsync(pdfPath);
            Assert.True(pdfBytes.Length > 1500);
            Assert.Equal("%PDF-", System.Text.Encoding.ASCII.GetString(pdfBytes, 0, 5));

            ReportDocumentExporter.WriteWord(report, docxPath);
            Assert.True(new FileInfo(docxPath).Length > 1500);

            await ReportDocumentExporter.WriteCsvAsync(report.Tables["High Risk"], csvPath);
            var reimported = await PolicyReader.ReadAsync(csvPath);
            Assert.Equal(report.Tables["High Risk"].Count, reimported.Rules.Count);
        }
        finally
        {
            File.Delete(pdfPath);
            File.Delete(docxPath);
            File.Delete(csvPath);
        }
    }
    [Fact]
    public void Panos_bracket_lists_and_conflict_shadowing_are_detected()
    {
        const string panosBrackets = """
        rulebase {
         security {
          rules {
           "block-subnet" {
            from [ trust dmz ];
            to [ untrust ];
            source [ 10.0.0.0/8 192.168.0.0/16 ];
            destination any;
            application any;
            service any;
            category any;
            action deny;
           }
           "shadowed-allow" {
            from trust;
            to untrust;
            source 10.1.2.0/24;
            destination 198.51.100.10;
            application ssl;
            service tcp-443;
            category any;
            action allow;
           }
          }
         }
        }
        """;
        var input = PanosParser.Parse(panosBrackets);
        Assert.Equal("trust, dmz", input.Rules[0].Get("Source Zone"));
        Assert.Equal("10.0.0.0/8, 192.168.0.0/16", input.Rules[0].Get("Source Address"));
        var report = ReviewEngine.Analyze(input, "BracketSite");
        Assert.Single(report.Tables["Shadowed Rules"]);
        Assert.Contains(report.RuleFindings[2], f => f.Contains("Conflict Shadowing") && f.Contains("block-subnet"));
    }
    [Fact]
    public async Task Text_import_detects_Forti_and_rejects_vendor_mismatch()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".conf");
        try
        {
            await File.WriteAllTextAsync(path, Forti);
            Assert.Equal(FirewallVendor.Fortinet, (await PolicyReader.ReadAsync(path)).Vendor);
            await Assert.ThrowsAsync<InvalidDataException>(() => PolicyReader.ReadAsync(path, FirewallVendor.PaloAlto));
        }
        finally { File.Delete(path); }
    }
    [Theory]
    [InlineData(FirewallVendor.PaloAlto)]
    [InlineData(FirewallVendor.Fortinet)]
    public async Task Templates_have_accepted_headers(FirewallVendor vendor)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            var header = EvidenceGuide.Headers(vendor);
            await File.WriteAllTextAsync(path, header + "\n" + string.Join(",", header.Split(',').Select(_ => "unknown")));
            Assert.Single((await PolicyReader.ReadAsync(path, vendor)).Rules);
        }
        finally { File.Delete(path); }
    }
    [Fact]
    public async Task Lifecycle_and_counter_checks_distinguish_disabled_zero_and_unknown()
    {
        var input = await PolicyReader.ReadAsync(Fixture("palo.csv"));
        var known = ReviewEngine.Analyze(input, "Known counters");
        Assert.Equal("Pass", known.Alerts.Single(a => a.Id == "ALT-EVD-001").Status);
        var rule = known.Tables["Active Hit Rules"].First();
        rule.Fields["Rule Usage Hit Count"] = "unknown";
        var report = ReviewEngine.Analyze(input, "Partial counters");
        var missing = report.Alerts.Single(a => a.Id == "ALT-EVD-001");
        Assert.Equal("Needs evidence", missing.Status);
        Assert.Equal(1, missing.AffectedCount);
        Assert.Contains(rule.Name, missing.AffectedPolicies);
        Assert.DoesNotContain(rule, report.Tables["Zero Hit Rules"]);
        var disabled = report.Alerts.Single(a => a.Id == "ALT-HYG-006");
        Assert.Equal("Triggered", disabled.Status);
        Assert.Equal(report.Tables["Disabled Rules"].Count, disabled.AffectedCount);
        Assert.Equal(report.Alerts.Count, report.Alerts.DistinctBy(a => a.Id).Count());
        Assert.Equal("Triggered", report.Alerts.First().Status);
        Assert.Equal("Pass", report.Alerts.Last().Status);
    }

    [Fact]
    public async Task Executive_register_prioritizes_high_risk_and_discloses_its_scope()
    {
        var input = await PolicyReader.ReadAsync(Fixture("palo.csv"));
        var report = ReviewEngine.Analyze(input, "Register test");
        var rules = Enumerable.Range(1, 61)
            .Select(position => new PolicyRule(position, new(StringComparer.OrdinalIgnoreCase) { ["Name"] = $"policy-{position:D3}" }))
            .ToList();
        report = report with { Rules = rules, Risk = rules.ToDictionary(r => r.Position, r => r.Position == 61 ? "High" : "Medium") };
        var text = ReportDocumentExporter.Markdown(report);
        Assert.Contains("Showing 60 of 61", text);
        Assert.True(text.IndexOf("policy-061", StringComparison.Ordinal) < text.IndexOf("policy-001", StringComparison.Ordinal));
        Assert.DoesNotContain("policy-060", text);
        Assert.Contains("Device Control-Plane Hardening** | Needs evidence", text);
    }

    [Fact]
    public async Task Enterprise_scorecard_and_security_alerts_grade_device_posture()
    {
        var panosReport = ReviewEngine.Analyze(await PolicyReader.ReadAsync(Fixture("panos.txt")), "HardenedSite");
        var paloReport = ReviewEngine.Analyze(await PolicyReader.ReadAsync(Fixture("palo.csv")), "PermissiveSite");

        // Hardened PAN-OS config with passing CIS controls and scoped rules should outscore permissive rulebase
        Assert.True(panosReport.Scorecard.OverallScore > paloReport.Scorecard.OverallScore);
        Assert.InRange(panosReport.Scorecard.OverallScore, 75, 100);
        Assert.True(paloReport.Scorecard.OverallScore <= 58); // Capped due to Quad-Any without profile
        Assert.Single(paloReport.Tables["Quad-Any Rules"]);
        Assert.NotEmpty(paloReport.Alerts);
        Assert.Contains(paloReport.Alerts, a => a.Id == "ALT-NET-001" && a.Status == "Triggered");
        Assert.NotEmpty(paloReport.RuleFindings);
        Assert.NotEmpty(EvidenceGuide.CommandRequirements);
    }
    [Fact]
    public void Extended_FortiOS_backup_data_points_and_lateral_db_alerts_are_extracted()
    {
        const string extendedForti = """
        Version: FortiGate-100F v7.4.3,build2573
        Serial-Number: FG100FTK21000001
        config system global
            set hostname "FG-CORE-01"
            set admintimeout 5
            set pre-login-banner enable
            set admin-ssh-v1 disable
            set admin-lockout-threshold 3
            set admin-lockout-duration 300
        end
        config system password-policy
            set status enable
            set minimum-length 14
        end
        config system admin
            edit "secadmin"
                set trusthost1 10.10.10.0 255.255.255.0
            next
        end
        config system interface
            edit "wan1"
                set allowaccess ping https http telnet
            next
        end
        config system snmp community
            edit 1
                set name "public"
                set status enable
            next
        end
        config firewall DoS-policy
            edit 1
                set interface "wan1"
            next
        end
        config firewall policy
            edit 1
                set name "smb-lateral"
                set srcintf "any"
                set dstintf "wan1"
                set srcaddr "10.0.0.0/8"
                set dstaddr "192.168.1.10"
                set srcaddr-negate enable
                set service "SMB"
                set action accept
                set status enable
                set utm-status enable
                set av-profile "default"
                set logtraffic all
                set comments "Test rule"
            next
        end
        """;
        var input = FortiConfigParser.Parse(extendedForti);
        Assert.Equal("Pass", input.Cis!["idle_timeout"].Status);
        Assert.Equal("Pass", input.Cis["login_banner"].Status);
        Assert.Equal("Pass", input.Cis["pwd_complexity"].Status);
        Assert.Equal("Pass", input.Cis["mgmt_acls"].Status);
        Assert.Equal("Pass", input.Cis["zone_protection"].Status);
        Assert.Equal("FG-CORE-01", input.Nist!["hostname"]);
        Assert.Contains("Fail", input.Nist["snmp_security"]!.ToString());
        Assert.NotEmpty((IEnumerable<string>)input.Nist["insecure_mgt_profiles"]!);

        var report = ReviewEngine.Analyze(input, "FortiExtended");
        Assert.Single(report.Tables["Lateral & DB Ports"]);
        Assert.Single(report.Tables["Zone Any Rules"]);
        Assert.Single(report.Tables["Negated Rules"]);
        Assert.Single(report.Tables["Broad Subnet Rules"]);
        Assert.Contains(report.Alerts, a => a.Id == "ALT-NET-006" && a.Status == "Triggered");
        Assert.Contains(report.Alerts, a => a.Id == "ALT-DEV-001" && a.Status == "Triggered");
    }
}
