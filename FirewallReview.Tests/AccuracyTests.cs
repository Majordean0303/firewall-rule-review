using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Logic accuracy fixes: application-aware service checks, rulebase scoping, logging wording,
/// device-check locations, redaction, CSV formula safety, rule links and hit-counter merging.</summary>
public class AccuracyTests
{
    private const string PaloHeader = "Name,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,NIST Documented";

    // PAN-OS prints one statement per line; tests write rules compactly and expand them here.
    private static string Expand(string compact) => compact.Replace("{ ", "{\n").Replace("; ", ";\n").Replace(" }", "\n}");

    private static async Task<PolicyInput> ReadCsv(string text)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(path, text);
        try { return await PolicyReader.ReadAsync(path); }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Palo_Alto_applications_count_as_exposed_services()
    {
        var input = await ReadCsv(PaloHeader + """

            rdp,trust,192.0.2.1,dmz,198.51.100.9,ms-rdp,application-default,any,allow,Configured,fwd,Configured,5,Yes
            web,trust,192.0.2.1,dmz,198.51.100.9,web-browsing,application-default,any,allow,Configured,fwd,Configured,5,Yes
            sql,trust,192.0.2.1,dmz,198.51.100.9,mssql-db,application-default,any,allow,Configured,fwd,Configured,5,Yes
            tls,trust,192.0.2.1,dmz,198.51.100.9,ssl,application-default,any,allow,Configured,fwd,Configured,5,Yes
            """);
        var report = ReviewEngine.Analyze(input, "Apps");
        Assert.Equal(["rdp"], report.Tables["Admin Ports"].Select(r => r.Name));
        Assert.Equal(["web"], report.Tables["Cleartext Protocols"].Select(r => r.Name));
        Assert.Equal(["sql"], report.Tables["Lateral & DB Ports"].Select(r => r.Name));
        Assert.Contains(report.RuleFindings[1], f => f.Contains("Administrative Port Permitted (application-default, ms-rdp)"));
        Assert.Contains(report.Compliance, c => c.Check == "NET-05" && c.Status == "Finding" && c.AffectedPositions.SequenceEqual([1]));
    }

    [Fact]
    public async Task Logging_findings_name_what_the_fields_show()
    {
        var palo = ReviewEngine.Analyze(PanosParser.Parse(Expand("""
            rulebase {
             security {
              rules {
               "no-forward" { from trust; to untrust; source 192.0.2.1; destination 198.51.100.1; application ssl; service tcp-443; action allow; }
               "log-off" { from trust; to untrust; source 192.0.2.2; destination 198.51.100.1; application ssl; service tcp-443; action allow; log-setting fwd; log-end no; }
              }
             }
            }
            """)), "Logs");
        Assert.Contains(palo.RuleFindings[1], f => f.StartsWith("[MEDIUM] No Log Forwarding Profile"));
        Assert.Contains(palo.RuleFindings[2], f => f.StartsWith("[MEDIUM] Session Logging Disabled"));
        Assert.Equal(2, palo.Metrics["logs_none"]);

        var forti = ReviewEngine.Analyze(await ReadCsv("""
            Name,Policy,Status,From,Source,To,Destination,Service,Action,Security Profiles,Log,Hit Count
            utm,1,enable,lan,192.0.2.1,wan,198.51.100.1,HTTPS,accept,default,utm,4
            off,2,enable,lan,192.0.2.1,wan,198.51.100.2,HTTPS,accept,default,disable,4
            """), "Logs");
        Assert.Contains(forti.RuleFindings[1], f => f.StartsWith("[MEDIUM] Security-Event Logging Only (logtraffic utm)"));
        Assert.Contains(forti.RuleFindings[2], f => f.StartsWith("[MEDIUM] Session Logging Disabled (logtraffic disable"));
    }

    private const string TwoVsys = """
        devices {
         localhost.localdomain {
          vsys {
           vsys1 {
            rulebase {
             security {
              rules {
               "allow-web" { from trust; to untrust; source any; destination any; application any; service any; category any; action allow; }
              }
             }
            }
           }
           vsys2 {
            rulebase {
             security {
              rules {
               "allow-web" { from trust; to untrust; source 192.0.2.1; destination 198.51.100.1; application ssl; service tcp-443; category any; action allow; }
               "later" { from trust; to untrust; source 192.0.2.1; destination 198.51.100.1; application ssl; service tcp-443; category any; action allow; }
              }
             }
            }
           }
          }
         }
        }
        allow-web vsys2 42 Mon Dec 01 10:00:00 2026
        """;

    [Fact]
    public void Rules_with_the_same_name_in_different_vsys_are_all_reviewed_and_never_compared()
    {
        var input = PanosParser.Parse(Expand(TwoVsys));
        Assert.Equal(["vsys1", "vsys2", "vsys2"], input.Rules.Select(r => r.Get("Rulebase")));
        Assert.Empty(input.ImportWarnings);
        Assert.Equal("unknown", input.Rules[0].Get("Rule Usage Hit Count"));
        Assert.Equal("42", input.Rules[1].Get("Rule Usage Hit Count"));
        Assert.Contains(input.CoverageNotes, n => n.Contains("2 rulebases"));

        var report = ReviewEngine.Analyze(input, "Vsys");
        // vsys1's allow-any never shadows vsys2's rules; inside vsys2 the duplicate covers "later".
        Assert.Equal([3], report.Tables["Shadowed Rules"].Select(r => r.Position));
        Assert.Equal(2, report.ShadowedBy[3]);
    }

    [Theory]
    [InlineData("idle-timeout 30;", "Fail", "30 mins")]
    [InlineData("idle-timeout 10;", "Pass", "10 mins")]
    [InlineData("", "Fail", "Not set (PAN-OS default 60 mins)")]
    public void Device_checks_read_the_deviceconfig_location(string timeout, string status, string value)
    {
        var raw = $$"""
            deviceconfig {
             system {
              hostname fw1;
              login-banner "Authorised use only";
             }
             setting {
              management {
               {{timeout}}
              }
             }
            }
            rulebase { security { rules { "r" { source any; destination any; action deny; } } } }
            """;
        var input = PanosParser.Parse(raw.Replace("rulebase { security { rules { \"r\" { source any; destination any; action deny; } } } }",
            "rulebase {\n security {\n  rules {\n   \"r\" {\n    source any;\n    destination any;\n    action deny;\n   }\n  }\n }\n}"));
        Assert.Equal("Pass", input.Cis!["login_banner"].Status);
        Assert.Equal(status, input.Cis["idle_timeout"].Status);
        Assert.Equal(value, input.Cis["idle_timeout"].Value);
    }

    [Fact]
    public async Task Secrets_in_imported_fields_are_redacted()
    {
        var input = await ReadCsv(PaloHeader + ",Description\nr1,trust,192.0.2.1,untrust,198.51.100.1,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes,\"vpn psk=Sup3rSecret owner ops\"");
        Assert.Equal("vpn psk=[REDACTED] owner ops", input.Rules[0].Get("Description"));
    }

    [Fact]
    public async Task Csv_export_neutralises_spreadsheet_formulas()
    {
        var rules = new List<PolicyRule>
        {
            new(1, new(StringComparer.OrdinalIgnoreCase) { ["Name"] = "=HYPERLINK(\"x\")", ["Hit Count"] = "-1", ["Note"] = "@SUM(A1)", ["Other"] = "-cmd" })
        };
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await ReportDocumentExporter.WriteCsvAsync(rules, path);
            var line = (await File.ReadAllLinesAsync(path))[1];
            Assert.Equal("\"'=HYPERLINK(\"\"x\"\")\",-1,'@SUM(A1),'-cmd", line);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Alerts_and_checks_carry_the_positions_of_their_rules()
    {
        var input = await PolicyReader.ReadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "palo.csv"));
        var report = ReviewEngine.Analyze(input, "Links");
        foreach (var (id, table) in new[] { ("ALT-NET-002", "Source Any Rules"), ("ALT-HYG-001", "Shadowed Rules"), ("ALT-HYG-003", "Zero Hit Rules") })
            Assert.Equal(report.Tables[table].Select(r => r.Position), report.Alerts.Single(a => a.Id == id).AffectedPositions);
        Assert.Equal(report.Tables["Shadowed Rules"].Select(r => r.Position), report.Compliance.First(c => c.Check == "NET-04").AffectedPositions);
        Assert.All(report.Tables["Shadowed Rules"], r => Assert.True(report.ShadowedBy[r.Position] < r.Position));
    }

    private const string FortiConfig = """
        config firewall policy
            edit 7
                set name "web"
                set srcintf "lan"
                set dstintf "wan"
                set srcaddr "all"
                set dstaddr "10.0.0.5"
                set action accept
                set service "HTTPS"
                set logtraffic all
            next
            edit 9
                set name "dns"
                set srcintf "lan"
                set dstintf "wan"
                set srcaddr "10.1.1.0/24"
                set dstaddr "all"
                set action accept
                set service "DNS"
                set logtraffic all
            next
        end
        """;

    [Fact]
    public async Task Hit_counters_from_a_policy_list_fill_in_a_FortiOS_configuration()
    {
        var input = FortiConfigParser.Parse(FortiConfig);
        Assert.Contains(HitCounterMerge.UnknownCountersNote, input.CoverageNotes);
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllTextAsync(path, "ID,Name,Hit Count\n7,web,1200\n99,gone,3\n");
        try
        {
            var merged = await HitCounterMerge.ApplyAsync(input, path);
            Assert.Equal(1, merged.MatchedRules);
            Assert.Equal(["gone"], merged.UnmatchedNames);
            Assert.Equal("1200", merged.Input.Rules[0].Get("Hit Count"));
            Assert.Equal("unknown", merged.Input.Rules[1].Get("Hit Count"));
            Assert.Equal("unknown", input.Rules[0].Get("Hit Count")); // the original input is untouched
            Assert.DoesNotContain(HitCounterMerge.UnknownCountersNote, merged.Input.CoverageNotes);
            Assert.Contains(merged.Input.CoverageNotes, n => n.Contains("1 of 2 rules matched") && n.Contains("gone"));

            var report = ReviewEngine.Analyze(merged.Input, "Counters");
            Assert.Equal([2], report.Alerts.Single(a => a.Id == "ALT-EVD-001").AffectedPositions);
            Assert.Equal([1], report.Tables["Active Hit Rules"].Select(r => r.Position));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task Hit_counter_files_that_match_nothing_are_rejected()
    {
        var input = FortiConfigParser.Parse(FortiConfig);
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await File.WriteAllTextAsync(path, "ID,Hit Count\n100,4\n");
            var ex = await Assert.ThrowsAsync<InvalidDataException>(() => HitCounterMerge.ApplyAsync(input, path));
            Assert.Contains("None of the counter rows matched", ex.Message);
            await File.WriteAllTextAsync(path, "ID,Bytes\n7,4\n");
            ex = await Assert.ThrowsAsync<InvalidDataException>(() => HitCounterMerge.ApplyAsync(input, path));
            Assert.Contains("no hit-count column", ex.Message);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task PAN_OS_rule_hit_count_output_is_matched_by_vsys()
    {
        var input = PanosParser.Parse(Expand(TwoVsys.Replace("allow-web vsys2 42 Mon Dec 01 10:00:00 2026", "")));
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".txt");
        await File.WriteAllTextAsync(path, "allow-web vsys1 7 -\nallow-web vsys2 0 -\nlater vsys2 3 Mon Dec 01 10:00:00 2026\n");
        try
        {
            var merged = await HitCounterMerge.ApplyAsync(input, path);
            Assert.Equal(["7", "0", "3"], merged.Input.Rules.Select(r => r.Get("Rule Usage Hit Count")));
            Assert.Equal("Mon Dec 01 10:00:00 2026", merged.Input.Rules[2].Get("Last Hit Date"));
        }
        finally { File.Delete(path); }
    }
}
