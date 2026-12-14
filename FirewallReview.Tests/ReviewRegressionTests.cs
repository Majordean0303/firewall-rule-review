using FirewallReview.Core;
using Xunit;

namespace FirewallReview.Tests;

/// <summary>Regression tests from the 2026-12-14 branch review (docs/review-2026-12-14-import-resilience.md).</summary>
public class ReviewRegressionTests
{
    private static string Expand(string compact) => compact.Replace("{ ", "{\n").Replace("; ", ";\n").Replace(" }", "\n}");
    private const string PaloHeader = "Name,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,NIST Documented";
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
              }
             }
            }
           }
          }
         }
        }
        """;

    private static async Task<T> WithFile<T>(string ext, string content, Func<string, Task<T>> body)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ext);
        await File.WriteAllTextAsync(path, content);
        try { return await body(path); } finally { File.Delete(path); }
    }

    private static async Task<PolicyInput> ReadCsv(string text) => await WithFile(".csv", text, p => PolicyReader.ReadAsync(p));

    // Finding 1: an unclosed quote must not silently drop every later row.
    [Fact]
    public async Task An_unclosed_quote_refuses_the_import_and_names_the_line()
    {
        var rows = new List<string> { PaloHeader };
        for (int i = 1; i <= 10; i++)
            rows.Add($"r{i},trust,192.0.2.{i},dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes");
        rows[3] = rows[3].Replace("r3,", "\"r3,");
        var ex = await Assert.ThrowsAsync<InvalidDataException>(() => ReadCsv(string.Join("\n", rows)));
        Assert.Contains("Line 4", ex.Message);
    }

    [Fact]
    public async Task A_quote_problem_on_one_line_still_skips_only_that_line()
    {
        var rows = new List<string> { PaloHeader };
        for (int i = 1; i <= 4; i++)
            rows.Add($"r{i},trust,192.0.2.{i},dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes");
        rows[2] = rows[2].Replace("r2,", "\"r2\"x,");
        var input = await ReadCsv(string.Join("\n", rows));
        Assert.Equal(new[] { "r1", "r3", "r4" }, input.Rules.Select(r => r.Name));
        Assert.Contains(input.ImportWarnings, w => w.Contains("line 3"));
    }

    // Finding 2: a counter from one vsys never fills a same-named rule in another vsys.
    [Fact]
    public async Task A_vsys1_counter_leaves_the_vsys2_rule_unknown()
    {
        var input = PanosParser.Parse(Expand(TwoVsys));
        var merged = await WithFile(".txt", "allow-web vsys1 5 Mon Dec 01 10:00:00 2026\n", p => HitCounterMerge.ApplyAsync(input, p));
        Assert.Equal("5", merged.Input.Rules[0].Get("Rule Usage Hit Count"));
        Assert.Equal("unknown", merged.Input.Rules[1].Get("Rule Usage Hit Count"));
        Assert.Equal(1, merged.MatchedRules);
    }

    [Fact]
    public void A_hit_count_line_from_another_vsys_is_not_used_in_a_single_vsys_capture()
    {
        var one = TwoVsys.Substring(0, TwoVsys.IndexOf("vsys2 {")) + "}}}}";
        var input = PanosParser.Parse(Expand(one) + "\nallow-web vsys2 42 Mon Dec 01 10:00:00 2026\n");
        Assert.Equal("unknown", input.Rules[0].Get("Rule Usage Hit Count"));
        var own = PanosParser.Parse(Expand(one) + "\nallow-web vsys1 42 Mon Dec 01 10:00:00 2026\n");
        Assert.Equal("42", own.Rules[0].Get("Rule Usage Hit Count"));
    }

    // Finding 3: repeated names without a scope cannot be told apart.
    [Fact]
    public async Task Counters_with_repeated_names_and_no_scope_are_refused_not_guessed()
    {
        var input = PanosParser.Parse(Expand(TwoVsys));
        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            WithFile(".csv", "Name,Hit Count\nallow-web,0\nallow-web,9000\n", p => HitCounterMerge.ApplyAsync(input, p)));
        Assert.Contains("allow-web", ex.Message);
        Assert.Contains("Virtual System", ex.Message);
    }

    [Fact]
    public async Task A_scope_column_tells_repeated_names_apart()
    {
        var input = PanosParser.Parse(Expand(TwoVsys));
        var merged = await WithFile(".csv", "Name,Virtual System,Hit Count\nallow-web,vsys1,0\nallow-web,vsys2,9000\n", p => HitCounterMerge.ApplyAsync(input, p));
        Assert.Equal("0", merged.Input.Rules[0].Get("Rule Usage Hit Count"));
        Assert.Equal("9000", merged.Input.Rules[1].Get("Rule Usage Hit Count"));
    }

    // Finding 4: the same FortiOS policy ID in two VDOMs.
    [Fact]
    public async Task The_same_policy_id_in_two_vdoms_needs_a_vdom_column()
    {
        var raw = """
            config vdom
            edit customer-a
            config firewall policy
                edit 1
                    set name "web"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set service "HTTPS"
                next
            end
            next
            edit customer-b
            config firewall policy
                edit 1
                    set name "web"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set service "HTTPS"
                next
            end
            next
            end
            """;
        var input = FortiConfigParser.Parse(raw);
        var ex = await Assert.ThrowsAsync<InvalidDataException>(() =>
            WithFile(".csv", "ID,Name,Hit Count\n1,web,500\n", p => HitCounterMerge.ApplyAsync(input, p)));
        Assert.Contains("VDOM", ex.Message);

        var merged = await WithFile(".csv", "VDOM,ID,Name,Hit Count\ncustomer-b,1,web,500\n", p => HitCounterMerge.ApplyAsync(input, p));
        Assert.Equal(new[] { "unknown", "500" }, merged.Input.Rules.Select(r => r.Get("Hit Count")));
    }

    // Finding 5: when both sides carry a policy ID, the ID decides.
    [Theory]
    [InlineData("ID,Name,Hit Count\n8,web,10\n", "unknown")]   // same name, different ID
    [InlineData("ID,Name,Hit Count\n7,renamed,10\n", "10")]    // same ID, renamed since
    [InlineData("Name,Hit Count\nweb,10\n", "10")]             // no ID column: the name is all there is
    public async Task FortiOS_counters_match_by_policy_id_first(string counters, string expected)
    {
        var input = FortiConfigParser.Parse("""
            config firewall policy
                edit 7
                    set name "web"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set service "HTTPS"
                next
                edit 9
                    set name "mail"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set action accept
                    set service "SMTP"
                next
            end
            """);
        var extra = counters.StartsWith("ID") ? "9,mail,1\n" : "mail,1\n";
        var merged = await WithFile(".csv", counters + extra, p => HitCounterMerge.ApplyAsync(input, p));
        Assert.Equal(expected, merged.Input.Rules[0].Get("Hit Count"));
    }

    // Finding 6: missing Application evidence is a gap, not a pass.
    [Fact]
    public async Task Palo_Alto_without_an_application_column_needs_evidence_for_service_checks()
    {
        var input = await ReadCsv("""
            Name,Source Zone,Source Address,Destination Zone,Destination Address,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,NIST Documented
            r1,trust,192.0.2.1,dmz,198.51.100.9,application-default,any,allow,Configured,fwd,Configured,5,Yes
            """);
        var report = ReviewEngine.Analyze(input, "x");
        foreach (var id in new[] { "ALT-NET-005", "ALT-NET-006", "ALT-THR-002", "ALT-NET-004" })
            Assert.Equal("Needs evidence", report.Alerts.Single(a => a.Id == id).Status);
        foreach (var id in new[] { "NET-05", "NET-06", "ENC-01" })
            Assert.Equal("Needs evidence", report.Compliance.First(c => c.Check == id).Status);
    }

    // Finding 7: any/any/any with unknown Application is a gap for the any checks.
    [Fact]
    public async Task Any_rules_without_application_evidence_are_not_reported_as_passing()
    {
        var input = await ReadCsv("Name,Source Zone,Source Address,Destination Zone,Destination Address,Service,Action,Profile,Options,Tags,Rule Usage Hit Count,NIST Documented\nr1,trust,any,dmz,any,any,allow,Configured,fwd,Configured,5,Yes\n");
        var report = ReviewEngine.Analyze(input, "x");
        foreach (var id in new[] { "ALT-NET-001", "ALT-NET-003", "ALT-NET-004" })
            Assert.Equal("Needs evidence", report.Alerts.Single(a => a.Id == id).Status);
        Assert.Equal("Triggered", report.Alerts.Single(a => a.Id == "ALT-NET-002").Status);
    }

    [Fact]
    public async Task Known_restricted_applications_still_pass_the_any_checks()
    {
        var input = await ReadCsv(PaloHeader + "\nr1,trust,192.0.2.1,dmz,any,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes\n");
        var report = ReviewEngine.Analyze(input, "x");
        foreach (var id in new[] { "ALT-NET-001", "ALT-NET-003", "ALT-NET-004", "ALT-NET-005" })
            Assert.Equal("Pass", report.Alerts.Single(a => a.Id == id).Status);
    }

    // Finding 9: a value ending in an escaped backslash closes the quote.
    [Fact]
    public void A_FortiOS_value_ending_in_a_backslash_keeps_the_next_policy()
    {
        var raw = "config firewall policy\n    edit 1\n        set name \"a\"\n        set srcintf \"lan\"\n        set dstintf \"wan\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action accept\n        set service \"HTTPS\"\n        set comments \"share \\\\\\\\srv\\\\\"\n    next\n    edit 2\n        set name \"b\"\n        set srcintf \"lan\"\n        set dstintf \"wan\"\n        set srcaddr \"all\"\n        set dstaddr \"all\"\n        set action deny\n        set service \"ALL\"\n        set status disable\n    next\nend\n";
        var input = FortiConfigParser.Parse(raw);
        Assert.Equal(new[] { "1", "2" }, input.Rules.Select(r => r.Get("Policy")));
        Assert.Equal("disable", input.Rules[1].Get("Status"));
    }

    [Fact]
    public void An_escaped_quote_inside_a_FortiOS_value_does_not_close_it()
    {
        var input = FortiConfigParser.Parse("config firewall policy\n    edit 1\n        set name \"a\"\n        set comments \"say \\\"hi\\\"\nstill comment\"\n        set action accept\n    next\n    edit 2\n        set name \"b\"\n        set action deny\n    next\nend\n");
        Assert.Equal(new[] { "a", "b" }, input.Rules.Select(r => r.Name));
    }

    // Lower impact: delimiter from the first non-blank line, and ANSI text.
    [Fact]
    public async Task A_semicolon_export_with_a_blank_first_line_is_read()
    {
        var input = await ReadCsv("\n" + PaloHeader.Replace(',', ';') + "\nr1;trust;192.0.2.1;dmz;198.51.100.9;ssl;tcp-443;any;allow;Configured;fwd;Configured;5;Yes");
        Assert.Equal("allow", Assert.Single(input.Rules).Get("Action"));
    }

    [Fact]
    public async Task A_Latin1_export_keeps_accented_names_and_says_how_it_was_read()
    {
        var text = PaloHeader + "\nZ\u00fcrich-web,trust,192.0.2.1,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes";
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        await File.WriteAllBytesAsync(path, System.Text.Encoding.Latin1.GetBytes(text));
        try
        {
            var input = await PolicyReader.ReadAsync(path);
            Assert.Equal("Z\u00fcrich-web", input.Rules[0].Name);
            Assert.Contains(input.ImportWarnings, w => w.Contains("Latin-1"));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task A_UTF8_export_gets_no_encoding_note()
    {
        var input = await ReadCsv(PaloHeader + "\nZ\u00fcrich-web,trust,192.0.2.1,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes");
        Assert.Equal("Z\u00fcrich-web", input.Rules[0].Name);
        Assert.DoesNotContain(input.ImportWarnings, w => w.Contains("Latin-1"));
    }

    // Tests the review found too weak to catch a planted defect.

    [Theory]
    [InlineData("set key abc123")]
    [InlineData("crypto isakmp key abc123 address 0.0.0.0")]
    [InlineData("tacacs-server host 10.0.0.1 key abc123")]
    [InlineData("radius-server host 10.0.0.1 key abc123")]
    [InlineData("snmp-server community abc123 RO")]
    [InlineData("set psksecret ENC abc123")]
    [InlineData("phash abc123")]
    [InlineData("api_key=abc123")]
    [InlineData("token: abc123")]
    [InlineData("username admin privilege 15 secret 5 abc123")]
    [InlineData("snmp-server user u g v3 auth sha abc123 priv aes 128 abc456")]
    [InlineData("wpa-psk ascii 0 abc123")]
    public void Each_secret_form_is_redacted_on_its_own(string line)
    {
        var redacted = SecretRedactor.Redact(line);
        Assert.DoesNotContain("abc123", redacted);
        Assert.Contains("[REDACTED]", redacted);
    }

    [Fact]
    public async Task Csv_export_neutralises_every_formula_lead_and_keeps_plain_numbers()
    {
        string[] values = ["=1+1", "+1+1", "@SUM(A1)", "-1+1", "-cmd", "\t=1", "-1", "-1.5", "normal"];
        var rules = values.Select((v, i) => new PolicyRule(i + 1, new() { ["V"] = v })).ToList();
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await ReportDocumentExporter.WriteCsvAsync(rules, path, columns: ["V", "+hdr"]);
            var lines = await File.ReadAllLinesAsync(path);
            Assert.StartsWith("V,'+hdr", lines[0]);
            var cells = lines.Skip(1).Select(l => l.Split(',')[0].Trim('"')).ToArray();
            foreach (var cell in cells.Take(6))
                Assert.StartsWith("'", cell);
            Assert.Equal(new[] { "-1", "-1.5", "normal" }, cells.Skip(6));
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task LOG_01_lists_a_rule_that_does_not_log_at_session_end()
    {
        var input = await ReadCsv("Name,Source Zone,Source Address,Destination Zone,Destination Address,Application,Service,URL Category,Action,Profile,Options,Tags,Rule Usage Hit Count,NIST Documented,Log At Session End\n" +
            "r1,trust,192.0.2.1,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes,yes\n" +
            "r2,trust,192.0.2.2,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes,no\n");
        var report = ReviewEngine.Analyze(input, "x");
        var log01 = report.Compliance.First(c => c.Check == "LOG-01");
        Assert.Equal("Finding", log01.Status);
        Assert.Equal(new[] { 2 }, log01.AffectedPositions);
    }

    [Fact]
    public async Task A_shadowed_rule_points_at_the_earliest_rule_that_covers_it()
    {
        var input = await ReadCsv(PaloHeader + "\n" +
            "wide,any,any,any,any,any,any,any,allow,Configured,fwd,Configured,5,Yes\n" +
            "narrow,trust,192.0.2.0/24,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes\n" +
            "late,trust,192.0.2.7,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes\n");
        var report = ReviewEngine.Analyze(input, "x");
        Assert.Equal(1, report.ShadowedBy[3]);
        Assert.Equal(1, report.ShadowedBy[2]);
    }

    [Fact]
    public async Task A_shadowed_rule_points_at_the_earliest_cover_when_a_wildcard_rule_comes_later()
    {
        // The earliest cover is a specific rule and a wildcard rule follows it, so the index has to merge
        // candidates from two lists in rule order.
        // Filler rules on other services make the service index (one member list plus the wildcard list)
        // smaller than the whole rulebase, so it drives the search.
        var fillers = string.Concat(Enumerable.Range(1, 6).Select(i =>
            $"filler{i},trust,192.0.2.7,dmz,198.51.100.9,ssl,tcp-{1000 + i},any,allow,Configured,fwd,Configured,5,Yes\n"));
        var input = await ReadCsv(PaloHeader + "\n" +
            "narrow,trust,192.0.2.7,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes\n" +
            fillers +
            "wide,any,any,any,any,any,any,any,allow,Configured,fwd,Configured,5,Yes\n" +
            "late,trust,192.0.2.7,dmz,198.51.100.9,ssl,tcp-443,any,allow,Configured,fwd,Configured,5,Yes\n");
        var report = ReviewEngine.Analyze(input, "x");
        Assert.Equal(1, report.ShadowedBy[9]);
    }

    [Fact]
    public void An_escaped_quote_on_one_line_does_not_open_the_value()
    {
        var input = FortiConfigParser.Parse("config firewall policy\n    edit 1\n        set name \"a\"\n        set comments \"say \\\" here\"\n        set action accept\n    next\n    edit 2\n        set name \"b\"\n        set action deny\n    next\nend\n");
        Assert.Equal(new[] { "a", "b" }, input.Rules.Select(r => r.Name));
    }

    [Fact]
    public async Task A_counter_from_another_vsys_is_never_applied_to_a_rule_with_a_unique_name()
    {
        var one = TwoVsys.Substring(0, TwoVsys.IndexOf("vsys2 {")) + "}}}}";
        var input = PanosParser.Parse(Expand(one));
        await Assert.ThrowsAsync<InvalidDataException>(() =>
            WithFile(".txt", "allow-web vsys2 42 Mon Dec 01 10:00:00 2026\n", p => HitCounterMerge.ApplyAsync(input, p)));
    }
}
