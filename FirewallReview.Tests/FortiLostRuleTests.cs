using System.Diagnostics;
using System.Text;
using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Damaged FortiGate captures: open quotes and paging must not hang the import or lose a rule without a note (X27, X28, X22). Invented data only.</summary>
public class FortiLostRuleTests
{
    private static string Policy(int id, string extra = "") =>
        $"    edit {id}\n        set name \"rule-{id}\"\n        set srcintf \"lan\"\n        set dstintf \"dmz\"\n        set srcaddr \"PC{id}\"\n        set dstaddr \"SRV{id}\"\n        set action accept\n        set schedule \"always\"\n        set service \"HTTPS\"\n        set logtraffic all\n{extra}    next\n";
    private static string Table(params string[] policies) => "config firewall policy\n" + string.Concat(policies) + "end\n";
    private static string[] Ids(PolicyInput input) => input.Rules.Select(r => r.Get("Policy")).ToArray();

    // ---- X27

    private static string OpenQuoteNearTheTop(int lines)
    {
        var raw = new StringBuilder("config firewall policy\n    edit 1\n        set comments \"cut\n    next\n");
        for (int i = 0, id = 2; i < lines; i += 8, id++)
            raw.Append("    edit ").Append(id).Append("\n        set srcintf lan\n        set dstintf dmz\n        set srcaddr PC1\n        set dstaddr SRV1\n        set action accept\n        set service HTTPS\n    next\n");
        return raw.Append("end\n").ToString();
    }

    [Fact]
    public async Task One_open_quote_in_100000_lines_is_read_in_seconds()
    {
        var raw = OpenQuoteNearTheTop(100_000);
        var clock = Stopwatch.StartNew();
        var input = await Task.Run(() => FortiConfigParser.Parse(raw)).WaitAsync(TimeSpan.FromSeconds(20));
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"took {clock.Elapsed}");
        Assert.Equal(12_501, input.Rules.Count);
        Assert.Contains(input.ImportWarnings, w => w.Contains("never closed") && w.Contains("3"));
    }

    [Fact]
    public async Task Cancel_ends_an_import_with_an_open_quote()
    {
        var raw = OpenQuoteNearTheTop(100_000);
        using var cancel = new CancellationTokenSource();
        var import = Task.Run(() => FortiConfigParser.Parse(raw, cancel.Token));
        cancel.CancelAfter(300);
        // Finished before the cancel or stopped by it: both are fine, going on is not.
        await Task.WhenAny(import, Task.Delay(TimeSpan.FromSeconds(20)));
        Assert.True(import.IsCompleted, "the import went on after Cancel");
    }

    [Fact]
    public void Cancel_works_inside_the_search_for_a_closing_quote()
    {
        using var cancel = new CancellationTokenSource();
        cancel.Cancel();
        Assert.Throws<OperationCanceledException>(() => FortiConfigParser.ReadQuotedLines(["set comments \"cut", "next"], 0, "comments", true, cancel.Token, out _, out _));
    }

    // ---- X28

    [Fact]
    public void Two_open_quotes_do_not_swallow_the_policies_between_them()
    {
        var cut = "        set comments \"cut\n        set status disable\n";
        var input = FortiConfigParser.Parse(Table(Policy(4), Policy(5, cut), Policy(6), Policy(7), Policy(8), Policy(9, cut), Policy(10)));
        Assert.Equal(["4", "5", "6", "7", "8", "9", "10"], Ids(input));
        // The lost quote can have stood after "cut" or after "set status disable", so the status is no fact.
        Assert.Equal(["enable", "unknown", "enable", "enable", "enable", "unknown", "enable"], input.Rules.Select(r => r.Get("Status")));
        Assert.Equal("cut", input.Rules[1].Get("Description"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Line(s) 23, 69") && w.Contains("never closed"));
    }

    [Fact]
    public void Lines_without_quotes_between_two_open_quotes_are_not_swallowed_either()
    {
        var input = FortiConfigParser.Parse("config firewall policy\nedit 1\nset comments \"cut\nset status disable\nnext\nedit 2\nset action accept\nnext\nedit 3\nset comments lost its first quote\"\nset action accept\nnext\nend\n");
        Assert.Equal(["1", "2", "3"], Ids(input));
        // Without any damage this file is one policy with a long comment, so "disable" is no fact.
        Assert.Equal("unknown", input.Rules[0].Get("Status"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Line(s) 3, 10 ") && w.Contains("never closed"));
    }

    [Fact]
    public void An_open_quote_before_a_text_of_several_lines_is_found()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, "        set comments \"cut\n        set status disable\n"), Policy(2)).Replace("set name \"rule-2\"", "set comments \"\nsecond line\"")
            .Replace("set srcintf \"lan\"", "set srcintf lan"));
        Assert.Equal(["1", "2"], Ids(input));
        Assert.Equal("unknown", input.Rules[0].Get("Status"));
    }

    [Fact]
    public void A_cut_selector_is_unknown_and_a_cut_name_is_kept()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1).Replace("\"PC1\"", "\"PC1\" \"al").Replace("\"rule-1\"", "\"rule-1")));
        Assert.Equal("rule-1", input.Rules[0].Name);
        Assert.Equal("unknown", input.Rules[0].Get("Source"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Line(s) 3, 6 "));
    }

    [Fact]
    public void Texts_of_several_lines_are_still_read_as_one_value()
    {
        var script = "config system auto-script\nedit \"nightly\"\nset script \"config firewall policy\nedit 77\nset status enable\nnext\nedit 78\nnext\nend\n\"\nnext\nend\n";
        var input = FortiConfigParser.Parse(script + Table(Policy(1, "        set comments \"Owner: lab\nset up by the team\nnext\nreview in May\"\n        set status disable\n"), Policy(2)));
        Assert.Equal(["1", "2"], Ids(input));
        Assert.Contains("review in May", input.Rules[0].Get("Description"));
        Assert.Equal("disable", input.Rules[0].Get("Status"));
        // A script that holds policies is text, and the user is told so.
        var warning = Assert.Single(input.ImportWarnings);
        Assert.Contains("line(s) 3", warning);
    }

    // ---- X22: paging. FortiOS pages its output unless "config system console / set output standard" is set (Fortinet ta-p/190475).

    private const string More = "--More-- \r         \r";

    [Theory]
    [InlineData("        set status disable\n", More)]
    [InlineData("        set action accept\n", More)]
    [InlineData("    edit 2\n", More)]
    [InlineData("    next\n", More)]
    [InlineData("        set status disable\n", "\r\n--More--\r\r         \r")]
    [InlineData("        set status disable\n", "--More--\b\b\b\b\b\b\b\b        \b\b\b\b\b\b\b\b")]
    [InlineData("        set status disable\n", "\u001b[7m--More--\u001b[m\r\u001b[K")]
    public void A_paged_capture_reads_like_an_unpaged_one(string line, string pager)
    {
        var plain = Table(Policy(1, "        set status disable\n"), Policy(2, "        set status disable\n"), Policy(3));
        int at = plain.IndexOf(line, StringComparison.Ordinal);
        var paged = FortiConfigParser.Parse(plain[..at] + pager + plain[at..]);
        var expected = FortiConfigParser.Parse(plain);
        Assert.Equal(expected.Rules.Select(r => string.Join("|", r.Fields)), paged.Rules.Select(r => string.Join("|", r.Fields)));
        Assert.Contains("--More--", Assert.Single(paged.ImportWarnings));
        Assert.Empty(expected.ImportWarnings);
    }

    [Theory]
    [InlineData("\r")]
    [InlineData("\r\r\n")]
    [InlineData("\r\n")]
    public void Every_kind_of_line_end_is_read(string end)
    {
        var input = FortiConfigParser.Parse(Table(Policy(1), Policy(2, "        set status disable\n")).Replace("\n", end));
        Assert.Equal(["enable", "disable"], input.Rules.Select(r => r.Get("Status")));
        Assert.Empty(input.ImportWarnings);
    }

    [Fact]
    public void A_line_that_cannot_be_read_inside_a_policy_is_named_and_defaults_are_not_guessed()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, "        t status disable\n").Replace("        set action accept\n", ""), Policy(2)));
        Assert.Equal("unknown", input.Rules[0].Get("Status"));
        Assert.Equal("unknown", input.Rules[0].Get("Action"));
        Assert.Equal("unknown", input.Rules[0].Get("Source User"));
        Assert.Equal("enable", input.Rules[1].Get("Status"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("line(s) 11") && w.Contains("not understood"));
    }

    [Fact]
    public void A_setting_without_its_value_is_unknown()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, "        set status\n")));
        Assert.Equal("unknown", input.Rules[0].Get("Status"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("line(s) 12"));
    }

    [Theory]
    [InlineData("system admin", "set trusthost1", "mgmt_acls")]
    [InlineData("system admin", "trusthost1 10.1.1.0 255.255.255.0", "mgmt_acls")]
    [InlineData("firewall DoS-policy", "set status", "zone_protection")]
    [InlineData("firewall DoS-policy", "t status disable", "zone_protection")]
    public void A_device_setting_that_cannot_be_read_is_unknown_not_a_default(string section, string line, string check)
    {
        var input = FortiConfigParser.Parse($"config {section}\nedit 1\n{line}\nnext\nend\n" + Table(Policy(1)));
        Assert.Equal("Unknown", input.Cis![check].Status);
        Assert.Contains(input.ImportWarnings, w => w.Contains("line(s) 3"));
    }

    [Fact]
    public void A_lost_next_line_loses_only_its_own_policy()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1), Policy(2).Replace("    next\n", ""), Policy(3), Policy(4)));
        Assert.Equal(["1", "3", "4"], Ids(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Left out 1 incomplete firewall policy entry (2)"));
    }

    [Fact]
    public void A_lost_edit_line_loses_only_its_own_policy_and_is_named()
    {
        var raw = "config vdom\nedit A\n" + Table(Policy(1), Policy(2).Replace("    edit 2\n", ""), Policy(3)) + "next\nedit B\n" + Table(Policy(1)) + "next\nend\n";
        var input = FortiConfigParser.Parse(raw);
        Assert.Equal(["A/1", "A/3", "B/1"], input.Rules.Select(r => r.Get("VDOM") + "/" + r.Get("Policy")));
        Assert.Contains(input.ImportWarnings, w => w.Contains("'edit' line is missing") && w.Contains("24"));
    }

    [Fact]
    public void A_capture_stopped_at_the_pager_does_not_hide_the_next_one()
    {
        var raw = "FGT # show firewall policy\nconfig firewall policy\n" + Policy(1) + "    edit 2\n        set name \"half\"\n--More-- \r         \rFGT # show system global\nconfig system global\n    set admintimeout 5\nend\n";
        var input = FortiConfigParser.Parse(raw);
        Assert.Equal(["1"], Ids(input));
        Assert.Equal("Pass", input.Cis!["idle_timeout"].Status);
        Assert.Contains(input.ImportWarnings, w => w.Contains("line 16") && w.Contains("prompt"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Left out 1 incomplete firewall policy entry (2)"));
    }

    [Fact]
    public void A_comment_that_is_slow_to_search_for_secrets_does_not_stop_the_import()
    {
        var slow = string.Concat(Enumerable.Repeat("password psk key ", 20_000));
        var input = FortiConfigParser.Parse(Table(Policy(1, $"        set comments \"{slow}\"\n"), Policy(2)));
        Assert.Equal(["1", "2"], Ids(input));
        // Whether the search runs out of time depends on the patterns and the computer; a comment hidden for that reason is always named.
        Assert.Equal(input.Rules[0].Get("Description") == "[REDACTED]", input.ImportWarnings.Any(w => w.Contains("(1)") && w.Contains("hidden")));
    }

    /// <summary>Damages every line of a capture of two VDOMs in turn. Whatever changes in the rules, the user must see a note, and no damage may stop the import.</summary>
    [Theory]
    [InlineData("lost")]
    [InlineData("start lost")]
    [InlineData("end lost")]
    [InlineData("open quote")]
    [InlineData("last quote lost")]
    public void No_damaged_line_changes_the_rules_without_a_note(string damage)
    {
        var lines = ("config vdom\nedit A\n" + Table(Policy(1), Policy(2, "        set status disable\n        set comments \"two\nlines\"\n"), Policy(3)) + "next\nedit B\n" + Table(Policy(1, "        set status disable\n")) + "next\nend\n").Split('\n');
        static string[] Fields(PolicyInput input) => input.Rules.Select(r => string.Join("|", r.Fields)).ToArray();
        var expected = Fields(FortiConfigParser.Parse(string.Join('\n', lines)));
        var silent = new List<string>();
        for (int i = 0; i < lines.Length - 1; i++)
        {
            var line = lines[i].Trim();
            // A setting that is gone without a trace, or a changed word inside a comment, cannot be noticed; everything else must be.
            if (line == "lines\"" || (damage == "lost" && line.StartsWith("set ")) || (damage == "last quote lost" && !line.EndsWith('"')))
                continue;
            var damaged = lines.ToList();
            damaged[i] = damage switch
            {
                "lost" => "",
                "start lost" => line[Math.Min(3, line.Length)..],
                "end lost" => line.Split(' ')[0] + (line.Contains(' ') ? " " + line.Split(' ')[1] : ""),
                "open quote" => line + " \"",
                _ => line[..^1]
            };
            var input = FortiConfigParser.Parse(string.Join('\n', damaged));
            if (!expected.SequenceEqual(Fields(input)) && input.ImportWarnings.Count == 0)
                silent.Add($"{i + 1}: {damaged[i]}");
        }
        Assert.Empty(silent);
    }

    [Fact]
    public void A_cut_section_line_does_not_hide_its_policies()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1)) + Table(Policy(2), Policy(3)).Replace("config firewall policy", "config firewall"));
        Assert.Equal(["1"], Ids(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("2 entries under 'firewall'"));
    }

    [Fact]
    public void The_guide_says_how_to_turn_paging_off()
    {
        Assert.StartsWith("config system console\nset output standard\nend\n", EvidenceGuide.FortiAuditScript.ReplaceLineEndings("\n"));
        Assert.Contains("set output standard", EvidenceGuide.Text);
        Assert.Contains(EvidenceGuide.CommandsFor(FirewallVendor.Fortinet), c => c.Command.Contains("set output standard"));
    }
}
