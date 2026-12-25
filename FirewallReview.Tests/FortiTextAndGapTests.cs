using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Texts of several lines that look like settings, and policies with a line that cannot be read. Neither may turn an alert into a pass. Invented data only.</summary>
public class FortiTextAndGapTests
{
    private static string Policy(int id, string address = "all", string extra = "") =>
        $"    edit {id}\n        set name \"rule-{id}\"\n        set srcintf \"lan\"\n        set dstintf \"wan\"\n        set action accept\n        set srcaddr \"{address}\"\n        set dstaddr \"{address}\"\n        set schedule \"always\"\n        set service \"ALL\"\n        set logtraffic all\n{extra}    next\n";
    private static string Comment(string text) => $"        set comments \"{text}\"\n";
    private static string Table(params string[] policies) => "config firewall policy\n" + string.Concat(policies) + "end\n";
    private static string[] Ids(PolicyInput input) => input.Rules.Select(r => r.Get("Policy")).ToArray();
    private static SecurityAlert Alert(PolicyInput input, string id) => ReviewEngine.Analyze(input, "Lab").Alerts.Single(a => a.Id == id);

    // ---- A closed quote is one value, whatever the text looks like

    [Theory]
    [InlineData("Old change:\nset status disable\nremoved in May")]
    [InlineData("Old change:\nset status disable")]
    [InlineData("Old change:\nset status disable\nset srcaddr PC1")] // srcaddr is set before the comment, so this can only be text
    [InlineData("Old change:\n    set action deny\n\nset schedule none\nremoved in May")]
    [InlineData("Owner: lab\nset status disable\nset up by the team")]
    public void Settings_inside_a_closed_comment_are_text(string text)
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, extra: Comment(text)), Policy(2, "PC2", Comment("ok"))));
        Assert.Equal(["1", "2"], Ids(input));
        Assert.Equal("enable", input.Rules[0].Get("Status"));
        Assert.Equal("accept", input.Rules[0].Get("Action"));
        Assert.Equal("all", input.Rules[0].Get("Source"));
        Assert.Equal(text, input.Rules[0].Get("Description"));
        Assert.Empty(input.ImportWarnings);
        Assert.Equal("Triggered", Alert(input, "ALT-NET-001").Status);
    }

    [Theory]
    [InlineData("Old change:\nnext\nedit 5\nset status disable\nremoved in May")]
    [InlineData("Old change:\nset status disable\nnext\nedit 5\nset status disable")]
    [InlineData("Old change:\nset status disable\nnext\nedit 5\nset srcaddr \\\"PC1\\\"\nset comments old")]
    public void Entries_inside_a_closed_comment_add_no_policy_and_are_named(string text)
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, extra: Comment(text)), Policy(2, "PC2")));
        Assert.Equal(["1", "2"], Ids(input));
        Assert.Equal("enable", input.Rules[0].Get("Status"));
        var warning = Assert.Single(input.ImportWarnings);
        Assert.Contains("line(s) 12 holds firewall policy commands", warning);
    }

    // ---- A cut quote with two possible readings: no setting in between is a fact

    [Theory]
    [InlineData("        set comments \"Old change:\nset status disable\nremoved in May\n", "1,2")]
    [InlineData("        set comments \"Old change:\nset status disable\nset srcaddr PC1\n", "1,2")]
    [InlineData("        set comments \"Old change:\nset status disable\nnext\nedit 5\nset status disable\nremoved in May\n", "1,5,2")]
    [InlineData("        set comments \"Old change:\nset status disable\n", "1,2")] // the comment lost its last quote, not its first line
    [InlineData("        set comments \"Old change:\nunset status\nset status disable\nuse \"x\" here\n", "1,2")]
    public void A_setting_that_may_be_text_of_a_cut_comment_is_unknown(string cut, string ids)
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, extra: cut), Policy(2, "PC2")));
        Assert.Equal(ids.Split(','), Ids(input));
        Assert.All(input.Rules.SkipLast(1), r => Assert.Equal("unknown", r.Get("Status")));
        Assert.Equal("enable", input.Rules[^1].Get("Status"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("Line(s) 12 ") && w.Contains("never closed"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("line(s) 12–") && w.Contains("count as unknown"));
        // What was read before the quote stays a fact, so the open rule is still found.
        Assert.Equal("all", input.Rules[0].Get("Source"));
        Assert.Equal("Triggered", Alert(input, "ALT-NET-001").Status);
    }

    [Fact]
    public void A_policy_setting_between_two_damaged_quotes_is_unknown_not_a_default()
    {
        var raw = "config firewall policy\nedit 1\nset name \"web\nset action accept\nset status disable\nset srcaddr PC1\"\nnext\nedit 2\nset action accept\nnext\nend\n";
        var input = FortiConfigParser.Parse(raw);
        Assert.Equal(["1", "2"], Ids(input));
        Assert.Equal(["unknown", "unknown", "unknown"], new[] { "Status", "Action", "Source" }.Select(input.Rules[0].Get));
        Assert.Equal("enable", input.Rules[1].Get("Status"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("line(s) 3–6"));
    }

    [Fact]
    public void A_damaged_line_far_below_a_cut_comment_does_not_make_the_settings_between_unknown()
    {
        var plain = string.Concat(Enumerable.Range(2, 30).Select(id => $"edit {id}\nset action accept\nset status disable\nnext\n"));
        var input = FortiConfigParser.Parse("config firewall policy\nedit 1\nset comments \"cut\nset status disable\nnext\n" + plain + "edit 40\nt status disable\nnext\nend\n");
        Assert.Equal(32, input.Rules.Count);
        Assert.All(input.Rules.Skip(1).SkipLast(1), r => Assert.Equal("disable", r.Get("Status")));
        Assert.Equal("unknown", input.Rules[0].Get("Status"));
    }

    [Fact]
    public void A_cut_value_that_cannot_hold_several_lines_leaves_the_next_settings_as_facts()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1).Replace("set service \"ALL\"", "set service \"AL\n        set status disable"), Policy(2, "PC2")));
        Assert.Equal(["disable", "enable"], input.Rules.Select(r => r.Get("Status")));
        Assert.Equal("unknown", input.Rules[0].Get("Service"));
    }

    // ---- ALT-HYG-004

    [Theory]
    [InlineData("        t schedule \"always\"\n")]
    [InlineData("        set comments\n")]
    public void A_comment_that_cannot_be_read_is_no_documentation(string line)
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, extra: line), Policy(2, "PC2", Comment("ok"))));
        Assert.Equal("unknown", input.Rules[0].Get("Description"));
        var alert = Alert(input, "ALT-HYG-004");
        Assert.Equal("Needs evidence", alert.Status);
        Assert.Contains("#1 rule-1", alert.Observation);
        Assert.Equal("Triggered", Alert(FortiConfigParser.Parse(Table(Policy(1, extra: line), Policy(2, "PC2"))), "ALT-HYG-004").Status);
        Assert.Equal("Pass", Alert(FortiConfigParser.Parse(Table(Policy(1, extra: Comment("ok")), Policy(2, "PC2", Comment("ok")))), "ALT-HYG-004").Status);
    }

    // ---- ALT-HYG-001

    [Theory]
    [InlineData("        t schedule \"always\"\n")]
    [InlineData("        set schedule\n")]
    [InlineData("        set schedule \"alw\n")]
    [InlineData("        set action\n")]
    [InlineData("        set groups\n")]
    [InlineData("        set srcaddr-negate\n")]
    [InlineData("        set internet-service\n")]
    [InlineData("        set reputation-minimum\n")]
    public void A_covering_rule_that_cannot_be_read_completely_is_no_pass_for_shadowing(string line)
    {
        Assert.Equal("Triggered", Alert(FortiConfigParser.Parse(Table(Policy(1), Policy(2, "PC2"))), "ALT-HYG-001").Status);
        var alert = Alert(FortiConfigParser.Parse(Table(Policy(1, extra: line), Policy(2, "PC2"))), "ALT-HYG-001");
        Assert.Equal("Needs evidence", alert.Status);
        Assert.Contains("#1 rule-1", alert.Observation);
    }

    [Theory]
    [InlineData("        set internet-service enable\n")] // a condition that was read: the rule covers less, and that is known
    [InlineData("        set status disable\n        t schedule \"always\"\n")]
    public void A_rule_known_not_to_cover_the_next_one_leaves_no_gap(string extra) =>
        Assert.Equal("Pass", Alert(FortiConfigParser.Parse(Table(Policy(1, extra: extra), Policy(2, "PC2"))), "ALT-HYG-001").Status);
}
