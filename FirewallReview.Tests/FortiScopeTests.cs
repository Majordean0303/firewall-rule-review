using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Several FortiGate captures in one file (X23) and policy conditions that were never read (X25). Invented data only.</summary>
public class FortiScopeTests
{
    private static string Policy(int id, string source = "PC1", string extra = "", string service = "HTTPS") =>
        $"    edit {id}\n        set name \"rule-{id}\"\n        set srcintf \"lan\"\n        set dstintf \"dmz\"\n        set srcaddr \"{source}\"\n        set dstaddr \"SRV1\"\n        set action accept\n        set schedule \"always\"\n        set service \"{service}\"\n        set logtraffic all\n{extra}    next\n";
    private static string Table(params string[] policies) => "config firewall policy\n" + string.Concat(policies) + "end\n";
    private static string[] Rules(PolicyInput input) => input.Rules.Select(r => r.Get("VDOM") + "/" + r.Get("Policy")).ToArray();
    private static Dictionary<int, int> Shadowed(PolicyInput input) => ReviewEngine.Analyze(input, "Lab").ShadowedBy;

    // ---- X23

    [Fact]
    public void Two_unnamed_captures_are_kept_apart_and_never_compared()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, "all"), Policy(2)) + Table(Policy(1), Policy(3)));
        Assert.Equal(["unknown (capture 1)/1", "unknown (capture 1)/2", "unknown (capture 2)/1", "unknown (capture 2)/3"], Rules(input));
        // Inside one capture shadowing is still found; rule 1 for "all" would cover both rules of the other capture.
        Assert.Equal(new Dictionary<int, int> { [2] = 1, [4] = 3 }, Shadowed(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("2 different captures") && w.Contains("VDOM"));
    }

    [Fact]
    public void Two_unnamed_captures_without_a_common_policy_are_not_compared_either()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1, "all")) + Table(Policy(2)));
        Assert.Equal(2, input.Rules.Count);
        Assert.Empty(Shadowed(input));
    }

    [Fact]
    public void The_same_table_captured_twice_is_read_once_with_a_note()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1), Policy(2, "PC2")) + Table(Policy(1), Policy(2, "PC2")));
        Assert.Equal(["root/1", "root/2"], Rules(input));
        Assert.Empty(Shadowed(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("2 repeated") && w.Contains("read once"));
    }

    [Fact]
    public void A_complete_second_capture_replaces_a_cut_off_first_one()
    {
        var input = FortiConfigParser.Parse(Table(Policy(1)) + Table(Policy(3, "PC3"), Policy(1), Policy(2, "PC2")));
        Assert.Equal(["root/3", "root/1", "root/2"], Rules(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("1 repeated"));
    }

    [Fact]
    public void The_VDOM_is_taken_from_the_session_when_the_capture_shows_it()
    {
        var raw = "FGT # config vdom\nFGT (vdom) # edit A\ncurrent vf=A:1\nFGT (A) # show full-configuration firewall policy\n" + Table(Policy(1, "all"))
            + "FGT (A) # next\nFGT (vdom) # edit B\ncurrent vf=B:2\nFGT (B) # show full-configuration firewall policy\n" + Table(Policy(1));
        var input = FortiConfigParser.Parse(raw);
        Assert.Equal(["A/1", "B/1"], Rules(input));
        Assert.Empty(Shadowed(input));
        Assert.Empty(input.ImportWarnings);
    }

    [Fact]
    public void The_VDOM_in_the_prompt_is_enough_but_a_table_name_is_not_a_VDOM()
    {
        var raw = "FGT (A) # show firewall policy\n" + Table(Policy(1, "all")) + "FGT (B) # show firewall policy\n" + Table(Policy(1));
        Assert.Equal(["A/1", "B/1"], Rules(FortiConfigParser.Parse(raw)));
        Assert.Equal(["root/1"], Rules(FortiConfigParser.Parse("FGT # config firewall policy\nFGT (policy) # show\n" + Table(Policy(1)))));
    }

    [Fact]
    public void A_named_VDOM_captured_twice_with_changes_is_kept_apart()
    {
        static string Vdom(string table) => "config vdom\nedit A\n" + table + "next\nend\n";
        var input = FortiConfigParser.Parse(Vdom(Table(Policy(1, "all"))) + Vdom(Table(Policy(1))));
        Assert.Equal(["A/1", "A (capture 2)/1"], Rules(input));
        Assert.Empty(Shadowed(input));
        Assert.Contains(input.ImportWarnings, w => w.Contains("2 different captures") && w.Contains("'A'"));
    }

    [Fact]
    public void An_unnamed_capture_beside_a_full_configuration_joins_its_VDOM_only_when_it_is_the_same()
    {
        var full = "config vdom\nedit root\n" + Table(Policy(1, "all")) + "next\nedit B\n" + Table(Policy(7)) + "next\nend\n";
        Assert.Equal(["root/1", "B/7"], Rules(FortiConfigParser.Parse(full + Table(Policy(7)))));
        var other = FortiConfigParser.Parse(full + Table(Policy(9)));
        Assert.Equal(["root/1", "B/7", "unknown (capture 1)/9"], Rules(other));
        Assert.Empty(Shadowed(other));
        Assert.Contains(other.ImportWarnings, w => w.Contains("without a VDOM name"));
    }

    // ---- X25. FortiOS 7.4.1 CLI reference, config firewall policy: fsso-groups, reputation-minimum (default 0), srcaddr6-negate, dstaddr6-negate.

    [Fact]
    public async Task An_FSSO_group_is_a_source_user()
    {
        var input = await PolicyReader.ReadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Faults", "forti-any-fsso-groups.conf"));
        Assert.Equal("FSSO-Finance", input.Rules[0].Get("Source User"));
        Assert.Empty(Shadowed(FortiConfigParser.Parse(Table(Policy(1, extra: "        set fsso-groups \"Staff\"\n"), Policy(2)))));
        var all = FortiConfigParser.Parse(Table(Policy(1, extra: "        set users \"alice\"\n        set groups \"G1\"\n        set fsso-groups \"Staff\" \"IT\"\n")));
        Assert.Equal("alice, G1, Staff, IT", all.Rules[0].Get("Source User"));
    }

    [Theory]
    [InlineData("set reputation-minimum 3", false)]
    [InlineData("set reputation-minimum6 3", false)]
    [InlineData("set reputation-minimum 0", true)] // the default, as a full capture prints it
    public void A_policy_for_a_reputation_does_not_cover_other_traffic(string setting, bool covers) =>
        Assert.Equal(covers, Shadowed(FortiConfigParser.Parse(Table(Policy(1, extra: $"        {setting}\n"), Policy(2)))).ContainsKey(2));

    [Theory]
    [InlineData("srcaddr6-negate", "Negate Source")]
    [InlineData("dstaddr6-negate", "Negate Destination")]
    public void A_negated_IPv6_address_is_a_negated_match(string setting, string field)
    {
        PolicyInput Read(string value) => FortiConfigParser.Parse(Table(Policy(1, extra: $"        set srcaddr6 \"NET6\"\n        set dstaddr6 \"SRV6\"\n        set {setting} {value}\n")));
        Assert.Equal("yes", Read("enable").Rules[0].Get(field));
        Assert.Equal("Triggered", ReviewEngine.Analyze(Read("enable"), "Lab").Alerts.Single(a => a.Id == "ALT-NET-008").Status);
        Assert.Equal("no", Read("disable").Rules[0].Get(field));
    }
}
