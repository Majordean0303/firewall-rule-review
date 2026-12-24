using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>FortiGate settings that look like protection in the file but are none (X20, X33, X35, X17). Invented data only.</summary>
public class FortiFalsePassTests
{
    private const string Policy = """
        config firewall policy
            edit 1
                set name "web"
                set srcintf "lan"
                set dstintf "dmz"
                set srcaddr "PC1"
                set dstaddr "SRV1"
                set action accept
                set schedule "always"
                set service "HTTPS"
                set logtraffic all
                set comments "Lab rule"
            next
        end

        """;

    private static PolicyInput With(string section) => FortiConfigParser.Parse(section + "\n" + Policy);
    private static CisCheck Admins(params string[] entries) =>
        With("config system admin\n" + string.Concat(entries.Select((e, i) => $"edit \"admin{i + 1}\"\n{e}\nnext\n")) + "end").Cis!["mgmt_acls"];
    private static CisCheck Dos(string entries) => With($"config firewall DoS-policy\n{entries}\nend").Cis!["zone_protection"];
    private static ReviewResult Review(string settings) =>
        ReviewEngine.Analyze(FortiConfigParser.Parse(Policy.Replace("set comments \"Lab rule\"", settings)), "Lab");
    private static SecurityAlert Alert(ReviewResult report, string id) => report.Alerts.Single(a => a.Id == id);

    // ---- X20: trusted hosts. Fortinet, "Configuring Administrator access to a FortiGate using Trusted Hosts" (ta-p/190592): the first entry decides.

    [Theory]
    [InlineData("set trusthost1 0.0.0.0 0.0.0.0")]                                          // as a full capture prints the default
    [InlineData("set trusthost1 0.0.0.0/0")]
    [InlineData("set trusthost1 0.0.0.0 0.0.0.0\nset trusthost2 10.1.1.0 255.255.255.0")]   // example 2 of that page: open
    [InlineData("set trusthost2 10.1.1.0 255.255.255.0")]                                   // the same in a backup, which leaves the default out
    [InlineData("set accprofile \"super_admin\"")]
    public void An_admin_who_may_come_from_any_address_is_a_finding(string settings)
    {
        var check = Admins("set trusthost1 10.1.1.0 255.255.255.0", settings);
        Assert.Equal("Fail", check.Status);
        Assert.Contains("admin2", check.Value);
        Assert.DoesNotContain("admin1", check.Value);
    }

    [Theory]
    [InlineData("set trusthost1 10.1.1.0 255.255.255.0")]
    [InlineData("set trusthost1 10.1.1.5 255.255.255.255\nset trusthost2 0.0.0.0 0.0.0.0\nset trusthost10 0.0.0.0 0.0.0.0")] // example 3: restricted, and how a full capture prints it
    [InlineData("set trusthost1 0.0.0.0 255.255.255.255")] // the single address 0.0.0.0: console only
    public void An_admin_with_a_restricted_first_trusted_host_passes(string settings) => Assert.Equal("Pass", Admins(settings).Status);

    [Theory]
    [InlineData("set trusthost1 10.1.1")]
    public void An_unreadable_trusted_host_is_unknown(string settings) => Assert.Equal("Unknown", Admins(settings).Status);

    // ---- X33: DoS policies. FortiOS CLI reference, config firewall DoS-policy: status, default enable.

    [Fact]
    public void A_disabled_DoS_policy_is_no_protection()
    {
        Assert.Equal("Fail", Dos("edit 1\nset status disable\nset interface \"wan1\"\nnext").Status);
        Assert.Equal("Pass", Dos("edit 1\nset status disable\nnext\nedit 2\nset interface \"wan1\"\nnext").Status);
        Assert.Equal("Pass", Dos("edit 1\nset status enable\nset interface \"wan1\"\nnext").Status);
    }

    // ---- X35 and X17: '' is how a full capture prints an empty value.

    [Theory]
    [InlineData("set utm-status enable\nset av-profile ''\nset ips-sensor ''")]
    [InlineData("set utm-status enable\nset av-profile \"\"")]
    [InlineData("set utm-status enable\nset av-profile ''\nset ssl-ssh-profile \"certificate-inspection\"")]
    [InlineData("set utm-status enable\nset av-profile ''\nset profile-group ''\nset ssl-ssh-profile \"certificate-inspection\"")]
    public void Empty_profiles_are_no_inspection(string settings)
    {
        var report = Review(settings);
        Assert.Equal("Triggered", Alert(report, "ALT-THR-001").Status);
        Assert.Equal("none", report.Rules[0].Get("Security Profiles"));
        Assert.All(report.Compliance.Where(c => c.Check == "NET-03"), c => Assert.Equal("Finding", c.Status));
    }

    [Fact]
    public void An_SSL_profile_alone_does_not_answer_the_inspection_check()
    {
        var report = Review("set utm-status enable\nset ssl-ssh-profile \"certificate-inspection\"");
        Assert.Equal("Needs evidence", Alert(report, "ALT-THR-001").Status);
    }

    [Fact]
    public void A_real_profile_beside_empty_ones_still_counts()
    {
        var report = Review("set utm-status enable\nset av-profile ''\nset ips-sensor \"default\"\nset ssl-ssh-profile \"certificate-inspection\"");
        Assert.Equal("Pass", Alert(report, "ALT-THR-001").Status);
        Assert.Equal("default, certificate-inspection", report.Rules[0].Get("Security Profiles"));
    }

    [Fact]
    public void A_profile_the_check_does_not_judge_is_said_and_not_called_missing()
    {
        var input = FortiConfigParser.Parse(Policy.Replace("set comments \"Lab rule\"", "set utm-status enable\nset av-profile ''\nset dnsfilter-profile \"default\"\nset ssl-ssh-profile \"certificate-inspection\""));
        Assert.Equal("unknown", input.Rules[0].Get("Security Profiles"));
        Assert.Contains(input.ImportWarnings, w => w.Contains("dnsfilter-profile") && w.Contains("(1)"));
    }

    [Fact]
    public void An_empty_comment_is_no_documentation()
    {
        var report = Review("set comments ''");
        Assert.Equal("", report.Rules[0].Get("Description"));
        Assert.Equal("Triggered", Alert(report, "ALT-HYG-004").Status);
    }

    [Fact]
    public void Two_quotes_inside_a_comment_stay_text() =>
        Assert.Equal("size 3'' pipe '' ok", Review("set comments \"size 3'' pipe '' ok\"").Rules[0].Get("Description"));

    [Fact]
    public void Empty_values_read_the_same_as_values_left_out()
    {
        var empty = FortiConfigParser.Parse(Policy.Replace("set name \"web\"", "set name ''").Replace("set comments \"Lab rule\"", "set users ''\nset groups ''\nset srcaddr6 ''\nset dstaddr6 ''")).Rules[0];
        var absent = FortiConfigParser.Parse(Policy.Replace("set name \"web\"", "").Replace("set comments \"Lab rule\"", "")).Rules[0];
        Assert.Equal(absent.Fields, empty.Fields);
        Assert.Equal("any", empty.Get("Source User"));
    }

    [Fact]
    public async Task Backup_and_full_capture_agree_on_documentation()
    {
        foreach (var file in new[] { "forti-f7-backup.conf", "forti-f7-full.conf" })
        {
            var input = await PolicyReader.ReadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "Faults", file));
            Assert.Equal([1, 2, 4], Alert(ReviewEngine.Analyze(input, "Lab"), "ALT-HYG-004").AffectedPositions);
        }
    }
}
