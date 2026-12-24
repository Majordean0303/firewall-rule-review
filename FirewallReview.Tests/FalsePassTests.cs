using FirewallReview.Core;
namespace FirewallReview.Tests;

/// <summary>Faults 1 and 2: a check must not pass on something the file does not show. All rules are invented.</summary>
public class FalsePassTests
{
    private static readonly string[] ServiceAlerts = ["ALT-NET-005", "ALT-NET-006", "ALT-THR-002"];
    private static readonly string[] ServiceControls = ["NET-05", "NET-06", "ENC-01"];
    private static readonly string[] ServiceTables = ["Admin Ports", "Lateral & DB Ports", "Cleartext Protocols"];

    private static PolicyRule Palo(int position, params (string Key, string Value)[] changes)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Name"] = $"rule-{position}",
            ["Disabled"] = "no",
            ["Source Zone"] = "trust",
            ["Source Address"] = $"192.0.2.{position}",
            ["Destination Zone"] = "dmz",
            ["Destination Address"] = $"198.51.100.{position}",
            ["Application"] = "any",
            ["Service"] = "tcp-443",
            ["URL Category"] = "any",
            ["Action"] = "allow",
            ["Profile"] = "Configured",
            ["Options"] = "forwarding",
            ["Tags"] = "Configured",
            ["Negate Source"] = "no",
            ["Negate Destination"] = "no",
            ["Rule Usage Hit Count"] = "5",
            ["NIST Documented"] = "Yes"
        };
        foreach (var (key, value) in changes)
            fields[key] = value;
        return new(position, fields);
    }

    private static PolicyRule Forti(int position, params (string Key, string Value)[] changes)
    {
        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["Policy"] = position.ToString(),
            ["Name"] = $"policy-{position}",
            ["Status"] = "enable",
            ["From"] = "lan",
            ["Source"] = $"192.0.2.{position}",
            ["To"] = "dmz",
            ["Destination"] = $"198.51.100.{position}",
            ["Service"] = "HTTPS",
            ["Action"] = "accept",
            ["Security Profiles"] = "default",
            ["Log"] = "all",
            ["Hit Count"] = "5",
            ["Description"] = "Invented rule"
        };
        foreach (var (key, value) in changes)
            fields[key] = value;
        return new(position, fields);
    }

    private static ReviewResult ReviewPalo(params PolicyRule[] rules) => ReviewEngine.Analyze(new(FirewallVendor.PaloAlto, [.. rules], []), "Test");
    private static ReviewResult ReviewForti(params PolicyRule[] rules) => ReviewEngine.Analyze(new(FirewallVendor.Fortinet, [.. rules], []), "Test");
    private static SecurityAlert Alert(ReviewResult report, string id) => report.Alerts.Single(a => a.Id == id);
    private static string Control(ReviewResult report, string id) => report.Compliance.First(c => c.Check == id).Status;

    /// <summary>Alert, compliance control and rule table give one answer for each of the three service checks.</summary>
    private static void AssertService(ReviewResult report, string admin, string database, string cleartext)
    {
        string[] expected = [admin, database, cleartext];
        Assert.Equal(expected, ServiceAlerts.Select(id => Alert(report, id).Status));
        Assert.Equal(expected.Select(s => s switch { "Triggered" => "Finding", "Pass" => "No finding", _ => s }), ServiceControls.Select(id => Control(report, id)));
        Assert.Equal(expected.Select(s => s == "Triggered"), ServiceTables.Select(t => report.Tables[t].Count > 0));
    }

    // ---- Fault 1: hit counters ----------------------------------------------------------------

    [Fact]
    public void Reverse_check_needs_evidence_when_the_counter_of_a_reverse_rule_is_missing()
    {
        var forward = Forti(1);
        var back = Forti(2, ("Source", "198.51.100.1"), ("Destination", "192.0.2.1"), ("Hit Count", "unknown"));
        var alert = Alert(ReviewForti(forward, back), "ALT-HYG-002");
        Assert.Equal("Needs evidence", alert.Status);
        Assert.Equal(0, alert.AffectedCount);
        Assert.Contains("#2 policy-2", alert.Observation);
        Assert.Contains("counter", alert.Observation);
    }

    [Fact]
    public void Reverse_check_needs_evidence_on_Palo_Alto_without_counters()
    {
        var report = ReviewPalo(Palo(1, ("Rule Usage Hit Count", "unknown")),
            Palo(2, ("Source Address", "198.51.100.1"), ("Destination Address", "192.0.2.1"), ("Rule Usage Hit Count", "unknown")));
        Assert.Equal("Needs evidence", Alert(report, "ALT-HYG-002").Status);
    }

    [Fact]
    public void Reverse_check_passes_when_no_missing_counter_can_hide_a_match()
    {
        // The two rules are not each other's reverse, so the counters cannot change the answer.
        Assert.Equal("Pass", Alert(ReviewForti(Forti(1, ("Hit Count", "unknown")), Forti(2, ("Hit Count", "unknown"))), "ALT-HYG-002").Status);
        // A reverse pair that carries traffic both ways is no candidate.
        Assert.Equal("Pass", Alert(ReviewForti(Forti(1), Forti(2, ("Source", "198.51.100.1"), ("Destination", "192.0.2.1"))), "ALT-HYG-002").Status);
    }

    [Fact]
    public void Reverse_check_still_triggers_on_an_unused_reverse_rule()
    {
        var alert = Alert(ReviewForti(Forti(1, ("Hit Count", "unknown")),
            Forti(2, ("Source", "198.51.100.1"), ("Destination", "192.0.2.1"), ("Hit Count", "0"))), "ALT-HYG-002");
        Assert.Equal("Triggered", alert.Status);
        Assert.Equal([2], alert.AffectedPositions);
    }

    [Fact]
    public void Reverse_check_needs_evidence_when_an_unused_rule_has_an_unknown_address()
    {
        var alert = Alert(ReviewForti(Forti(1), Forti(2, ("Source", "unknown"), ("Hit Count", "0"))), "ALT-HYG-002");
        Assert.Equal("Needs evidence", alert.Status);
        Assert.Contains("unknown source, destination or service", alert.Observation);
        // The same holds when the unknown address is on the used rule that the unused one may mirror.
        foreach (var field in new[] { "Source", "Destination" })
        {
            alert = Alert(ReviewForti(Forti(1, (field, "unknown")), Forti(2, ("Hit Count", "0"))), "ALT-HYG-002");
            Assert.Equal("Needs evidence", alert.Status);
            Assert.Contains("unknown source, destination or service", alert.Observation);
        }
    }

    [Theory]
    [InlineData("ALT-HYG-002")]
    [InlineData("ALT-HYG-003")]
    [InlineData("ALT-EVD-001")]
    public void Usage_checks_need_evidence_when_no_rule_is_active(string id)
    {
        foreach (var report in new[] { ReviewForti(Forti(1, ("Status", "disable"))), ReviewPalo(Palo(1, ("Disabled", "yes"))) })
        {
            Assert.Equal(0, report.Metrics["active_rules"]);
            Assert.Equal("Needs evidence", Alert(report, id).Status);
            Assert.Contains("no active rule to judge", Alert(report, id).Observation);
            Assert.Equal("Needs evidence", Control(report, "REV-01"));
        }
    }

    [Fact]
    public void Usage_checks_pass_when_every_active_rule_has_traffic()
    {
        var report = ReviewForti(Forti(1), Forti(2, ("Status", "disable"), ("Hit Count", "unknown")));
        foreach (var id in new[] { "ALT-HYG-002", "ALT-HYG-003", "ALT-EVD-001" })
            Assert.Equal("Pass", Alert(report, id).Status);
    }

    // ---- Fault 2: port ranges and rules for every service --------------------------------------

    [Theory]
    [InlineData("tcp/20-30", "Triggered", "Pass", "Triggered")]
    [InlineData("tcp/3000-4000", "Triggered", "Triggered", "Pass")]
    [InlineData("TCP_8000-9000", "Triggered", "Pass", "Pass")]
    [InlineData("tcp/24-79", "Pass", "Pass", "Pass")]
    [InlineData("TCP_1024-2000", "Pass", "Triggered", "Pass")]
    [InlineData("tcp/100-120", "Pass", "Pass", "Triggered")]
    [InlineData("1400-1500", "Pass", "Triggered", "Pass")]
    [InlineData("8000-9000/tcp", "Triggered", "Pass", "Pass")]
    [InlineData("HTTPS, tcp/5000-6000", "Triggered", "Triggered", "Pass")]
    [InlineData("tcp/1-65534", "Triggered", "Triggered", "Triggered")]
    [InlineData("tcp/5980-5985", "Triggered", "Pass", "Pass")]
    [InlineData("tcp/5986-5990", "Triggered", "Pass", "Pass")]
    // No port is higher than 65535, so this is a name with two numbers and not a range.
    [InlineData("branch-24-70000", "Pass", "Pass", "Pass")]
    // The part after the colon is the source port range in FortiOS notation.
    [InlineData("tcp/443-444:1024-65535", "Pass", "Pass", "Pass")]
    public void A_port_range_that_contains_a_port_of_the_check_triggers_it(string service, string admin, string database, string cleartext)
    {
        AssertService(ReviewForti(Forti(1, ("Service", service))), admin, database, cleartext);
        AssertService(ReviewPalo(Palo(1, ("Service", service))), admin, database, cleartext);
    }

    [Theory]
    // SSH, Telnet, FTP and HTTP do not run over UDP; TFTP (69), SNMP (161) and NetBIOS (137, 138) do.
    [InlineData("udp/20-30", "Pass", "Pass", "Pass")]
    [InlineData("udp/22-30", "Pass", "Pass", "Pass")]
    [InlineData("udp/60-70", "Pass", "Pass", "Triggered")]
    [InlineData("tcp-60-70", "Pass", "Pass", "Pass")]
    [InlineData("udp/130-170", "Pass", "Triggered", "Triggered")]
    [InlineData("udp/53,20-30", "Pass", "Pass", "Pass")]
    [InlineData("udp/20-30, tcp/20-30", "Triggered", "Pass", "Triggered")]
    [InlineData("tcp-udp/20-30", "Triggered", "Pass", "Triggered")]
    [InlineData("sctp/20-30", "Pass", "Pass", "Pass")]
    [InlineData("udp/3380-3390", "Triggered", "Pass", "Pass")]
    // Two ranges in one cell, each with its own protocol before or after it.
    [InlineData("20-30/udp 5000-6000/tcp", "Triggered", "Triggered", "Pass")]
    [InlineData("5000-6000/udp 20-30/tcp", "Triggered", "Pass", "Triggered")]
    [InlineData("20-30 udp 5000-6000 tcp", "Triggered", "Triggered", "Pass")]
    [InlineData("udp/20-30 tcp/5000-6000", "Triggered", "Triggered", "Pass")]
    [InlineData("udp/53 5000-6000/tcp", "Triggered", "Triggered", "Pass")]
    [InlineData("udp/20-30 5000-6000", "Pass", "Pass", "Pass")]
    public void The_protocol_of_a_range_decides_which_services_it_permits(string service, string admin, string database, string cleartext) =>
        AssertService(ReviewForti(Forti(1, ("Service", service))), admin, database, cleartext);

    [Theory]
    [InlineData("ALL")]
    [InlineData("any")]
    [InlineData("HTTPS, ALL")]
    [InlineData("ALL_TCP")]
    [InlineData("ALL_UDP")]
    [InlineData("1-65535")]
    [InlineData("tcp/1-65535")]
    [InlineData("TCP_0-65535")]
    public void A_rule_for_every_service_needs_evidence_and_the_observation_says_why(string service)
    {
        foreach (var report in new[] { ReviewForti(Forti(1), Forti(2, ("Service", service))), ReviewPalo(Palo(1), Palo(2, ("Service", service))) })
        {
            AssertService(report, "Needs evidence", "Needs evidence", "Needs evidence");
            foreach (var id in ServiceAlerts)
            {
                Assert.Contains("every service", Alert(report, id).Observation);
                Assert.Contains($"#2 {report.Rules[1].Name}", Alert(report, id).Observation);
                Assert.Equal(0, Alert(report, id).AffectedCount);
            }
            Assert.DoesNotContain("No finding in the policy fields evaluated.", report.RuleFindings[2]);
            Assert.DoesNotContain(report.RuleFindings[2], f => f.Contains("Administrative Port") || f.Contains("Cleartext Protocol") || f.Contains("SMB Exposure"));
        }
    }

    [Fact]
    public void Palo_Alto_any_application_on_application_default_needs_evidence() =>
        AssertService(ReviewPalo(Palo(1, ("Service", "application-default"))), "Needs evidence", "Needs evidence", "Needs evidence");

    [Fact]
    public void Another_rule_can_still_trigger_a_check_beside_a_rule_for_every_service() =>
        AssertService(ReviewForti(Forti(1, ("Service", "ALL")), Forti(2, ("Service", "SSH"))), "Triggered", "Needs evidence", "Needs evidence");

    [Theory]
    [InlineData("tcp-20-30")]
    [InlineData("tcp/1-65535")]
    [InlineData("tcp-3000-4000")]
    [InlineData("any")]
    [InlineData("application-default")]
    public void A_named_Palo_Alto_application_limits_a_wide_service(string service)
    {
        AssertService(ReviewPalo(Palo(1, ("Service", service), ("Application", "ssl"))), "Pass", "Pass", "Pass");
        AssertService(ReviewPalo(Palo(1, ("Service", service), ("Application", "ssl, ssh"))), "Triggered", "Pass", "Pass");
    }

    [Fact]
    public void Without_application_evidence_a_Palo_Alto_range_needs_evidence() =>
        AssertService(ReviewPalo(Palo(1, ("Service", "tcp-20-30"), ("Application", "unknown"))), "Needs evidence", "Needs evidence", "Needs evidence");

    [Fact]
    public void A_URL_category_leaves_a_Palo_Alto_range_undecided() =>
        AssertService(ReviewPalo(Palo(1, ("Service", "tcp-20-30"), ("URL Category", "business"))), "Needs evidence", "Pass", "Needs evidence");

    [Theory]
    // "tcp-80-443" is a usual name for the two ports 80 and 443 as well as for the range between them.
    [InlineData("tcp-80-443", "Pass", "Needs evidence", "Triggered")]
    [InlineData("tcp-443-8443", "Triggered", "Needs evidence", "Pass")]
    // A name without a protocol may be anything, such as a site number.
    [InlineData("branch-10-30", "Needs evidence", "Pass", "Needs evidence")]
    [InlineData("support-10-30", "Needs evidence", "Pass", "Needs evidence")]
    public void A_name_that_may_or_may_not_be_a_range_needs_evidence(string service, string admin, string database, string cleartext) =>
        AssertService(ReviewForti(Forti(1, ("Service", service))), admin, database, cleartext);

    [Fact]
    public void A_missing_service_needs_evidence() =>
        AssertService(ReviewForti(Forti(1, ("Service", "unknown"))), "Needs evidence", "Needs evidence", "Needs evidence");

    [Theory]
    [InlineData("Action", "deny")]
    [InlineData("Status", "disable")]
    public void Rules_that_permit_nothing_do_not_open_the_service_checks(string field, string value) =>
        AssertService(ReviewForti(Forti(1), Forti(2, ("Service", "ALL"), (field, value)), Forti(3, ("Service", "tcp/20-30"), (field, value))), "Pass", "Pass", "Pass");

    [Fact]
    public void Findings_risk_and_score_follow_a_triggered_range()
    {
        var report = ReviewForti(Forti(1, ("Service", "tcp/3000-4000")));
        Assert.Contains(report.RuleFindings[1], f => f.Contains("Administrative Port Permitted (tcp/3000-4000)"));
        Assert.Contains(report.RuleFindings[1], f => f.Contains("Database") && f.Contains("tcp/3000-4000"));
        Assert.Equal("High", report.Risk[1]);
        Assert.True(report.Scorecard.LeastPrivilegeScore < ReviewForti(Forti(1)).Scorecard.LeastPrivilegeScore);
        Assert.Equal([1], report.Compliance.First(c => c.Check == "NET-05").AffectedPositions);
    }

    [Fact]
    public void The_result_is_the_same_through_both_configuration_parsers()
    {
        var forti = FortiConfigParser.Parse("""
            config firewall policy
                edit 1
                    set srcintf "lan"
                    set dstintf "dmz"
                    set srcaddr "app-net"
                    set dstaddr "server-net"
                    set action accept
                    set service "HTTPS" "TCP_20-30"
                next
                edit 2
                    set srcintf "lan"
                    set dstintf "dmz"
                    set srcaddr "server-net"
                    set dstaddr "app-net"
                    set action accept
                    set service "HTTPS" "TCP_20-30"
                next
            end
            """);
        var report = ReviewEngine.Analyze(forti, "Test");
        AssertService(report, "Triggered", "Pass", "Triggered");
        // A configuration file holds no counters, and these two rules are each other's reverse.
        Assert.Equal("Needs evidence", Alert(report, "ALT-HYG-002").Status);

        var palo = PanosParser.Parse("""
            rulebase {
             security {
              rules {
               "app" {
                from trust;
                to dmz;
                source 192.0.2.1;
                destination 198.51.100.1;
                application any;
                service [ tcp-443 tcp-20-30 ];
                action allow;
               }
              }
             }
            }
            """);
        // Joined by dashes only, the name may also stand for the two ports 20 and 30; port 20 is in it either way.
        AssertService(ReviewEngine.Analyze(palo, "Test"), "Needs evidence", "Pass", "Triggered");
    }

    // ---- Service names must never stop a review, and two named ports are no proof of a range ----

    [Theory]
    // Full-width, Arabic and Devanagari digits are digits too; the range is read as it is written.
    [InlineData("\u30B5\u30FC\u30D3\u30B9_\uFF11\uFF10-\uFF12\uFF10", "Pass", "Pass", "Triggered")]
    [InlineData("tcp/\u0662\u0660-\u0663\u0660", "Triggered", "Pass", "Triggered")]
    [InlineData("tcp/\u0968\u0966-\u0969\u0966", "Triggered", "Pass", "Triggered")]
    [InlineData("\uFF54\uFF43\uFF50\uFF0F\uFF12\uFF10\uFF0D\uFF13\uFF10", "Triggered", "Pass", "Triggered")]
    [InlineData("tcp/\uFF12\uFF12", "Triggered", "Pass", "Pass")]
    // Numbers that fit no port, an int or a long.
    [InlineData("tcp/99999-99999", "Pass", "Pass", "Pass")]
    [InlineData("site-4294967296-99999999999999999999", "Pass", "Pass", "Pass")]
    [InlineData("tcp/99999999999999999999-20", "Pass", "Pass", "Triggered")]
    [InlineData("\uD800-1-2-\uDC00", "Pass", "Pass", "Pass")]
    [InlineData("---", "Pass", "Pass", "Pass")]
    public void No_service_name_stops_a_review(string service, string admin, string database, string cleartext)
    {
        AssertService(ReviewForti(Forti(1, ("Service", service))), admin, database, cleartext);
        AssertService(ReviewPalo(Palo(1, ("Service", service))), admin, database, cleartext);
    }

    [Fact]
    public void Very_long_service_names_do_not_stop_a_review()
    {
        foreach (var part in new[] { "7-", "7 ", "7", "tcp-", "tcp 7-9 ", "-", " " })
            Assert.Single(ReviewForti(Forti(1, ("Service", "x" + string.Concat(Enumerable.Repeat(part, 20_000)) + "."))).Rules);
    }

    [Fact]
    public void Other_number_fields_with_unusual_digits_or_huge_numbers_do_not_stop_a_review()
    {
        foreach (var number in new[] { "\u0662\u0660", "\uFF11\uFF10", new string('9', 400) })
        {
            Assert.Equal("Needs evidence", Alert(ReviewForti(Forti(1, ("Hit Count", number))), "ALT-EVD-001").Status);
            Assert.Equal("Pass", Alert(ReviewForti(Forti(1, ("Source", $"10.0.0.0/{number}"), ("Destination", $"{number}.0.0.0/8"))), "ALT-HYG-005").Status);
            FortiConfigParser.Parse($$"""
                config system global
                    set admintimeout {{number}}
                end
                config system password-policy
                    set status enable
                    set minimum-length {{number}}
                end
                config firewall policy
                    edit {{number}}
                        set action accept
                        set service "tcp/{{number}}-{{number}}"
                    next
                end
                """);
            PanosParser.Parse($$"""
                mgt-config {
                 password-complexity {
                  enabled yes;
                  minimum-length {{number}};
                 }
                }
                deviceconfig {
                 setting {
                  management {
                   idle-timeout {{number}};
                  }
                 }
                }
                rulebase {
                 security {
                  rules {
                   app {
                    service tcp-{{number}}-{{number}};
                    action allow;
                   }
                  }
                 }
                }
                app vsys1 {{number}} -
                """);
        }
    }

    [Theory]
    [InlineData("udp-500-4500", "Needs evidence", "Needs evidence", "Pass")]
    [InlineData("tcp-443-10443", "Needs evidence", "Needs evidence", "Pass")]
    [InlineData("tcp-443-9443", "Needs evidence", "Needs evidence", "Pass")]
    [InlineData("tcp-88-464", "Pass", "Needs evidence", "Needs evidence")]
    [InlineData("tcp-53-853", "Pass", "Needs evidence", "Needs evidence")]
    [InlineData("TCP-3000-4000", "Needs evidence", "Needs evidence", "Pass")]
    [InlineData("20-30-tcp", "Needs evidence", "Pass", "Triggered")]
    [InlineData("vpn-udp-500-4500-dc", "Needs evidence", "Needs evidence", "Pass")]
    [InlineData("tcp-22-10443", "Triggered", "Needs evidence", "Needs evidence")]
    [InlineData("tcp-443-3306", "Pass", "Triggered", "Pass")]
    [InlineData("tcp-7000-7100", "Pass", "Pass", "Pass")]
    // Any other separator before the numbers leaves the dash between them to mean a range.
    [InlineData("tcp/20-30", "Triggered", "Pass", "Triggered")]
    [InlineData("tcp_20-30", "Triggered", "Pass", "Triggered")]
    public void Two_ports_joined_to_the_protocol_by_dashes_are_no_proof_of_a_range(string service, string admin, string database, string cleartext)
    {
        AssertService(ReviewForti(Forti(1, ("Service", service))), admin, database, cleartext);
        AssertService(ReviewPalo(Palo(1, ("Service", service))), admin, database, cleartext);
    }

    // ---- A service for every TCP or UDP port is a broad service --------------------------------

    /// <summary>ALT-NET-004, ALT-THR-003 and control NET-02.</summary>
    private static void AssertBroad(ReviewResult report, string netService, string application, string control) =>
        Assert.Equal([netService, application, control], [Alert(report, "ALT-NET-004").Status, Alert(report, "ALT-THR-003").Status, Control(report, "NET-02")]);

    [Theory]
    [InlineData("tcp/1-65535")]
    [InlineData("tcp/0-65535")]
    [InlineData("TCP-1-65535")]
    [InlineData("udp/1-65535")]
    [InlineData("1-65535")]
    [InlineData("ALL_TCP")]
    [InlineData("ALL_UDP")]
    [InlineData("HTTPS, ALL_TCP")]
    [InlineData("tcp/443, udp/1-65535")]
    public void A_service_for_every_port_of_a_protocol_is_a_broad_service(string service)
    {
        foreach (var (report, any) in new[]
        {
            (ReviewForti(Forti(1, ("Service", service))), ReviewForti(Forti(1, ("Service", "ALL")))),
            (ReviewPalo(Palo(1, ("Service", service))), ReviewPalo(Palo(1, ("Service", "any"))))
        })
        {
            AssertBroad(report, "Triggered", "Triggered", "Finding");
            Assert.Equal("Pass", Alert(report, "ALT-NET-001").Status);
            Assert.Contains(report.RuleFindings[1], f => f.StartsWith("[HIGH] Unrestricted Service"));
            Assert.DoesNotContain(report.RuleFindings[1], f => f.Contains("Service Exposure Not Determined"));
            AssertSameAsAny(report, any);
        }
    }

    [Theory]
    [InlineData("tcp/1-65535")]
    [InlineData("ALL_UDP")]
    public void Any_source_and_destination_with_every_port_is_an_any_any_any_rule(string service)
    {
        foreach (var (report, any) in new[]
        {
            (ReviewForti(Forti(1, ("Source", "all"), ("Destination", "all"), ("Service", service))), ReviewForti(Forti(1, ("Source", "all"), ("Destination", "all"), ("Service", "ALL")))),
            (ReviewPalo(Palo(1, ("Source Address", "any"), ("Destination Address", "any"), ("Service", service))), ReviewPalo(Palo(1, ("Source Address", "any"), ("Destination Address", "any"), ("Service", "any"))))
        })
        {
            Assert.Equal("Triggered", Alert(report, "ALT-NET-001").Status);
            Assert.Contains(report.RuleFindings[1], f => f.StartsWith("[CRITICAL] Quad-Any"));
            AssertSameAsAny(report, any);
        }
    }

    /// <summary>Tables, risk, metrics and score of a rule for every port equal those of the same rule with service any.</summary>
    private static void AssertSameAsAny(ReviewResult report, ReviewResult any)
    {
        Assert.Equal(any.Tables.ToDictionary(t => t.Key, t => t.Value.Count), report.Tables.ToDictionary(t => t.Key, t => t.Value.Count));
        Assert.Equal(any.Metrics, report.Metrics);
        Assert.Equal(1, report.Metrics["service_any"]);
        Assert.Equal("High", report.Risk[1]);
        Assert.Equal(any.Scorecard, report.Scorecard);
    }

    [Theory]
    [InlineData("tcp/1-65534")]
    [InlineData("tcp/1024-65535")]
    // Every source port, but only one destination port.
    [InlineData("tcp/443:1-65535")]
    [InlineData("sctp/1-65535")]
    [InlineData("ALL_ICMP")]
    public void A_service_for_fewer_ports_is_no_broad_service(string service)
    {
        var report = ReviewForti(Forti(1, ("Service", service)));
        AssertBroad(report, "Pass", "Pass", "No finding");
        Assert.Equal(0, report.Metrics["service_any"]);
        Assert.Equal("Pass", Alert(ReviewPalo(Palo(1, ("Service", service))), "ALT-NET-004").Status);
    }

    [Fact]
    public void Palo_Alto_application_and_category_limit_a_service_for_every_port()
    {
        (string, string) every = ("Service", "tcp/1-65535");
        AssertBroad(ReviewPalo(Palo(1, every, ("Application", "ssl"))), "Pass", "Pass", "No finding");
        // As for service any: a URL category narrows ALT-NET-004 but not control NET-02.
        AssertBroad(ReviewPalo(Palo(1, every, ("URL Category", "business"))), "Pass", "Triggered", "Finding");
        AssertBroad(ReviewPalo(Palo(1, every, ("Application", "unknown"))), "Needs evidence", "Needs evidence", "Needs evidence");
        Assert.Equal("Needs evidence", Alert(ReviewPalo(Palo(1, every, ("URL Category", "unknown"))), "ALT-NET-004").Status);
        Assert.Equal("Needs evidence", Alert(ReviewPalo(Palo(1, every, ("Application", "unknown"), ("Source Address", "any"), ("Destination Address", "any"))), "ALT-NET-001").Status);
    }

    [Theory]
    [InlineData("Action", "deny")]
    [InlineData("Status", "disable")]
    public void A_rule_that_permits_nothing_is_not_reported_for_every_port(string field, string value) =>
        AssertBroad(ReviewForti(Forti(1), Forti(2, ("Service", "tcp/1-65535"), (field, value))), "Pass", "Pass", "No finding");
}
