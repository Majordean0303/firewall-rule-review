using System.Net;
using System.Globalization;
using System.Text.RegularExpressions;
namespace FirewallReview.Core;

public static class ReviewEngine
{
    /// <summary>Evidence confidence (%) a review needs before it can grade a rulebase A or B.</summary>
    public const int EvidenceForTopGrades = 70;

    // Palo Alto rules usually name applications (ms-rdp, web-browsing, mssql-db) with
    // Service = application-default, so the service checks read Service and Application together.
    internal static readonly Regex Admin = new(@"(?:^|[-_\s,;:/])(?:22|3389|5900|5985|5986|8443|rdp|ssh|vnc|winrm)(?:[-_\s,;:/]|$)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
    internal static readonly Regex Cleartext = new(@"(?:^|[-_\s,;:/])(?:20|21|23|69|80|110|143|161|ftp|telnet|tftp|http|web-browsing|pop3|imap|snmp)(?:[-_\s,;:/]|$)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
    internal static readonly Regex LateralAndDb = new(@"(?:^|[-_\s,;:/])(?:135|137|138|139|389|445|1433|1434|1521|2049|3306|5432|6379|9200|27017|smb|ms-ds-smb|netbios|msrpc|rpc|ldap|mssql|mysql|postgres|postgresql|oracle|redis|mongodb|nfs|cifs)(?:[-_\s,;:/]|$)", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));

    /// <summary>The text the service checks match: Service, plus Application for Palo Alto.</summary>
    internal static string ServiceText(PolicyRule r, bool paloAlto)
    {
        var service = r.Get("Service");
        var application = paloAlto ? r.Get("Application") : "";
        return application.Length == 0 || Eq(application, "any") || Eq(application, "unknown") ? service : $"{service}, {application}";
    }

    /// <summary>One service check: the names and single ports it looks for, and its ports by protocol for port ranges.</summary>
    private sealed record ServiceCheck(Regex Names, int[] Tcp, int[] Udp);
    private static readonly ServiceCheck AdminCheck = new(Admin, [22, 3389, 5900, 5985, 5986, 8443], [3389]);
    private static readonly ServiceCheck CleartextCheck = new(Cleartext, [20, 21, 23, 80, 110, 143], [69, 161]);
    private static readonly ServiceCheck LateralAndDbCheck = new(LateralAndDb, [135, 137, 139, 389, 445, 1433, 1434, 1521, 2049, 3306, 5432, 6379, 9200, 27017], [135, 137, 138, 389, 1434, 2049]);

    /// <summary>What a rule's service says about a check. Everything between the first and the last value is undecided: the rule may
    /// permit such a service, but the file does not show it, so the check must not pass.</summary>
    internal enum ServiceAnswer
    {
        NotPermitted, UnknownService, UnknownApplication, UrlCategory, PossibleRange, EveryService, Permitted
    }

    [Flags]
    private enum Protocols
    {
        None = 0, Tcp = 1, Udp = 2
    }

    private sealed class ServicePorts
    {
        /// <summary>The service text without the ranges below, for the checks on names and single ports.</summary>
        public string Rest = "";
        public Protocols Every;
        public readonly List<(int From, int To, Protocols Protocols, bool Certain)> Ranges = [];
    }

    // Two or more port numbers joined by a dash. In "443:1024-65535" (FortiOS) the part after the colon is the source port.
    private static readonly Regex PortChain = new(@"(?:(?<![A-Za-z0-9.])|(?<=tcp|udp|sctp|ports?))(?<![0-9]:)[0-9]{1,5}(?:\s*[-–]\s*[0-9]{1,5})+(?![0-9.])", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
    private static readonly Regex ProtocolNames = new(@"(?:tcp|udp|sctp|icmp|(?<![A-Za-z])ports?)(?:[-_/&+\s]*(?:tcp|udp|sctp|icmp|ports?))*", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));

    /// <summary>Full-width characters and the digits of other scripts as plain ASCII, so "tcp/２０-３０" reads like "tcp/20-30".</summary>
    private static string PlainDigits(string text) => text.All(char.IsAscii) ? text : string.Concat(text.Select(c =>
        c is >= '\uFF01' and <= '\uFF5E' ? (char)(c - 0xFEE0) : char.IsDigit(c) ? (char)('0' + CharUnicodeInfo.GetDecimalDigitValue(c)) : c));

    private static ServicePorts ReadPorts(string service)
    {
        var ports = new ServicePorts();
        var rest = new List<string>();
        Protocols? previous = null;
        foreach (var member in service.Trim('[', ']').Split([',', ';', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(m => m.Trim('"', '\'')))
        {
            if (Eq(member, "any") || Eq(member, "all"))
                ports.Every = Protocols.Tcp | Protocols.Udp;
            else if (Eq(member, "ALL_TCP"))
                ports.Every |= Protocols.Tcp;
            else if (Eq(member, "ALL_UDP"))
                ports.Every |= Protocols.Udp;
            var names = ProtocolNames.Matches(member);
            var numeric = !member.Any(char.IsLetter);
            // In "udp/53,20-30" the protocol also holds for the ports after the comma.
            var inherited = numeric ? previous : null;
            previous = names.Count > 0 ? ProtocolsOf(names[^1].Value) : inherited;
            int following = 0;
            bool? protocolLast = null;
            rest.Add(PortChain.Replace(member, chain =>
            {
                var numbers = chain.Value.Split('-', '–').Select(n => int.Parse(n.Trim(), CultureInfo.InvariantCulture)).ToArray();
                if (numbers.Any(n => n > 65535))
                    return chain.Value;
                while (following < names.Count && names[following].Index < chain.Index)
                    following++;
                // "tcp/20-30" names the protocol before the range and "20-30/tcp" after it. The name that touches the range counts;
                // when both or neither does, the member's first range shows which way round it is written.
                var before = following > 0 ? names[following - 1] : null;
                var after = following < names.Count ? names[following] : null;
                protocolLast ??= before is null;
                bool touchesBefore = before is not null && Touching(member, before.Index + before.Length, chain.Index);
                bool touchesAfter = after is not null && Touching(member, chain.Index + chain.Length, after.Index);
                var name = (touchesBefore != touchesAfter ? touchesAfter : protocolLast.Value) ? after ?? before : before ?? after;
                var explicitPorts = name is not null || numeric;
                var protocols = name is not null ? ProtocolsOf(name.Value) : inherited ?? (Protocols.Tcp | Protocols.Udp);
                if (numbers is [<= 1, 65535])
                {
                    ports.Every |= protocols;
                    return " ";
                }
                if (explicitPorts)
                    foreach (var n in numbers)
                        ports.Ranges.Add((n, n, protocols, true));
                // "udp-500-4500" can mean two ports as well as a range: the ports in between are possible, not proven.
                int end = chain.Index + chain.Length;
                bool twoPorts = (chain.Index > 0 && member[chain.Index - 1] == '-') || (end < member.Length && member[end] == '-');
                for (int i = 1; i < numbers.Length; i++)
                    if (numbers[i - 1] < numbers[i])
                        ports.Ranges.Add((numbers[i - 1], numbers[i], protocols, explicitPorts && numbers.Length == 2 && !twoPorts));
                // Without a protocol the name stays in the text, so a port number in it counts as it does in any other name.
                return explicitPorts ? " " : chain.Value;
            }));
        }
        ports.Rest = string.Join(", ", rest);
        return ports;
    }

    /// <summary>True when no space or other text separates the protocol name from the range.</summary>
    private static bool Touching(string member, int from, int to) => member.AsSpan(from, to - from).Trim("/_-").IsEmpty;

    private static Protocols ProtocolsOf(string names)
    {
        bool Has(string name) => names.Contains(name, StringComparison.OrdinalIgnoreCase);
        var protocols = (Has("tcp") ? Protocols.Tcp : 0) | (Has("udp") ? Protocols.Udp : 0);
        // "ports 20-30" names no protocol, so it may be either.
        return protocols == Protocols.None && !Has("sctp") && !Has("icmp") ? Protocols.Tcp | Protocols.Udp : protocols;
    }

    /// <summary>What each permit rule's service says about the three service checks, and whether it names every TCP or UDP port.
    /// On Palo Alto a named application narrows it, so EveryPort then is false; an unknown application may be any and is left to the caller.</summary>
    internal sealed record ServiceAnswers(ServiceAnswer Admin, ServiceAnswer LateralAndDb, ServiceAnswer Cleartext, bool EveryPort);

    /// <summary>Service answers by rule position. Rulebases repeat the same services, so each combination is read once.</summary>
    internal static Dictionary<int, ServiceAnswers> ReadServices(IEnumerable<PolicyRule> permits, bool paloAlto)
    {
        var known = new Dictionary<(string, string, string), ServiceAnswers>();
        var answers = new Dictionary<int, ServiceAnswers>();
        foreach (var r in permits)
        {
            var key = (r.Get("Service"), paloAlto ? r.Get("Application") : "any", paloAlto ? r.Get("URL Category") : "any");
            if (!known.TryGetValue(key, out var answer))
                known[key] = answer = ReadService(key.Item1, key.Item2, key.Item3, paloAlto);
            answers[r.Position] = answer;
        }
        return answers;
    }

    private static ServiceAnswers ReadService(string service, string application, string category, bool paloAlto)
    {
        bool Unknown(string v) => v.Length == 0 || Eq(v, "unknown");
        service = PlainDigits(service);
        var ports = ReadPorts(service);
        bool anyApplication = Members(application).Any(a => Eq(a, "any"));
        bool everyPort = ports.Every != Protocols.None && (!paloAlto || Eq(application, "any") || Unknown(application));
        if (paloAlto && anyApplication && Members(service).Any(s => Eq(s, "application-default")))
            ports.Every = Protocols.Tcp | Protocols.Udp;
        var text = anyApplication || Unknown(application) ? ports.Rest : $"{ports.Rest}, {application}";
        bool limitedByCategory = !Unknown(category) && !Members(category).Any(c => Eq(c, "any"));

        ServiceAnswer Answer(ServiceCheck check)
        {
            if (check.Names.IsMatch(text))
                return ServiceAnswer.Permitted;
            if (Unknown(application))
                return ServiceAnswer.UnknownApplication;
            if (Unknown(service))
                return ServiceAnswer.UnknownService;
            // A named application decides what the rule permits, however wide its ports are.
            if (!anyApplication)
                return ServiceAnswer.NotPermitted;
            bool Holds((int From, int To, Protocols Protocols, bool Certain) range) =>
                (range.Protocols.HasFlag(Protocols.Tcp) && check.Tcp.Any(p => p >= range.From && p <= range.To)) ||
                (range.Protocols.HasFlag(Protocols.Udp) && check.Udp.Any(p => p >= range.From && p <= range.To));
            bool certain = ports.Ranges.Any(range => range.Certain && Holds(range));
            if (certain && !limitedByCategory)
                return ServiceAnswer.Permitted;
            if (ports.Every != Protocols.None)
                return ServiceAnswer.EveryService;
            return certain ? ServiceAnswer.UrlCategory : ports.Ranges.Any(Holds) ? ServiceAnswer.PossibleRange : ServiceAnswer.NotPermitted;
        }
        return new(Answer(AdminCheck), Answer(LateralAndDbCheck), Answer(CleartextCheck), everyPort);
    }

    /// <summary>Why a rule leaves a service check undecided, or null when its service answers the check.</summary>
    private static string? ServiceGapReason(ServiceAnswer answer) => answer switch
    {
        ServiceAnswer.EveryService => "permits every service or every port of a protocol, which includes these",
        ServiceAnswer.PossibleRange => "has a service name that may stand for a port range with such a port",
        ServiceAnswer.UrlCategory => "permits a port range with such a port, but only for a URL category",
        ServiceAnswer.UnknownApplication => "has no known application in this file",
        ServiceAnswer.UnknownService => "has no known service in this file",
        _ => null
    };

    private static bool Eq(string x, string y) => x.Trim().Equals(y, StringComparison.OrdinalIgnoreCase);
    private static bool Missing(string value) => value.Length == 0 || Eq(value, "none");
    private static bool IsDisabledValue(string value) => new[] { "yes", "true", "1", "disabled", "disable" }.Any(v => Eq(value, v));
    private static bool IsTruthyFlag(string value) => new[] { "yes", "true", "1", "enable", "enabled" }.Any(v => Eq(value, v));
    private static decimal? Counter(string value) => decimal.TryParse(value.Replace(",", ""), NumberStyles.Number, CultureInfo.InvariantCulture, out var number) && number >= 0 ? number : null;

    private static bool HasBroadCidr(string value) =>
        Members(value).Any(m => Network.TryParse(m) is { } net && m.Contains('/') && net.Prefix < 16);

    public static ReviewResult Analyze(PolicyInput input, string site, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        if (input.Vendor == FirewallVendor.Auto)
            throw new ArgumentException("A detected or selected vendor is required.");
        var pa = input.Vendor == FirewallVendor.PaloAlto;
        var rules = input.Rules;
        var notes = new List<string>(input.CoverageNotes);
        notes.AddRange(input.ImportWarnings);
        var srcField = pa ? "Source Address" : "Source";
        var dstField = pa ? "Destination Address" : "Destination";
        var srcZoneField = pa ? "Source Zone" : "From";
        var dstZoneField = pa ? "Destination Zone" : "To";

        bool Disabled(PolicyRule r) => pa ? (r.Fields.ContainsKey("Disabled") ? IsDisabledValue(r.Get("Disabled")) : r.Name.EndsWith("_Disabled", StringComparison.OrdinalIgnoreCase)) : (Eq(r.Get("Status"), "disabled") || Eq(r.Get("Status"), "disable"));
        // A FortiOS rule whose status is blank or unrecognised may be live: it is reviewed as active (missing evidence is never a pass)
        // and still labelled "Unknown status" so the reviewer confirms it on the firewall.
        bool StatusKnown(PolicyRule r) => pa || Disabled(r) || Eq(r.Get("Status"), "enabled") || Eq(r.Get("Status"), "enable");
        bool Active(PolicyRule r) => !Disabled(r);
        string Hit(PolicyRule r) => pa ? (r.Fields.ContainsKey("Rule Usage Hit Count") ? r.Get("Rule Usage Hit Count") : r.Get("Rule Usage Rule Usage")) : r.Get("Hit Count");
        bool Zero(PolicyRule r) => Counter(Hit(r)) == 0 || (pa && Eq(Hit(r), "unused"));
        // A rule whose action was not exported may permit traffic, so the permit checks review it (missing evidence is never a pass).
        bool Accept(PolicyRule r) => Eq(r.Get("Action"), "allow") || Eq(r.Get("Action"), "accept") || Eq(r.Get("Action"), "unknown");
        bool Source(PolicyRule r) => Eq(r.Get(srcField), pa ? "any" : "all") || Eq(r.Get(srcField), "any") || Eq(r.Get(srcField), "all") || Eq(r.Get(srcField), "0.0.0.0/0") || Eq(r.Get(srcField), "::/0");
        bool Destination(PolicyRule r) => (Eq(r.Get(dstField), pa ? "any" : "all") || Eq(r.Get(dstField), "any") || Eq(r.Get(dstField), "all") || Eq(r.Get(dstField), "0.0.0.0/0") || Eq(r.Get(dstField), "::/0")) && (!pa || (Eq(r.Get("Application"), "any") && Eq(r.Get("URL Category"), "any")));
        // The services of the permit rules, read once per rule for tables, risk, findings and alerts.
        var services = ReadServices(rules.Where(r => Active(r) && Accept(r)), pa);
        bool EveryPort(PolicyRule r) => services.GetValueOrDefault(r.Position)?.EveryPort ?? false;
        bool Service(PolicyRule r) => (Eq(r.Get("Service"), "any") || Eq(r.Get("Service"), "all") || EveryPort(r) || (pa && Eq(r.Get("Service"), "application-default"))) && (!pa || (Eq(r.Get("Application"), "any") && Eq(r.Get("URL Category"), "any")));
        bool Profile(PolicyRule r) => Accept(r) && (pa ? Missing(r.Get("Profile")) : (Missing(r.Get("Security Profiles")) || r.Get("Security Profiles").Contains("no-inspection", StringComparison.OrdinalIgnoreCase)));
        bool Logs(PolicyRule r) => pa ? Missing(r.Get("Options")) || Eq(r.Get("Log At Session End"), "no") : Missing(r.Get("Log")) || Eq(r.Get("Log"), "disable") || Eq(r.Get("Log"), "disabled") || Eq(r.Get("Log"), "utm");
        bool Tags(PolicyRule r) => pa && Eq(r.Get("Tags"), "none");
        bool ZoneAny(PolicyRule r) => Accept(r) && (Eq(r.Get(srcZoneField), "any") || Eq(r.Get(srcZoneField), "all") || Eq(r.Get(dstZoneField), "any") || Eq(r.Get(dstZoneField), "all"));
        bool Negated(PolicyRule r) => Accept(r) && (IsTruthyFlag(r.Get("Negate Source")) || IsTruthyFlag(r.Get("Negate Destination")));
        bool BroadSubnet(PolicyRule r) => Accept(r) && (HasBroadCidr(r.Get(srcField)) || HasBroadCidr(r.Get(dstField)));
        bool QuadAny(PolicyRule r) => Accept(r) && Source(r) && Destination(r) && Service(r);
        ServiceAnswer AdminService(PolicyRule r) => services.GetValueOrDefault(r.Position)?.Admin ?? ServiceAnswer.NotPermitted;
        ServiceAnswer LateralDbService(PolicyRule r) => services.GetValueOrDefault(r.Position)?.LateralAndDb ?? ServiceAnswer.NotPermitted;
        ServiceAnswer CleartextService(PolicyRule r) => services.GetValueOrDefault(r.Position)?.Cleartext ?? ServiceAnswer.NotPermitted;
        bool HighRaw(PolicyRule r) => Accept(r) && (Source(r) || Destination(r) || Service(r) || Profile(r) || CleartextService(r) == ServiceAnswer.Permitted || LateralDbService(r) == ServiceAnswer.Permitted);
        bool MediumRaw(PolicyRule r) => Zero(r) || Logs(r) || Tags(r) || Negated(r) || AdminService(r) == ServiceAnswer.Permitted;
        // Risk level is read for the risk tables, the risk column and the findings; work it out once per rule.
        var levels = new Dictionary<int, int>();
        int Level(PolicyRule r)
        {
            if (!levels.TryGetValue(r.Position, out var level))
                levels[r.Position] = level = HighRaw(r) ? 2 : MediumRaw(r) ? 1 : 0;
            return level;
        }
        bool High(PolicyRule r) => Level(r) == 2;
        bool Medium(PolicyRule r) => Level(r) == 1;

        var disabled = rules.Where(Disabled).ToList();
        var active = rules.Where(Active).ToList();
        var zero = active.Where(Zero).ToList();
        var hit = active.Where(r => Counter(Hit(r)) > 0).ToList();

        var tables = new Dictionary<string, List<PolicyRule>>
        {
            { "Master Sheet", rules },
            { "Disabled Rules", disabled },
            { "Active Rules", active },
            { "Zero Hit Rules", zero },
            { "Active Hit Rules", hit },
            { "Source Any Rules", active.Where(r => Accept(r) && Source(r)).ToList() },
            { "Destination Any Rules", active.Where(r => Accept(r) && Destination(r)).ToList() },
            { "Service Any Rules", active.Where(r => Accept(r) && Service(r)).ToList() },
            { "Profile None", active.Where(r => Accept(r) && Profile(r)).ToList() },
            { "Logs None", active.Where(Logs).ToList() },
            { "Tags None", active.Where(r => Accept(r) && Tags(r)).ToList() }
        };

        var metrics = new Dictionary<string, int>
        {
            { "total_rules", rules.Count },
            { "disabled_rules", disabled.Count },
            { "active_rules", active.Count },
            { "zero_hit_rules", zero.Count },
            { "active_hit_rules", hit.Count },
            { "source_any", tables["Source Any Rules"].Count },
            { "destination_any", tables["Destination Any Rules"].Count },
            { "service_any", tables["Service Any Rules"].Count },
            { "profile_issue", tables["Profile None"].Count },
            { "logs_none", tables["Logs None"].Count },
            { "tags_none", tables["Tags None"].Count }
        };

        var adminRules = active.Where(r => AdminService(r) == ServiceAnswer.Permitted).ToList();
        var cleartextRules = active.Where(r => CleartextService(r) == ServiceAnswer.Permitted).ToList();
        var valid = active.Where(r => Accept(r) && r.Get(srcField) != "" && !Eq(r.Get(srcField), "any") && !Eq(r.Get(srcField), "all") && r.Get(dstField) != "" && !Eq(r.Get(dstField), "any") && !Eq(r.Get(dstField), "all")).ToList();
        var reverse = valid.GroupBy(r => (r.Get(srcField), r.Get(dstField), r.Get("Service"))).ToDictionary(g => g.Key, g => g.Select(r => r.Name).ToHashSet());
        bool HasReverse(PolicyRule r) => reverse.TryGetValue((r.Get(dstField), r.Get(srcField), r.Get("Service")), out var names) && names.Any(n => n != r.Name);
        var bidirRules = zero.Where(HasReverse).ToList();
        var undocRules = active.Where(r => Eq(r.Get("NIST Documented"), "no") || (!r.Fields.ContainsKey("NIST Documented") && r.Fields.ContainsKey("Description") && r.Get("Description") == "")).ToList();

        if (pa)
        {
            tables["Admin Ports"] = adminRules;
            tables["Cleartext Protocols"] = cleartextRules;
            tables["Bi-Directional Duplicates"] = bidirRules;
            tables["NIST Violations"] = active.Where(r => Eq(r.Get("NIST Documented"), "no")).ToList();
            metrics["admin_ports"] = tables["Admin Ports"].Count;
            metrics["cleartext_ports"] = tables["Cleartext Protocols"].Count;
            metrics["bidirectional_rules"] = tables["Bi-Directional Duplicates"].Count;
            metrics["undocumented_rules"] = tables["NIST Violations"].Count;
        }
        else
        {
            tables["Admin Ports"] = adminRules;
            tables["Cleartext Protocols"] = cleartextRules;
            tables["Bi-Directional Duplicates"] = bidirRules;
            tables["Undocumented Rules"] = undocRules;
        }

        var shadowByMap = ShadowedByMap(active, pa, token);
        tables["Shadowed Rules"] = active.Where(r => shadowByMap.ContainsKey(r.Position)).ToList();
        metrics["shadowed_rules"] = tables["Shadowed Rules"].Count;

        // Enterprise Extended Security Tables
        var quadAnyRules = active.Where(QuadAny).ToList();
        var lateralDbRules = active.Where(r => LateralDbService(r) == ServiceAnswer.Permitted).ToList();
        var zoneAnyRules = active.Where(ZoneAny).ToList();
        var negatedRules = active.Where(Negated).ToList();
        var broadSubnetRules = active.Where(BroadSubnet).ToList();
        var appBypassRules = active.Where(r => Accept(r) && ((pa && Eq(r.Get("Application"), "any")) || Eq(r.Get("Service"), "any") || Eq(r.Get("Service"), "all") || (!pa && EveryPort(r)))).ToList();

        tables["Quad-Any Rules"] = quadAnyRules;
        tables["Lateral & DB Ports"] = lateralDbRules;
        tables["Zone Any Rules"] = zoneAnyRules;
        tables["Negated Rules"] = negatedRules;
        tables["Broad Subnet Rules"] = broadSubnetRules;
        tables["App-ID Bypass"] = appBypassRules;

        var high = active.Where(High).ToList();
        var med = active.Where(Medium).ToList();
        var low = active.Where(r => !High(r) && !Medium(r)).ToList();
        tables["High Risk"] = high;
        tables["Medium Risk"] = med;
        tables["Low Risk"] = low;
        metrics["high_risk"] = high.Count;
        metrics["medium_risk"] = med.Count;
        metrics["low_risk"] = low.Count;

        var risk = rules.ToDictionary(r => r.Position, r => Disabled(r) ? "Disabled" : !StatusKnown(r) ? "Unknown status" : High(r) ? "High" : Medium(r) ? "Medium" : "Low");

        var missingCounters = active.Where(r => !Zero(r) && Counter(Hit(r)) is null).ToList();
        var unknown = missingCounters.Count;
        // What could hide a reverse-direction match: a reverse rule without a counter, or an unused rule (or its counterpart) with an unknown selector.
        var uncountedReverse = missingCounters.Where(HasReverse).ToList();
        bool UnknownSelector(PolicyRule r) => new[] { r.Get(srcField), r.Get(dstField), r.Get("Service") }.Any(v => v.Length == 0 || Eq(v, "unknown"));
        var maybeUnused = active.Where(r => Zero(r) || Counter(Hit(r)) is null).ToList();
        bool reverseUnknown = valid.Count > 0 && active.Count > 1 && (maybeUnused.Any(UnknownSelector) || (maybeUnused.Count > 0 && valid.Any(UnknownSelector)));
        if (unknown > 0)
            notes.Add($"Hit counters missing for {unknown} active rules; these were not labeled zero-hit.");
        var unknownStatus = rules.Count(r => !StatusKnown(r));
        if (unknownStatus > 0)
            notes.Add($"{unknownStatus} policies have an unrecognized status; they were reviewed as active so their access is not left out. Confirm their status on the firewall.");
        notes.Add("Shadow checks require input in evaluation order within one rulebase. All exported selectors must be covered by one earlier terminal rule. Unresolved groups, absent optional selectors and inherited rule ordering require manual review.");

        var bidirSet = bidirRules.Select(r => r.Position).ToHashSet();
        var ruleFindings = BuildRuleFindings(rules, pa, Disabled, Active, Accept, QuadAny, Source, Destination, Service, Profile, Logs, Tags, Zero, ZoneAny, Negated, BroadSubnet, AdminService, LateralDbService, CleartextService, shadowByMap, bidirSet);

        var report = new ReviewResult(site, input.Vendor, rules, metrics, tables, risk, notes, input.Nist, input.Cis);
        var compliance = Compliance.Evaluate(report);
        var alerts = BuildAlerts(report, active, missingCounters, uncountedReverse, reverseUnknown, AdminService, LateralDbService, CleartextService, EveryPort);
        var scorecard = BuildScorecard(report, active, unknown);
        return report with
        {
            Compliance = compliance,
            Alerts = alerts,
            Scorecard = scorecard,
            RuleFindings = ruleFindings,
            ShadowedBy = shadowByMap.ToDictionary(kv => kv.Key, kv => kv.Value.Position)
        };
    }

    private static Dictionary<int, List<string>> BuildRuleFindings(
        List<PolicyRule> rules,
        bool pa,
        Func<PolicyRule, bool> disabled,
        Func<PolicyRule, bool> active,
        Func<PolicyRule, bool> accept,
        Func<PolicyRule, bool> quadAny,
        Func<PolicyRule, bool> source,
        Func<PolicyRule, bool> destination,
        Func<PolicyRule, bool> service,
        Func<PolicyRule, bool> profile,
        Func<PolicyRule, bool> logs,
        Func<PolicyRule, bool> tags,
        Func<PolicyRule, bool> zero,
        Func<PolicyRule, bool> zoneAny,
        Func<PolicyRule, bool> negated,
        Func<PolicyRule, bool> broadSubnet,
        Func<PolicyRule, ServiceAnswer> adminService,
        Func<PolicyRule, ServiceAnswer> lateralDbService,
        Func<PolicyRule, ServiceAnswer> cleartextService,
        Dictionary<int, PolicyRule> shadowByMap,
        HashSet<int> bidir)
    {
        var map = new Dictionary<int, List<string>>();
        foreach (var r in rules)
        {
            var findings = new List<string>();
            if (disabled(r))
            {
                findings.Add("[INFO] Policy is currently DISABLED. Verify whether this rule is obsolete and remove it during change maintenance.");
                map[r.Position] = findings;
                continue;
            }
            if (!active(r))
            {
                findings.Add("[WARNING] Unrecognized policy status value; verify export integrity.");
                map[r.Position] = findings;
                continue;
            }
            if (quadAny(r))
                findings.Add("[CRITICAL] Quad-Any Permit Rule: Source, Destination, and Service are all unrestricted (any/all). Immediate segmentation required.");
            if (accept(r) && source(r))
                findings.Add("[HIGH] Unrestricted Source Address (any/all): Permits traffic from any IP address. Scope to explicit host/subnet objects.");
            if (accept(r) && destination(r))
                findings.Add("[HIGH] Unrestricted Destination Address (any/all): Permits traffic to any target IP without Layer-7 restriction.");
            if (accept(r) && service(r))
                findings.Add("[HIGH] Unrestricted Service / Ports: Permits all ports, every port of TCP or UDP, or unpinned application-default with Application = any.");
            if (profile(r))
                findings.Add("[HIGH] Missing Threat Inspection Profile: Permit policy lacks AV, IPS, Anti-Spyware, or Deep Inspection profiles.");
            var svc = ServiceText(r, pa);
            if (cleartextService(r) == ServiceAnswer.Permitted)
                findings.Add($"[HIGH] Cleartext Protocol Permitted ({svc}): Unencrypted credentials/payloads exposed; migrate to TLS/SSH.");
            if (lateralDbService(r) == ServiceAnswer.Permitted)
                findings.Add($"[HIGH] Infrastructure / Database / SMB Exposure ({svc}): High-risk lateral movement or database port permitted.");
            if (adminService(r) == ServiceAnswer.Permitted)
                findings.Add($"[MEDIUM] Administrative Port Permitted ({svc}): Restrict management traffic to bastion/jump hosts with MFA.");
            // The alerts name this rule as the reason they cannot pass, so the rule itself must not read as clean.
            if (!service(r) && new[] { adminService(r), lateralDbService(r), cleartextService(r) }.Select(ServiceGapReason).FirstOrDefault(reason => reason is not null) is { } gap)
                findings.Add($"[INFO] Service Exposure Not Determined ({svc}): the rule {gap}; check which administrative, database or cleartext services it permits.");
            if (zoneAny(r))
                findings.Add("[MEDIUM] Any-Zone Selector: Source or Destination Zone is 'any'/'all', bypassing zone boundary enforcement.");
            if (negated(r))
                findings.Add("[MEDIUM] Negated Address Selector: Rule permits 'everything EXCEPT' the specified object, creating broad unintended access.");
            if (broadSubnet(r))
                findings.Add("[MEDIUM] Broad CIDR Supernet (< /16): Overly large network prefix used; narrow to specific VLAN/subnet CIDRs.");
            if (shadowByMap.TryGetValue(r.Position, out var covering))
            {
                bool sameAction = accept(r) == accept(covering);
                findings.Add(sameAction
                    ? $"[MEDIUM] Redundant / Shadowed Policy: Completely covered by earlier rule #{covering.Position} '{covering.Name}' (Action: {covering.Get("Action")})."
                    : $"[HIGH] Conflict Shadowing: Action '{r.Get("Action")}' is overridden by earlier rule #{covering.Position} '{covering.Name}' (Action: {covering.Get("Action")}).");
                // Without negation columns the earlier rule might exclude these addresses rather than cover them.
                if (Eq(covering.Get("Negate Source"), "unknown") || Eq(covering.Get("Negate Destination"), "unknown"))
                    findings.Add($"[INFO] Negation not exported: confirm that rule #{covering.Position} does not negate its source or destination before removing this rule.");
            }
            if (bidir.Contains(r.Position))
                findings.Add("[MEDIUM] Bi-Directional Duplicate Candidate: Unused reverse-path rule mirrors an existing policy.");
            if (zero(r))
                findings.Add("[MEDIUM] Zero-Hit / Unused Policy: 0 matching sessions recorded; validate business need with rule owner.");
            if (logs(r))
                findings.Add(LoggingFinding(r, pa));
            if (accept(r) && tags(r))
                findings.Add("[LOW] Missing Governance Tags: Assign zone/application/compliance tags for policy lifecycle management.");
            if (Eq(r.Get("NIST Documented"), "no") || (r.Fields.ContainsKey("Description") && r.Get("Description") == ""))
                findings.Add("[LOW] Missing Business Justification: Populate Description with change ticket ID, owner, and review date.");
            if (findings.Count == 0)
                findings.Add("No finding in the policy fields evaluated.");
            map[r.Position] = findings;
        }
        return map;
    }

    // Names what the logging fields actually show instead of always saying "disabled".
    private static string LoggingFinding(PolicyRule r, bool pa)
    {
        if (pa)
            return Eq(r.Get("Log At Session End"), "no")
                ? "[MEDIUM] Session Logging Disabled: log-at-session-end is turned off, so completed sessions for this rule are not logged."
                : "[MEDIUM] No Log Forwarding Profile: sessions are logged on the firewall only and are not forwarded to a log collector or SIEM.";
        var log = r.Get("Log");
        return Eq(log, "utm")
            ? "[MEDIUM] Security-Event Logging Only (logtraffic utm): permitted sessions without a security event are not logged; CIS benchmarks recommend logtraffic all."
            : "[MEDIUM] Session Logging Disabled (logtraffic disable or not set): this rule's sessions are not logged.";
    }

    private static List<SecurityAlert> BuildAlerts(ReviewResult report, List<PolicyRule> active, List<PolicyRule> missingCounters,
        List<PolicyRule> uncountedReverse, bool reverseUnknown,
        Func<PolicyRule, ServiceAnswer> adminService, Func<PolicyRule, ServiceAnswer> lateralDbService, Func<PolicyRule, ServiceAnswer> cleartextService,
        Func<PolicyRule, bool> everyPort)
    {
        int unknownHits = missingCounters.Count;
        bool pa = report.Vendor == FirewallVendor.PaloAlto;
        var permit = active.Where(r => Eq(r.Get("Action"), "allow") || Eq(r.Get("Action"), "accept") || Eq(r.Get("Action"), "unknown")).ToList();
        string FormatRules(IEnumerable<PolicyRule> rows)
        {
            var list = rows.Select(r => $"#{r.Position} {r.Name}").ToList();
            return list.Count == 0 ? "None" : list.Count <= 15 ? string.Join(", ", list) : string.Join(", ", list.Take(15)) + $" (+{list.Count - 15} more)";
        }

        // Why nothing was flagged although a rule may permit such a service; empty when the file answers the check.
        string ServiceGap(List<PolicyRule> flagged, Func<PolicyRule, ServiceAnswer> answer) => flagged.Count > 0 ? "" :
            string.Join("", permit.Select(r => (Rule: r, Reason: ServiceGapReason(answer(r)))).Where(x => x.Reason is not null)
                .GroupBy(x => x.Reason, x => x.Rule).Select(g => $" Not a pass, a permit rule {g.Key}: {FormatRules(g)}."));
        // Without an active rule there is no usage to judge, which is not the same as every rule being in use.
        const string NoActiveRule = " Not a pass: there is no active rule to judge.";
        var noActive = active.Count == 0 ? NoActiveRule : "";

        // Palo Alto: Application and URL Category narrow the any checks and name the real ports behind
        // application-default. When an export lacks them, a clean result would be a guess, so it is a gap instead.
        bool Unknown(string v) => v.Length == 0 || Eq(v, "unknown");
        bool AnyValue(string v) => Eq(v, "any") || Eq(v, "all") || Eq(v, "0.0.0.0/0") || Eq(v, "::/0");
        bool OpenOrUnknown(string v) => Eq(v, "any") || Unknown(v);
        bool AppUrlGap(PolicyRule r) => pa && OpenOrUnknown(r.Get("Application")) && OpenOrUnknown(r.Get("URL Category")) &&
            (Unknown(r.Get("Application")) || Unknown(r.Get("URL Category")));
        bool ServiceOpen(PolicyRule r) => AnyValue(r.Get("Service")) || everyPort(r) || (pa && Eq(r.Get("Service"), "application-default"));
        var srcField = pa ? "Source Address" : "Source";
        var dstField = pa ? "Destination Address" : "Destination";
        // An unknown source, destination or service could be any; a blank or missing cell is a gap, not a narrow rule.
        bool OpenOrUnknownSelector(string v) => AnyValue(v) || Unknown(v);
        bool SelectorGap(PolicyRule r) => Unknown(r.Get(srcField)) || Unknown(r.Get(dstField)) || Unknown(r.Get("Service"));
        var srcGap = permit.Any(r => Unknown(r.Get(srcField)));
        var dstGap = permit.Any(r => (AppUrlGap(r) && AnyValue(r.Get(dstField))) || Unknown(r.Get(dstField)));
        var svcGap = permit.Any(r => (AppUrlGap(r) && ServiceOpen(r)) || Unknown(r.Get("Service")));
        var quadGap = permit.Any(r => OpenOrUnknownSelector(r.Get(srcField)) && OpenOrUnknownSelector(r.Get(dstField))
            && (ServiceOpen(r) || Unknown(r.Get("Service"))) && (SelectorGap(r) || AppUrlGap(r)));
        var appGap = pa && permit.Any(r => Unknown(r.Get("Application")));
        var zoneGap = permit.Any(r => Unknown(r.Get(pa ? "Source Zone" : "From")) || Unknown(r.Get(pa ? "Destination Zone" : "To")));
        var negateGap = pa && permit.Any(r => Unknown(r.Get("Negate Source")) || Unknown(r.Get("Negate Destination")));
        // A rule with an unknown selector cannot be checked for shadowing, so a clean result would be a guess.
        string[] shadowSelectors = pa
            ? ["Source Zone", "Source Address", "Destination Zone", "Destination Address", "Application", "Service", "URL Category"]
            : ["From", "Source", "To", "Destination", "Service"];
        // Neither can a rule with a line that was not read: it may cover others, or hold a condition that says it does not.
        var unreadRules = active.Where(r => Eq(r.Get("Unsupported Constraints"), "unknown")).ToList();
        var shadowGap = unreadRules.Count > 0 || active.Any(r => shadowSelectors.Any(c => Unknown(r.Get(c))));

        var alerts = new List<SecurityAlert>();
        void AddRuleAlert(string id, string severity, string category, string title, List<PolicyRule> flagged, string observation, string impact, string recommendation, string cli, string dataPoints, bool needsEvidence = false)
        {
            var status = flagged.Count > 0 ? "Triggered" : needsEvidence ? "Needs evidence" : "Pass";
            alerts.Add(new(id, severity, category, title, status, flagged.Count, FormatRules(flagged), observation, impact, recommendation, cli, dataPoints)
            {
                AffectedPositions = flagged.Select(r => r.Position).ToArray()
            });
        }

        var quad = report.Tables["Quad-Any Rules"];
        AddRuleAlert("ALT-NET-001", "Critical", "Access scope", "Permit rule with broad source, destination and service", quad,
            $"Rules matching broad source, destination and service checks: {quad.Count}.",
            "The captured selectors may permit a wider range of connections than the rule owner intended.",
            "Confirm the intended endpoints, zones and services with the owner before narrowing the rule.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Source Address, Destination Address, Service, Application, Action",
            quadGap);

        var srcAny = report.Tables["Source Any Rules"];
        AddRuleAlert("ALT-NET-002", "High", "Access scope", "Any source address", srcAny,
            $"Permit rules with a wildcard source address: {srcAny.Count}.",
            "Source address alone does not limit which clients can match the rule.",
            "Compare the allowed source range with the approved client networks and user constraints.",
            pa ? "set cli config-output-format default -> configure -> show rulebase security" : "show full-configuration firewall policy",
            pa ? "Source Address, Action" : "Source (srcaddr), Action",
            srcGap);

        var dstAny = report.Tables["Destination Any Rules"];
        AddRuleAlert("ALT-NET-003", "High", "Access scope", "Any destination address", dstAny,
            $"Permit rules matching the broad destination check: {dstAny.Count}.",
            "Traffic can match destinations outside the intended server set within the rule’s other constraints.",
            "Check the destination objects and application restrictions against the approved service.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            pa ? "Destination Address, Application, URL Category" : "Destination (dstaddr), Action",
            dstGap);

        var svcAny = report.Tables["Service Any Rules"];
        AddRuleAlert("ALT-NET-004", "High", "Access scope", "Broad service selector", svcAny,
            $"Permit rules matching the broad service check: {svcAny.Count}.",
            "A broad service selector can admit services beyond those required by the application.",
            "Document the required applications and service ports, then compare them with the rule.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Service, Application, Action",
            svcGap);

        var admin = report.Tables["Admin Ports"];
        var adminGap = ServiceGap(admin, adminService);
        AddRuleAlert("ALT-NET-005", "High", "Service exposure", "Administrative service permitted", admin,
            $"Permit rules referencing management services or associated ports: {admin.Count}.{adminGap}",
            "Management services can be reachable from unintended clients when source and zone restrictions are too broad.",
            "Check the source networks, bastion hosts and authentication controls for each match.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            pa ? "Service and Application (22, 3389, 5900, 5985, 5986, 8443, ssh, rdp, winrm, vnc)" : "Service (22, 3389, 5900, 5985, 5986, 8443, ssh, rdp, winrm, vnc)",
            adminGap.Length > 0);

        var latDb = report.Tables["Lateral & DB Ports"];
        var latDbGap = ServiceGap(latDb, lateralDbService);
        AddRuleAlert("ALT-NET-006", "High", "Service exposure", "Database or infrastructure service permitted", latDb,
            $"Permit rules referencing database, file-sharing or infrastructure services: {latDb.Count}.{latDbGap}",
            "Access from an unintended network can expose data or administrative interfaces.",
            "Verify the initiating application, destination server and approved service for each rule.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            pa ? "Service and Application (SMB/445, RPC/135, NetBIOS, LDAP/389, MSSQL, MySQL, PostgreSQL, Oracle, Redis, NFS)" : "Service (SMB/445, RPC/135, NetBIOS, LDAP/389, MSSQL, MySQL, PostgreSQL, Oracle, Redis, NFS)",
            latDbGap.Length > 0);

        var zoneAny = report.Tables["Zone Any Rules"];
        AddRuleAlert("ALT-NET-007", "High", "Access scope", "Wildcard zone or interface", zoneAny,
            $"Permit rules with a wildcard zone or interface: {zoneAny.Count}.",
            "The rule can match additional traffic as interfaces or zone memberships change.",
            "Confirm which ingress and egress zones the application needs.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            pa ? "Source Zone, Destination Zone" : "From (srcintf), To (dstintf)",
            zoneGap);

        var negated = report.Tables["Negated Rules"];
        AddRuleAlert("ALT-NET-008", "High", "Access scope", "Negated address match", negated,
            $"Permit rules that invert an address match: {negated.Count}.",
            "Excluding an address object can leave a broader matching set than listing the intended networks.",
            "Check the excluded members and the other selectors against the intended traffic.",
            pa ? "configure -> show rulebase security" : "show full-configuration firewall policy",
            "Negate Source (srcaddr-negate), Negate Destination (dstaddr-negate)",
            negateGap);

        var profNone = report.Tables["Profile None"];
        var profUnknown = permit.Any(r => Eq(r.Get(pa ? "Profile" : "Security Profiles"), "unknown"));
        AddRuleAlert("ALT-THR-001", "High", "Traffic inspection", "Inspection profile missing or excluded", profNone,
            $"Permit rules matching the missing profile or no-inspection check: {profNone.Count}.",
            "Some permitted traffic may lack the inspection expected for that application.",
            "Check the effective profile group and the reason for any inspection exception.",
            pa ? "configure -> show rulebase security" : "show full-configuration firewall policy",
            pa ? "Profile (profile-setting)" : "Security Profiles (utm-status, av-profile, ips-sensor, webfilter-profile)",
            profUnknown);

        var clear = report.Tables["Cleartext Protocols"];
        var clearGap = ServiceGap(clear, cleartextService);
        AddRuleAlert("ALT-THR-002", "High", "Service exposure", "Potential cleartext service", clear,
            $"Permit rules referencing services or ports associated with cleartext traffic: {clear.Count}.{clearGap}",
            "Port and service names alone cannot establish whether a session used encryption.",
            "Verify the protocol version and encryption in traffic evidence before changing the rule.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            pa ? "Service and Application (http, ftp, telnet, tftp, pop3, imap, snmp, ports 21, 23, 69, 80, 110, 143, 161)" : "Service (http, ftp, telnet, tftp, pop3, imap, snmp, ports 21, 23, 69, 80, 110, 143, 161)",
            clearGap.Length > 0);

        var appBypass = report.Tables["App-ID Bypass"];
        AddRuleAlert("ALT-THR-003", "Medium", "Traffic inspection", "Broad application or service match", appBypass,
            $"Permit rules with a wildcard application or service: {appBypass.Count}.",
            "The exported selectors may permit applications beyond the intended set.",
            "Review the allowed applications, service objects and any application-control profile.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Application, Service",
            appGap);

        var shadow = report.Tables["Shadowed Rules"];
        AddRuleAlert("ALT-HYG-001", "Medium", "Rule lifecycle", "Possible rule shadowing", shadow,
            $"Rules whose exported selectors are covered by an earlier terminal rule: {shadow.Count}.{(shadow.Count == 0 && unreadRules.Count > 0 ? $" Not a pass, a rule could not be read completely: {FormatRules(unreadRules)}." : "")}",
            "An earlier match can change the effective action or prevent a later rule from matching.",
            "Verify the rulebase scope, evaluation order and resolved objects on the target firewall.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Evaluation order, Zones, Source, Destination, Service, Application, Action",
            shadowGap);

        var bidir = report.Tables["Bi-Directional Duplicates"];
        var bidirGap = bidir.Count > 0 ? "" : noActive +
            (uncountedReverse.Count > 0 ? $" Not a pass, a rule with a reverse match has no usable hit counter: {FormatRules(uncountedReverse)}." : "") +
            (reverseUnknown ? " Not a pass: a rule with an unknown source, destination or service could be a reverse match." : "");
        AddRuleAlert("ALT-HYG-002", "Medium", "Rule lifecycle", "Zero-hit reverse-direction candidate", bidir,
            $"Zero-hit rules with a reverse address match and the same service: {bidir.Count}.{bidirGap}",
            "A reverse rule can authorize new sessions in the opposite direction.",
            "Confirm whether reverse initiation is required and check the counter observation period.",
            pa ? "show rule-hit-count vsys vsys-name vsys1 rule-base security rules all" : "diagnose firewall iprope show 100004",
            "Source, Destination, Service, Hit Count",
            bidirGap.Length > 0);

        var zero = report.Tables["Zero Hit Rules"];
        AddRuleAlert("ALT-HYG-003", "Medium", "Rule lifecycle", "Active rule with zero recorded hits", zero,
            unknownHits > 0 ? $"{zero.Count} zero-hit rule(s) identified ({unknownHits} active rules missing hit counter telemetry)." : $"{zero.Count} active rule(s) have 0 recorded hits.{noActive}",
            "A zero counter can reflect a recent reset or infrequent traffic.",
            "Check the collection window, counter resets and business owner before retiring a rule.",
            pa ? "show rule-hit-count vsys vsys-name vsys1 rule-base security rules all" : "diagnose firewall iprope show 100004",
            pa ? "Rule Usage Hit Count, Last Hit Date" : "Hit Count",
            active.Count == 0 || (unknownHits > 0 && zero.Count == 0));

        var undoc = pa ? report.Tables["NIST Violations"] : report.Tables["Undocumented Rules"];
        var undocMissing = active.All(r => !r.Fields.ContainsKey("NIST Documented") && !r.Fields.ContainsKey("Description"));
        // "unknown" is what the import writes when the file does not show whether there is a description.
        var undocUnread = active.Where(r => !r.Fields.ContainsKey("NIST Documented") && Eq(r.Get("Description"), "unknown")).ToList();
        AddRuleAlert("ALT-HYG-004", "Medium", "Rule lifecycle", "Rule documentation missing", undoc,
            $"Rules flagged by the description or documentation field: {undoc.Count}.{(undoc.Count == 0 && undocUnread.Count > 0 ? $" Not a pass, the description of a rule is not known: {FormatRules(undocUnread)}." : "")}",
            "Reviewers may lack the business context to approve continued access.",
            "Record the owner, business purpose and change reference where available.",
            pa ? "configure -> show rulebase security" : "show full-configuration firewall policy",
            "Description / Comments / NIST Documented",
            undocMissing || undocUnread.Count > 0);

        var broad = report.Tables["Broad Subnet Rules"];
        AddRuleAlert("ALT-HYG-005", "Low", "Access scope", "Broad network prefix", broad,
            $"Permit rules with a source or destination prefix shorter than /16: {broad.Count}.",
            "A broad prefix may include networks outside the intended scope.",
            "Confirm the address family, prefix and intended networks with the rule owner.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Source Address, Destination Address CIDR prefixes",
            permit.Any(r => Unknown(r.Get(srcField)) || Unknown(r.Get(dstField))));

        var logsNone = report.Tables["Logs None"];
        var logsUnknown = active.Any(r => Eq(r.Get(pa ? "Options" : "Log"), "unknown"));
        AddRuleAlert("ALT-LOG-001", "Medium", "Logging", "Limited policy logging evidence", logsNone,
            $"Rules matching the logging check for the exported vendor fields: {logsNone.Count}.",
            "Limited session records can make it harder to trace connections during a review.",
            "Verify session logging and forwarding separately against the intended logging policy.",
            pa ? "configure -> show shared log-settings" : "show full-configuration log syslogd setting",
            pa ? "Options (log-setting), Log At Session End (log-end)" : "Log (logtraffic: all, utm or disable)",
            logsUnknown);

        // Device Hardening & Control Plane Alert
        var cisFails = report.Cis?.Where(kv => kv.Value.Status == "Fail").Select(kv => $"{kv.Value.Desc} ({kv.Value.Value})").ToList() ?? [];
        var cisUnknowns = report.Cis is not { Count: > 0 } || report.Cis.Values.Any(v => v.Status == "Unknown");
        if (report.Nist?.GetValueOrDefault("insecure_mgt_profiles") is IEnumerable<string> badMgmt)
        {
            var badList = badMgmt.ToList();
            if (badList.Count > 0)
                cisFails.Add("Cleartext Management Profiles: " + string.Join(", ", badList));
        }
        if (report.Nist?.TryGetValue("default_deny_enforced", out var defDeny) == true && defDeny is false)
            cisFails.Add("Explicit Default-Deny Cleanup Policy Not Enforced");
        if (report.Nist?.TryGetValue("snmp_security", out var snmp) == true && snmp?.ToString()?.StartsWith("Fail", StringComparison.OrdinalIgnoreCase) == true)
            cisFails.Add(snmp.ToString()!);

        alerts.Add(new(
            "ALT-DEV-001",
            "High",
            "Device hardening",
            "Device configuration baseline",
            cisFails.Count > 0 ? "Triggered" : cisUnknowns ? "Needs evidence" : "Pass",
            cisFails.Count,
            cisFails.Count > 0 ? string.Join("; ", cisFails) : cisUnknowns ? "Device configuration sections not captured in policy table" : "All captured device hardening checks passed",
            cisFails.Count > 0 ? $"{cisFails.Count} device control-plane hardening issue(s) detected: {string.Join("; ", cisFails)}." : cisUnknowns ? "Device management, password policy, and zone protection settings require full CLI configuration backup." : "Idle timeout, login banner, password complexity, management ACLs, and zone protection meet baseline.",
            "Weak management plane settings expose the firewall appliance itself to administrative takeover, brute-force, or DoS exhaustion.",
            "Enforce <=10m idle timeout, >=12-char password complexity, legal login banner, trusted-host management ACLs, disable HTTP/Telnet, enforce SNMPv3, and enable Untrust Zone/DoS flood protection.",
            pa ? "configure -> show mgt-config / show network profiles interface-management-profile / show zone" : "show full-configuration system global / system password-policy / system admin / system interface / firewall DoS-policy",
            "mgt-config / system global, password-policy, system admin trusthosts, interface-management-profile, zone-protection / DoS-policy"));

        var disabled = report.Tables["Disabled Rules"];
        AddRuleAlert("ALT-HYG-006", "Low", "Rule lifecycle", "Disabled rule retained in configuration", disabled,
            $"Disabled policies retained in the imported rulebase: {disabled.Count}.",
            "A retained rule may still have an approved rollback or seasonal purpose.",
            "Confirm the owner and retention reason before scheduling removal.",
            pa ? "show running security-policy" : "show full-configuration firewall policy",
            "Policy name, disabled flag or status, rule position");

        alerts.Add(new("ALT-EVD-001", "Medium", "Evidence quality", "Rule usage counter unavailable",
            unknownHits > 0 || active.Count == 0 ? "Needs evidence" : "Pass", unknownHits, FormatRules(missingCounters),
            $"Active policies without an interpretable usage counter: {unknownHits}.{noActive}",
            "Usage-based cleanup decisions need a counter and an observation window.",
            "Collect scoped rule usage with the capture time and counter reset history.",
            pa ? "show rule-hit-count vsys vsys-name vsys1 rule-base security rules all" : "Export policy hit counters for the relevant VDOM.",
            "Rule identifier and scope, hit count, collection time and last reset")
        {
            AffectedPositions = missingCounters.Select(r => r.Position).ToArray()
        });

        return alerts.OrderBy(alert => alert.Status switch { "Triggered" => 0, "Needs evidence" => 1, _ => 2 })
            .ThenBy(alert => alert.Severity switch { "Critical" => 0, "High" => 1, "Medium" => 2, _ => 3 })
            .ThenBy(alert => alert.Id, StringComparer.Ordinal).ToList();
    }

    private static AuditScorecard BuildScorecard(ReviewResult report, List<PolicyRule> active, int unknownHits)
    {
        bool pa = report.Vendor == FirewallVendor.PaloAlto;
        int n = Math.Max(1, active.Count);
        var permitCount = Math.Max(1, active.Count(r => Eq(r.Get("Action"), "allow") || Eq(r.Get("Action"), "accept")));

        int quadCount = report.Tables["Quad-Any Rules"].Count;
        int srcAny = report.Metrics["source_any"];
        int dstAny = report.Metrics["destination_any"];
        int svcAny = report.Metrics["service_any"];
        int adminCount = report.Tables["Admin Ports"].Count;
        int latDbCount = report.Tables["Lateral & DB Ports"].Count;
        int zoneAnyCount = report.Tables["Zone Any Rules"].Count;
        int negCount = report.Tables["Negated Rules"].Count;

        // 1. Least Privilege Score (0-100)
        double lpPenalty =
            quadCount * 22.0 +
            (srcAny * 25.0 / permitCount) + Math.Min(15, srcAny * 4) +
            (dstAny * 25.0 / permitCount) + Math.Min(15, dstAny * 4) +
            (svcAny * 20.0 / permitCount) + Math.Min(12, svcAny * 4) +
            Math.Min(18, adminCount * 7) +
            Math.Min(20, latDbCount * 10) +
            Math.Min(12, zoneAnyCount * 4) +
            Math.Min(12, negCount * 6);
        int leastPrivilegeScore = (int)Math.Clamp(Math.Round(100 - lpPenalty), 0, 100);

        // 2. Threat Prevention Score (0-100)
        int profNone = report.Metrics["profile_issue"];
        int cleartext = report.Tables["Cleartext Protocols"].Count;
        int appBypass = report.Tables["App-ID Bypass"].Count;
        double tpPenalty =
            (profNone * 55.0 / permitCount) + Math.Min(25, profNone * 8) +
            Math.Min(35, cleartext * 15) +
            (appBypass * 15.0 / permitCount);
        int threatPreventionScore = (int)Math.Clamp(Math.Round(100 - tpPenalty), 0, 100);

        // 3. Policy Hygiene Score (0-100)
        int shadowed = report.Metrics["shadowed_rules"];
        int bidir = report.Tables["Bi-Directional Duplicates"].Count;
        int zero = report.Metrics["zero_hit_rules"];
        int undoc = (pa ? report.Tables["NIST Violations"] : report.Tables["Undocumented Rules"]).Count;
        int tagsNone = report.Metrics["tags_none"];
        double hygPenalty =
            Math.Min(30, shadowed * 8) +
            Math.Min(20, bidir * 6) +
            (zero * 25.0 / n) + Math.Min(15, zero * 4) +
            (undoc * 20.0 / n) +
            (tagsNone * 10.0 / n);
        int policyHygieneScore = (int)Math.Clamp(Math.Round(100 - hygPenalty), 0, 100);

        // 4. Logging & Visibility Score (0-100)
        int logsNone = report.Metrics["logs_none"];
        double logPenalty = (logsNone * 75.0 / n) + Math.Min(25, logsNone * 8);
        int loggingScore = (int)Math.Clamp(Math.Round(100 - logPenalty), 0, 100);

        // 5. Device Hardening Score (0-100)
        int deviceHardeningScore = 60;
        bool hasDeviceConfig = report.HasDeviceHardeningEvidence;
        if (hasDeviceConfig)
        {
            double devScore = 100;
            foreach (var (key, check) in report.Cis!)
            {
                if (check.Status == "Fail")
                    devScore -= key is "mgmt_acls" or "pwd_complexity" ? 22 : 16;
                else if (check.Status == "Unknown")
                    devScore -= 6;
            }
            if (report.Nist?.GetValueOrDefault("insecure_mgt_profiles") is IEnumerable<string> badMgmt && badMgmt.Any())
                devScore -= 20;
            if (report.Nist?.TryGetValue("default_deny_enforced", out var dd) == true && dd is false)
                devScore -= 15;
            if (report.Nist?.TryGetValue("snmp_security", out var snmp) == true && snmp?.ToString()?.StartsWith("Fail", StringComparison.OrdinalIgnoreCase) == true)
                devScore -= 15;
            deviceHardeningScore = (int)Math.Clamp(Math.Round(devScore), 0, 100);
        }

        // 6. Evidence Completeness Score (0-100%)
        int evidenceScore = 25; // Base rulebase loaded
        if (unknownHits == 0 && active.Count > 0)
            evidenceScore += 20;
        else if (unknownHits < active.Count)
            evidenceScore += 10;
        var profCol = pa ? "Profile" : "Security Profiles";
        var logCol = pa ? "Options" : "Log";
        if (active.All(r => r.Fields.ContainsKey(profCol) && !Eq(r.Get(profCol), "unknown") && r.Fields.ContainsKey(logCol) && !Eq(r.Get(logCol), "unknown")))
            evidenceScore += 20;
        if (active.Any(r => Eq(r.Get("NIST Documented"), "yes", "no") || (r.Fields.ContainsKey("Description") && !Eq(r.Get("Description"), "unknown"))))
            evidenceScore += 15;
        if (hasDeviceConfig)
            evidenceScore += 20;
        evidenceScore = Math.Clamp(evidenceScore, 0, 100);

        // Weighted Overall Score
        double weighted = hasDeviceConfig
            ? (leastPrivilegeScore * 0.30) + (threatPreventionScore * 0.25) + (policyHygieneScore * 0.15) + (loggingScore * 0.15) + (deviceHardeningScore * 0.15)
            : (leastPrivilegeScore * 0.35) + (threatPreventionScore * 0.30) + (policyHygieneScore * 0.18) + (loggingScore * 0.17);

        int overallScore = (int)Math.Clamp(Math.Round(weighted), 0, 100);
        if (quadCount > 0 && profNone > 0)
            overallScore = Math.Min(overallScore, 58);
        // Penalties only count what the export shows, so thin evidence scored as a clean rulebase. Below 70% evidence
        // confidence the grade stops at C: a review cannot call a rulebase well hardened on evidence it does not have.
        bool evidenceCapped = evidenceScore < EvidenceForTopGrades && overallScore > 79;
        if (evidenceCapped)
            overallScore = 79;

        var (grade, rating, color) = overallScore switch
        {
            >= 90 => ("A", "Enterprise Hardened", "#10B981"),
            >= 80 => ("B", "Good Security Posture", "#3B82F6"),
            >= 65 => ("C", "Moderate Risk Exposure", "#F59E0B"),
            >= 50 => ("D", "High Risk Exposure", "#F97316"),
            _ => ("F", "Critical Risk Exposure", "#EF4444")
        };

        if (evidenceCapped)
            rating += ", capped by limited evidence";
        var summary = $"Grade {grade} ({overallScore}/100 — {rating}) · Least Privilege {leastPrivilegeScore}% · Threat Inspection {threatPreventionScore}% · Policy Hygiene {policyHygieneScore}% · Logging {loggingScore}% · Device Hardening {(hasDeviceConfig ? deviceHardeningScore + "%" : "Needs Config")} · Evidence Confidence {evidenceScore}%";
        return new(overallScore, grade, rating, color, leastPrivilegeScore, threatPreventionScore, policyHygieneScore, loggingScore, deviceHardeningScore, evidenceScore, summary);
    }

    private static bool Eq(string x, params string[] values) => values.Any(v => x.Trim().Equals(v, StringComparison.OrdinalIgnoreCase));

    private static HashSet<string> Members(string value) => value.Trim('[', ']').Split(new[] { ',', ';', '\n' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(v => v.Trim('"', '\'')).ToHashSet(StringComparer.Ordinal);

    /// <summary>One rule field split into members and networks once, so the pairwise scan only compares sets.</summary>
    private sealed class Selector
    {
        public readonly HashSet<string> Members;
        public readonly bool Unusable, Wildcard;
        public readonly Network?[] Networks;
        public Selector(string value, bool address)
        {
            Members = ReviewEngine.Members(value);
            Unusable = Members.Count == 0 || Members.Contains("unknown");
            Wildcard = Members.Any(v => Eq(v, "any") || Eq(v, "all"));
            Networks = address ? Members.Select(Network.TryParse).ToArray() : [];
        }
        public bool Covers(Selector current)
        {
            if (Unusable || current.Unusable)
                return false;
            if (Wildcard)
                return true;
            if (current.Wildcard)
                return false;
            int i = 0;
            foreach (var v in current.Members)
            {
                var subnet = Networks.Length > 0 ? current.Networks[i] : null;
                i++;
                if (Members.Contains(v))
                    continue;
                if (subnet is null || !Networks.Any(net => net is not null && net.Contains(subnet)))
                    return false;
            }
            return true;
        }
    }

    /// <summary>Shadow map as rule position → covering rule position; <paramref name="indexed"/> false scans every earlier rule (test reference).</summary>
    internal static Dictionary<int, int> CoveringPositions(IReadOnlyList<PolicyRule> rules, bool paloAlto, bool indexed) =>
        ShadowedByMap(rules, paloAlto, default, indexed).ToDictionary(kv => kv.Key, kv => kv.Value.Position);

    private static Dictionary<int, PolicyRule> ShadowedByMap(IReadOnlyList<PolicyRule> rules, bool paloAlto, CancellationToken token = default, bool indexed = true)
    {
        string[] required = paloAlto
            ? ["Source Zone", "Source Address", "Destination Zone", "Destination Address", "Application", "Service", "URL Category"]
            : ["From", "Source", "To", "Destination", "Service"];
        string[] optional = ["Source User", "User", "Schedule", "Source HIP", "Destination HIP", "Source Device", "Destination Device", "Target", "Rule Type", "VDOM", "Device Group", "Rulebase", "VSYS", "Source Address6", "Destination Address6"];
        string[] negate = ["Negate Source", "Negate Destination", "negate-source", "negate-destination"];
        string[] terminal = ["allow", "accept", "deny", "drop", "reject", "reset-client", "reset-server", "reset-both"];
        bool Eligible(PolicyRule r) => terminal.Any(a => Eq(r.Get("Action"), a)) && !IsDisabledValue(r.Get("Disabled"))
            && !IsTruthyFlag(r.Get("Unsupported Constraints")) && !Eq(r.Get("Unsupported Constraints"), "unknown") && !IsDisabledValue(r.Get("Status")) && !negate.Any(c => r.Get(c).Length > 0 && !Eq(r.Get(c), "no") && !Eq(r.Get(c), "false") && !Eq(r.Get(c), "unknown"))
            && required.All(c => r.Fields.ContainsKey(c) && r.Get(c).Length > 0);
        bool[] address = required.Select(c => c is "Source" or "Destination" or "Source Address" or "Destination Address").ToArray();

        // Earlier rules are indexed by context and by the members of each non-address selector, so a
        // rule is only checked against earlier rules that could cover it instead of against all of them.
        // The full Covers check below still decides; the index only narrows which rules are checked.
        var candidates = new List<(PolicyRule Rule, Selector[] Selectors, string Context)>();
        var byContext = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        var byMember = required.Select(_ => new Dictionary<string, List<int>>(StringComparer.Ordinal)).ToArray();
        var wildcards = required.Select(_ => new List<int>()).ToArray();
        // Address selectors are also indexed by each network they hold, so a rule is checked only against earlier rules
        // that name the same object or hold a network containing one of its addresses (any of its 0..prefix supernets).
        var byNetwork = required.Select(_ => new Dictionary<string, List<int>>(StringComparer.Ordinal)).ToArray();
        List<int> AddressCandidates(int k, string member, Network? network)
        {
            var exact = byMember[k].GetValueOrDefault(member);
            if (network is null)
                return exact ?? [];
            var all = exact is null ? new List<int>() : new List<int>(exact);
            for (int q = 0; q <= network.Prefix; q++)
                if (byNetwork[k].TryGetValue(network.Key(q), out var list))
                    all.AddRange(list);
            all.Sort();
            int write = 0;
            for (int read = 0; read < all.Count; read++)
                if (write == 0 || all[read] != all[write - 1])
                    all[write++] = all[read];
            all.RemoveRange(write, all.Count - write);
            return all;
        }
        var found = new Dictionary<int, PolicyRule>();
        foreach (var current in rules)
        {
            token.ThrowIfCancellationRequested();
            if (!Eligible(current))
                continue;
            var selectors = required.Select((c, k) => new Selector(current.Get(c), address[k])).ToArray();
            var context = string.Join('\u001F', optional.Select(current.Get));

            if (!selectors.Any(s => s.Unusable) && byContext.TryGetValue(context, out var sameContext))
            {
                IEnumerable<int> driver = sameContext;
                int smallest = sameContext.Count;
                for (int k = 0; indexed && k < required.Length; k++)
                {
                    List<int>? members = null;
                    if (!selectors[k].Wildcard)
                    {
                        int position = 0;
                        foreach (var m in selectors[k].Members)
                        {
                            var list = address[k] ? AddressCandidates(k, m, selectors[k].Networks[position]) : byMember[k].GetValueOrDefault(m) ?? [];
                            position++;
                            if (members is null || list.Count < members.Count)
                                members = list;
                        }
                    }
                    int size = wildcards[k].Count + (members?.Count ?? 0);
                    if (size < smallest)
                    {
                        smallest = size;
                        driver = MergeAscending(wildcards[k], members ?? []);
                    }
                }
                foreach (var index in driver)
                {
                    token.ThrowIfCancellationRequested();
                    var prior = candidates[index];
                    if (prior.Context != context)
                        continue;
                    bool covered = true;
                    for (int k = 0; k < selectors.Length && covered; k++)
                        covered = prior.Selectors[k].Covers(selectors[k]);
                    if (!covered)
                        continue;
                    found[current.Position] = prior.Rule;
                    break;
                }
            }

            int added = candidates.Count;
            candidates.Add((current, selectors, context));
            if (!byContext.TryGetValue(context, out var contextList))
                byContext[context] = contextList = [];
            contextList.Add(added);
            for (int k = 0; k < required.Length; k++)
            {
                if (selectors[k].Unusable)
                    continue;
                if (selectors[k].Wildcard)
                    wildcards[k].Add(added);
                else
                {
                    int position = 0;
                    foreach (var m in selectors[k].Members)
                    {
                        if (!byMember[k].TryGetValue(m, out var list))
                            byMember[k][m] = list = [];
                        list.Add(added);
                        if (address[k] && selectors[k].Networks[position] is { } network)
                        {
                            var key = network.Key(network.Prefix);
                            if (!byNetwork[k].TryGetValue(key, out var netList))
                                byNetwork[k][key] = netList = [];
                            if (netList.Count == 0 || netList[^1] != added)
                                netList.Add(added);
                        }
                        position++;
                    }
                }
            }
        }
        return found;
    }

    // Both lists hold candidate indices in the order they were added, so they are already sorted.
    private static IEnumerable<int> MergeAscending(List<int> a, List<int> b)
    {
        int i = 0, j = 0;
        while (i < a.Count || j < b.Count)
        {
            if (j >= b.Count || (i < a.Count && a[i] < b[j]))
                yield return a[i++];
            else
                yield return b[j++];
        }
    }
    public static List<PolicyRule> ShadowedRules(IReadOnlyList<PolicyRule> rules, bool paloAlto, CancellationToken token = default)
    {
        var map = ShadowedByMap(rules, paloAlto, token);
        return rules.Where(r => map.ContainsKey(r.Position)).ToList();
    }
    public static List<PolicyRule> AddressOverlapCandidates(IReadOnlyList<PolicyRule> rules, string column, CancellationToken token = default)
    {
        var parsed = rules.Select(r => Network.TryParse(r.Get(column))).ToArray();
        var found = new List<PolicyRule>();
        for (int i = 0; i < rules.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            if (parsed[i] is not { } current)
                continue;
            for (int j = 0; j < i; j++)
                if (parsed[j] is { } previous && previous.Contains(current))
                {
                    found.Add(rules[i]);
                    break;
                }
        }
        return found;
    }
    private sealed record Network(byte[] Bytes, int Prefix)
    {
        public static Network? TryParse(string text)
        {
            var parts = text.Split('/');
            // IPAddress.TryParse reads an object named "10" as 0.0.0.10; an address literal always has a dot or colon.
            if (parts.Length > 2 || !(parts[0].Contains('.') || parts[0].Contains(':')) || !IPAddress.TryParse(parts[0], out var ip))
                return null;
            var bytes = ip.GetAddressBytes();
            int prefix = bytes.Length * 8;
            if (parts.Length == 2 && (!int.TryParse(parts[1], out prefix) || prefix < 0 || prefix > bytes.Length * 8))
                return null;
            return new(bytes, prefix);
        }
        /// <summary>This network's address masked to <paramref name="prefix"/> bits, as an index key.</summary>
        public string Key(int prefix)
        {
            var masked = (byte[])Bytes.Clone();
            for (int bit = prefix; bit < masked.Length * 8; bit++)
                masked[bit / 8] &= (byte)~(0x80 >> (bit % 8));
            return Convert.ToHexString(masked) + "/" + prefix;
        }
        public bool Contains(Network other)
        {
            if (Bytes.Length != other.Bytes.Length || Prefix > other.Prefix)
                return false;
            int full = Prefix / 8;
            for (int i = 0; i < full; i++)
                if (Bytes[i] != other.Bytes[i])
                    return false;
            int remaining = Prefix % 8;
            return remaining == 0 || ((Bytes[full] ^ other.Bytes[full]) & (255 << (8 - remaining))) == 0;
        }
    }
}
