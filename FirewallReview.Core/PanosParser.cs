using System.Text.RegularExpressions;
namespace FirewallReview.Core;

public static class PanosParser
{
    private sealed class Node : Dictionary<string, object?>
    {
    }
    private static string FormatScalar(string raw)
    {
        var trimmed = raw.Trim();
        if (trimmed.StartsWith('[') && trimmed.EndsWith(']') && trimmed.Length > 2)
        {
            var inner = trimmed[1..^1].Trim();
            var matches = Regex.Matches(inner, "\"([^\"]*)\"|'([^']*)'|([^\\s,]+)", RegexOptions.None, TimeSpan.FromSeconds(1));
            if (matches.Count > 1)
                return string.Join(", ", matches.Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value));
        }
        return trimmed.Trim('[', ']', ' ', '\"', '\'');
    }
    private static string Text(object? value, string fallback = "") => value switch
    {
        null => fallback,
        Node n => string.Join(", ", n.Keys),
        bool b => b ? "True" : "False",
        _ => FormatScalar(value.ToString()!)
    };
    private static string Get(Node node, string key, string fallback = "") => Text(node.GetValueOrDefault(key), fallback);
    private static Node Child(Node node, string key) => node.GetValueOrDefault(key) as Node ?? new();
    private static IEnumerable<(string Key, Node Value)> Walk(Node root)
    {
        foreach (var (key, value) in root)
            if (value is Node n)
            {
                yield return (key, n);
                foreach (var item in Walk(n))
                    yield return item;
            }
    }
    /// <summary>Rulebase label and vsys/device-group scope for a security rulebase found at <paramref name="path"/>.</summary>
    private static (string Context, string Scope) RulebaseContext(List<string> path)
    {
        string scope = "";
        for (int i = 0; i < path.Count; i++)
        {
            if (path[i] is "vsys" or "device-group" && i + 1 < path.Count)
                scope = path[i + 1];
            else if (path[i] == "shared" && scope.Length == 0)
                scope = "shared";
        }
        var kind = path.Count > 0 ? path[^1] : "rulebase";
        var context = scope.Length == 0 ? kind : kind == "rulebase" ? scope : $"{scope} {kind}";
        return (context, scope);
    }

    /// <summary>Rows of <c>show rule-hit-count</c> output: rule name, vsys, hit count and last hit.</summary>
    public static IEnumerable<(string Scope, string Name, string Count, string Last)> ParseHitCountLines(string raw)
    {
        foreach (var line in raw.Split('\n'))
        {
            // Some PAN-OS versions print no vsys column; the scope is then unknown ("-").
            var match = Regex.Match(line.Trim(), @"^(.*?)\s+(?:(vsys\d+|shared|-)\s+)?(\d+)\s+(.*)$", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
            if (!match.Success)
                continue;
            var name = match.Groups[1].Value.Trim().Trim('"', '\'');
            var remainder = match.Groups[4].Value.Trim();
            var date = Regex.Match(remainder, @"^([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})");
            yield return (match.Groups[2].Success ? match.Groups[2].Value : "-", name, match.Groups[3].Value, remainder.StartsWith('-') ? "none" : date.Success ? date.Groups[1].Value : remainder[..Math.Min(24, remainder.Length)].Trim());
        }
    }

    public static PolicyInput Parse(string raw, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        var root = new Node();
        var stack = new Stack<Node>();
        stack.Push(root);
        var notes = new List<string>();
        var warnings = new List<string>();
        foreach (var rawLine in raw.Split('\n'))
        {
            token.ThrowIfCancellationRequested();
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("=~") || line.StartsWith('['))
                continue;
            if (line.EndsWith('{'))
            {
                var key = line[..^1].Trim();
                if (key.StartsWith('"') || key.StartsWith('\''))
                {
                    var quote = key[0];
                    var end = key.IndexOf(quote, 1);
                    key = end >= 1 ? key[1..end] : key.Trim('"', '\'');
                }
                else
                    key = key.Split(' ')[0];
                var parent = stack.Peek();
                if (parent.GetValueOrDefault(key) is not Node child)
                {
                    child = new();
                    parent[key] = child;
                }
                stack.Push(child);
                if (stack.Count > 256)
                    throw new InvalidDataException("Configuration nesting exceeds 256 levels.");
            }
            else if (line.EndsWith('}'))
            {
                if (stack.Count > 1)
                    stack.Pop();
            }
            else if (line.EndsWith(';'))
            {
                var clean = line[..^1].Trim();
                var split = clean.IndexOf(' ');
                if (split >= 0)
                    stack.Peek()[clean[..split]] = clean[(split + 1)..].Trim('"', '\'');
                else
                    stack.Peek()[clean] = true;
            }
        }
        if (stack.Count > 1)
            warnings.Add("The capture ends with unclosed braces, so it may be cut off. Rules after the cut are missing; capture the complete configuration and select Reload.");
        // Each rule keeps the rulebase it came from (vsys, device group, shared; pre/post), so
        // rules with the same name in different contexts are all reviewed and never compared.
        var rules = new List<(string Context, string Scope, string Name, Node Data)>();
        var seen = new HashSet<(string, string)>();
        int decryptionCount = 0;
        int natCount = 0;
        void Collect(Node node, List<string> path)
        {
            foreach (var (key, value) in node)
            {
                if (value is not Node child)
                    continue;
                if (key == "security" && child.GetValueOrDefault("rules") is Node security)
                {
                    var (context, scope) = RulebaseContext(path);
                    foreach (var (name, ruleValue) in security)
                        if (ruleValue is Node data)
                        {
                            if (!seen.Add((context, name)))
                            {
                                warnings.Add($"Rule name '{name}' appears twice in rulebase '{context}'; only the last one is reviewed.");
                                rules.RemoveAll(r => r.Context == context && r.Name == name);
                            }
                            rules.Add((context, scope, name, data));
                        }
                }
                if (key == "decryption" && child.GetValueOrDefault("rules") is Node decRules)
                    decryptionCount += decRules.Count(kv => kv.Value is Node);
                if (key == "nat" && child.GetValueOrDefault("rules") is Node natRules)
                    natCount += natRules.Count(kv => kv.Value is Node);
                path.Add(key);
                Collect(child, path);
                path.RemoveAt(path.Count - 1);
            }
        }
        Collect(root, []);
        var contexts = rules.Select(r => r.Context).Distinct().ToList();
        if (contexts.Count > 1)
            notes.Add($"Rules come from {contexts.Count} rulebases ({string.Join(", ", contexts)}). Shadow checks compare rules only within the same rulebase; Panorama shared and device-group inheritance is not evaluated.");

        var hits = ParseHitCountLines(raw).ToList();
        var rows = new List<PolicyRule>();
        int position = 0;
        foreach (var (context, scope, name, data) in rules)
        {
            token.ThrowIfCancellationRequested();
            var hitEntries = hits.Where(h => h.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
            var match = scope.Length == 0 ? default : hitEntries.LastOrDefault(h => h.Scope.Equals(scope, StringComparison.OrdinalIgnoreCase));
            if (match.Name is null)
            {
                // A line from another vsys never applies; lines without a scope apply only when they agree.
                var compatible = hitEntries.Where(h => HitCounterMerge.ScopesAgree(h.Scope, scope)).ToList();
                if (compatible.Count > 0 && compatible.Select(h => (h.Count, h.Last)).Distinct().Count() == 1)
                    match = compatible[^1];
            }
            var observed = match.Name is not null;
            var hit = (match.Count, match.Last);
            var ruleName = Get(data, "disabled") == "yes" ? name + "_Disabled" : name;
            bool hasProfile = data.TryGetValue("profile-setting", out var ps) && (ps is not Node psNode || psNode.Count > 0);
            bool hasTag = data.TryGetValue("tag", out var tg) && (tg is not Node tgNode || tgNode.Count > 0 || Get(data, "tag").Length > 0);
            rows.Add(new(++position, new(StringComparer.OrdinalIgnoreCase)
            {
                ["Name"] = ruleName,
                ["Rulebase"] = context,
                ["Scope"] = scope.Length > 0 ? scope : "-",
                ["Disabled"] = Get(data, "disabled", "no"),
                ["Negate Source"] = Get(data, "negate-source", "no"),
                ["Negate Destination"] = Get(data, "negate-destination", "no"),
                ["Schedule"] = Get(data, "schedule", "none"),
                ["Source User"] = Get(data, "source-user", "any"),
                // Shadow context: an interzone rule never matches intrazone traffic, and HIP or device constraints narrow a rule.
                ["Rule Type"] = Get(data, "rule-type", "universal"),
                ["Source HIP"] = Get(data, "source-hip", "any"),
                ["Destination HIP"] = Get(data, "destination-hip", "any"),
                ["Source Device"] = Get(data, "source-device", "any"),
                ["Destination Device"] = Get(data, "destination-device", "any"),
                ["Source Zone"] = Get(data, "from", "any"),
                ["Source Address"] = Get(data, "source", "any"),
                ["Destination Zone"] = Get(data, "to", "any"),
                ["Destination Address"] = Get(data, "destination", "any"),
                ["Application"] = Get(data, "application", "any"),
                ["Service"] = Get(data, "service", "application-default"),
                ["URL Category"] = Get(data, "category", "any"),
                ["Action"] = Get(data, "action", "deny"),
                ["Profile"] = hasProfile ? "Configured" : "none",
                ["Options"] = Get(data, "log-setting", "none"),
                ["Log At Session Start"] = Get(data, "log-start", "no"),
                ["Log At Session End"] = Get(data, "log-end", "yes"),
                ["Tags"] = hasTag ? "Configured" : "none",
                ["Rule Usage Hit Count"] = observed ? hit.Count : "unknown",
                ["Last Hit Date"] = observed ? hit.Last : "unknown",
                ["NIST Documented"] = Get(data, "description").Length > 0 ? "Yes" : "No",
                ["Description"] = SecretRedactor.RedactComment(Get(data, "description"))
            }));
        }
        var nist = new Dictionary<string, object?>
        {
            { "sw_version", Regex.Match(raw, @"^sw-version:\s*(\S+)", RegexOptions.Multiline) is { Success: true } version ? version.Groups[1].Value : "Not Found (Please run \"show system info\")" },
            { "default_deny_enforced", false }
        };
        var insecure = new List<string>();
        foreach (var (key, node) in Walk(root))
            if (key == "interface-management-profile")
                foreach (var (name, value) in node)
                    if (value is Node profile)
                    {
                        var protocols = new List<string>();
                        if (Get(profile, "telnet") == "yes")
                            protocols.Add("Telnet");
                        if (Get(profile, "http") == "yes")
                            protocols.Add("HTTP (Cleartext)");
                        if (protocols.Count > 0)
                            insecure.Add($"{name} ({string.Join(", ", protocols)})");
                    }
        nist["insecure_mgt_profiles"] = insecure;
        var last = rules.LastOrDefault(r => Get(r.Data, "disabled") != "yes");
        if (last.Data is not null)
        {
            var isDeny = Get(last.Data, "action", "deny") == "deny" && Get(last.Data, "source", "any") is "any" or "True" && Get(last.Data, "destination", "any") is "any" or "True";
            nist["default_deny_enforced"] = isDeny;
            nist["default_deny_logged"] = isDeny && (Get(last.Data, "log-setting").Length > 0 || Get(last.Data, "log-end") == "yes");
        }
        if (Regex.Match(raw, @"^hostname:\s*(\S+)", RegexOptions.Multiline) is { Success: true } hostMatch)
            nist["hostname"] = hostMatch.Groups[1].Value;
        if (Regex.Match(raw, @"^model:\s*(\S+)", RegexOptions.Multiline) is { Success: true } modelMatch)
            nist["model"] = modelMatch.Groups[1].Value;
        if (Regex.Match(raw, @"^app-version:\s*(\S+)", RegexOptions.Multiline) is { Success: true } appMatch)
            nist["app_version"] = appMatch.Groups[1].Value;
        if (Regex.Match(raw, @"^threats?-version:\s*(\S+)", RegexOptions.Multiline) is { Success: true } threatMatch)
            nist["threat_version"] = threatMatch.Groups[1].Value;
        if (Regex.Match(raw, @"^wildfire-version:\s*(\S+)", RegexOptions.Multiline) is { Success: true } wfMatch)
            nist["wildfire_version"] = wfMatch.Groups[1].Value;
        if (decryptionCount > 0)
            nist["decryption_rules"] = decryptionCount;
        if (natCount > 0)
            nist["nat_rules"] = natCount;

        var cis = new Dictionary<string, CisCheck>
        {
            { "idle_timeout", new("Unknown", "Not captured", "Admin Idle Timeout (≤ 10m)") },
            { "login_banner", new("Unknown", "Not captured", "Legal Login Banner") },
            { "pwd_complexity", new("Unknown", "Not captured", "Local Password Complexity") },
            { "mgmt_acls", new("Unknown", "Not captured", "Management Interface ACLs") },
            { "zone_protection", new("Unknown", "Not captured", "Untrust Zone Protection") }
        };
        string? idleTimeout = null, banner = null;
        bool idleSection = false, bannerSection = false;
        foreach (var (key, node) in Walk(root))
        {
            if (key == "deviceconfig")
            {
                if (node.GetValueOrDefault("system") is Node system)
                {
                    bannerSection = true;
                    if (Get(system, "login-banner").Length > 0)
                        banner = Get(system, "login-banner");
                }
                if (Child(node, "setting").GetValueOrDefault("management") is Node management)
                {
                    idleSection = true;
                    if (Get(management, "idle-timeout").Length > 0)
                        idleTimeout = Get(management, "idle-timeout");
                }
            }
            if (key == "mgt-config")
            {
                idleSection = bannerSection = true;
                if (Get(Child(node, "authentication"), "idle-timeout").Length > 0)
                    idleTimeout ??= Get(Child(node, "authentication"), "idle-timeout");
                if (Get(node, "login-banner").Length > 0)
                    banner ??= Get(node, "login-banner");
                var pwd = Child(node, "password-complexity");
                int.TryParse(Get(pwd, "minimum-length"), out var length);
                cis["pwd_complexity"] = Get(pwd, "enabled") == "yes" ? new(length >= 12 ? "Pass" : "Fail", length >= 12 ? $"Enforced (Min {length})" : $"Weak (Min {length})", cis["pwd_complexity"].Desc) : new("Fail", "Missing/Weak", cis["pwd_complexity"].Desc);
            }
            if (key == "interface-management-profile")
            {
                cis["mgmt_acls"] = new("Pass", "Secured", cis["mgmt_acls"].Desc);
                foreach (var (name, value) in node)
                    if (value is Node profile && (Get(profile, "ssh") == "yes" || Get(profile, "https") == "yes") && !profile.ContainsKey("permitted-ip"))
                        cis["mgmt_acls"] = new("Fail", "Open Profile: " + name, cis["mgmt_acls"].Desc);
            }
            if (key == "zone")
                foreach (var (name, value) in node)
                    if (value is Node zone && new[] { "untrust", "outside", "internet", "public" }.Any(s => name.Contains(s, StringComparison.OrdinalIgnoreCase)))
                    {
                        if (cis["zone_protection"].Status == "Unknown")
                            cis["zone_protection"] = new("Pass", "Secured", cis["zone_protection"].Desc);
                        if (!Child(zone, "network-profile").ContainsKey("zone-protection-profile"))
                            cis["zone_protection"] = new("Fail", "Missing on " + name, cis["zone_protection"].Desc);
                    }
            if (key == "system")
            {
                if (!nist.ContainsKey("hostname") && Get(node, "hostname").Length > 0)
                    nist["hostname"] = Get(node, "hostname");
                var ntp = Child(node, "ntp-servers");
                if (ntp.Count > 0)
                    nist["ntp_status"] = "Configured (" + string.Join(", ", ntp.Keys) + ")";
                var snmpVer = Child(Child(node, "snmp-setting"), "access-setting");
                if (snmpVer.ContainsKey("version"))
                    nist["snmp_security"] = snmpVer.GetValueOrDefault("version") is Node vNode && vNode.ContainsKey("v3") ? "Pass (SNMPv3)" : "Fail (SNMPv1/v2c Cleartext)";
            }
            if (key == "high-availability")
            {
                var enabled = Get(node, "enabled");
                var group = Child(node, "group");
                var mode = Child(group, "mode");
                nist["ha_status"] = enabled == "yes" || group.Count > 0 ? $"Enabled ({(mode.Count > 0 ? string.Join(", ", mode.Keys) : "Configured")})" : "Disabled";
            }
            if (key == "syslog" && node.Count > 0)
                nist["syslog_forwarding"] = "Configured (" + string.Join(", ", node.Keys) + ")";
            if (key == "lockout")
            {
                var attempts = Get(node, "failed-attempts");
                var lockTime = Get(node, "lockout-time");
                if (attempts.Length > 0 || lockTime.Length > 0)
                    nist["admin_lockout"] = $"Attempts: {(attempts.Length > 0 ? attempts : "unset")}, Lockout: {(lockTime.Length > 0 ? lockTime + "m" : "unset")}";
            }
        }
        if (idleTimeout is not null)
            cis["idle_timeout"] = new(int.TryParse(idleTimeout, out var minutes) && minutes is > 0 and <= 10 ? "Pass" : "Fail",
                int.TryParse(idleTimeout, out _) ? idleTimeout + " mins" : idleTimeout == "never" ? "Never" : idleTimeout, cis["idle_timeout"].Desc);
        else if (idleSection)
            cis["idle_timeout"] = new("Fail", "Not set (PAN-OS default 60 mins)", cis["idle_timeout"].Desc);
        if (banner is not null)
            cis["login_banner"] = new("Pass", "Configured", cis["login_banner"].Desc);
        else if (bannerSection)
            cis["login_banner"] = new("Fail", "Not Configured", cis["login_banner"].Desc);
        if (rows.Count == 0)
            throw new InvalidDataException("No Palo Alto security rules were found in this text. Capture the complete brace-format configuration (it must include rulebase › security › rules), or choose Fortinet if this is a FortiOS file. Policy review › Evidence guide lists the commands.");
        return new(FirewallVendor.PaloAlto, rows, notes, nist, cis) { ImportWarnings = warnings };
    }
}
