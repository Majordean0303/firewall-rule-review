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
        var rules = new Dictionary<string, Node>();
        int decryptionCount = 0;
        int natCount = 0;
        foreach (var (key, node) in Walk(root))
        {
            if (key == "security" && node.GetValueOrDefault("rules") is Node security)
                foreach (var (name, value) in security)
                    if (value is Node data)
                    {
                        if (rules.ContainsKey(name))
                            warnings.Add($"Rule name '{name}' appears in more than one configuration context; only the last one is reviewed.");
                        rules[name] = data;
                    }
            if (key == "decryption" && node.GetValueOrDefault("rules") is Node decRules)
                decryptionCount += decRules.Count(kv => kv.Value is Node);
            if (key == "nat" && node.GetValueOrDefault("rules") is Node natRules)
                natCount += natRules.Count(kv => kv.Value is Node);
        }
        var hits = new Dictionary<string, (string Count, string Last)>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in raw.Split('\n'))
        {
            var match = Regex.Match(line.Trim(), @"^(.*?)\s+(vsys\d+|shared|-)\s+(\d+)\s+(.*)$", RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2));
            if (!match.Success)
                continue;
            var name = match.Groups[1].Value.Trim().Trim('"', '\'');
            var remainder = match.Groups[4].Value.Trim();
            var date = Regex.Match(remainder, @"^([A-Za-z]{3}\s+[A-Za-z]{3}\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})");
            hits[name] = (match.Groups[3].Value, remainder.StartsWith('-') ? "none" : date.Success ? date.Groups[1].Value : remainder[..Math.Min(24, remainder.Length)].Trim());
        }
        var rows = new List<PolicyRule>();
        int position = 0;
        foreach (var (name, data) in rules)
        {
            token.ThrowIfCancellationRequested();
            var observed = hits.TryGetValue(name, out var hit);
            var ruleName = Get(data, "disabled") == "yes" ? name + "_Disabled" : name;
            bool hasProfile = data.TryGetValue("profile-setting", out var ps) && (ps is not Node psNode || psNode.Count > 0);
            bool hasTag = data.TryGetValue("tag", out var tg) && (tg is not Node tgNode || tgNode.Count > 0 || Get(data, "tag").Length > 0);
            rows.Add(new(++position, new(StringComparer.OrdinalIgnoreCase)
            {
                ["Name"] = ruleName,
                ["Disabled"] = Get(data, "disabled", "no"),
                ["Negate Source"] = Get(data, "negate-source", "no"),
                ["Negate Destination"] = Get(data, "negate-destination", "no"),
                ["Schedule"] = Get(data, "schedule", "none"),
                ["Source User"] = Get(data, "source-user", "any"),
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
                ["Tags"] = hasTag ? "Configured" : "none",
                ["Rule Usage Hit Count"] = observed ? hit.Count : "unknown",
                ["Last Hit Date"] = observed ? hit.Last : "unknown",
                ["NIST Documented"] = Get(data, "description").Length > 0 ? "Yes" : "No"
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
        var last = rules.LastOrDefault(r => Get(r.Value, "disabled") != "yes");
        if (last.Value is not null)
        {
            var isDeny = Get(last.Value, "action", "deny") == "deny" && Get(last.Value, "source", "any") is "any" or "True" && Get(last.Value, "destination", "any") is "any" or "True";
            nist["default_deny_enforced"] = isDeny;
            nist["default_deny_logged"] = isDeny && (Get(last.Value, "log-setting").Length > 0 || Get(last.Value, "log-end") == "yes");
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
        foreach (var (key, node) in Walk(root))
        {
            if (key == "mgt-config")
            {
                var timeout = Get(Child(node, "authentication"), "idle-timeout");
                cis["idle_timeout"] = new(int.TryParse(timeout, out var minutes) && minutes is > 0 and <= 10 ? "Pass" : timeout.Length == 0 ? "Unknown" : "Fail", int.TryParse(timeout, out _) ? timeout + " mins" : timeout == "never" ? "Never" : "Not Configured", cis["idle_timeout"].Desc);
                cis["login_banner"] = new(Get(node, "login-banner").Length > 0 ? "Pass" : "Fail", Get(node, "login-banner").Length > 0 ? "Configured" : "Not Configured", cis["login_banner"].Desc);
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
        if (rows.Count == 0)
            throw new InvalidDataException("No Palo Alto security rules were found in this text. Capture the complete brace-format configuration (it must include rulebase › security › rules), or choose Fortinet if this is a FortiOS file. Policy review › Evidence guide lists the commands.");
        return new(FirewallVendor.PaloAlto, rows, notes, nist, cis) { ImportWarnings = warnings };
    }
}
