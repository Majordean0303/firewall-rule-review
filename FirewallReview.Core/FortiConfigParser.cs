using System.Net;
using System.Text;
using System.Text.RegularExpressions;
namespace FirewallReview.Core;

public static class FortiConfigParser
{
    // Text the user typed. A cut line still shows most of it, so it is kept; every other cut or missing value is unknown.
    private static bool IsFreeText(string key) => key is "name" or "comments";

    private sealed class Node(string kind, string name)
    {
        public string Kind { get; } = kind;
        public string Name { get; } = name;
        public Dictionary<string, string> Values { get; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Settings the file names but whose value cannot be read (a cut line). They read as "unknown", never as a default.</summary>
        public HashSet<string> Unreadable { get; } = new(StringComparer.OrdinalIgnoreCase);
        /// <summary>Settings the file shows as empty ('' in a full capture). They read as not set.</summary>
        public HashSet<string> Empty { get; } = new(StringComparer.OrdinalIgnoreCase);
        public List<Node> Children { get; } = [];
        public bool Has(string key) => Unreadable.Contains(key) || Values.ContainsKey(key);
        public string Get(string key, string fallback = "unknown") => Unreadable.Contains(key) ? "unknown" : Values.GetValueOrDefault(key, fallback);
        public void Forget(string key)
        {
            Values.Remove(key);
            Unreadable.Remove(key);
            Empty.Remove(key);
        }
    }
    /// <summary>The members of a setting, joined with commas. A full capture prints an empty value as '', which is no member.</summary>
    private static string Value(string text)
    {
        var members = new List<string>();
        for (int i = 0; i < text.Length;)
        {
            if (char.IsWhiteSpace(text[i]))
            {
                i++;
                continue;
            }
            int end = text[i] == '"' ? text.IndexOf('"', i + 1) : -1;
            string member;
            if (end >= 0)
            {
                member = text[(i + 1)..end];
                i = end + 1;
            }
            else
            {
                end = i;
                while (end < text.Length && !char.IsWhiteSpace(text[end]))
                    end++;
                member = text[i..end];
                i = end;
                if (member == "''")
                    continue;
            }
            if (member.Length > 0)
                members.Add(member);
        }
        return string.Join(", ", members);
    }

    /// <summary>Position of the first quote that opens or closes a value. FortiOS writes \" for a quote inside a value and \\ for a backslash,
    /// so a quote after an even run of backslashes (as in "share \\srv\\") still counts.</summary>
    private static int QuoteAt(string text, int start = 0)
    {
        int backslashes = 0;
        for (int i = start; i < text.Length; i++)
        {
            if (text[i] == '"' && backslashes % 2 == 0)
                return i;
            backslashes = text[i] == '\\' ? backslashes + 1 : 0;
        }
        return -1;
    }

    private static bool HasOpenQuote(string text)
    {
        bool open = false;
        for (int at = QuoteAt(text); at >= 0; at = QuoteAt(text, at + 1))
            open = !open;
        return open;
    }

    // "set srcaddr " before a quote: that quote opens a value, it does not close one.
    private static readonly Regex SettingStart = new(@"^\s*set\s+[\w-]+\s+$", RegexOptions.CultureInvariant);
    private static readonly Regex PolicySetting = new(@"^set (?:status|action|srcintf|dstintf|srcaddr6?|dstaddr6?|service|schedule|logtraffic|utm-status|users|groups|uuid|nat) \S", RegexOptions.CultureInvariant);
    /// <summary>
    /// Reads a quoted value that goes on after its first line (a banner, certificate, script or comment). Returns null when the quote was never
    /// closed: the next quote then belongs to another setting. No line up to that next quote holds one, so every line is read at most twice.
    /// </summary>
    internal static string? ReadQuotedLines(IReadOnlyList<string> lines, int start, string key, bool inPolicy, CancellationToken token, out int last, out bool holdsPolicies)
    {
        last = start;
        holdsPolicies = lines[start].EndsWith("\"config firewall policy", StringComparison.Ordinal);
        bool afterNext = false, entries = false;
        var text = new StringBuilder(lines[start].Trim());
        for (int i = start + 1; i < lines.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var line = lines[i];
            int quote = QuoteAt(line);
            var content = (quote < 0 ? line : line[..quote]).Trim();
            holdsPolicies |= content == "config firewall policy";
            entries |= afterNext && content.StartsWith("edit ", StringComparison.Ordinal);
            afterNext = content == "next";
            // Only scripts and message texts can hold configuration lines; anywhere else they show that the closing quote is missing.
            if ((entries && key is not ("script" or "buffer")) || (inPolicy && PolicySetting.IsMatch(line.AsSpan().Trim())))
                return null;
            text.Append('\n').Append(line);
            if (quote < 0)
                continue;
            var rest = line[(quote + 1)..];
            if (SettingStart.IsMatch(line[..quote]) || (rest.Trim().Length > 0 && (!char.IsWhiteSpace(rest[0]) || HasOpenQuote(rest))))
                return null;
            last = i;
            return text.ToString();
        }
        return null;
    }

    private static string Some(IReadOnlyCollection<int> numbers) => string.Join(", ", numbers.Take(8)) + (numbers.Count > 8 ? $", … ({numbers.Count} in all)" : "");
    private static readonly string[] InspectionKeys = ["av-profile", "webfilter-profile", "ips-sensor", "application-list", "profile-group"];
    private static readonly string[] OtherProfileKeys = ["dnsfilter-profile", "emailfilter-profile", "spamfilter-profile", "dlp-profile", "dlp-sensor", "file-filter-profile",
        "waf-profile", "virtual-patch-profile", "videofilter-profile", "casb-profile", "ssh-filter-profile", "voip-profile", "icap-profile", "sctp-filter-profile", "diameter-filter-profile"];

    /// <summary>The profiles that inspect the traffic of a policy, "none", or "unknown" when the file does not show it.</summary>
    private static string Inspection(Node policy)
    {
        if (policy.Get("utm-status") == "disable")
            return "none";
        // An SSL profile decides how encrypted traffic is opened, not what is looked for in it, so alone it is no inspection.
        if (InspectionKeys.Any(policy.Values.ContainsKey))
            return string.Join(", ", new[] { "av-profile", "webfilter-profile", "ips-sensor", "application-list", "ssl-ssh-profile", "profile-group" }
                .Where(policy.Values.ContainsKey).Select(k => policy.Get(k)));
        if (InspectionKeys.Concat(OtherProfileKeys).Any(policy.Has))
            return "unknown";
        // Only a full capture prints empty settings, and it prints all of them.
        return InspectionKeys.Any(policy.Empty.Contains) ? "none" : "unknown";
    }

    private static string Some(IReadOnlyCollection<string> names) => string.Join(", ", names.Take(8)) + (names.Count > 8 ? ", …" : "");

    /// <summary>
    /// Whether an admin can sign in from any address; null when the file does not show it. The first trusted host decides: with 0.0.0.0/0 there the
    /// admin is open whatever the others say, and 0.0.0.0/0 in a later one opens nothing. It is 0.0.0.0/0 by default.
    /// Source: Fortinet, "Configuring Administrator access to a FortiGate using Trusted Hosts", examples 2 and 3 (community.fortinet.com, ta-p/190592).
    /// </summary>
    private static bool? FromAnywhere(Node admin)
    {
        var first = admin.Get("trusthost1", "0.0.0.0, 0.0.0.0").Split(", ");
        if (first.Length == 1)
            first = first[0].Split('/');
        if (first.Length != 2 || !IPAddress.TryParse(first[0], out _))
            return null;
        if (first[1] is "0.0.0.0" or "0")
            return true;
        return first[1].Contains('.') ? IPAddress.TryParse(first[1], out _) ? false : null : int.TryParse(first[1], out var bits) && bits is > 0 and <= 32 ? false : null;
    }

    public static PolicyInput Parse(string raw, CancellationToken token = default)
    {
        var root = new Node("root", "root");
        var stack = new Stack<Node>();
        stack.Push(root);
        var warnings = new List<string>();
        var dropped = new List<string>();
        int strayClosers = 0;
        var unclosedQuotes = new List<int>();
        var textsWithPolicies = new List<int>();
        static bool IsPolicyTable(Node node) => node.Kind == "config" && node.Name == "firewall policy";
        // A policy that loses its "next" (cut-off capture, hand edits) may be missing settings such as
        // "set status disable", so it is left out instead of being reviewed with guessed values.
        void DropIfPolicy(Node node, Node parent)
        {
            if (node.Kind == "edit" && parent.Kind == "config" && parent.Name == "firewall policy" && parent.Children.Remove(node))
                dropped.Add(node.Name);
        }
        var lines = raw.Split('\n');
        for (int i = 0; i < lines.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var line = lines[i].Trim();
            if (line.StartsWith("config ") || line.StartsWith("edit "))
            {
                if (stack.Count >= 128)
                    throw new InvalidDataException("FortiOS configuration nesting exceeds 128 levels. Check that the file is a FortiOS configuration.");
                var split = line.IndexOf(' ');
                var node = new Node(line[..split], line[(split + 1)..].Trim('"'));
                stack.Peek().Children.Add(node);
                stack.Push(node);
            }
            else if (line == "next" || line == "end")
            {
                var expected = line == "next" ? "edit" : "config";
                if (stack.Count > 1 && stack.Peek().Kind == expected)
                    stack.Pop();
                else if (stack.Take(stack.Count - 1).Any(n => n.Kind == expected))
                {
                    // Close the sections that were left open, up to the one this line ends.
                    strayClosers++;
                    while (true)
                    {
                        var closing = stack.Pop();
                        DropIfPolicy(closing, stack.Peek());
                        if (closing.Kind == expected)
                            break;
                    }
                }
                else
                    strayClosers++;
            }
            else if (line.StartsWith("set "))
            {
                var node = stack.Peek();
                var key = line[4..].TrimStart().Split(' ', 2)[0];
                var text = line;
                var cut = false;
                // Banners, certificates and comments can hold a quoted value across several lines.
                if (HasOpenQuote(line))
                {
                    var inPolicy = node.Kind == "edit" && IsPolicyTable(stack.ElementAt(1));
                    if (ReadQuotedLines(lines, i, key, inPolicy, token, out var last, out var holdsPolicies) is { } whole)
                    {
                        text = whole;
                        if (holdsPolicies)
                            textsWithPolicies.Add(i + 1);
                        i = last;
                    }
                    else
                    {
                        // Keep only its own line and go on from the next one, or it would swallow the settings and policies after it.
                        unclosedQuotes.Add(i + 1);
                        text = line + "\"";
                        cut = true;
                    }
                }
                var parts = text[4..].TrimStart().Split(' ', 2);
                node.Forget(key);
                if (parts.Length < 2)
                    continue;
                if (cut && !IsFreeText(key))
                    node.Unreadable.Add(key);
                else if (Value(parts[1]) is { Length: > 0 } value)
                    node.Values[key] = value;
                else
                    node.Empty.Add(key);
            }
            else if (line.StartsWith("unset "))
                stack.Peek().Forget(line[6..].Trim());
        }
        if (stack.Count != 1)
        {
            var open = string.Join(" › ", stack.Reverse().Skip(1).Select(n => n.Kind == "edit" ? "edit " + n.Name : n.Name));
            warnings.Add($"The capture ends inside '{open}', so it may be cut off. Settings after that point are missing; capture the complete configuration and select Reload.");
            while (stack.Count > 1)
            {
                var closing = stack.Pop();
                DropIfPolicy(closing, stack.Peek());
            }
        }
        if (unclosedQuotes.Count > 0)
            warnings.Add($"Line(s) {Some(unclosedQuotes)} open a quoted value that is never closed; only that line was read for it. Names and comments keep the text of that line, other settings count as unknown. Check those settings in the original capture.");
        if (textsWithPolicies.Count > 0)
            warnings.Add($"The text that starts on line(s) {Some(textsWithPolicies)} holds firewall policy commands (for example a script). It was read as text; the policies in it are not reviewed.");
        if (strayClosers > 0)
            warnings.Add($"{strayClosers} 'next' or 'end' line(s) did not match an open section. Check that the capture was not edited by hand or mixed with other output.");
        if (dropped.Count > 0)
            warnings.Add($"Left out {dropped.Count} incomplete firewall policy entr{(dropped.Count == 1 ? "y" : "ies")} ({string.Join(", ", dropped.Take(8))}{(dropped.Count > 8 ? ", …" : "")}) because the capture did not close them.");
        var rules = new List<PolicyRule>();
        var cis = new Dictionary<string, CisCheck>();
        var nist = new Dictionary<string, object?>
        {
            ["sw_version"] = Regex.Match(raw, @"(?m)^(?:Version:\s*|#config-version=)([^\r\n]+)") is { Success: true } ver ? ver.Groups[1].Value.Trim() : "Not Found (Collect 'get system status' or config header)",
            ["default_deny_enforced"] = false
        };
        if (Regex.Match(raw, @"(?m)^Serial-Number:\s*(\S+)") is { Success: true } serialMatch)
            nist["serial"] = serialMatch.Groups[1].Value;
        if (Regex.Match(raw, @"(?m)^Hostname:\s*(\S+)") is { Success: true } hostStatusMatch)
            nist["hostname"] = hostStatusMatch.Groups[1].Value;

        var insecureInterfaces = new List<string>();
        int localInCount = 0;
        int policy6Count = 0;
        int dosPolicyCount = 0;

        var notes = new List<string>
        {
            HitCounterMerge.UnknownCountersNote,
            "FortiOS configuration import: named objects/groups are not expanded and missing explicit settings need evidence. Only config firewall policy is imported; policy6, local-in, proxy policies, NAT and routing are outside this scan."
        };
        void Record(string key, CisCheck check, string scope)
        {
            check = check with
            {
                Value = scope + ": " + check.Value
            };
            if (cis.TryGetValue(key, out var previous))
            {
                var status = previous.Status == "Fail" || check.Status == "Fail" ? "Fail" : previous.Status == "Unknown" || check.Status == "Unknown" ? "Unknown" : "Pass";
                check = check with
                {
                    Status = status,
                    Value = previous.Value + "; " + check.Value
                };
            }
            cis[key] = check;
        }
        var otherProfiles = new List<string>();
        var otherProfileKeys = new SortedSet<string>(StringComparer.Ordinal);
        void Visit(Node node, string vdom)
        {
            token.ThrowIfCancellationRequested();
            if (node.Name == "vdom" && node.Kind == "config")
            {
                foreach (var child in node.Children)
                    Visit(child, child.Name);
                return;
            }
            if (node.Kind == "config" && node.Name == "firewall policy")
                foreach (var policy in node.Children.Where(c => c.Kind == "edit"))
                {
                    if (rules.Count >= 100000)
                        throw new InvalidDataException("Policy export exceeds 100,000 rules.");
                    var inspection = Inspection(policy);
                    if (inspection == "unknown" && OtherProfileKeys.Any(policy.Has))
                    {
                        otherProfiles.Add(policy.Name);
                        otherProfileKeys.UnionWith(OtherProfileKeys.Where(policy.Has));
                    }
                    // FortiOS 7 keeps IPv6 addresses (srcaddr6/dstaddr6) and user groups apart from srcaddr/users. Both widen what the
                    // policy matches, so the broad-access checks read the combined members; the IPv6 fields also stay separate so a
                    // shadow check never treats an IPv4-only rule as covering IPv6 traffic.
                    string Combined(params string[] keys)
                    {
                        if (keys.Any(policy.Unreadable.Contains))
                            return "unknown";
                        var members = keys.Where(policy.Values.ContainsKey)
                            .SelectMany(k => policy.Get(k).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
                        return members.Count > 0 ? string.Join(", ", members) : "unknown";
                    }
                    rules.Add(new(rules.Count + 1, new(StringComparer.OrdinalIgnoreCase)
                    {
                        ["Policy"] = policy.Name,
                        ["Name"] = policy.Get("name", policy.Name),
                        ["VDOM"] = vdom,
                        ["Status"] = policy.Get("status", "enable"),
                        ["Action"] = policy.Get("action", "deny"),
                        ["From"] = policy.Get("srcintf"),
                        ["To"] = policy.Get("dstintf"),
                        ["Source"] = Combined("srcaddr", "srcaddr6"),
                        ["Destination"] = Combined("dstaddr", "dstaddr6"),
                        ["Source Address6"] = policy.Get("srcaddr6", ""),
                        ["Destination Address6"] = policy.Get("dstaddr6", ""),
                        ["Source User"] = policy.Has("users") || policy.Has("groups") ? Combined("users", "groups") : "any",
                        ["Unsupported Constraints"] = new[] { "internet-service", "internet-service-src", "internet-service6", "internet-service6-src", "service-negate" }.Any(k => policy.Get(k) == "enable") ? "yes" : "no",
                        ["Service"] = policy.Get("service"),
                        ["Schedule"] = policy.Get("schedule"),
                        ["Negate Source"] = policy.Get("srcaddr-negate", "no") == "enable" ? "yes" : "no",
                        ["Negate Destination"] = policy.Get("dstaddr-negate", "no") == "enable" ? "yes" : "no",
                        ["Security Profiles"] = inspection,
                        ["Log"] = policy.Get("logtraffic") == "disable" ? "disabled" : policy.Get("logtraffic"),
                        ["Hit Count"] = "unknown",
                        ["Description"] = SecretRedactor.Redact(policy.Get("comments", ""))
                    }));
                }
            if (node.Name == "system global" && node.Kind == "config")
            {
                var timeout = node.Get("admintimeout");
                Record("idle_timeout", new(int.TryParse(timeout, out var minutes) ? minutes is > 0 and <= 10 ? "Pass" : "Fail" : "Unknown", timeout, "Admin idle timeout (local review threshold: 1–10 minutes)"), vdom);
                if (node.Values.ContainsKey("pre-login-banner") || node.Values.ContainsKey("post-login-banner"))
                {
                    var pre = node.Get("pre-login-banner", "disable");
                    var post = node.Get("post-login-banner", "disable");
                    var bannerPass = pre == "enable" || post == "enable";
                    Record("login_banner", new(bannerPass ? "Pass" : "Fail", $"pre={pre}, post={post}", "Legal Login Banner (pre/post-login-banner)"), vdom);
                }
                if (node.Values.ContainsKey("hostname"))
                    nist["hostname"] = node.Get("hostname");
                if (node.Values.ContainsKey("admin-lockout-threshold") || node.Values.ContainsKey("admin-lockout-duration"))
                    nist["admin_lockout"] = $"threshold={node.Get("admin-lockout-threshold")}, duration={node.Get("admin-lockout-duration")}s";
                if (node.Values.ContainsKey("admin-ssh-v1"))
                    nist["ssh_v1_status"] = node.Get("admin-ssh-v1") == "disable" ? "Pass (Disabled)" : "Fail (SSHv1 Enabled)";
                if (node.Values.ContainsKey("admin-https-ssl-versions"))
                    nist["tls_versions"] = node.Get("admin-https-ssl-versions");
            }
            if (node.Name == "system password-policy" && node.Kind == "config")
            {
                var status = node.Get("status");
                var length = node.Get("minimum-length");
                Record("pwd_complexity", new(status == "disable" ? "Fail" : status == "enable" && int.TryParse(length, out var n) ? n >= 12 ? "Pass" : "Fail" : "Unknown", $"status={status}, minimum-length={length}", "Local password baseline (enabled; minimum 12 characters)"), vdom);
            }
            if (node.Name == "system admin" && node.Kind == "config")
            {
                var admins = node.Children.Where(c => c.Kind == "edit").ToList();
                if (admins.Count > 0)
                {
                    var hosts = admins.ToLookup(FromAnywhere, a => a.Name);
                    var unrestricted = hosts[true].ToList();
                    var unclear = hosts[null].ToList();
                    Record("mgmt_acls", new(unrestricted.Count > 0 ? "Fail" : unclear.Count > 0 ? "Unknown" : "Pass",
                        unrestricted.Count > 0 ? $"Unrestricted admin(s): {string.Join(", ", unrestricted)}"
                            : unclear.Count > 0 ? $"Trusted hosts not readable for admin(s): {string.Join(", ", unclear)}"
                            : $"Trusted hosts enforced ({admins.Count} admins)", "Management Interface & Admin Trusthost ACLs"), vdom);
                }
            }
            if (node.Name == "system interface" && node.Kind == "config")
            {
                foreach (var iface in node.Children.Where(c => c.Kind == "edit"))
                {
                    var access = iface.Get("allowaccess", "");
                    var bad = new List<string>();
                    if (Regex.IsMatch(access, @"\btelnet\b", RegexOptions.IgnoreCase))
                        bad.Add("Telnet");
                    if (Regex.IsMatch(access, @"\bhttp\b", RegexOptions.IgnoreCase))
                        bad.Add("HTTP (Cleartext)");
                    if (bad.Count > 0)
                        insecureInterfaces.Add($"{iface.Name} ({string.Join(", ", bad)})");
                }
            }
            if (node.Name == "system ha" && node.Kind == "config")
            {
                var mode = node.Get("mode", "standalone");
                var enc = node.Get("encryption", "disable");
                nist["ha_status"] = $"mode={mode}, encryption={enc}";
            }
            if (node.Name == "system ntp" && node.Kind == "config")
                nist["ntp_status"] = $"ntpsync={node.Get("ntpsync", "unknown")}";
            if ((node.Name == "log syslogd setting" || node.Name == "log fortianalyzer setting") && node.Kind == "config")
            {
                var status = node.Get("status", "disable");
                var server = node.Get("server", "none");
                if (status == "enable" || !nist.ContainsKey("syslog_forwarding"))
                    nist["syslog_forwarding"] = $"{node.Name}: status={status}, server={server}";
            }
            if (node.Name == "system snmp community" && node.Kind == "config" && node.Children.Any(c => c.Kind == "edit" && c.Get("status", "enable") != "disable"))
                nist["snmp_security"] = "Fail (Cleartext SNMPv1/v2c community enabled)";
            if (node.Name == "system snmp user" && node.Kind == "config" && !nist.ContainsKey("snmp_security") && node.Children.Any(c => c.Kind == "edit"))
                nist["snmp_security"] = "Pass (SNMPv3 configured)";
            if (node.Name == "firewall DoS-policy" && node.Kind == "config")
            {
                var policies = node.Children.Where(c => c.Kind == "edit").ToList();
                // Status is "enable" unless the file says otherwise (FortiOS CLI reference, config firewall DoS-policy).
                int enabled = policies.Count(p => p.Get("status", "enable") == "enable");
                bool unclear = policies.Any(p => p.Get("status", "enable") is not ("enable" or "disable"));
                dosPolicyCount += enabled;
                Record("zone_protection", new(enabled > 0 ? "Pass" : unclear ? "Unknown" : "Fail", $"{policies.Count} DoS policy entry(s), {enabled} enabled", "Untrust Zone / DoS Flood Protection"), vdom);
            }
            if (node.Name == "firewall local-in-policy" && node.Kind == "config")
                localInCount += node.Children.Count(c => c.Kind == "edit");
            if (node.Name == "firewall policy6" && node.Kind == "config")
                policy6Count += node.Children.Count(c => c.Kind == "edit");

            foreach (var child in node.Children)
                Visit(child, vdom);
        }
        Visit(root, "root");
        if (otherProfiles.Count > 0)
            warnings.Add($"Policies with only security profiles that the inspection check does not judge ({string.Join(", ", otherProfileKeys)}) need a manual check of their inspection: {otherProfiles.Count} ({Some(otherProfiles)}).");
        if (rules.Count == 0)
            throw new InvalidDataException(warnings.Count > 0
                ? "No complete firewall policy entries were found: " + string.Join(" ", warnings)
                : "No 'config firewall policy' entries were found. Capture 'show full-configuration firewall policy' (per VDOM if VDOMs are used), or open a policy CSV export instead.");
        nist["insecure_mgt_profiles"] = insecureInterfaces;
        if (dosPolicyCount > 0)
            nist["dos_policies"] = dosPolicyCount;
        if (localInCount > 0)
            nist["local_in_policies"] = localInCount;
        if (policy6Count > 0)
            nist["ipv6_policies"] = policy6Count;
        var lastActive = rules.LastOrDefault(r => r.Get("Status").Equals("enable", StringComparison.OrdinalIgnoreCase) || r.Get("Status").Equals("enabled", StringComparison.OrdinalIgnoreCase));
        if (lastActive is not null)
        {
            var isDeny = lastActive.Get("Action").Equals("deny", StringComparison.OrdinalIgnoreCase) && lastActive.Get("Source").Equals("all", StringComparison.OrdinalIgnoreCase) && lastActive.Get("Destination").Equals("all", StringComparison.OrdinalIgnoreCase);
            nist["default_deny_enforced"] = isDeny;
            nist["default_deny_logged"] = isDeny && !lastActive.Get("Log").Equals("disabled", StringComparison.OrdinalIgnoreCase) && !lastActive.Get("Log").Equals("unknown", StringComparison.OrdinalIgnoreCase);
        }
        return new(FirewallVendor.Fortinet, rules, notes, nist, cis) { ImportWarnings = warnings };
    }
}
