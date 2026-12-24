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
        /// <summary>The VDOM of the CLI session this section was captured in, when the file shows it.</summary>
        public string? Vdom { get; init; }
        /// <summary>Part of this section is missing or could not be read, so a setting it does not show is unknown.</summary>
        public bool Incomplete { get; set; }
        /// <summary>Settings appeared where only entries belong: the "edit" line before them was lost.</summary>
        public bool LostEntry { get; set; }
        public bool Has(string key) => Unreadable.Contains(key) || Values.ContainsKey(key);
        public string Get(string key, string fallback = "unknown") => Unreadable.Contains(key) ? "unknown" : Values.GetValueOrDefault(key, fallback);
        /// <summary>A setting that FortiOS leaves out of a backup when it has its default; in an incomplete section its absence shows nothing.</summary>
        public string OrDefault(string key, string value) => Get(key, Incomplete ? "unknown" : value);
        public void Forget(string key)
        {
            Values.Remove(key);
            Unreadable.Remove(key);
            Empty.Remove(key);
        }
        public bool SameAs(Node other) =>
            Kind == other.Kind && Name == other.Name && Incomplete == other.Incomplete && Unreadable.SetEquals(other.Unreadable) &&
            Values.Count == other.Values.Count && Values.All(v => other.Values.TryGetValue(v.Key, out var value) && value == v.Value) &&
            Children.Count == other.Children.Count && Children.Zip(other.Children).All(pair => pair.First.SameAs(pair.Second));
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

    private static readonly Regex Escape = new(@"\x1b\[[0-9;?]*[ -/]*[@-~]", RegexOptions.CultureInvariant);
    private const string Pager = "--More--";
    // "set srcaddr " before a quote: that quote opens a value, it does not close one.
    private static readonly Regex SettingStart = new(@"^\s*set\s+[\w-]+\s+$", RegexOptions.CultureInvariant);
    // A line the parser would read as configuration; blank lines and "#" lines say nothing.
    private static readonly Regex ConfigLine = new(@"^(?:(?:config|edit|set|unset) |(?:next|end)$|#|$)", RegexOptions.CultureInvariant);
    // Settings that FortiOS prints with quotes, so a quote on such a line can be one of a damaged pair.
    private static readonly Regex QuotedSetting = new(@"^set (?:name|comments?|srcintf|dstintf|srcaddr6?|dstaddr6?|service|schedule|users|groups|fsso-groups|[\w-]+-profile|ips-sensor|application-list|profile-group) \S", RegexOptions.CultureInvariant);
    // Longest comment FortiOS accepts: a line further away than this is no text of a cut comment.
    private const int LongestComment = 1023;
    // "FGT (A) # show firewall policy": host name, VDOM or section, command.
    private static readonly Regex Prompt = new(@"^[\w.-]+ (?:\(([^()]+)\) )?[#$](?: *$| +(\S.*)$)", RegexOptions.CultureInvariant);
    private static readonly Regex Command = new(@"^(?:show|get|config|diagnose|execute|edit|next|end|exit|abort)\b", RegexOptions.CultureInvariant);

    /// <summary>The lines of the capture as an unpaged session would show them, with their line number in the file.</summary>
    private static (List<string> Lines, List<int> Numbers, int Pagers) ReadLines(string raw, CancellationToken token)
    {
        var source = raw.Split('\n');
        var lines = new List<string>(source.Length);
        var numbers = new List<int>(source.Length);
        int pagers = 0;
        for (int i = 0; i < source.Length; i++)
        {
            token.ThrowIfCancellationRequested();
            var line = source[i].TrimEnd('\r');
            if (line.IndexOfAny(['\r', '\b', '\u001b']) < 0 && !line.Contains(Pager, StringComparison.Ordinal))
            {
                lines.Add(line);
                numbers.Add(i + 1);
                continue;
            }
            // The pager prompt is wiped with a carriage return, backspaces or an escape sequence, and the next line of output follows on the same line.
            // Every part between carriage returns is kept as its own line, so nothing is lost when they are the only line ends.
            foreach (var part in Escape.Replace(line, "").Replace("\b", "").Split('\r'))
            {
                var text = part;
                while (text.AsSpan().TrimStart().StartsWith(Pager))
                {
                    text = text[(text.IndexOf(Pager, StringComparison.Ordinal) + Pager.Length)..];
                    pagers++;
                }
                if (text.AsSpan().TrimEnd().EndsWith(Pager))
                {
                    text = text[..text.LastIndexOf(Pager, StringComparison.Ordinal)];
                    pagers++;
                }
                if (string.IsNullOrWhiteSpace(text))
                    continue;
                lines.Add(text);
                numbers.Add(i + 1);
            }
        }
        return (lines, numbers, pagers);
    }

    /// <summary>
    /// Reads a quoted value that goes on after its first line (a banner, certificate, script or comment). A closed quote is one value, whatever
    /// its lines look like. Returns null when the quote was never closed (the next quote belongs to another setting) or when that is just as
    /// possible; <paramref name="last"/> is then the last line that may still be text of the value, or <paramref name="start"/>.
    /// No line up to the next quote holds one, so every line is read at most twice.
    /// </summary>
    /// <param name="isSet">Whether the entry already has a setting. FortiOS prints each one once, so a second one is text.</param>
    internal static string? ReadQuotedLines(IReadOnlyList<string> lines, int start, string key, bool inPolicy, CancellationToken token, out int last, out bool holdsPolicies, Func<string, bool>? isSet = null)
    {
        last = start;
        holdsPolicies = lines[start].EndsWith("\"config firewall policy", StringComparison.Ordinal);
        bool afterNext = false, entries = false, onlyConfig = true, sameEntry = true, near = true;
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { key };
        var text = new StringBuilder(lines[start].Trim());
        for (int i = start + 1; i < lines.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var line = lines[i];
            var trimmed = line.Trim();
            int quote = QuoteAt(line);
            var content = (quote < 0 ? line : line[..quote]).Trim();
            holdsPolicies |= content == "config firewall policy";
            entries |= afterNext && content.StartsWith("edit ", StringComparison.Ordinal);
            afterNext = content == "next";
            sameEntry &= !afterNext && content != "end" && !content.StartsWith("edit ", StringComparison.Ordinal) && !content.StartsWith("config ", StringComparison.Ordinal);
            near = near && text.Length <= LongestComment && !IsPrompt(trimmed);
            // Inside a value FortiOS writes a quote as \", so such a line without a real quote before it is text.
            bool isText = !ConfigLine.IsMatch(trimmed) || content.Contains("\\\"", StringComparison.Ordinal);
            if (sameEntry && content.StartsWith("set ", StringComparison.Ordinal))
            {
                var name = content[4..].TrimStart().Split(' ', 2)[0];
                isText |= !seen.Add(name) || isSet?.Invoke(name) == true;
            }
            onlyConfig &= !isText;
            // The lost quote of a comment can also have stood after any setting that follows in the same entry.
            bool afterComment = inPolicy && key == "comments" && sameEntry && quote < 0 && content.Length > 0;
            if (near && (isText || afterComment))
                last = i;
            text.Append('\n').Append(line);
            if (quote < 0)
                continue;
            var rest = line[(quote + 1)..];
            if (SettingStart.IsMatch(line[..quote]) || (rest.Trim().Length > 0 && (!char.IsWhiteSpace(rest[0]) || HasOpenQuote(rest))))
                return null;
            last = i;
            // Every line is a setting and the last one can have lost its own first quote: two damaged lines look the same as one text.
            // Only scripts and message texts are expected to hold configuration lines.
            if (onlyConfig && (inPolicy || entries) && key is not ("script" or "buffer") && QuotedSetting.IsMatch(trimmed))
                return null;
            holdsPolicies |= inPolicy && entries;
            return text.ToString();
        }
        return null;
    }

    /// <summary>Whether a line inside a section is a command prompt, which ends the output of the command before it.</summary>
    private static bool IsPrompt(string line) => Prompt.Match(line) is { Success: true } prompt && (prompt.Groups[2].Length == 0 || Command.IsMatch(prompt.Groups[2].Value));

    private static string Some(IReadOnlyCollection<int> numbers) => string.Join(", ", numbers.Take(8)) + (numbers.Count > 8 ? $", … ({numbers.Count} in all)" : "");
    private static string Some(IReadOnlyCollection<string> names) => string.Join(", ", names.Take(8)) + (names.Count > 8 ? ", …" : "");

    /// <summary>One policy table of the file, or one of several captures of it.</summary>
    private sealed record Capture(string Vdom, bool Named)
    {
        private string? label;
        public List<Node> Entries { get; init; } = [];
        public Dictionary<string, Node> ById { get; init; } = new(StringComparer.Ordinal);
        /// <summary>What the review shows as VDOM.</summary>
        public string Label { get => label ?? Vdom; set => label = value; }
        public void Add(Node entry)
        {
            Entries.Add(entry);
            ById.Add(entry.Name, entry);
        }
    }

    private static readonly string[] UserKeys = ["users", "groups", "fsso-groups"];
    // Conditions the shadow check cannot compare, and the settings beside the plain selectors that decide what a policy covers.
    private static readonly string[] Constraints = ["internet-service", "internet-service-src", "internet-service6", "internet-service6-src", "service-negate"];
    private static readonly string[] Reputations = ["reputation-minimum", "reputation-minimum6"];
    private static readonly string[] MatchKeys = ["action", "schedule", "srcaddr6", "dstaddr6", "srcaddr-negate", "dstaddr-negate", "srcaddr6-negate", "dstaddr6-negate"];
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
        if (policy.Incomplete || InspectionKeys.Concat(OtherProfileKeys).Any(policy.Has))
            return "unknown";
        // Only a full capture prints empty settings, and it prints all of them.
        return InspectionKeys.Any(policy.Empty.Contains) ? "none" : "unknown";
    }

    /// <summary>
    /// Whether an admin can sign in from any address; null when the file does not show it. The first trusted host decides: with 0.0.0.0/0 there the
    /// admin is open whatever the others say, and 0.0.0.0/0 in a later one opens nothing. It is 0.0.0.0/0 by default.
    /// Source: Fortinet, "Configuring Administrator access to a FortiGate using Trusted Hosts", examples 2 and 3 (community.fortinet.com, ta-p/190592).
    /// </summary>
    private static bool? FromAnywhere(Node admin)
    {
        var first = admin.OrDefault("trusthost1", "0.0.0.0, 0.0.0.0").Split(", ");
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
        // Up to this line, settings may be text of a quoted value that was cut: they are no facts.
        int doubtful = -1;
        var doubts = new List<string>();
        var unread = new List<int>();
        var lostEntries = new List<int>();
        var outside = new List<int>();
        var textsWithPolicies = new List<int>();
        string? session = null;
        var (lines, numbers, pagers) = ReadLines(raw, token);
        if (pagers > 0)
        {
            warnings.Add($"The capture was paged: {pagers} '--More--' prompt(s) were removed from it. Compare the number of policies with the firewall, or turn paging off ('config system console', 'set output standard', 'end') and capture again.");
            raw = string.Join('\n', lines);
        }
        static bool IsPolicyTable(Node node) => node.Kind == "config" && node.Name == "firewall policy";
        // Entries and settings never stand side by side in a FortiOS table.
        static bool IsTable(Node node) => IsPolicyTable(node) || (node.Kind == "config" && node.Children.Count > 0 && node.Children[^1].Kind == "edit");
        // An entry that loses its "next" (cut-off capture, hand edits) may be missing settings such as
        // "set status disable", so a policy is left out instead of being reviewed with guessed values.
        void CloseUnfinished()
        {
            var node = stack.Pop();
            var parent = stack.Peek();
            node.Incomplete = true;
            if (node.Kind == "edit" && IsPolicyTable(parent) && parent.Children.Remove(node))
                dropped.Add(node.Name);
        }
        void EndLostEntry(int line)
        {
            var node = stack.Peek();
            if (!node.LostEntry)
                return;
            node.LostEntry = false;
            node.Incomplete = true;
            lostEntries.Add(line);
        }
        string Open() => string.Join(" › ", stack.Reverse().Skip(1).Select(n => n.Kind == "edit" ? "edit " + n.Name : n.Name));
        for (int i = 0; i < lines.Count; i++)
        {
            token.ThrowIfCancellationRequested();
            var line = lines[i].Trim();
            if (line.Length == 0 || line[0] == '#')
                continue;
            if (line.StartsWith("config ", StringComparison.Ordinal) || line.StartsWith("edit ", StringComparison.Ordinal))
            {
                var split = line.IndexOf(' ');
                var kind = line[..split];
                if (kind == "edit")
                {
                    EndLostEntry(numbers[i]);
                    // FortiOS never puts one entry directly inside another: the "next" before this line was lost.
                    if (stack.Peek().Kind == "edit")
                    {
                        strayClosers++;
                        CloseUnfinished();
                    }
                }
                if (stack.Count >= 128)
                    throw new InvalidDataException("FortiOS configuration nesting exceeds 128 levels. Check that the file is a FortiOS configuration.");
                var name = line[(split + 1)..];
                if (HasOpenQuote(name))
                {
                    unclosedQuotes.Add(numbers[i]);
                    name = name.Trim('"').Trim();
                }
                if (kind == "edit" && stack.Count == 1)
                    outside.Add(numbers[i]);
                var node = new Node(kind, name.Trim('"')) { Vdom = stack.Count == 1 ? session : null, Incomplete = i <= doubtful };
                stack.Peek().Children.Add(node);
                stack.Push(node);
            }
            else if (line == "next" || line == "end")
            {
                var expected = line == "next" ? "edit" : "config";
                bool lost = stack.Peek().LostEntry;
                // When this line is text, settings further down belong to this entry as well.
                if (i <= doubtful)
                    stack.Peek().Incomplete = true;
                EndLostEntry(numbers[i]);
                if (lost && line == "next")
                    continue;
                if (stack.Count > 1 && stack.Peek().Kind == expected)
                    stack.Pop();
                else if (stack.Take(stack.Count - 1).Any(n => n.Kind == expected))
                {
                    // Close the sections that were left open, up to the one this line ends.
                    strayClosers++;
                    while (stack.Peek().Kind != expected)
                        CloseUnfinished();
                    // An entry closed this way is complete only up to the section that was left open inside it.
                    CloseUnfinished();
                }
                else
                    strayClosers++;
            }
            else if (line.StartsWith("set ", StringComparison.Ordinal))
            {
                var node = stack.Peek();
                if (IsTable(node))
                {
                    node.LostEntry = true;
                    continue;
                }
                var key = line[4..].TrimStart().Split(' ', 2)[0];
                if (i <= doubtful && !HasOpenQuote(line))
                {
                    // A setting the entry already has was read before the quote and stays; the second one is text.
                    if (!node.Has(key) && !node.Empty.Contains(key))
                        node.Unreadable.Add(key);
                    continue;
                }
                var text = line;
                var cut = false;
                // Banners, certificates and comments can hold a quoted value across several lines.
                if (HasOpenQuote(line))
                {
                    var inPolicy = node.Kind == "edit" && IsPolicyTable(stack.ElementAt(1));
                    if (ReadQuotedLines(lines, i, key, inPolicy, token, out var last, out var holdsPolicies, k => node.Has(k) || node.Empty.Contains(k)) is { } whole)
                    {
                        text = whole;
                        if (holdsPolicies)
                            textsWithPolicies.Add(numbers[i]);
                        i = last;
                    }
                    else
                    {
                        // Keep only its own line and go on from the next one, or it would swallow the settings and policies after it.
                        unclosedQuotes.Add(numbers[i]);
                        text = line + "\"";
                        cut = true;
                        if (last > i)
                        {
                            doubtful = Math.Max(doubtful, last);
                            doubts.Add($"{numbers[i]}–{numbers[last]}");
                        }
                    }
                }
                var parts = text[4..].TrimStart().Split(' ', 2);
                node.Forget(key);
                if (parts.Length < 2)
                    unread.Add(numbers[i]);
                if ((parts.Length < 2 && key != "name") || (cut && !IsFreeText(key)))
                    node.Unreadable.Add(key);
                else if (parts.Length == 2 && Value(parts[1]) is { Length: > 0 } value)
                    node.Values[key] = value;
                else
                    node.Empty.Add(key);
            }
            else if (line.StartsWith("unset ", StringComparison.Ordinal))
            {
                var node = stack.Peek();
                var key = line[6..].Trim();
                node.Forget(key);
                if (i <= doubtful)
                    node.Unreadable.Add(key);
            }
            else if (Prompt.Match(line) is { Success: true } prompt && (stack.Count == 1 || prompt.Groups[2].Length == 0 || Command.IsMatch(prompt.Groups[2].Value)))
            {
                if (stack.Count > 1)
                {
                    warnings.Add($"The output stops inside '{Open()}' at line {numbers[i]}, where a command prompt follows. Settings after that point are missing; capture that section again.");
                    while (stack.Count > 1)
                        CloseUnfinished();
                }
                // The VDOM of the session: from "edit <name>" at the "(vdom)" prompt, or from the prompt a policy capture was started at.
                var (place, command) = (prompt.Groups[1].Value, prompt.Groups[2].Value.Trim());
                if (place.Length == 0 || place == "global")
                    session = null;
                else if (place == "vdom" && command.StartsWith("edit ", StringComparison.Ordinal))
                    session = command[5..].Trim().Trim('"');
                else if (command.StartsWith("show ", StringComparison.Ordinal) && command.Contains("firewall policy", StringComparison.Ordinal))
                    session = place;
            }
            else if (stack.Count == 1)
            {
                // FortiOS answers "edit <vdom>" with "current vf=<vdom>:<index>".
                if (line.StartsWith("current vf=", StringComparison.Ordinal) && line.LastIndexOf(':') is > 11 and var colon)
                    session = line[11..colon];
            }
            else
            {
                unread.Add(numbers[i]);
                stack.Peek().Incomplete = true;
            }
        }
        if (stack.Count != 1)
        {
            warnings.Add($"The capture ends inside '{Open()}', so it may be cut off. Settings after that point are missing; capture the complete configuration and select Reload.");
            while (stack.Count > 1)
                CloseUnfinished();
        }
        if (unclosedQuotes.Count > 0)
            warnings.Add($"Line(s) {Some(unclosedQuotes)} open a quoted value that is never closed, or whose end is not certain; only that line was read for it. Names and comments keep the text of that line, other settings count as unknown. Check those settings in the original capture.");
        if (doubts.Count > 0)
            warnings.Add($"Because of such a quote, line(s) {Some(doubts)} can be settings or the text of a comment. Settings there count as unknown, and a policy that starts there is listed although it may be part of the text. Check those lines on the firewall.");
        if (textsWithPolicies.Count > 0)
            warnings.Add($"The text that starts on line(s) {Some(textsWithPolicies)} holds firewall policy commands (for example a script). It was read as text; the policies in it are not reviewed.");
        if (unread.Count > 0)
            warnings.Add($"{unread.Count} line(s) inside open sections were not understood and are not reviewed: line(s) {Some(unread)}. In a policy with such a line, settings the file does not show count as unknown instead of the FortiOS default. Check those lines in the original capture.");
        if (lostEntries.Count > 0)
            warnings.Add($"An 'edit' line is missing before line(s) {Some(lostEntries)}, so {lostEntries.Count} entr{(lostEntries.Count == 1 ? "y was" : "ies were")} left out, which can be firewall policies. Check that part of the original capture.");
        if (outside.Count > 0)
            warnings.Add($"The 'config' line before line(s) {Some(outside)} is missing: 'edit' entries stand outside any section. Firewall policies there are not reviewed, and VDOMs there are not named. Check that part of the original capture.");
        if (strayClosers > 0)
            warnings.Add($"{strayClosers} 'next' or 'end' line(s) are missing or did not match an open section. Check that the capture was not edited by hand or mixed with other output.");
        if (dropped.Count > 0)
            warnings.Add($"Left out {dropped.Count} incomplete firewall policy entr{(dropped.Count == 1 ? "y" : "ies")} ({Some(dropped)}) because the capture did not close them.");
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
        // The policy tables of the file. The same VDOM can appear more than once: captured twice, or two VDOMs the file does not name.
        var captures = new List<Capture>();
        int repeated = 0;
        var otherProfiles = new List<string>();
        var hiddenComments = new List<string>();
        void Collect(IEnumerable<Node> entries, string vdom, bool named)
        {
            var capture = new Capture(vdom, named);
            foreach (var entry in entries)
            {
                token.ThrowIfCancellationRequested();
                if (!capture.ById.TryGetValue(entry.Name, out var earlier))
                    capture.Add(entry);
                else if (earlier.SameAs(entry))
                    repeated++;
                else
                {
                    // One table holds an ID once: another capture starts here.
                    Keep(capture);
                    capture = new Capture(vdom, named);
                    capture.Add(entry);
                }
            }
            Keep(capture);
        }
        void Keep(Capture capture)
        {
            if (capture.Entries.Count == 0)
                return;
            for (int k = 0; k < captures.Count; k++)
            {
                var other = captures[k];
                if (other.Named && capture.Named && other.Vdom != capture.Vdom)
                    continue;
                var (small, large) = capture.Entries.Count <= other.Entries.Count ? (capture, other) : (other, capture);
                if (!small.Entries.All(e => large.ById.TryGetValue(e.Name, out var same) && same.SameAs(e)))
                    continue;
                // The same policies again, or a longer capture of them: keep the longer one, under the name the file gives.
                repeated += small.Entries.Count;
                var name = other.Named ? other : capture;
                captures[k] = large with { Vdom = name.Vdom, Named = name.Named };
                return;
            }
            captures.Add(capture);
        }
        void AddRule(Node policy, string vdom)
        {
            if (rules.Count >= 100000)
                throw new InvalidDataException("Policy export exceeds 100,000 rules.");
            var inspection = Inspection(policy);
            if (inspection == "unknown" && OtherProfileKeys.Any(policy.Has))
                otherProfiles.Add(policy.Name);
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
            string Negated(params string[] keys) => keys.Any(k => policy.Get(k, "disable") == "enable") ? "yes" : keys.Any(k => policy.OrDefault(k, "disable") == "unknown") ? "unknown" : "no";
            // One comment that takes too long must not stop the import, nor be shown with a secret in it.
            string Comment()
            {
                try
                {
                    return SecretRedactor.Redact(policy.OrDefault("comments", ""));
                }
                catch (RegexMatchTimeoutException)
                {
                    hiddenComments.Add(policy.Name);
                    return "[REDACTED]";
                }
            }
            rules.Add(new(rules.Count + 1, new(StringComparer.OrdinalIgnoreCase)
            {
                ["Policy"] = policy.Name,
                ["Name"] = policy.Get("name", policy.Name),
                ["VDOM"] = vdom,
                ["Status"] = policy.OrDefault("status", "enable"),
                ["Action"] = policy.OrDefault("action", "deny"),
                ["From"] = policy.Get("srcintf"),
                ["To"] = policy.Get("dstintf"),
                ["Source"] = Combined("srcaddr", "srcaddr6"),
                ["Destination"] = Combined("dstaddr", "dstaddr6"),
                ["Source Address6"] = policy.Get("srcaddr6", ""),
                ["Destination Address6"] = policy.Get("dstaddr6", ""),
                ["Source User"] = UserKeys.Any(policy.Has) ? Combined(UserKeys) : policy.OrDefault("users", "any"),
                ["Unsupported Constraints"] = Constraints.Any(k => policy.Get(k, "disable") == "enable")
                    // The default 0 sets no condition.
                    || Reputations.Any(k => policy.Get(k, "0") is not ("0" or "unknown")) ? "yes"
                    // A line that could not be read may hold a condition, and a condition that was cut decides what the policy covers.
                    : policy.Incomplete || Constraints.Concat(Reputations).Concat(UserKeys).Concat(MatchKeys).Any(policy.Unreadable.Contains) ? "unknown" : "no",
                ["Service"] = policy.Get("service"),
                ["Schedule"] = policy.Get("schedule"),
                ["Negate Source"] = Negated("srcaddr-negate", "srcaddr6-negate"),
                ["Negate Destination"] = Negated("dstaddr-negate", "dstaddr6-negate"),
                ["Security Profiles"] = inspection,
                ["Log"] = policy.Get("logtraffic") == "disable" ? "disabled" : policy.Get("logtraffic"),
                ["Hit Count"] = "unknown",
                ["Description"] = Comment()
            }));
        }
        void Visit(Node node, string vdom, bool named)
        {
            token.ThrowIfCancellationRequested();
            if (node.Name == "vdom" && node.Kind == "config")
            {
                foreach (var child in node.Children)
                    Visit(child, child.Name, true);
                return;
            }
            if (IsPolicyTable(node))
                Collect(node.Children.Where(c => c.Kind == "edit"), vdom, named);
            // A cut "config" line would hide a whole policy table. Every FortiOS table with interfaces, addresses and a schedule is named "… policy".
            else if (node.Kind == "config" && !Regex.IsMatch(node.Name, "policy(?:6|46|64)?$", RegexOptions.CultureInvariant)
                && node.Children.Count(c => c.Kind == "edit" && c.Has("srcintf") && c.Has("dstintf") && c.Has("schedule")) is > 0 and var hidden)
                warnings.Add($"{hidden} entr{(hidden == 1 ? "y" : "ies")} under '{node.Name}' look like firewall policies and are not reviewed: the 'config' line of that section seems cut. Check it in the original capture.");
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
                    Record("mgmt_acls", new(unrestricted.Count > 0 ? "Fail" : unclear.Count > 0 || node.Incomplete ? "Unknown" : "Pass",
                        unrestricted.Count > 0 ? $"Unrestricted admin(s): {string.Join(", ", unrestricted)}"
                            : unclear.Count > 0 ? $"Trusted hosts not readable for admin(s): {string.Join(", ", unclear)}"
                            : node.Incomplete ? "Not every admin account could be read"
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
                int enabled = policies.Count(p => p.OrDefault("status", "enable") == "enable");
                bool unclear = node.Incomplete || policies.Any(p => p.OrDefault("status", "enable") is not ("enable" or "disable"));
                dosPolicyCount += enabled;
                Record("zone_protection", new(enabled > 0 ? "Pass" : unclear ? "Unknown" : "Fail", $"{policies.Count} DoS policy entry(s), {enabled} enabled", "Untrust Zone / DoS Flood Protection"), vdom);
            }
            if (node.Name == "firewall local-in-policy" && node.Kind == "config")
                localInCount += node.Children.Count(c => c.Kind == "edit");
            if (node.Name == "firewall policy6" && node.Kind == "config")
                policy6Count += node.Children.Count(c => c.Kind == "edit");

            foreach (var child in node.Children)
                Visit(child, child.Vdom ?? vdom, named || child.Vdom is not null);
        }
        Visit(root, "root", false);

        if (repeated > 0)
            warnings.Add($"{repeated} repeated firewall policy entr{(repeated == 1 ? "y was" : "ies were")} read once: the file holds the same policies, with the same settings, more than once.");
        // Captures that differ come from different VDOMs or different times. Comparing them would call policies shadowed that are not.
        var unnamed = captures.Where(c => !c.Named).ToList();
        if (unnamed.Count > 0 && captures.Count > 1)
        {
            for (int k = 0; k < unnamed.Count; k++)
                unnamed[k].Label = $"unknown (capture {k + 1})";
            warnings.Add($"The file holds {captures.Count} different captures of firewall policies, {unnamed.Count} of them without a VDOM name. Those are listed as VDOM {Some(unnamed.Select(c => $"'{c.Label}'").ToList())} and are not compared with other captures for shadowing. Open one VDOM at a time, or capture the complete configuration, which names each VDOM.");
        }
        foreach (var same in captures.Where(c => c.Named).GroupBy(c => c.Vdom).Where(g => g.Count() > 1))
        {
            int number = 1;
            foreach (var later in same.Skip(1))
                later.Label = $"{later.Vdom} (capture {++number})";
            warnings.Add($"The file holds {number} different captures of the firewall policies of VDOM '{same.Key}'. The later ones are listed as VDOM {Some(same.Skip(1).Select(c => $"'{c.Label}'").ToList())} and are not compared with the first for shadowing. Open the current capture alone.");
        }
        foreach (var capture in captures)
            foreach (var policy in capture.Entries)
            {
                token.ThrowIfCancellationRequested();
                AddRule(policy, capture.Label);
            }
        if (hiddenComments.Count > 0)
            warnings.Add($"The comment of {hiddenComments.Count} polic{(hiddenComments.Count == 1 ? "y" : "ies")} ({Some(hiddenComments)}) could not be searched for secrets in time and is hidden.");
        if (otherProfiles.Count > 0)
            warnings.Add($"Policies with only security profiles that the inspection check does not judge ({string.Join(", ", OtherProfileKeys.Where(k => captures.Any(c => c.Entries.Any(e => e.Has(k)))))}) need a manual check of their inspection: {otherProfiles.Count} ({Some(otherProfiles)}).");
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
