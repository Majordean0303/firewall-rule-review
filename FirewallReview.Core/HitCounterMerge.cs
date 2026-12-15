namespace FirewallReview.Core;

public sealed record HitCounterResult(PolicyInput Input, int MatchedRules, int CounterRows, IReadOnlyList<string> UnmatchedNames);

/// <summary>
/// Adds rule usage counters from a separate export to an imported rulebase, for captures that
/// carry no counters (FortiOS configuration) or stale ones. Rules without a matching counter
/// keep "unknown", so usage checks still report missing evidence for them.
/// </summary>
public static class HitCounterMerge
{
    public const string UnknownCountersNote = "FortiOS configuration import: hit counters are unknown. Use Add hit counters with a policy list export (Policy ID or Name, Hit Count) to review rule usage.";

    private static readonly string[] IdColumns = ["Policy", "ID", "Policy ID", "Policy Id", "Seq #"];
    private static readonly string[] NameColumns = ["Name", "Rule Name", "Policy Name", "Rule"];
    private static readonly string[] CountColumns = ["Hit Count", "Hits", "Rule Usage Hit Count", "Rule Usage Rule Usage", "Hit count"];
    private static readonly string[] LastColumns = ["Last Hit Date", "Last Hit", "Last Used", "Rule Usage Last Hit"];
    private static readonly string[] ScopeColumns = ["VDOM", "Virtual System", "Vsys", "Device Group", "Scope"];

    private sealed record Counter(string? Id, string? Name, string? Scope, string Count, string? Last);

    public static async Task<HitCounterResult> ApplyAsync(PolicyInput input, string path, CancellationToken token = default)
    {
        if (!File.Exists(path))
            throw new FileNotFoundException("The hit-counter file no longer exists at this location.", path);
        var extension = Path.GetExtension(path).ToLowerInvariant();
        var counters = extension is ".txt" or ".log"
            ? PanosParser.ParseHitCountLines(await PolicyReader.ReadTextAsync(path, token)).Select(h => new Counter(null, h.Name, h.Scope, h.Count, h.Last)).ToList()
            : ReadCounterTable(path, token);
        if (counters.Count == 0)
            throw new InvalidDataException(extension is ".txt" or ".log"
                ? "No hit-counter lines were found. Save the output of 'show rule-hit-count vsys vsys-name vsys1 rule-base security rules all' as text."
                : "No hit-counter rows were found.");

        var pa = input.Vendor == FirewallVendor.PaloAlto;
        var countField = pa ? "Rule Usage Hit Count" : "Hit Count";
        var used = new HashSet<Counter>();
        var clashes = new List<string>();
        var byId = counters.Any(c => c.Id is not null);
        // How many imported rules share each ID or name: a counter without a scope cannot be pinned to one of them.
        var keyCounts = input.Rules.GroupBy(r => Key(r, pa, byId), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Count(), StringComparer.OrdinalIgnoreCase);
        int matched = 0;
        var rules = new List<PolicyRule>(input.Rules.Count);
        foreach (var rule in input.Rules)
        {
            token.ThrowIfCancellationRequested();
            var counter = Match(rule, counters, pa, byId, keyCounts, clashes);
            if (counter is null)
            {
                // As the class contract says: a rule the counter file does not cover is unknown, never a stale zero from the export.
                var unknown = new Dictionary<string, string>(rule.Fields, StringComparer.OrdinalIgnoreCase) { [countField] = "unknown" };
                if (pa)
                    unknown.Remove("Rule Usage Rule Usage");
                rules.Add(rule with { Fields = unknown });
                continue;
            }
            used.Add(counter);
            matched++;
            var fields = new Dictionary<string, string>(rule.Fields, StringComparer.OrdinalIgnoreCase)
            {
                [countField] = counter.Count.Trim()
            };
            if (pa)
                fields.Remove("Rule Usage Rule Usage");
            if (counter.Last is { Length: > 0 } last)
                fields["Last Hit Date"] = last.Trim();
            rules.Add(rule with { Fields = fields });
        }
        if (matched == 0 && clashes.Count > 0)
            throw new InvalidDataException($"The counter rows could not be matched to one rule each: {string.Join(", ", clashes.Distinct().Take(8))} appear in more than one {(pa ? "vsys or rulebase" : "VDOM")}. Add a {(pa ? "Virtual System" : "VDOM")} column, or export the counters for one {(pa ? "vsys" : "VDOM")} at a time.");
        if (matched == 0)
            throw new InvalidDataException("None of the counter rows matched an imported rule. Check that the export comes from the same firewall and VDOM or vsys, and that it has a Policy ID or Name column.");

        var unmatched = counters.Where(c => !used.Contains(c)).Select(c => c.Name ?? c.Id ?? "?").Distinct().ToList();
        var notes = input.CoverageNotes.Where(n => n != UnknownCountersNote).ToList();
        notes.Add($"Hit counters added from {Path.GetFileName(path)}: {matched} of {input.Rules.Count} rules matched." +
            (unmatched.Count > 0 ? $" {unmatched.Count} counter row(s) matched no imported rule ({string.Join(", ", unmatched.Take(8))}{(unmatched.Count > 8 ? ", …" : "")})." : "") +
            (clashes.Count > 0 ? $" {clashes.Distinct().Count()} rule name(s) or ID(s) were left unknown because their counters could not be told apart ({string.Join(", ", clashes.Distinct().Take(8))})." : "") +
            (matched < input.Rules.Count ? " Rules without a counter remain unknown." : ""));
        return new(input with { Rules = rules, CoverageNotes = notes }, matched, counters.Count, unmatched);
    }

    /// <summary>True when the two scopes (vsys, device group or VDOM) can be the same place: equal, or one is not recorded.</summary>
    internal static bool ScopesAgree(string? a, string? b) =>
        string.IsNullOrWhiteSpace(a) || a.Trim() == "-" || string.IsNullOrWhiteSpace(b) || b.Trim() == "-" ||
        a.Trim().Equals(b.Trim(), StringComparison.OrdinalIgnoreCase);

    private static string RuleName(PolicyRule rule, bool pa)
    {
        var name = rule.Name;
        if (pa && name.EndsWith("_Disabled", StringComparison.OrdinalIgnoreCase) && rule.Get("Disabled").Equals("yes", StringComparison.OrdinalIgnoreCase))
            name = name[..^"_Disabled".Length];
        return name;
    }

    // PAN-OS captures carry "Scope"; a Palo Alto CSV export names the column VSYS (or Virtual System / Device Group).
    private static readonly string[] PaloRuleScopeColumns = ["Scope", "VSYS", "Virtual System", "Device Group"];

    private static string Scope(PolicyRule rule, bool pa)
    {
        if (!pa)
            return rule.Get("VDOM");
        foreach (var column in PaloRuleScopeColumns)
            if (rule.Get(column) is { Length: > 0 } value && value != "-")
                return value;
        return "";
    }

    // FortiOS rules are matched by policy ID when the counter file has one; otherwise by name.
    private static string Key(PolicyRule rule, bool pa, bool byId) =>
        !pa && byId && rule.Get("Policy").Length > 0 ? "id:" + rule.Get("Policy") : "name:" + RuleName(rule, pa);

    private static Counter? Match(PolicyRule rule, List<Counter> counters, bool pa, bool byId, Dictionary<string, int> keyCounts, List<string> clashes)
    {
        var key = Key(rule, pa, byId);
        var name = RuleName(rule, pa);
        bool SameName(Counter c) => c.Name is { } n && n.Equals(name, StringComparison.OrdinalIgnoreCase);
        // When both the rule and the counter row carry a policy ID, the ID decides; a row without one may match by name.
        var candidates = key.StartsWith("id:", StringComparison.Ordinal)
            ? counters.Where(c => c.Id is { } id ? id == rule.Get("Policy") : SameName(c))
            : counters.Where(SameName);
        var scope = Scope(rule, pa);
        var compatible = candidates.Where(c => ScopesAgree(c.Scope, scope)).ToList();
        if (compatible.Count == 0)
            return null;
        var exact = scope.Length == 0 ? [] : compatible.Where(c => c.Scope is { } s && s.Equals(scope, StringComparison.OrdinalIgnoreCase)).ToList();
        var label = key[(key.IndexOf(':') + 1)..];
        // Counters with no scope cannot tell apart several rules with the same ID or name (two VDOMs, two vsys).
        if (exact.Count == 0 && keyCounts.GetValueOrDefault(key) > 1)
        {
            clashes.Add(label);
            return null;
        }
        var pool = exact.Count > 0 ? exact : compatible;
        // Repeated rows that disagree (for example 0 and 9000 hits) leave the rule unknown instead of picking one.
        if (pool.Select(c => (c.Count.Trim(), c.Last?.Trim())).Distinct().Count() > 1)
        {
            clashes.Add(label);
            return null;
        }
        return pool[^1];
    }

    private static List<Counter> ReadCounterTable(string path, CancellationToken token)
    {
        var (headers, rows) = PolicyReader.ReadTable(path, token);
        int Find(string[] names) => Array.FindIndex(headers, h => names.Contains(h, StringComparer.OrdinalIgnoreCase));
        int id = Find(IdColumns), name = Find(NameColumns), count = Find(CountColumns), last = Find(LastColumns), scope = Find(ScopeColumns);
        if (count < 0)
            throw new InvalidDataException($"The file has no hit-count column. Expected one of: {string.Join(", ", CountColumns)}.");
        if (id < 0 && name < 0)
            throw new InvalidDataException("The file has no column that identifies the rule. Expected a Policy ID or Name column.");
        string? Cell(string[] f, int i) => i >= 0 && i < f.Length && f[i].Trim().Length > 0 ? f[i].Trim() : null;
        return rows.Where(r => Cell(r.Fields, count) is not null)
            .Select(r => new Counter(Cell(r.Fields, id), Cell(r.Fields, name), Cell(r.Fields, scope), Cell(r.Fields, count)!, Cell(r.Fields, last)))
            .ToList();
    }
}
