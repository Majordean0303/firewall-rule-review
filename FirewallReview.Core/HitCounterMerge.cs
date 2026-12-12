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
        int matched = 0;
        var rules = new List<PolicyRule>(input.Rules.Count);
        foreach (var rule in input.Rules)
        {
            token.ThrowIfCancellationRequested();
            var counter = Match(rule, counters, pa);
            if (counter is null)
            {
                rules.Add(rule);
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
        if (matched == 0)
            throw new InvalidDataException("None of the counter rows matched an imported rule. Check that the export comes from the same firewall and VDOM or vsys, and that it has a Policy ID or Name column.");

        var unmatched = counters.Where(c => !used.Contains(c)).Select(c => c.Name ?? c.Id ?? "?").Distinct().ToList();
        var notes = input.CoverageNotes.Where(n => n != UnknownCountersNote).ToList();
        notes.Add($"Hit counters added from {Path.GetFileName(path)}: {matched} of {input.Rules.Count} rules matched." +
            (unmatched.Count > 0 ? $" {unmatched.Count} counter row(s) matched no imported rule ({string.Join(", ", unmatched.Take(8))}{(unmatched.Count > 8 ? ", …" : "")})." : "") +
            (matched < input.Rules.Count ? " Rules without a counter remain unknown." : ""));
        return new(input with { Rules = rules, CoverageNotes = notes }, matched, counters.Count, unmatched);
    }

    private static Counter? Match(PolicyRule rule, List<Counter> counters, bool pa)
    {
        var id = rule.Get("Policy");
        if (!pa && id.Length > 0 && counters.FirstOrDefault(c => c.Id is { } cid && cid.Trim() == id) is { } byId)
            return byId;
        var name = rule.Name;
        if (pa && name.EndsWith("_Disabled", StringComparison.OrdinalIgnoreCase) && rule.Get("Disabled").Equals("yes", StringComparison.OrdinalIgnoreCase))
            name = name[..^"_Disabled".Length];
        var byName = counters.Where(c => c.Name is { } n && n.Trim().Equals(name, StringComparison.OrdinalIgnoreCase)).ToList();
        if (byName.Count <= 1)
            return byName.FirstOrDefault();
        var scope = rule.Get("Rulebase").Split(' ')[0];
        return byName.FirstOrDefault(c => c.Scope is { } s && s.Equals(scope, StringComparison.OrdinalIgnoreCase)) ?? byName[^1];
    }

    private static List<Counter> ReadCounterTable(string path, CancellationToken token)
    {
        var (headers, rows) = PolicyReader.ReadTable(path, token);
        int Find(string[] names) => Array.FindIndex(headers, h => names.Contains(h, StringComparer.OrdinalIgnoreCase));
        int id = Find(IdColumns), name = Find(NameColumns), count = Find(CountColumns), last = Find(LastColumns);
        if (count < 0)
            throw new InvalidDataException($"The file has no hit-count column. Expected one of: {string.Join(", ", CountColumns)}.");
        if (id < 0 && name < 0)
            throw new InvalidDataException("The file has no column that identifies the rule. Expected a Policy ID or Name column.");
        string? Cell(string[] f, int i) => i >= 0 && i < f.Length && f[i].Trim().Length > 0 ? f[i].Trim() : null;
        return rows.Where(r => Cell(r.Fields, count) is not null)
            .Select(r => new Counter(Cell(r.Fields, id), Cell(r.Fields, name), null, Cell(r.Fields, count)!, Cell(r.Fields, last)))
            .ToList();
    }
}
