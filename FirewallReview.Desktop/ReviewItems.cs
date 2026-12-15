using System.Text.RegularExpressions;
using FirewallReview.Core;

namespace FirewallReview.Desktop;

/// <summary>A rule view in the category picker: the engine's table key with a plain label and count.</summary>
public sealed record CategoryItem(string Key, string Label, int Count)
{
    public string Display => $"{Label} ({Count:N0})";
    public override string ToString() => Display;

    // Exports keep the engine's sheet names; only the picker uses these labels.
    private static readonly (string Key, string Label)[] Labels =
    [
        ("Master Sheet", "All rules"),
        ("High Risk", "High risk"),
        ("Medium Risk", "Medium risk"),
        ("Low Risk", "Low risk"),
        ("Active Rules", "Active"),
        ("Disabled Rules", "Disabled"),
        ("Zero Hit Rules", "Zero hits"),
        ("Active Hit Rules", "Used (hits recorded)"),
        ("Quad-Any Rules", "Any source, destination and service"),
        ("Source Any Rules", "Any source"),
        ("Destination Any Rules", "Any destination"),
        ("Service Any Rules", "Any service"),
        ("App-ID Bypass", "Any application or service"),
        ("Zone Any Rules", "Any zone or interface"),
        ("Negated Rules", "Negated addresses"),
        ("Broad Subnet Rules", "Broad prefixes (shorter than /16)"),
        ("Admin Ports", "Administrative services"),
        ("Lateral & DB Ports", "Database and file-sharing services"),
        ("Cleartext Protocols", "Cleartext services"),
        ("Profile None", "No inspection profile"),
        ("Logs None", "Logging gaps"),
        ("Tags None", "No tags"),
        ("Shadowed Rules", "Shadowed"),
        ("Bi-Directional Duplicates", "Reverse-direction duplicates"),
        ("NIST Violations", "Undocumented"),
        ("Undocumented Rules", "Undocumented"),
    ];

    public static IReadOnlyList<CategoryItem> From(ReviewResult report)
    {
        var known = Labels.Where(l => report.Tables.ContainsKey(l.Key))
            .Select(l => new CategoryItem(l.Key, l.Label, report.Tables[l.Key].Count));
        var other = report.Tables.Keys.Where(k => Labels.All(l => l.Key != k))
            .Select(k => new CategoryItem(k, k, report.Tables[k].Count));
        return known.Concat(other).ToArray();
    }
}

/// <summary>One "[SEVERITY] Title: detail" finding, split for badge display.</summary>
public sealed record FindingItem(string Severity, string Title, string Detail)
{
    private static readonly Regex Pattern = new(@"^\[(?<sev>[A-Z]+)\]\s*(?<title>[^:]+?)(?::\s*(?<detail>.*))?$", RegexOptions.Singleline, TimeSpan.FromSeconds(1));

    public static FindingItem Parse(string text)
    {
        var m = Pattern.Match(text);
        return m.Success
            ? new(Capitalize(m.Groups["sev"].Value), m.Groups["title"].Value.Trim(), m.Groups["detail"].Value.Trim())
            : new("Note", text, "");
    }

    private static string Capitalize(string s) => s.Length == 0 ? s : s[0] + s[1..].ToLowerInvariant();

    public bool HasDetail => Detail.Length > 0;
    public string BadgeBackground => Severity switch
    {
        "Critical" => "#35DC2626",
        "High" => "#25DC2626",
        "Medium" or "Warning" => "#25FB8C00",
        "Low" => "#251E88E5",
        _ => "#20808080"
    };
    public string BadgeForeground => Severity switch
    {
        "Critical" => "#F87171",
        "High" => "#EF4444",
        "Medium" or "Warning" => "#FFA726",
        "Low" => "#42A5F5",
        "Info" => "#A0A0A0",
        _ => "#10B981"
    };
}

/// <summary>One domain of the review score, for the score breakdown flyout.</summary>
public sealed record ScoreDomain(string Name, int Score, bool Assessed, string Note)
{
    public string ScoreText => Assessed ? $"{Score}" : "—";
    public double Bar => Assessed ? Score : 0;
}
