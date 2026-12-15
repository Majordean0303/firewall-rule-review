namespace FirewallReview.Core;

public enum FirewallVendor
{
    Auto, PaloAlto, Fortinet
}

public sealed record PolicyRule(int Position, Dictionary<string, string> Fields)
{
    public string Get(string key) => Fields.GetValueOrDefault(key, "").Trim();
    public string Name => Get("Name").Length > 0 ? Get("Name") : Get("Policy");
}

public sealed record CisCheck(string Status, string Value, string Desc)
{
    public string StatusBadgeBackground => Status switch
    {
        "Pass" => "#25059669",
        "Fail" => "#25DC2626",
        _ => "#25FB8C00"
    };
    public string StatusBadgeForeground => Status switch
    {
        "Pass" => "#10B981",
        "Fail" => "#EF4444",
        _ => "#FFA726"
    };
}

public sealed record AuditScorecard(
    int OverallScore,
    string Grade,
    string PostureRating,
    string GradeColor,
    int LeastPrivilegeScore,
    int ThreatPreventionScore,
    int PolicyHygieneScore,
    int LoggingScore,
    int DeviceHardeningScore,
    int EvidenceCompletenessScore,
    string Summary);

public sealed record SecurityAlert(
    string Id,
    string Severity,
    string Category,
    string Title,
    string Status,
    int AffectedCount,
    string AffectedPolicies,
    string Observation,
    string Impact,
    string Recommendation,
    string VerificationCli,
    string RequiredDataPoints)
{
    /// <summary>Rule positions this alert counts, for jumping from the alert to its rules.</summary>
    public IReadOnlyList<int> AffectedPositions { get; init; } = [];

    public string SeverityBadgeBackground => Severity switch
    {
        "Critical" => "#35DC2626",
        "High" => "#25DC2626",
        "Medium" => "#25FB8C00",
        "Low" => "#251E88E5",
        _ => "#20059669"
    };
    public string SeverityBadgeForeground => Severity switch
    {
        "Critical" => "#F87171",
        "High" => "#EF4444",
        "Medium" => "#FFA726",
        "Low" => "#42A5F5",
        _ => "#10B981"
    };
    public string StatusBadgeBackground => Status switch
    {
        "Triggered" => "#25DC2626",
        "Needs evidence" => "#25FB8C00",
        "Pass" => "#25059669",
        _ => "#20808080"
    };
    public string StatusBadgeForeground => Status switch
    {
        "Triggered" => "#EF4444",
        "Needs evidence" => "#FFA726",
        "Pass" => "#10B981",
        _ => "#A0A0A0"
    };
}

public sealed record CommandRequirement(
    string Vendor,
    string Category,
    string Command,
    string Mode,
    string DataPoints,
    string AuditUseCases);

public sealed record PolicyInput(
    FirewallVendor Vendor,
    List<PolicyRule> Rules,
    List<string> CoverageNotes,
    Dictionary<string, object?>? Nist = null,
    Dictionary<string, CisCheck>? Cis = null)
{
    /// <summary>
    /// Problems found while reading the file that did not stop the import: skipped rows,
    /// renamed headers, columns the export did not contain, or an incomplete capture.
    /// They are also carried into the review's coverage notes so every report records them.
    /// </summary>
    public List<string> ImportWarnings { get; init; } = [];
}

public sealed record ReviewResult(
    string Site,
    FirewallVendor Vendor,
    List<PolicyRule> Rules,
    Dictionary<string, int> Metrics,
    Dictionary<string, List<PolicyRule>> Tables,
    Dictionary<int, string> Risk,
    List<string> CoverageNotes,
    Dictionary<string, object?>? Nist,
    Dictionary<string, CisCheck>? Cis)
{
    public bool HasDeviceHardeningEvidence => Cis?.Values.Any(check => check.Status is "Pass" or "Fail") == true;
    [System.Text.Json.Serialization.JsonIgnore]
    public string DeviceHardeningAssessment => HasDeviceHardeningEvidence ? $"{Scorecard.DeviceHardeningScore}%" : "Needs evidence";
    public DateTimeOffset AssessedAtUtc { get; init; } = DateTimeOffset.UtcNow;
    public List<ComplianceRow> Compliance { get; init; } = [];
    public AuditScorecard Scorecard { get; init; } = new(0, "N/A", "Not Assessed", "#808080", 0, 0, 0, 0, 0, 0, "");
    public List<SecurityAlert> Alerts { get; init; } = [];
    public Dictionary<int, List<string>> RuleFindings { get; init; } = [];
    /// <summary>Shadowed rule position → position of the earlier rule that covers it.</summary>
    public Dictionary<int, int> ShadowedBy { get; init; } = [];
}
