using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FirewallReview.Core;
using FirewallReview.Desktop.Services;
using FirewallReview.Desktop.ViewModels;
using FluentAvalonia.UI.Controls;
using System.IO;

namespace FirewallReview.Desktop;

public sealed record RuleRow(PolicyRule Rule, string Risk, FirewallVendor Vendor, IReadOnlyList<string>? Findings = null)
{
    public string Name => Rule.Name;
    public string Action => Rule.Get("Action");
    public string Source => Rule.Get(Vendor == FirewallVendor.PaloAlto ? "Source Address" : "Source");
    public string Destination => Rule.Get(Vendor == FirewallVendor.PaloAlto ? "Destination Address" : "Destination");
    public string Service => Rule.Get("Service");
    public string Hits => Rule.Get(Vendor == FirewallVendor.PaloAlto ? (Rule.Fields.ContainsKey("Rule Usage Hit Count") ? "Rule Usage Hit Count" : "Rule Usage Rule Usage") : "Hit Count");
    public string Evidence => SecretRedactor.Redact((Findings is { Count: > 0 }
        ? "=== SECURITY FINDINGS & RISK TRIGGERS ===" + Environment.NewLine + string.Join(Environment.NewLine, Findings.Select(f => "• " + f)) + Environment.NewLine + Environment.NewLine + "=== CAPTURED POLICY FIELDS ===" + Environment.NewLine
        : "") + string.Join(Environment.NewLine, Rule.Fields.Select(p => $"{p.Key}: {p.Value}")));

    public string RiskBadgeForeground => Risk switch
    {
        "High" => "#EF4444",
        "Medium" => "#FFA726",
        "Low" => "#42A5F5",
        _ => "#A0A0A0"
    };
}

public partial class MainViewModel : UiOperation
{
    private readonly AppState _appState;
    private readonly IUpdateService _updateService;
    private readonly INavigationService _navigationService;
    private readonly AboutViewModel _aboutViewModel;
    private int _startupUpdateCheckStarted;
    private bool _isDark = true;

    private ReviewResult? _result;
    public ObservableCollection<ComplianceRow> ComplianceRows { get; } = [];
    public ObservableCollection<FrameworkSummary> FrameworkSummaries { get; } = [];
    public ObservableCollection<SecurityAlert> AlertRows { get; } = [];
    public IReadOnlyList<CommandRequirement> CommandRequirements => EvidenceGuide.CommandRequirements;

    public string[] FrameworkOptions { get; } = ["All frameworks", .. Compliance.Names];
    public string[] AuditStatusOptions { get; } = ["All statuses", "Finding", "No finding", "Needs evidence", "Manual review"];
    public IReadOnlyList<string> AlertTypeOptions => ["All types", .. (_result?.Alerts ?? [])
        .Select(alert => alert.Category).Distinct().Order(StringComparer.Ordinal)];
    public string[] AlertSeverityOptions { get; } = ["All severities", "Critical", "High", "Medium", "Low"];
    public string[] AlertStatusOptions { get; } = ["All statuses", "Triggered", "Needs evidence", "Pass"];

    public string AuditScope => Compliance.Scope;
    public string RequiredEvidence => EvidenceGuide.Text;

    [ObservableProperty] private string _applicationTitle = "Firewall Rule Review";
    [ObservableProperty] private Symbol _themeSymbol = Symbol.DarkTheme;
    [ObservableProperty] private string _themeButtonText = "Dark Mode";
    [ObservableProperty] private double _uiScale = 1.0;
    [ObservableProperty] private string _uiScaleText = "100% (Auto)";
    [ObservableProperty] private bool _isUpdateAvailable;
    [ObservableProperty] private string _availableUpdateText = string.Empty;
    [ObservableProperty] private int _activeWorkbenchTabIndex = 2;

    [ObservableProperty] private string selectedFramework = "All frameworks";
    [ObservableProperty] private string selectedAuditStatus = "All statuses";
    [ObservableProperty] private ComplianceRow? selectedAudit;
    [ObservableProperty] private string auditSummary = "Open evidence to assess framework checks.";

    [ObservableProperty] private string selectedAlertType = "All types";
    [ObservableProperty] private string selectedAlertSeverity = "All severities";
    [ObservableProperty] private string selectedAlertStatus = "All statuses";
    [ObservableProperty] private SecurityAlert? selectedAlert;
    [ObservableProperty] private string alertSummary = "Open evidence to evaluate security alerts.";

    // Enterprise Scorecard & Sub-Scores
    [ObservableProperty] private string securityGrade = "READY";
    [ObservableProperty] private string securityScoreText = "— / 100";
    [ObservableProperty] private string scorecardBreakdown = "Least privilege: — · Threat inspection: — · Policy hygiene: — · Logging: — · Device hardening: — · Evidence depth: —";
    [ObservableProperty] private string markdownPreview = "Import a firewall configuration or policy export to generate the executive and technical audit report.";

    public MainViewModel()
        : this(new AppState(), new UpdateService(), new NavigationService())
    {
    }

    public MainViewModel(
        AppState appState,
        IUpdateService updateService,
        INavigationService navigationService,
        AboutViewModel? aboutViewModel = null)
    {
        _appState = appState;
        _updateService = updateService;
        _navigationService = navigationService;
        _aboutViewModel = aboutViewModel ?? new AboutViewModel(updateService);

        _appState.ThemeChanged += OnThemeChanged;
        _appState.UiScaleChanged += OnAppUiScaleChanged;
        UpdateThemeState(_appState.CurrentThemeIndex);
        UpdateUiScale(_appState.CurrentUiScale);

        if (Application.Current is not null)
        {
            Application.Current.ActualThemeVariantChanged += (_, _) =>
            {
                if (_appState.CurrentThemeIndex == 0)
                    Dispatcher.UIThread.Post(() => UpdateThemeState(0));
            };
        }
    }

    private void OnThemeChanged(int themeIndex) => Dispatcher.UIThread.Post(() => UpdateThemeState(themeIndex));
    private void OnAppUiScaleChanged(double scale) => Dispatcher.UIThread.Post(() => UpdateUiScale(scale));

    private void UpdateThemeState(int themeIndex)
    {
        if (themeIndex == 2)
        {
            _isDark = false;
            ThemeSymbol = Symbol.Highlight;
            ThemeButtonText = "Light Mode";
        }
        else if (themeIndex == 1)
        {
            _isDark = true;
            ThemeSymbol = Symbol.DarkTheme;
            ThemeButtonText = "Dark Mode";
        }
        else
        {
            bool actualDark = Application.Current?.ActualThemeVariant != ThemeVariant.Light;
            _isDark = actualDark;
            ThemeSymbol = actualDark ? Symbol.DarkTheme : Symbol.Highlight;
            ThemeButtonText = actualDark ? "Dark (System)" : "Light (System)";
        }
    }

    private void UpdateUiScale(double scale)
    {
        UiScale = scale;
        UiScaleText = _appState.CurrentUiScaleText;
        Zoom = scale;
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        int newTheme = _isDark ? 2 : 1;
        _appState.SetTheme(newTheme);
    }

    public void StartBackgroundUpdateCheck()
    {
        if (Interlocked.Exchange(ref _startupUpdateCheckStarted, 1) != 0)
            return;

        _ = RunStartupUpdateCheckAsync();
    }

    private async Task RunStartupUpdateCheckAsync()
    {
        try
        {
            await Task.Delay(2000).ConfigureAwait(false);
            var result = await _updateService.CheckForUpdatesAsync().ConfigureAwait(false);

            Dispatcher.UIThread.Post(() =>
            {
                _aboutViewModel.ApplyUpdateCheckResult(result);
                if (result.UpdateAvailable)
                {
                    AvailableUpdateText = $"Update v{result.LatestVersion}";
                    IsUpdateAvailable = true;
                }
                else
                {
                    IsUpdateAvailable = false;
                    AvailableUpdateText = string.Empty;
                }
            });
        }
        catch (Exception ex)
        {
            AppLogger.LogWarning("MainViewModel", $"Background update check skipped: {ex.Message}");
        }
    }

    [RelayCommand]
    private void PromptUpdate()
    {
        _navigationService.Navigate("About");
        _aboutViewModel.ReviewUpdateCommand.Execute(null);
    }

    public string AuditDetail => SelectedAudit is null ? "Select a check to see evidence, affected policies and next steps." :
        $"{SelectedAudit.Framework} — {SelectedAudit.Reference}\n{SelectedAudit.Title} ({SelectedAudit.Check}): {SelectedAudit.Status}\n\nEvidence\n{SelectedAudit.Evidence}\n\nAffected policies\n{SelectedAudit.AffectedRules}\n\nNext steps\n{SelectedAudit.Recommendation}\n\nRequired evidence\n{SelectedAudit.RequiredEvidence}\n\nFramework source\n{SelectedAudit.Source}";

    public string AlertDetail => SelectedAlert is null ? "Select an alert to inspect its evidence." :
        $"[{SelectedAlert.Severity.ToUpperInvariant()}] {SelectedAlert.Id} — {SelectedAlert.Title}\nAlert type: {SelectedAlert.Category} | Status: {SelectedAlert.Status} | Affected Count: {SelectedAlert.AffectedCount}\n\nObservation\n{SelectedAlert.Observation}\n\nSecurity Impact\n{SelectedAlert.Impact}\n\nAffected Policies / Scope\n{SelectedAlert.AffectedPolicies}\n\nRecommended Remediation\n{SelectedAlert.Recommendation}\n\nVerification CLI Command\n{SelectedAlert.VerificationCli}\n\nRequired Backup Data Points\n{SelectedAlert.RequiredDataPoints}";

    partial void OnSelectedFrameworkChanged(string value) => RefreshCompliance();
    partial void OnSelectedAuditStatusChanged(string value) => RefreshCompliance();
    partial void OnSelectedAuditChanged(ComplianceRow? value) => OnPropertyChanged(nameof(AuditDetail));

    partial void OnSelectedAlertTypeChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertSeverityChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertStatusChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertChanged(SecurityAlert? value) => OnPropertyChanged(nameof(AlertDetail));

    private void RefreshCompliance()
    {
        ComplianceRows.Clear();
        if (_result is null)
            return;
        foreach (var row in _result.Compliance.Where(r => (SelectedFramework == "All frameworks" || r.Framework == SelectedFramework) &&
            (SelectedAuditStatus == "All statuses" || r.Status == SelectedAuditStatus)))
            ComplianceRows.Add(row);
        SelectedAudit = ComplianceRows.FirstOrDefault();
    }

    private void RefreshAlerts()
    {
        AlertRows.Clear();
        if (_result is null)
            return;
        foreach (var alert in _result.Alerts.Where(a => (SelectedAlertType == "All types" || a.Category == SelectedAlertType) &&
            (SelectedAlertSeverity == "All severities" || a.Severity == SelectedAlertSeverity) &&
            (SelectedAlertStatus == "All statuses" || a.Status == SelectedAlertStatus)))
            AlertRows.Add(alert);
        SelectedAlert = AlertRows.FirstOrDefault();
    }

    public Task SaveTemplateAsync(string path) => AtomicFile.WriteAsync(path,
        EvidenceGuide.Headers(VendorIndex == 2 ? FirewallVendor.Fortinet : FirewallVendor.PaloAlto) + Environment.NewLine);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RuleCountText), nameof(RuleEmptyMessage))]
    private IReadOnlyList<RuleRow> rows = [];
    public bool HasSelectedRule => SelectedRule is not null;
    public string RuleCountText => _result is null ? "" : $"{Rows.Count:N0} of {_result.Tables.GetValueOrDefault(Category ?? "", []).Count:N0} rules in this view";
    public string RuleEmptyMessage => _result is null ? "Open evidence to view rules." :
        Rows.Count == 0 ? "No rules match this view." : "";
    [ObservableProperty] private IReadOnlyList<string> categories = [];
    public string[] VendorOptions { get; } = ["Auto-detect", "Palo Alto", "Fortinet"];
    [ObservableProperty] private int vendorIndex;
    [ObservableProperty] private string site = "Firewall review";
    [ObservableProperty] private string filename = "No policy export loaded";
    [ObservableProperty] private string summary = "Open a policy export to begin.";
    [ObservableProperty] private string coverage = "Supports Palo Alto brace text, FortiOS configuration, CSV and XLSX. Compliance shows missing evidence and review findings.";
    [ObservableProperty] private string category = "";
    [ObservableProperty] private string search = "";
    [ObservableProperty, NotifyPropertyChangedFor(nameof(HasSelectedRule))] private RuleRow? selectedRule;
    [ObservableProperty] private string total = "—";
    [ObservableProperty] private string high = "—";
    [ObservableProperty] private string medium = "—";
    [ObservableProperty] private string low = "—";
    [ObservableProperty] private double zoom = 1;

    public string ZoomText => $"{Math.Round(Zoom * 100)}%";
    partial void OnZoomChanged(double value) => OnPropertyChanged(nameof(ZoomText));

    [RelayCommand] private void ZoomIn() => _appState.StepUiScale(true);
    [RelayCommand] private void ZoomOut() => _appState.StepUiScale(false);
    [RelayCommand] private void ResetZoom() => _appState.SetUiScale(0);

    public bool HasReport => _result is not null;

    // ---- Notice bar: import results and failures ----------------------------------------

    private string? _lastPath;
    [ObservableProperty] private bool isNoticeOpen;
    [ObservableProperty] private string noticeTitle = "";
    [ObservableProperty] private string noticeMessage = "";
    [ObservableProperty] private InfoBarSeverity noticeSeverity = InfoBarSeverity.Informational;
    [ObservableProperty] private bool noticeShowsGuide;

    public bool CanReload => _lastPath is not null && !IsBusy;
    public string ReloadTip => _lastPath is null
        ? "Open a file first. Reload then reads it again with the current vendor and site name (F5)."
        : $"Read {Path.GetFileName(_lastPath)} again with the current vendor and site name (F5)";

    protected override void OnBusyChanged() => OnPropertyChanged(nameof(CanReload));

    public void ShowNotice(InfoBarSeverity severity, string title, string message, bool showGuide = false)
    {
        NoticeSeverity = severity;
        NoticeTitle = title;
        NoticeMessage = message;
        NoticeShowsGuide = showGuide;
        IsNoticeOpen = true;
    }

    protected override void OnFailed(string title, Exception ex)
    {
        Status = title;
        var message = ex.Message;
        if (ex is IOException and not FileNotFoundException and not DirectoryNotFoundException && title.StartsWith("Couldn't save", StringComparison.Ordinal))
            message += " Close the file if it is open in another program, or save under a different name.";
        if (title.StartsWith("Couldn't open", StringComparison.Ordinal) && _result is not null)
            message += Environment.NewLine + "The previous review is still shown.";
        ShowNotice(InfoBarSeverity.Error, title, message, showGuide: ex is InvalidDataException);
    }

    [RelayCommand]
    private void OpenEvidenceGuide() => ActiveWorkbenchTabIndex = 2;

    public Task ReloadAsync() => _lastPath is null ? Task.CompletedTask : LoadAsync(_lastPath);

    private static string VendorName(FirewallVendor vendor) => vendor switch
    {
        FirewallVendor.PaloAlto => "Palo Alto",
        FirewallVendor.Fortinet => "Fortinet",
        _ => "Unknown vendor"
    };
    public IEnumerable<CisCheck> Benchmarks => _result?.Cis?.Values ?? Enumerable.Empty<CisCheck>();
    public string ConfigurationEvidence => _result?.Nist is null
        ? "No configuration benchmark evidence in this export."
        : SecretRedactor.Redact(string.Join(Environment.NewLine, _result.Nist.Select(p => $"{p.Key}: {(p.Value is IEnumerable<string> values ? string.Join(", ", values) : p.Value)}")));

    partial void OnCategoryChanged(string value) => Refresh();
    partial void OnSearchChanged(string value) => Refresh();

    private void Refresh()
    {
        var selectedPosition = SelectedRule?.Rule.Position;
        var report = _result;
        if (report is null)
            return;
        var candidates = report.Tables.GetValueOrDefault(Category ?? "", []);
        Rows = candidates.Where(rule => string.IsNullOrWhiteSpace(Search) ||
                rule.Fields.Values.Any(value => value.Contains(Search, StringComparison.OrdinalIgnoreCase)))
            .Select(rule => new RuleRow(rule, report.Risk[rule.Position], report.Vendor, report.RuleFindings.GetValueOrDefault(rule.Position)))
            .ToArray();
        SelectedRule = Rows.FirstOrDefault(row => row.Rule.Position == selectedPosition) ?? Rows.FirstOrDefault();
    }

    public Task LoadAsync(string path)
    {
        if (IsBusy)
            return Task.CompletedTask;
        _lastPath = path;
        OnPropertyChanged(nameof(CanReload));
        OnPropertyChanged(nameof(ReloadTip));
        IsNoticeOpen = false;
        return RunAsync(token => LoadCoreAsync(path, token), $"Couldn't open {Path.GetFileName(path)}");
    }

    private async Task LoadCoreAsync(string path, CancellationToken token)
    {
        Status = $"Reading {Path.GetFileName(path)}…";
        var vendor = VendorIndex == 1 ? FirewallVendor.PaloAlto : VendorIndex == 2 ? FirewallVendor.Fortinet : FirewallVendor.Auto;
        var input = await Task.Run(() => PolicyReader.ReadAsync(path, vendor, token), token);
        Status = $"Reviewing {input.Rules.Count:N0} rules…";
        var report = await Task.Run(() => ReviewEngine.Analyze(input, Site, token), token);
        token.ThrowIfCancellationRequested();
        _result = report;

        var sc = report.Scorecard;
        SecurityGrade = sc.Grade;
        SecurityScoreText = $"{sc.OverallScore} / 100";
        ScorecardBreakdown = sc.Summary;
        MarkdownPreview = ReportDocumentExporter.Markdown(report);

        FrameworkSummaries.Clear();
        foreach (var summaryItem in Compliance.Summarize(report.Compliance))
            FrameworkSummaries.Add(summaryItem);
        var unique = report.Compliance.DistinctBy(r => r.Check).ToList();
        AuditSummary = $"{unique.Count} unique checks mapped to {FrameworkSummaries.Count} frameworks · {unique.Count(r => r.Status == "Finding")} findings · {unique.Count(r => r.Status == "Needs evidence")} need evidence · {unique.Count(r => r.Status == "Manual review")} manual reviews";
        RefreshCompliance();

        OnPropertyChanged(nameof(AlertTypeOptions));
        SelectedAlertType = "All types";
        var triggeredCount = report.Alerts.Count(a => a.Status == "Triggered");
        var critHighCount = report.Alerts.Count(a => a.Status == "Triggered" && a.Severity is "Critical" or "High");
        var needsEvCount = report.Alerts.Count(a => a.Status == "Needs evidence");
        AlertSummary = $"{report.Alerts.Count} checks · {triggeredCount} triggered ({critHighCount} critical/high) · evidence gaps: {needsEvCount} · {report.Alerts.Count(a => a.Status == "Pass")} passed";
        RefreshAlerts();

        Filename = Path.GetFileName(path);
        Total = report.Metrics["total_rules"].ToString();
        High = report.Metrics["high_risk"].ToString();
        Medium = report.Metrics["medium_risk"].ToString();
        Low = report.Metrics["low_risk"].ToString();
        Summary = $"{VendorName(report.Vendor)} · {report.Metrics["active_rules"]} active · {report.Metrics["disabled_rules"]} disabled · {report.Metrics["zero_hit_rules"]} zero-hit · {report.Metrics["shadowed_rules"]} shadowed · {report.Tables["Quad-Any Rules"].Count} quad-any";
        Coverage = string.Join(Environment.NewLine, report.CoverageNotes);
        Categories = report.Tables.Keys.ToArray();
        SelectedRule = null;
        Search = "";
        Category = "Master Sheet";
        OnPropertyChanged(nameof(Category));
        Refresh();
        OnPropertyChanged(nameof(HasReport));
        OnPropertyChanged(nameof(Benchmarks));
        OnPropertyChanged(nameof(ConfigurationEvidence));
        ActiveWorkbenchTabIndex = 0;

        var source = $"{report.Rules.Count:N0} rules from {Path.GetFileName(path)} · {VendorName(report.Vendor)}{(vendor == FirewallVendor.Auto ? " (detected)" : "")}";
        if (input.ImportWarnings.Count > 0)
        {
            ShowNotice(InfoBarSeverity.Warning,
                $"Imported with {input.ImportWarnings.Count} note{(input.ImportWarnings.Count == 1 ? "" : "s")}",
                source + Environment.NewLine + string.Join(Environment.NewLine, input.ImportWarnings.Select(w => "• " + w)));
            Status = $"Review ready with {input.ImportWarnings.Count} import note(s)";
        }
        else
        {
            ShowNotice(InfoBarSeverity.Success, "Review ready", source);
            Status = "Review ready";
        }
    }

    public Task ExportAsync(string path) => RunAsync(async token =>
    {
        if (_result is null)
            throw new InvalidOperationException("Import a policy export first.");
        var ext = Path.GetExtension(path).ToLowerInvariant();
        if (ext == ".xlsx")
            await Task.Run(() => WorkbookExport.Write(_result, path, token), token);
        else if (ext == ".pdf")
            await Task.Run(() => ReportDocumentExporter.WritePdf(_result, path, token), token);
        else if (ext == ".docx")
            await Task.Run(() => ReportDocumentExporter.WriteWord(_result, path, token), token);
        else if (ext == ".md")
            await AtomicFile.WriteAsync(path, ReportDocumentExporter.Markdown(_result), token);
        else if (ext == ".csv")
        {
            var headers = _result.Rules.SelectMany(r => r.Fields.Keys).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
            await ReportDocumentExporter.WriteCsvAsync(Rows.Select(row => row.Rule), path, token, headers);
        }
        else
            await AtomicFile.WriteAsync(path, WorkbookExport.Json(_result), token);
        Status = $"Report saved ({Path.GetFileName(path)})";
    }, "Couldn't save the report");
}
