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

public sealed record RuleRow(PolicyRule Rule, string Risk, FirewallVendor Vendor, IReadOnlyList<string>? Findings = null, PolicyRule? CoveringRule = null)
{
    public IReadOnlyList<FindingItem> FindingItems => (Findings ?? []).Select(FindingItem.Parse).ToArray();
    public bool HasCoveringRule => CoveringRule is not null;
    public string CoveringRuleText => CoveringRule is null ? "" : $"Go to covering rule #{CoveringRule.Position} {CoveringRule.Name}";
    public string Name => Rule.Name;
    public string Action => Rule.Get("Action");
    public string Source => Rule.Get(Vendor == FirewallVendor.PaloAlto ? "Source Address" : "Source");
    public string Destination => Rule.Get(Vendor == FirewallVendor.PaloAlto ? "Destination Address" : "Destination");
    public string Service => Rule.Get("Service");
    public string Hits => Rule.Get(Vendor == FirewallVendor.PaloAlto ? (Rule.Fields.ContainsKey("Rule Usage Hit Count") ? "Rule Usage Hit Count" : "Rule Usage Rule Usage") : "Hit Count");
    // The rules of 2.3.0 read the whole text, with the names of the fields, as they did in that version.
    public string Evidence => SecretRedactor.Redact((Findings is { Count: > 0 }
        ? "=== SECURITY FINDINGS & RISK TRIGGERS ===" + Environment.NewLine + string.Join(Environment.NewLine, Findings.Select(f => "• " + f)) + Environment.NewLine + Environment.NewLine + "=== CAPTURED POLICY FIELDS ===" + Environment.NewLine
        : "") + string.Join(Environment.NewLine, Rule.Fields.Select(p => $"{p.Key}: {PolicyReader.HideSecrets(p.Key, p.Value)}")));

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
    // Page shown by the side navigation: 0 Rules, 1 Compliance, 2 Evidence guide, 3 Review alerts, 4 Reports.
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PageTitle), nameof(ShowEmptyState), nameof(ShowPages))]
    private int _activeWorkbenchTabIndex;

    public string PageTitle => ActiveWorkbenchTabIndex switch
    {
        1 => "Compliance",
        2 => "Evidence guide",
        3 => "Review alerts",
        4 => "Reports",
        _ => "Rules"
    };

    /// <summary>Before the first import only the Evidence guide has content; every other page shows how to start.</summary>
    public bool ShowEmptyState => !HasReport && ActiveWorkbenchTabIndex != 2;
    public bool ShowPages => !ShowEmptyState;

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
            ThemeButtonText = "Light";
        }
        else if (themeIndex == 1)
        {
            _isDark = true;
            ThemeSymbol = Symbol.DarkTheme;
            ThemeButtonText = "Dark";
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
    // Dark → Light → System → Dark: with the Settings page gone, the toggle is the only way back to following Windows.
    private void ToggleTheme() => _appState.CycleTheme();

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
    partial void OnSelectedAuditChanged(ComplianceRow? value)
    {
        OnPropertyChanged(nameof(AuditDetail));
        OnPropertyChanged(nameof(CanShowAuditRules));
    }

    partial void OnSelectedAlertTypeChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertSeverityChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertStatusChanged(string value) => RefreshAlerts();
    partial void OnSelectedAlertChanged(SecurityAlert? value)
    {
        OnPropertyChanged(nameof(AlertDetail));
        OnPropertyChanged(nameof(CanShowAlertRules));
    }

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
    private int _viewTotal;
    public string RuleCountText => _result is null ? "" : $"{Rows.Count:N0} of {_viewTotal:N0} rules in this view";
    public string RuleEmptyMessage => _result is null ? "Open evidence to view rules." :
        Rows.Count == 0 ? "No rules match this view." : "";
    public IReadOnlyList<string> Categories => CategoryItems.Select(c => c.Key).ToArray();
    [ObservableProperty, NotifyPropertyChangedFor(nameof(Categories))] private IReadOnlyList<CategoryItem> categoryItems = [];
    [ObservableProperty] private CategoryItem? selectedCategoryItem;
    public string[] VendorOptions { get; } = ["Auto-detect", "Palo Alto", "Fortinet"];
    [ObservableProperty] private int vendorIndex;
    [ObservableProperty] private string site = "Firewall review";
    [ObservableProperty] private string filename = "No file open";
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
    [ObservableProperty] private IReadOnlyList<ScoreDomain> scoreDomains = [];
    [ObservableProperty] private string scoreRating = "";

    public string ZoomText => $"{Math.Round(Zoom * 100)}%";
    partial void OnZoomChanged(double value) => OnPropertyChanged(nameof(ZoomText));

    [RelayCommand] private void ZoomIn() => _appState.StepUiScale(true);
    [RelayCommand] private void ZoomOut() => _appState.StepUiScale(false);
    [RelayCommand] private void ResetZoom() => _appState.SetUiScale(0);

    private static string Plural(int count, string noun) => $"{count} {noun}{(count == 1 ? "" : "s")}";

    public bool HasReport => _result is not null;
    // Exports run as a UI operation; while a review is loading they would be refused without a word, so the buttons wait.
    public bool CanExport => HasReport && !IsBusy;

    // ---- Notice bar: import results, failures and saved reports ------------------------

    private string? _lastPath;
    private string? _lastExportPath;
    private PolicyInput? _input;
    private string? _hitCounterPath;
    // The file whose review is on screen. Unlike _lastPath it is not changed by an open that fails or is cancelled,
    // so the header, exports and added hit counters always describe the rules shown.
    private string? _shownPath;
    [ObservableProperty] private bool isNoticeOpen;
    [ObservableProperty] private string noticeTitle = "";
    [ObservableProperty] private string noticeMessage = "";
    [ObservableProperty] private InfoBarSeverity noticeSeverity = InfoBarSeverity.Informational;
    [ObservableProperty] private bool noticeShowsGuide;
    [ObservableProperty] private bool noticeShowsFileActions;
    [ObservableProperty] private bool noticeShowsHitCounters;

    public bool CanReload => _lastPath is not null && !IsBusy;
    public string ReloadTip => _lastPath is null
        ? "Open a file first. Reload then reads it again with the current vendor and site name (F5)."
        : $"Read {Path.GetFileName(_lastPath)} again with the current vendor and site name (F5)";

    /// <summary>True when some active rules have no usable hit counter, so a counter file would help.</summary>
    private bool NeedsHitCounters => _result?.Alerts.Any(a => a.Id == "ALT-EVD-001" && a.AffectedCount > 0) == true;
    public bool CanAddHitCounters => NeedsHitCounters && !IsBusy;

    protected override void OnBusyChanged()
    {
        OnPropertyChanged(nameof(CanExport));
        OnPropertyChanged(nameof(CanReload));
        OnPropertyChanged(nameof(CanAddHitCounters));
    }

    public void ShowNotice(InfoBarSeverity severity, string title, string message, bool showGuide = false, bool fileActions = false, bool hitCounters = false)
    {
        NoticeSeverity = severity;
        NoticeTitle = title;
        NoticeMessage = message;
        NoticeShowsGuide = showGuide;
        NoticeShowsFileActions = fileActions;
        NoticeShowsHitCounters = hitCounters;
        IsNoticeOpen = true;
    }

    protected override void OnFailed(string title, Exception ex)
    {
        Status = title;
        var message = ex.Message;
        // A file open in Excel is write-locked: replacing it throws UnauthorizedAccessException, not IOException.
        if (ex is (IOException and not FileNotFoundException and not DirectoryNotFoundException) or UnauthorizedAccessException && title.StartsWith("Couldn't save", StringComparison.Ordinal))
            message += " Close the file if it is open in another program, or save under a different name.";
        if (title.StartsWith("Couldn't open", StringComparison.Ordinal) && _result is not null)
            message += Environment.NewLine + "The previous review is still shown.";
        ShowNotice(InfoBarSeverity.Error, title, message, showGuide: ex is InvalidDataException && !title.Contains("hit counters", StringComparison.Ordinal));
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

    // ---- Rule view: category, search and "show these rules" focus -------------------------

    private HashSet<int>? _focus;
    [ObservableProperty] private string focusLabel = "";
    public bool HasFocus => _focus is not null;

    partial void OnCategoryChanged(string value)
    {
        var item = CategoryItems.FirstOrDefault(c => c.Key == value);
        if (!ReferenceEquals(item, SelectedCategoryItem))
            SelectedCategoryItem = item;
        Refresh();
    }

    // A category the user picks replaces any "show these rules" focus.
    partial void OnSelectedCategoryItemChanged(CategoryItem? value)
    {
        if (value is null || value.Key == Category)
            return;
        SetFocus(null, "");
        Category = value.Key;
    }

    partial void OnSearchChanged(string value) => Refresh();

    private void SetFocus(IEnumerable<int>? positions, string label)
    {
        _focus = positions?.ToHashSet();
        FocusLabel = label;
        OnPropertyChanged(nameof(HasFocus));
    }

    /// <summary>Opens the Rules tab showing only the given rules (from an alert or a compliance check).</summary>
    public void ShowRules(IEnumerable<int> positions, string label)
    {
        if (_result is null)
            return;
        SetFocus(positions, label);
        ShowCategory("Master Sheet", keepFocus: true);
    }

    private void ShowCategory(string key, bool keepFocus = false)
    {
        if (!keepFocus)
            SetFocus(null, "");
        if (Search.Length > 0)
            Search = "";
        if (Category != key)
            Category = key;
        else
            Refresh();
        ActiveWorkbenchTabIndex = 0;
    }

    [RelayCommand]
    private void ClearFocus()
    {
        if (_focus is null)
            return;
        SetFocus(null, "");
        Refresh();
    }

    /// <summary>Score strip shortcuts: imported, high, medium and low risk rules.</summary>
    [RelayCommand]
    private void ShowCategoryView(string key)
    {
        if (_result is not null)
            ShowCategory(key);
    }

    public bool CanShowAlertRules => SelectedAlert?.AffectedPositions.Count > 0;
    public bool CanShowAuditRules => SelectedAudit?.AffectedPositions.Count > 0;

    [RelayCommand]
    private void ShowAlertRules()
    {
        if (SelectedAlert is { AffectedPositions.Count: > 0 } alert)
            ShowRules(alert.AffectedPositions, $"{alert.Id} · {alert.Title}");
    }

    [RelayCommand]
    private void ShowAuditRules()
    {
        if (SelectedAudit is { AffectedPositions.Count: > 0 } audit)
            ShowRules(audit.AffectedPositions, $"{audit.Check} · {audit.Title}");
    }

    /// <summary>Selects a rule by position in the full rule list (used by "Go to covering rule").</summary>
    public void GoToRule(int position)
    {
        if (_result is null)
            return;
        ShowCategory("Master Sheet");
        SelectedRule = Rows.FirstOrDefault(r => r.Rule.Position == position) ?? SelectedRule;
    }

    [RelayCommand]
    private void GoToCoveringRule()
    {
        if (SelectedRule?.CoveringRule is { } covering)
            GoToRule(covering.Position);
    }

    private void Refresh()
    {
        var selectedPosition = SelectedRule?.Rule.Position;
        var report = _result;
        if (report is null)
            return;
        IEnumerable<PolicyRule> candidates = report.Tables.GetValueOrDefault(Category ?? "", []);
        if (_focus is { } focus)
            candidates = candidates.Where(r => focus.Contains(r.Position));
        var list = candidates.ToList();
        _viewTotal = list.Count;
        var byPosition = report.Rules.ToDictionary(r => r.Position);
        Rows = list.Where(rule => string.IsNullOrWhiteSpace(Search) ||
                rule.Fields.Values.Any(value => value.Contains(Search, StringComparison.OrdinalIgnoreCase)))
            .Select(rule => new RuleRow(rule, report.Risk[rule.Position], report.Vendor, report.RuleFindings.GetValueOrDefault(rule.Position),
                report.ShadowedBy.TryGetValue(rule.Position, out var by) ? byPosition.GetValueOrDefault(by) : null))
            .ToArray();
        SelectedRule = Rows.FirstOrDefault(row => row.Rule.Position == selectedPosition) ?? Rows.FirstOrDefault();
    }

    // ---- Import ---------------------------------------------------------------------------

    public Task LoadAsync(string path)
    {
        if (IsBusy)
            return Task.CompletedTask;
        // Reload retries the file last tried (for example after choosing the vendor it could not detect). The file
        // on screen and its hit counters change only once a file is reviewed: see _shownPath.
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
        var notes = new List<string>(input.ImportWarnings);
        // Reload keeps counters added earlier for this file; another file starts without them.
        var counterPath = string.Equals(_shownPath, path, StringComparison.OrdinalIgnoreCase) ? _hitCounterPath : null;
        if (counterPath is not null)
        {
            try
            {
                input = (await HitCounterMerge.ApplyAsync(input, counterPath, token)).Input;
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException)
            {
                notes.Add($"Hit counters from {Path.GetFileName(counterPath)} could not be added again: {ex.Message}");
                counterPath = null;
            }
        }
        Status = $"Reviewing {input.Rules.Count:N0} rules…";
        var report = await Task.Run(() => ReviewEngine.Analyze(input, Site, token), token);
        token.ThrowIfCancellationRequested();
        _input = input;
        _shownPath = path;
        _hitCounterPath = counterPath;
        ApplyReport(report, path);
        ActiveWorkbenchTabIndex = 0;

        var source = $"{report.Rules.Count:N0} rules from {Path.GetFileName(path)} · {VendorName(report.Vendor)}{(vendor == FirewallVendor.Auto ? " (detected)" : "")}";
        if (notes.Count > 0)
        {
            ShowNotice(InfoBarSeverity.Warning,
                $"Imported with {notes.Count} note{(notes.Count == 1 ? "" : "s")}",
                source + Environment.NewLine + string.Join(Environment.NewLine, notes.Select(w => "• " + w)),
                hitCounters: NeedsHitCounters);
            Status = $"Review ready with {notes.Count} import note(s)";
        }
        else if (NeedsHitCounters)
        {
            var missing = report.Alerts.First(a => a.Id == "ALT-EVD-001").AffectedCount;
            ShowNotice(InfoBarSeverity.Informational, "Review ready",
                source + Environment.NewLine + $"{missing:N0} active rules have no hit counter, so usage checks need evidence. Add a counter export to review rule usage.",
                hitCounters: true);
            Status = "Review ready";
        }
        else
        {
            ShowNotice(InfoBarSeverity.Success, "Review ready", source);
            Status = "Review ready";
        }
    }

    private void ApplyReport(ReviewResult report, string path)
    {
        _result = report;

        var sc = report.Scorecard;
        SecurityGrade = sc.Grade;
        SecurityScoreText = $"{sc.OverallScore} / 100";
        ScorecardBreakdown = sc.Summary;
        ScoreRating = $"Grade {sc.Grade} · {sc.PostureRating}";
        var device = report.HasDeviceHardeningEvidence;
        ScoreDomains =
        [
            new("Least privilege", sc.LeastPrivilegeScore, true, "Broad addresses, services, zones and exposed services"),
            new("Threat inspection", sc.ThreatPreventionScore, true, "Inspection profiles, cleartext and application matching"),
            new("Policy hygiene", sc.PolicyHygieneScore, true, "Shadowed, unused, undocumented and untagged rules"),
            new("Logging", sc.LoggingScore, true, "Rules with logging gaps"),
            new("Device hardening", sc.DeviceHardeningScore, device, device ? "Management access, passwords, banner, timeout and zone protection" : "Needs a full configuration capture; not part of the score"),
            new("Evidence confidence", sc.EvidenceCompletenessScore, true, "How much of the needed evidence the file contained"),
        ];
        MarkdownPreview = ReportDocumentExporter.Markdown(report);

        FrameworkSummaries.Clear();
        foreach (var summaryItem in Compliance.Summarize(report.Compliance))
            FrameworkSummaries.Add(summaryItem);
        var unique = report.Compliance.DistinctBy(r => r.Check).ToList();
        AuditSummary = $"{unique.Count} unique checks mapped to {FrameworkSummaries.Count} frameworks · {Plural(unique.Count(r => r.Status == "Finding"), "finding")} · {unique.Count(r => r.Status == "Needs evidence")} need evidence · {Plural(unique.Count(r => r.Status == "Manual review"), "manual review")}";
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
        SetFocus(null, "");
        CategoryItems = CategoryItem.From(report);
        SelectedRule = null;
        Search = "";
        if (Category == "Master Sheet")
            OnCategoryChanged(Category);
        else
            Category = "Master Sheet";
        OnPropertyChanged(nameof(HasReport));
        OnPropertyChanged(nameof(CanExport));
        OnPropertyChanged(nameof(ShowEmptyState));
        OnPropertyChanged(nameof(ShowPages));
        OnPropertyChanged(nameof(Benchmarks));
        OnPropertyChanged(nameof(ConfigurationEvidence));
        OnPropertyChanged(nameof(CanAddHitCounters));
    }

    /// <summary>Adds rule usage counters from a separate export and reviews again.</summary>
    public Task AddHitCountersAsync(string path) => RunAsync(async token =>
    {
        if (_input is null || _shownPath is null)
            throw new InvalidOperationException("Open a policy export first.");
        Status = $"Reading hit counters from {Path.GetFileName(path)}…";
        var merged = await HitCounterMerge.ApplyAsync(_input, path, token);
        var report = await Task.Run(() => ReviewEngine.Analyze(merged.Input, Site, token), token);
        token.ThrowIfCancellationRequested();
        _input = merged.Input;
        _hitCounterPath = path;
        var tab = ActiveWorkbenchTabIndex;
        ApplyReport(report, _shownPath);
        ActiveWorkbenchTabIndex = tab;
        var message = $"{merged.MatchedRules:N0} of {report.Rules.Count:N0} rules now have a hit counter from {Path.GetFileName(path)}.";
        if (merged.UnmatchedNames.Count > 0)
            message += Environment.NewLine + $"{merged.UnmatchedNames.Count} counter row(s) matched no imported rule: {string.Join(", ", merged.UnmatchedNames.Take(8))}{(merged.UnmatchedNames.Count > 8 ? ", …" : "")}.";
        ShowNotice(merged.UnmatchedNames.Count > 0 || NeedsHitCounters ? InfoBarSeverity.Warning : InfoBarSeverity.Success, "Hit counters added", message);
        Status = "Review updated with hit counters";
    }, "Couldn't add hit counters");

    // ---- Export ---------------------------------------------------------------------------

    /// <summary>Default file name for a report: site, view (for CSV) and date.</summary>
    public string SuggestedFileName(string extension)
    {
        static string Clean(string text)
        {
            // Reports are shared between systems, so names avoid what Windows refuses on Linux and macOS too.
            var invalid = Path.GetInvalidFileNameChars().Union("<>:\"/\\|?*").ToArray();
            var cleaned = new string(text.Trim().Select(c => c < ' ' || invalid.Contains(c) || char.IsWhiteSpace(c) ? '-' : c).ToArray()).Trim('-', '.');
            while (cleaned.Contains("--"))
                cleaned = cleaned.Replace("--", "-");
            return cleaned;
        }
        var site = Clean(Site);
        if (site.Length == 0)
            site = "firewall-review";
        var view = extension == "csv" ? "-" + Clean(HasFocus ? FocusLabel.Split(' ')[0] : SelectedCategoryItem?.Label ?? Category).ToLowerInvariant() : "";
        return $"{site}{view}-{DateTime.Now:yyyy-MM-dd}.{extension}";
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
        _lastExportPath = path;
        Status = $"Report saved ({Path.GetFileName(path)})";
        ShowNotice(InfoBarSeverity.Success, "Report saved", path, fileActions: true);
    }, "Couldn't save the report");

    [RelayCommand]
    private void OpenExportedFile()
    {
        if (_lastExportPath is { } path && File.Exists(path))
            Launch(path, select: false);
    }

    [RelayCommand]
    private void ShowExportedInFolder()
    {
        if (_lastExportPath is { } path && File.Exists(path))
            Launch(path, select: true);
    }

    private void Launch(string path, bool select)
    {
        try
        {
            if (select && OperatingSystem.IsWindows())
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
            else if (select && OperatingSystem.IsMacOS())
                System.Diagnostics.Process.Start("open", ["-R", path]);
            else
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(select ? Path.GetDirectoryName(path)! : path) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowNotice(InfoBarSeverity.Error, select ? "Couldn't open the folder" : "Couldn't open the file",
                $"{ex.Message} The report is saved at {path}.");
        }
    }
}
