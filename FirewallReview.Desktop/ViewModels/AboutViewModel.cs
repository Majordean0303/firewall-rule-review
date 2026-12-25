using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using FirewallReview.Desktop.Services;

namespace FirewallReview.Desktop.ViewModels;

public sealed record ChangelogEntryItem(
    string VersionTag,
    string ReleaseDate,
    string Summary,
    ObservableCollection<string> Highlights);

public partial class AboutViewModel : ObservableObject
{
    public const string BuyMeACoffeeUrl = "https://buymeacoffee.com/yashn0303";
    public const string LinkedInUrl = "https://www.linkedin.com/in/yash-nalawde";
    public const string DeveloperGitHubUrl = "https://github.com/Majordean0303";

    private readonly IUpdateService _updateService;
    private readonly Action _shutdownAction;

    public string AppName => "Firewall Rule Review";
    public string AppTagline => "Offline security auditing, multi-framework compliance mapping, and multi-format handover reporting for Palo Alto PAN-OS and Fortinet FortiOS.";
    public string AuthorDisplayName => "Yash Nalawde";
    public string Framework => $".NET {Environment.Version.Major}.{Environment.Version.Minor} Runtime with Avalonia 11 Fluent UI";
    public string AppVersion => _updateService.CurrentVersion;
    public string VersionBadge => $"v{_updateService.CurrentVersion}";
    public string BuildIdentity => $"v{_updateService.CurrentVersion}";
    public string RuntimeDetails => $"{RuntimeInformation.OSDescription} • {RuntimeInformation.ProcessArchitecture}";
    public string ReleaseChannel => _updateService.CurrentVersion.Contains('-', StringComparison.Ordinal) ? "Test / Prerelease" : "Stable";
    public bool IsPreReleaseChannel => _updateService.CurrentVersion.Contains('-', StringComparison.Ordinal);
    public string RepositoryUrl => $"https://github.com/{UpdateService.GitHubRepo}";
    public string IssuesUrl => $"https://github.com/{UpdateService.GitHubRepo}/issues";
    public string RepositoryDisplay => $"github.com/{UpdateService.GitHubRepo}";
    public string DeveloperGitHubDisplay => DeveloperGitHubUrl.Replace("https://", "", StringComparison.Ordinal);

    [ObservableProperty] private bool _isCheckingUpdates;
    [ObservableProperty] private bool _isDownloadingUpdate;
    [ObservableProperty] private bool _hasUpdateMessage;
    [ObservableProperty] private bool _isUpdateAvailable;
    [ObservableProperty] private bool _isReviewingUpdate;
    [ObservableProperty] private bool _canDownloadUpdate;
    [ObservableProperty] private double _downloadProgress;
    [ObservableProperty] private string _updateStatusText = string.Empty;
    [ObservableProperty] private string _releaseNotesPreview = string.Empty;
    [ObservableProperty] private string _latestVersion = string.Empty;
    [ObservableProperty] private UpdateCheckResult? _latestCheckResult;

    [ObservableProperty] private bool _isChangelogVisible;
    [ObservableProperty] private string _changelogToggleText = "Show release history";
    [ObservableProperty] private string _changelogToggleSymbol = "Document";

    public bool HasReleaseNotes => !string.IsNullOrWhiteSpace(ReleaseNotesPreview);
    public bool CanInstallUpdates => _updateService.SupportsInstallation && CanDownloadUpdate;
    public bool CanReviewUpdate => CanInstallUpdates && !IsDownloadingUpdate && !IsReviewingUpdate;

    partial void OnReleaseNotesPreviewChanged(string value) => OnPropertyChanged(nameof(HasReleaseNotes));
    partial void OnCanDownloadUpdateChanged(bool value)
    {
        OnPropertyChanged(nameof(CanInstallUpdates));
        OnPropertyChanged(nameof(CanReviewUpdate));
    }
    partial void OnIsDownloadingUpdateChanged(bool value) => OnPropertyChanged(nameof(CanReviewUpdate));
    partial void OnIsReviewingUpdateChanged(bool value) => OnPropertyChanged(nameof(CanReviewUpdate));

    public ObservableCollection<ChangelogEntryItem> ChangelogHistory { get; } = [];

    public AboutViewModel(IUpdateService updateService, Action? shutdownAction = null)
    {
        _updateService = updateService;
        _shutdownAction = shutdownAction ?? DefaultShutdown;
        SeedDefaultChangelog();
    }

    public AboutViewModel() : this(new UpdateService()) { }

    private void SeedDefaultChangelog()
    {
        ChangelogHistory.Clear();

        ChangelogHistory.Add(new ChangelogEntryItem(
            "v2.3.1",
            "2026-12-25",
            "Passwords and keys written in rule comments are hidden, and a new logo",
            new ObservableCollection<string>
            {
                "A password or key that follows its name in a rule comment, such as \"password is\" or \"PSK is\", is hidden in the app and in every report. Earlier versions could show it.",
                "Secrets are found by their names. A secret without such a name stays readable, so check a report before you share it.",
                "The terms have a new section on third-party parts and Microsoft .NET, and every package carries them. The ZIP replaces the single program file.",
                "The app has a new logo."
            }));

        ChangelogHistory.Add(new ChangelogEntryItem(
            "v2.3.0",
            "2026-12-25",
            "Checks no longer pass without proof, FortiGate captures are read more carefully, a menu button and a Linux install without root",
            new ObservableCollection<string>
            {
                "Alerts and controls that passed without proof now show Needs evidence, and port ranges and services for every TCP or UDP port are counted. Results and scores can differ from 2.2.0.",
                "FortiGate: paged captures, open quotes and repeated captures are handled, unreadable lines are named, and some settings no longer count as protection.",
                "A menu button in the title bar opens and closes the side menu.",
                "Linux installs for your own user without root, and the Linux and macOS archives keep the program and scripts executable."
            }));

        ChangelogHistory.Add(new ChangelogEntryItem(
            "v2.2.0",
            "2026-12-15",
            "Missing evidence is never a pass, tolerant imports, faster and more accurate shadowing, one navigation",
            new ObservableCollection<string>
            {
                "Blank cells, missing columns, unknown rule status or action and FortiOS IPv6 addresses are reviewed; the checks that need them show Needs evidence instead of passing, and an A or B grade needs at least 70% evidence confidence.",
                "Shadowing respects PAN-OS rule types, IPv6 and negation, and large rulebases review several times faster. Hit counters never cross a vsys or VDOM.",
                "Imports skip and list unreadable rows, handle title rows, merged cells and UTF-16 files, and explain every problem in a notice bar. Add hit counters and Reload are new.",
                "One side navigation with a start page; Settings is gone (the title bar theme button cycles Dark, Light and System) and device checks sit on Compliance.",
                "The updater checks the address it downloads; Excel exports never fail on long fields and CSV exports open correctly in Excel."
            }));

        ChangelogHistory.Add(new ChangelogEntryItem(
            "v2.1.0",
            "2026-12-10",
            "Fluent desktop refresh, System / Dark / Light themes, automatic DPI scaling, and verified in-app updates",
            new ObservableCollection<string>
            {
                "Refreshed Fluent desktop shell with a compact title bar, live zoom control (Ctrl +, Ctrl -, Ctrl 0) and automatic scaling for high-DPI laptop displays.",
                "System, Dark and Light themes, kept in step between the title bar toggle and Settings.",
                "Verified in-app updates: the app checks for new releases at startup, shows a title bar update button, and installs only installers that pass checksum verification.",
                "New Settings page for appearance, interface scaling and default import preferences, and a new About page with release history and support links.",
                "Recognised secrets such as pre-shared keys, SNMP communities and password hashes are redacted from evidence panes and report exports.",
                "Review alerts gained disabled-rule retention and unavailable hit-counter checks; PDF and Word reports now share one severity-ordered findings register."
            }));

        ChangelogHistory.Add(new ChangelogEntryItem(
            "v2.0.0",
            "2026-11-23",
            "Enterprise auditing engine, 20 automated alerts, 9 compliance frameworks, and multi-format reporting",
            new ObservableCollection<string>
            {
                "Enterprise Security Audit Scorecard (A-F grade and 0-100 composite score across 6 domains with critical risk capping).",
                "20 automated review alert checks across 7 categories covering Quad-Any, lateral/database exposure, zone wildcards, cleartext, shadowing, zero-hit, and device control-plane hardening.",
                "17 unique technical checks mapped into 9 compliance frameworks (CIS Controls v8.1, NIST CSF 2.0, NIST SP 800-53/800-41, ISO/IEC 27001:2022, PCI DSS v4.0.1, SOC 2, HIPAA, GDPR).",
                "Native PDF, editable Word (.docx), multi-sheet Excel (.xlsx), Markdown, JSON, and filtered CSV exporters with zero Microsoft Office dependency."
            }));
    }

    [RelayCommand]
    private void ToggleChangelog()
    {
        IsChangelogVisible = !IsChangelogVisible;
        ChangelogToggleText = IsChangelogVisible ? "Hide release history" : "Show release history";
        ChangelogToggleSymbol = IsChangelogVisible ? "ChevronUp" : "Document";
    }

    [RelayCommand]
    private async Task CheckForUpdatesAsync()
    {
        if (IsCheckingUpdates) return;
        IsCheckingUpdates = true;
        HasUpdateMessage = true;
        UpdateStatusText = "Checking for updates...";
        CanDownloadUpdate = false;
        IsUpdateAvailable = false;

        try
        {
            var result = await _updateService.CheckForUpdatesAsync();
            ApplyUpdateCheckResult(result);
        }
        finally
        {
            IsCheckingUpdates = false;
        }
    }

    public void ApplyUpdateCheckResult(UpdateCheckResult result)
    {
        LatestCheckResult = result;
        HasUpdateMessage = true;

        if (!string.IsNullOrWhiteSpace(result.ErrorMessage))
        {
            UpdateStatusText = result.ErrorMessage;
            ReleaseNotesPreview = string.Empty;
            CanDownloadUpdate = false;
            IsUpdateAvailable = false;
            LatestVersion = string.Empty;
            return;
        }

        if (result.UpdateAvailable)
        {
            UpdateStatusText = $"Update available: v{result.LatestVersion} (installed: v{result.CurrentVersion})";
            LatestVersion = result.LatestVersion;
            ReleaseNotesPreview = result.ReleaseNotes;
            CanDownloadUpdate = !string.IsNullOrWhiteSpace(result.DownloadUrl);
            IsUpdateAvailable = true;
            SyncIncomingVersionToChangelog(result.LatestVersion, result.ReleaseNotes);
        }
        else
        {
            UpdateStatusText = $"You are running the latest version (v{result.CurrentVersion}).";
            LatestVersion = result.CurrentVersion;
            ReleaseNotesPreview = string.Empty;
            CanDownloadUpdate = false;
            IsUpdateAvailable = false;
        }
    }

    [RelayCommand]
    private void ReviewUpdate()
    {
        if (LatestCheckResult is { UpdateAvailable: true })
        {
            IsReviewingUpdate = true;
            HasUpdateMessage = true;
        }
        else if (!IsCheckingUpdates)
        {
            _ = CheckForUpdatesAsync();
        }
    }

    [RelayCommand]
    private void CancelUpdateReview() => IsReviewingUpdate = false;

    [RelayCommand]
    private async Task DownloadAndInstallUpdateAsync()
    {
        if (LatestCheckResult is not { UpdateAvailable: true } update || IsDownloadingUpdate || !_updateService.SupportsInstallation)
            return;

        IsReviewingUpdate = false;
        IsDownloadingUpdate = true;
        DownloadProgress = 0;
        UpdateStatusText = $"Downloading v{update.LatestVersion}...";

        try
        {
            var progress = new Progress<double>(pct => DownloadProgress = pct);
            var installerPath = await _updateService.DownloadUpdateAsync(update, progress);
            UpdateStatusText = "SHA-256 verified. Launching installer...";
            _updateService.LaunchInstallerAndExit(installerPath, _shutdownAction);
        }
        catch (Exception ex)
        {
            UpdateStatusText = $"Update installation failed: {ex.Message}";
        }
        finally
        {
            IsDownloadingUpdate = false;
        }
    }

    public void SyncIncomingVersionToChangelog(string latestVersion, string markdownNotes)
    {
        var normalizedTag = latestVersion.StartsWith("v", StringComparison.OrdinalIgnoreCase)
            ? latestVersion
            : $"v{latestVersion}";

        if (ChangelogHistory.Any(c => string.Equals(c.VersionTag, normalizedTag, StringComparison.OrdinalIgnoreCase)))
            return;

        var bullets = ParseMarkdownBullets(markdownNotes);
        if (bullets.Count == 0)
            bullets.Add("See GitHub release page for detailed release notes.");

        ChangelogHistory.Insert(0, new ChangelogEntryItem(
            normalizedTag,
            "Available Update",
            "Incoming Release Preview",
            new ObservableCollection<string>(bullets)));
    }

    private static List<string> ParseMarkdownBullets(string markdown)
    {
        if (string.IsNullOrWhiteSpace(markdown))
            return [];

        return markdown.Replace("\r", "").Split('\n')
            .Select(l => l.Trim())
            .Where(l => l.StartsWith("- ", StringComparison.Ordinal) || l.StartsWith("* ", StringComparison.Ordinal))
            .Select(l => l[2..].Trim())
            .Where(l => l.Length > 0)
            .ToList();
    }

    [RelayCommand] private void OpenGitHub() => OpenUrl(RepositoryUrl);
    [RelayCommand] private void OpenDeveloperGitHub() => OpenUrl(DeveloperGitHubUrl);
    [RelayCommand] private void OpenIssues() => OpenUrl(IssuesUrl);
    [RelayCommand] private void OpenTestBuilds() => OpenUrl(_updateService.ReleasePageUrl);
    [RelayCommand] private void OpenReleasePage() => OpenUrl(LatestCheckResult?.ReleaseUrl ?? _updateService.ReleasePageUrl);
    [RelayCommand] private void OpenLinkedIn() => OpenUrl(LinkedInUrl);
    [RelayCommand] private void OpenBuyMeACoffee() => OpenUrl(BuyMeACoffeeUrl);

    [RelayCommand]
    private void OpenLogsFolder()
    {
        Directory.CreateDirectory(AppLogger.LogDirectory);
        OpenUrl(AppLogger.LogDirectory);
    }

    private static void OpenUrl(string target)
    {
        try
        {
            Process.Start(new ProcessStartInfo { FileName = target, UseShellExecute = true });
        }
        catch (Exception ex)
        {
            AppLogger.LogWarning("AboutViewModel", $"Could not open '{target}': {ex.Message}");
        }
    }

    private static void DefaultShutdown()
    {
        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
            desktop.Shutdown();
    }
}
