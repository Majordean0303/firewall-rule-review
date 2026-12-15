using Avalonia;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using FirewallReview.Desktop.Services;
using FirewallReview.Desktop.ViewModels;
using Xunit;

namespace FirewallReview.UiTests;

public class UpdaterTests
{
    private const string Sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    private static UpdateService.UpdateManifest Manifest(string version, string url, string? sha = Sha) => new()
    {
        Version = version,
        DownloadUrl = url,
        Sha256 = sha,
        ReleaseNotes = "- Item one\n- Item two"
    };

    private static string Official(string file) => $"https://github.com/{UpdateService.GitHubRepo}/releases/download/v9.9.9/{file}";

    [Fact]
    public void Manifest_url_targets_the_public_release_feed()
    {
        Assert.Equal("LazyAutomatar/Firewall-Rule-Review", UpdateService.GitHubRepo);
        Assert.Equal("https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/latest/download/update_manifest.json",
            UpdateService.ManifestAssetUrl);
    }

    [Theory]
    [InlineData("2.1.1", "2.1.0", 1)]
    [InlineData("v2.2.0", "2.1.9", 1)]
    [InlineData("2.1.0", "2.1.0", 0)]
    [InlineData("2.1.0-beta.1", "2.1.0", -1)]
    [InlineData("2.1.0-beta.2", "2.1.0-beta.10", -1)]
    [InlineData("2.1.0+abc123", "2.1.0", 0)]
    public void Semantic_versions_compare_with_prerelease_ordering(string left, string right, int expectedSign)
    {
        Assert.Equal(expectedSign, Math.Sign(UpdateService.CompareVersions(left, right)));
    }

    [Fact]
    public void Newer_official_manifest_is_offered_with_its_checksum()
    {
        var result = UpdateService.EvaluateManifest(Manifest("9.9.9", Official("FirewallRuleReview_Setup_v9.9.9.exe")), "2.1.0", true);
        Assert.True(result.UpdateAvailable);
        Assert.Equal("9.9.9", result.LatestVersion);
        Assert.Equal(Sha, result.ExpectedSha256);
        Assert.Equal("FirewallRuleReview_Setup_v9.9.9.exe", result.AssetName);
    }

    [Fact]
    public void Same_or_older_version_is_reported_as_up_to_date()
    {
        var result = UpdateService.EvaluateManifest(Manifest("2.1.0", Official("x.exe")), "2.1.0", true);
        Assert.False(result.UpdateAvailable);
        Assert.True(string.IsNullOrEmpty(result.ErrorMessage));
    }

    [Theory]
    [InlineData("http://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v9.9.9/x.exe")]
    [InlineData("https://example.com/releases/download/v9.9.9/x.exe")]
    [InlineData("https://github.com/SomeoneElse/Firewall-Rule-Review/releases/download/v9.9.9/x.exe")]
    // 2026-12-15 review: dot segments escaped the repository prefix, and any extension was accepted.
    [InlineData("https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/../../../../attacker/evil/releases/download/v1/evil.exe")]
    [InlineData("https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/%2e%2e/%2e%2e/%2e%2e/%2e%2e/attacker/evil/releases/download/v1/evil.exe")]
    [InlineData("https://github.com/LazyAutomatar/Firewall-Rule-Review/releases/download/v9.9.9/setup.bat")]
    public void Download_outside_the_official_https_origin_is_rejected(string url)
    {
        var result = UpdateService.EvaluateManifest(Manifest("9.9.9", url), "2.1.0", true);
        Assert.False(result.UpdateAvailable);
        Assert.False(string.IsNullOrEmpty(result.ErrorMessage));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("abc123")]
    [InlineData("zz23456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")]
    public void Missing_or_malformed_sha256_is_rejected(string? sha)
    {
        var result = UpdateService.EvaluateManifest(Manifest("9.9.9", Official("x.exe"), sha), "2.1.0", true);
        Assert.False(result.UpdateAvailable);
        Assert.Contains("SHA-256", result.ErrorMessage);
    }

    [Fact]
    public async Task Plain_http_custom_manifest_is_refused()
    {
        var result = await new UpdateService().CheckForUpdatesAsync("http://example.com/update_manifest.json");
        Assert.False(result.UpdateAvailable);
        Assert.Contains("HTTPS", result.ErrorMessage);
    }

    [Fact]
    public async Task Download_refuses_an_update_without_checksum()
    {
        var update = new UpdateCheckResult(true, "2.1.0", "9.9.9", "", Official("x.exe"), "x.exe", "", "", null, "", true);
        await Assert.ThrowsAsync<InvalidOperationException>(() => new UpdateService().DownloadUpdateAsync(update));
    }

    [Fact]
    public void Available_update_is_added_to_the_changelog_once()
    {
        var about = new AboutViewModel(new UpdateService(), () => { });
        var result = UpdateService.EvaluateManifest(Manifest("9.9.9", Official("x.exe")), "2.1.0", true);
        about.ApplyUpdateCheckResult(result);
        about.ApplyUpdateCheckResult(result);
        Assert.True(about.IsUpdateAvailable);
        Assert.Equal("v9.9.9", about.ChangelogHistory[0].VersionTag);
        Assert.Single(about.ChangelogHistory, entry => entry.VersionTag == "v9.9.9");
        Assert.Equal(["Item one", "Item two"], about.ChangelogHistory[0].Highlights);
    }
}

public class ThemeAndScaleTests
{
    [AvaloniaFact]
    public void Theme_defaults_to_dark_and_cycles_dark_light_system()
    {
        var state = new AppState();
        Assert.Equal(1, state.CurrentThemeIndex);

        state.SetTheme(2);
        Assert.Equal(ThemeVariant.Light, Application.Current!.RequestedThemeVariant);
        state.CycleTheme();
        Assert.Equal(0, state.CurrentThemeIndex);
        Assert.Equal(ThemeVariant.Default, Application.Current.RequestedThemeVariant);
        state.CycleTheme();
        Assert.Equal(1, state.CurrentThemeIndex);
        Assert.Equal(ThemeVariant.Dark, Application.Current.RequestedThemeVariant);
    }

    [AvaloniaFact]
    public void Title_bar_theme_toggle_cycles_dark_light_and_system()
    {
        // Settings is gone, so the title-bar toggle must reach all three themes, System included.
        var state = new AppState();
        var model = new FirewallReview.Desktop.MainViewModel(state, new UpdateService(), new NavigationService());

        state.SetTheme(1);
        Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        Assert.Equal("Dark", model.ThemeButtonText);

        model.ToggleThemeCommand.Execute(null);
        Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        Assert.Equal(2, state.CurrentThemeIndex);
        Assert.Equal("Light", model.ThemeButtonText);

        model.ToggleThemeCommand.Execute(null);
        Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        Assert.Equal(0, state.CurrentThemeIndex);
        Assert.Equal(ThemeVariant.Default, Application.Current!.RequestedThemeVariant);
        Assert.EndsWith("(System)", model.ThemeButtonText);

        model.ToggleThemeCommand.Execute(null);
        Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        Assert.Equal(1, state.CurrentThemeIndex);
        Assert.Equal("Dark", model.ThemeButtonText);
    }

    [Theory]
    [InlineData(1.0, 1.00)]
    [InlineData(1.25, 1.00)]
    [InlineData(1.5, 0.85)]
    [InlineData(2.0, 0.75)]
    public void Auto_scale_compensates_for_high_dpi_displays(double renderScaling, double expected)
    {
        var state = new AppState();
        state.SetDetectedRenderScaling(renderScaling);
        Assert.Equal(expected, state.CurrentUiScale, 2);
        Assert.EndsWith("(Auto)", state.CurrentUiScaleText);
    }

    [Fact]
    public void Zoom_steps_are_clamped()
    {
        var state = new AppState();
        for (int i = 0; i < 20; i++) state.StepUiScale(true);
        Assert.Equal(1.30, state.CurrentUiScale, 2);
        for (int i = 0; i < 40; i++) state.StepUiScale(false);
        Assert.Equal(0.70, state.CurrentUiScale, 2);
        state.SetUiScale(5);
        Assert.Equal(1.00, state.CurrentUiScale, 2);
    }
}
