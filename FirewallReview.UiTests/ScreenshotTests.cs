using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Threading;
using FirewallReview.Desktop;
using FirewallReview.Desktop.Services;
using FirewallReview.Desktop.ViewModels;
using Xunit;

namespace FirewallReview.UiTests;

/// <summary>
/// Renders the README screenshots (start page, review pages, About) in Dark and Light themes.
/// Opt-in: set FRR_CAPTURE_SCREENSHOTS=1 (and optionally FRR_SCREENSHOT_DIR) so normal test runs never touch tracked files.
/// </summary>
public class ScreenshotTests
{
    private static string? OutputDirectory()
    {
        if (Environment.GetEnvironmentVariable("FRR_CAPTURE_SCREENSHOTS") != "1")
            return null;
        var custom = Environment.GetEnvironmentVariable("FRR_SCREENSHOT_DIR");
        var dir = !string.IsNullOrWhiteSpace(custom)
            ? custom
            : Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "../../../../assets/screenshots"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static readonly (string Key, string Hex)[] SuiteAccentPalette =
    [
        ("SystemAccentColor", "#04827D"),
        ("SystemAccentColorDark1", "#036A64"),
        ("SystemAccentColorDark2", "#024C45"),
        ("SystemAccentColorDark3", "#012921"),
        ("SystemAccentColorLight1", "#05B0AA"),
        ("SystemAccentColorLight2", "#38F9F3"),
        ("SystemAccentColorLight3", "#7DFBFA"),
    ];

    [AvaloniaFact]
    public async Task Capture_readme_screenshots_in_dark_and_light()
    {
        var dir = OutputDirectory();
        if (dir is null)
            return;

        // Screenshot renderer only (the shipped app keeps PreferUserAccentColor): pin the suite's teal accent
        // palette used by the sibling apps' README shots (Light fill #036A64, Dark fill #38F9F3). The full
        // seven-step palette is set because FluentAvalonia derives different shades from a single custom colour.
        var app = Avalonia.Application.Current!;
        foreach (var style in app.Styles)
            if (style is FluentAvalonia.Styling.FluentAvaloniaTheme fa)
                fa.CustomAccentColor = null;
        foreach (var (key, hex) in SuiteAccentPalette)
            app.Resources[key] = Avalonia.Media.Color.Parse(hex);

        var state = new AppState();
        var updater = new UpdateService();
        var nav = new NavigationService();
        var about = new AboutViewModel(updater);
        var model = new MainViewModel(state, updater, nav, about) { Site = "Example DC edge" };
        var window = new MainWindow(model, state, nav, about) { Width = 1380, Height = 860 };

        try
        {
            window.Show();
            foreach (var (themeIndex, suffix) in new[] { (1, "dark"), (2, "light") })
            {
                state.SetTheme(themeIndex);
                state.SetUiScale(5);
                Capture(window, "Tab:0", 1380, 860, Path.Combine(dir, $"start-{suffix}.png"));
            }
            await model.LoadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "palo.csv"));
            model.IsNoticeOpen = false; // README shots show the review itself, not the import confirmation
            about.ToggleChangelogCommand.Execute(null);

            foreach (var (themeIndex, suffix) in new[] { (1, "dark"), (2, "light") })
            {
                state.SetTheme(themeIndex);
                state.SetUiScale(5); // 100% so captures are comparable across hosts

                Capture(window, "Tab:0", 1380, 860, Path.Combine(dir, $"policy-review-{suffix}.png"));
                Capture(window, "Tab:1", 1380, 860, Path.Combine(dir, $"compliance-{suffix}.png"));
                Capture(window, "Tab:3", 1380, 860, Path.Combine(dir, $"review-alerts-{suffix}.png"));
                Capture(window, "Tab:4", 1380, 860, Path.Combine(dir, $"reports-{suffix}.png"));
                Capture(window, "About", 1380, 1300, Path.Combine(dir, $"about-{suffix}.png"));
            }
        }
        finally
        {
            window.Close();
        }
    }

    private static void Capture(MainWindow window, string tag, double width, double height, string path)
    {
        window.Width = width;
        window.Height = height;
        window.NavigateByTag(tag);
        // Advance the headless render clock so navigation selection animations settle before capture.
        for (int i = 0; i < 60; i++)
        {
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Dispatcher.UIThread.RunJobs();
            window.UpdateLayout();
        }
        var frame = window.CaptureRenderedFrame();
        Assert.NotNull(frame);
        frame!.Save(path);
    }
}
