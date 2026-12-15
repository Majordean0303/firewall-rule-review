using Avalonia;
using DocumentFormat.OpenXml.Packaging;
using W = DocumentFormat.OpenXml.Wordprocessing;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Styling;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Xunit;
using FirewallReview.Desktop;
[assembly: AvaloniaTestApplication(typeof(FirewallReview.UiTests.TestAppBuilder))]
namespace FirewallReview.UiTests;

public static class TestAppBuilder
{
    public static AppBuilder BuildAvaloniaApp() => AppBuilder.Configure<App>().UseHeadless(new AvaloniaHeadlessPlatformOptions { UseHeadlessDrawing = false }).UseSkia().WithInterFont();
}
public class SmokeTests
{
    [AvaloniaFact]
    public void Window_loads_in_both_themes_without_a_display_server()
    {
        var window = new MainWindow();
        try
        {
            window.Show();
            foreach (var theme in new[] { ThemeVariant.Light, ThemeVariant.Dark })
            {
                Application.Current!.RequestedThemeVariant = theme;
                Dispatcher.UIThread.RunJobs();
                window.UpdateLayout();
                Assert.True(window.IsVisible);
                Assert.True(window.Bounds.Width > 0);
                Assert.True(window.TryFindResource("TextFillColorPrimaryBrush", theme, out var brush));
                Assert.NotNull(brush);
            }
        }
        finally { window.Close(); }
    }
    [AvaloniaFact]
    public async Task Policy_import_and_reports_use_the_native_engine()
    {
        var window = new MainWindow();
        var xlsxPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".xlsx");
        var pdfPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".pdf");
        var docxPath = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".docx");
        try
        {
            window.Show();
            var model = Assert.IsType<MainViewModel>(window.DataContext);
            await model.LoadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "palo.csv"));
            Dispatcher.UIThread.RunJobs();
            Assert.True(model.HasReport);
            Assert.NotEmpty(model.Rows);
            Assert.NotNull(model.SelectedRule);
            Assert.Contains("SECURITY FINDINGS", model.SelectedRule.Evidence);
            Assert.NotEqual("READY", model.SecurityGrade);
            Assert.NotEmpty(model.AlertRows);
            Assert.NotEmpty(model.CommandRequirements);
            Assert.Contains("Enterprise Firewall Policy", model.MarkdownPreview);
            Assert.Equal(9, model.FrameworkSummaries.Count);
            Assert.NotEmpty(model.ComplianceRows);
            model.SelectedFramework = "PCI DSS v4.0.1";
            Assert.All(model.ComplianceRows, r => Assert.Equal("PCI DSS v4.0.1", r.Framework));
            model.SelectedAuditStatus = "Needs evidence";
            Assert.NotEmpty(model.ComplianceRows);
            Assert.All(model.ComplianceRows, r => Assert.Equal("Needs evidence", r.Status));
            Assert.Contains("Required evidence", model.AuditDetail);
            window.NavigateByTag("Workbench");
            Dispatcher.UIThread.RunJobs();
            window.UpdateLayout();
            var tabs = window.GetVisualDescendants().OfType<TabControl>().First(t => t.Name == "ReviewTabs");
            tabs.SelectedIndex = 1;
            Dispatcher.UIThread.RunJobs();
            Assert.Equal(1, tabs.SelectedIndex);
            window.UpdateLayout();
            tabs.SelectedIndex = 2;
            Assert.Contains("show full-configuration", model.RequiredEvidence);
            tabs.SelectedIndex = 3;
            Dispatcher.UIThread.RunJobs();
            window.UpdateLayout();
            model.SelectedAlertType = "Rule lifecycle";
            Assert.NotEmpty(model.AlertRows);
            Assert.All(model.AlertRows, alert => Assert.Equal("Rule lifecycle", alert.Category));
            model.SelectedAlertSeverity = "Critical";
            Assert.Empty(model.AlertRows);
            Assert.Null(model.SelectedAlert);
            model.SelectedAlertType = "Access scope";
            Assert.Equal("ALT-NET-001", Assert.Single(model.AlertRows).Id);
            Assert.All(model.AlertRows, a => Assert.Equal("Critical", a.Severity));
            tabs.SelectedIndex = 4;
            Dispatcher.UIThread.RunJobs();
            window.UpdateLayout();
            await model.ExportAsync(xlsxPath);
            await model.ExportAsync(pdfPath);
            await model.ExportAsync(docxPath);
            Assert.True(new FileInfo(xlsxPath).Length > 1000);
            Assert.True(new FileInfo(pdfPath).Length > 1000);
            using var word = WordprocessingDocument.Open(docxPath, false);
            var body = word.MainDocumentPart!.Document.Body!;
            Assert.Contains(body.Elements<W.Table>(), table => table.InnerText.Contains("Policy Name"));
            Assert.Contains(body.Elements<W.Paragraph>(), paragraph => paragraph.InnerText.Contains("Showing ") &&
                paragraph.InnerText.Contains("high and medium risk rules"));
        }
        finally
        {
            window.Close();
            File.Delete(xlsxPath);
            File.Delete(pdfPath);
            File.Delete(docxPath);
        }
    }
    [AvaloniaFact]
    public async Task Filtered_csv_contains_only_visible_rules_and_retains_headers_when_empty()
    {
        var model = new MainViewModel();
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await model.LoadAsync(Path.Combine(AppContext.BaseDirectory, "Fixtures", "palo.csv"));
            var original = model.Rows.ToArray();
            Assert.True(original.Length > 1);
            model.Search = original[0].Name;
            Assert.Single(model.Rows);
            await model.ExportAsync(path);
            var subset = await FirewallReview.Core.PolicyReader.ReadAsync(path);
            Assert.Equal(original[0].Name, Assert.Single(subset.Rules).Name);

            model.Search = "absent-policy-name";
            Assert.Empty(model.Rows);
            Assert.Null(model.SelectedRule);
            Assert.Equal("No rules match this view.", model.RuleEmptyMessage);
            await model.ExportAsync(path);
            Assert.Equal(string.Join(",", original[0].Rule.Fields.Keys), Assert.Single(await File.ReadAllLinesAsync(path)));
        }
        finally { File.Delete(path); }
    }

    [AvaloniaFact]
    public async Task Import_problems_show_in_the_notice_bar_and_reload_retries_with_the_new_vendor()
    {
        var model = new MainViewModel();
        var good = Path.Combine(AppContext.BaseDirectory, "Fixtures", "palo.csv");
        var ambiguous = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        var partial = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            Assert.False(model.CanReload);

            // Headers that fit neither vendor: the import stops and says how to continue.
            await File.WriteAllTextAsync(ambiguous, "Name,Source Address,Destination Address,Service,Action\nr1,any,any,any,allow");
            await model.LoadAsync(ambiguous);
            Assert.True(model.IsNoticeOpen);
            Assert.Equal(FluentAvalonia.UI.Controls.InfoBarSeverity.Error, model.NoticeSeverity);
            Assert.StartsWith("Couldn't open", model.NoticeTitle);
            Assert.Contains("Choose the vendor", model.NoticeMessage);
            Assert.True(model.NoticeShowsGuide);
            Assert.False(model.HasReport);
            Assert.True(model.CanReload);

            // Choosing the vendor and reloading the same file succeeds, with the absent columns noted.
            model.VendorIndex = 1;
            await model.ReloadAsync();
            Assert.True(model.HasReport);
            Assert.Equal(FluentAvalonia.UI.Controls.InfoBarSeverity.Warning, model.NoticeSeverity);
            Assert.Contains("Columns not in this export", model.NoticeMessage);
            Assert.Contains("1 rules from", model.NoticeMessage);

            // A clean import reports success and names the detected vendor.
            model.VendorIndex = 0;
            await model.LoadAsync(good);
            Assert.Equal(FluentAvalonia.UI.Controls.InfoBarSeverity.Success, model.NoticeSeverity);
            Assert.Contains("Palo Alto (detected)", model.NoticeMessage);

            // A later failure keeps the previous review on screen and says so.
            await File.WriteAllTextAsync(partial, "");
            await model.LoadAsync(partial);
            Assert.True(model.HasReport);
            Assert.Contains("The previous review is still shown.", model.NoticeMessage);

            model.OpenEvidenceGuideCommand.Execute(null);
            Assert.Equal(2, model.ActiveWorkbenchTabIndex);
        }
        finally
        {
            File.Delete(ambiguous);
            File.Delete(partial);
        }
    }
}
