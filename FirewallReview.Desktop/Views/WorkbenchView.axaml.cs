using Avalonia.Controls;
using Avalonia.Interactivity;
using FirewallReview.Core;

namespace FirewallReview.Desktop.Views;

public partial class WorkbenchView : UserControl
{
    public WorkbenchView()
    {
        InitializeComponent();
    }

    private MainViewModel? Model => DataContext as MainViewModel;
    private Window? OwnerWindow => TopLevel.GetTopLevel(this) as Window;

    private async void OpenPolicies(object? sender, RoutedEventArgs e)
    {
        if (Model is null || OwnerWindow is null) return;
        try
        {
            var path = await FileDialogs.OpenAsync(OwnerWindow, "Firewall evidence", "*.csv", "*.xlsx", "*.txt", "*.conf", "*.cfg");
            if (path is not null)
            {
                await Model.LoadAsync(path);
                if (Model.HasReport)
                    Model.ActiveWorkbenchTabIndex = 0;
            }
        }
        catch (Exception ex)
        {
            Model.Status = ex.Message;
        }
    }

    private async void SaveTemplate(object? sender, RoutedEventArgs e)
    {
        if (Model is null || OwnerWindow is null) return;
        try
        {
            var path = await FileDialogs.SaveAsync(OwnerWindow, "policy-template.csv", "csv");
            if (path is not null)
            {
                await Model.SaveTemplateAsync(path);
                Model.Status = "CSV template saved. Add policy rows in evaluation order.";
            }
        }
        catch (Exception ex)
        {
            Model.Status = ex.Message;
        }
    }

    private async void ExportPdf(object? sender, RoutedEventArgs e) => await Export("pdf");
    private async void ExportWord(object? sender, RoutedEventArgs e) => await Export("docx");
    private async void ExportMarkdown(object? sender, RoutedEventArgs e) => await Export("md");
    private async void ExportCategoryCsv(object? sender, RoutedEventArgs e) => await Export("csv");
    private async void ExportExcel(object? sender, RoutedEventArgs e) => await Export("xlsx");
    private async void ExportJson(object? sender, RoutedEventArgs e) => await Export("json");

    private async Task Export(string extension)
    {
        if (Model is null || OwnerWindow is null) return;
        try
        {
            var path = await FileDialogs.SaveAsync(OwnerWindow, "firewall-audit-report." + extension, extension);
            if (path is not null)
                await Model.ExportAsync(path);
        }
        catch (Exception ex)
        {
            Model.Status = ex.Message;
        }
    }

    private async void CopyRuleEvidence(object? sender, RoutedEventArgs e)
    {
        if (Model?.SelectedRule is { Evidence.Length: > 0 } rule && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(rule.Evidence);
            Model.Status = "Rule evidence copied to clipboard";
        }
    }

    private async void CopyAuditDetail(object? sender, RoutedEventArgs e)
    {
        if (Model is { AuditDetail.Length: > 0 } && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(Model.AuditDetail);
            Model.Status = "Control evidence copied to clipboard";
        }
    }

    private async void CopyAlertDetail(object? sender, RoutedEventArgs e)
    {
        if (Model is { AlertDetail.Length: > 0 } && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(Model.AlertDetail);
            Model.Status = "Security alert detail copied to clipboard";
        }
    }

    private async void CopyMarkdownPreview(object? sender, RoutedEventArgs e)
    {
        if (Model is { MarkdownPreview.Length: > 0 } && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(Model.MarkdownPreview);
            Model.Status = "Audit report markdown copied to clipboard";
        }
    }

    private async void CopyPanosCommands(object? sender, RoutedEventArgs e)
    {
        if (Model is not null && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(EvidenceGuide.PanosAuditScript);
            Model.Status = "Full PAN-OS audit CLI script copied to clipboard";
        }
    }

    private async void CopyFortiCommands(object? sender, RoutedEventArgs e)
    {
        if (Model is not null && OwnerWindow?.Clipboard is { } cb)
        {
            await cb.SetTextAsync(EvidenceGuide.FortiAuditScript);
            Model.Status = "Full FortiOS audit CLI script copied to clipboard";
        }
    }
}
