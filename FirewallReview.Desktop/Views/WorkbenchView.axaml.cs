using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using FirewallReview.Core;
using FluentAvalonia.UI.Controls;

namespace FirewallReview.Desktop.Views;

public partial class WorkbenchView : UserControl
{
    private static readonly string[] EvidencePatterns = ["*.csv", "*.xlsx", "*.xlsm", "*.txt", "*.conf", "*.cfg", "*.log", "*.xml"];

    public WorkbenchView()
    {
        InitializeComponent();
        DropRoot.AddHandler(DragDrop.DragOverEvent, OnDragOver);
        DropRoot.AddHandler(DragDrop.DragLeaveEvent, (_, _) => DropOverlay.IsVisible = false);
        DropRoot.AddHandler(DragDrop.DropEvent, OnDrop);
        DataContextChanged += (_, _) =>
        {
            if (_observed is not null)
                _observed.PropertyChanged -= OnModelPropertyChanged;
            _observed = Model;
            if (_observed is not null)
                _observed.PropertyChanged += OnModelPropertyChanged;
        };
    }

    private MainViewModel? _observed;

    // Keeps the selected rule visible when it is chosen from elsewhere (covering-rule jump, focus views).
    private void OnModelPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(MainViewModel.SelectedRule) && Model?.SelectedRule is { } row)
            Avalonia.Threading.Dispatcher.UIThread.Post(() => RulesGrid.ScrollIntoView(row, null), Avalonia.Threading.DispatcherPriority.Background);
    }

    private async void AddHitCounters(object? sender, RoutedEventArgs e)
    {
        if (Model is not { IsBusy: false } model || OwnerWindow is null) return;
        try
        {
            var path = await FileDialogs.OpenAsync(OwnerWindow, "Hit-counter export", "*.csv", "*.xlsx", "*.xlsm", "*.txt", "*.log");
            if (path is not null)
                await model.AddHitCountersAsync(path);
        }
        catch (Exception ex)
        {
            model.ShowNotice(InfoBarSeverity.Error, "Couldn't show the file picker", ex.Message);
        }
    }

    private static IStorageItem? FirstFile(DragEventArgs e) =>
        e.Data.GetFiles()?.FirstOrDefault(item => item is IStorageFile);

    private void OnDragOver(object? sender, DragEventArgs e)
    {
        var accept = Model is { IsBusy: false } && FirstFile(e) is not null;
        e.DragEffects = accept ? DragDropEffects.Copy : DragDropEffects.None;
        DropOverlay.IsVisible = accept;
        e.Handled = true;
    }

    private async void OnDrop(object? sender, DragEventArgs e)
    {
        DropOverlay.IsVisible = false;
        if (Model is not { IsBusy: false } model)
            return;
        var files = e.Data.GetFiles()?.OfType<IStorageFile>().ToList() ?? [];
        var path = files.FirstOrDefault()?.TryGetLocalPath();
        if (path is null)
        {
            model.ShowNotice(InfoBarSeverity.Error, "Couldn't open the dropped item", "Drop a file saved on this computer. Items from a browser, an e-mail or a cloud preview have no local file to read.");
            return;
        }
        await model.LoadAsync(path);
        if (files.Count > 1 && model.HasReport)
            model.Status = $"Opened {Path.GetFileName(path)}. Only one file is reviewed at a time; the other {files.Count - 1} were ignored.";
    }

    /// <summary>Shows the file picker and reviews the chosen file (also bound to Ctrl+O).</summary>
    public async Task OpenEvidenceAsync()
    {
        if (Model is not { IsBusy: false } model || OwnerWindow is null) return;
        try
        {
            var path = await FileDialogs.OpenAsync(OwnerWindow, "Firewall evidence", EvidencePatterns);
            if (path is not null)
                await model.LoadAsync(path);
        }
        catch (Exception ex)
        {
            model.ShowNotice(InfoBarSeverity.Error, "Couldn't show the file picker", ex.Message);
        }
    }

    /// <summary>Reads the last file again with the current vendor and site name (also bound to F5).</summary>
    public Task ReloadAsync() => Model is { CanReload: true } model ? model.ReloadAsync() : Task.CompletedTask;

    private async void ReloadPolicies(object? sender, RoutedEventArgs e) => await ReloadAsync();

    private MainViewModel? Model => DataContext as MainViewModel;
    private Window? OwnerWindow => TopLevel.GetTopLevel(this) as Window;

    private async void OpenPolicies(object? sender, RoutedEventArgs e) => await OpenEvidenceAsync();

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
            Model.ShowNotice(InfoBarSeverity.Error, "Couldn't save the CSV template", ex.Message);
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
            var path = await FileDialogs.SaveAsync(OwnerWindow, Model.SuggestedFileName(extension), extension);
            if (path is not null)
                await Model.ExportAsync(path);
        }
        catch (Exception ex)
        {
            Model.ShowNotice(InfoBarSeverity.Error, "Couldn't save the report", ex.Message);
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
