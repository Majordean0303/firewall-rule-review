using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using FirewallReview.Desktop.Services;
using FirewallReview.Desktop.ViewModels;
using FirewallReview.Desktop.Views;
using FluentAvalonia.UI.Controls;

namespace FirewallReview.Desktop;

public partial class MainWindow : Window
{
    private readonly MainViewModel _model;
    private readonly AppState _appState;
    private readonly INavigationService _navigationService;
    private readonly WorkbenchView _workbenchView;
    private readonly SettingsView _settingsView;
    private readonly AboutView _aboutView;
    private bool _isSyncingNavigation;

    public MainWindow()
        : this(CreateDefaultGraph())
    {
    }

    private MainWindow((MainViewModel Model, AppState State, INavigationService Nav, SettingsViewModel Settings, AboutViewModel About) g)
        : this(g.Model, g.State, g.Nav, g.Settings, g.About)
    {
    }

    private static (MainViewModel, AppState, INavigationService, SettingsViewModel, AboutViewModel) CreateDefaultGraph()
    {
        var state = new AppState();
        var updater = new UpdateService();
        var nav = new NavigationService();
        var about = new AboutViewModel(updater);
        var model = new MainViewModel(state, updater, nav, about);
        var settings = new SettingsViewModel(state, model);
        return (model, state, nav, settings, about);
    }

    public MainWindow(
        MainViewModel model,
        AppState appState,
        INavigationService navigationService,
        SettingsViewModel settingsViewModel,
        AboutViewModel aboutViewModel)
    {
        InitializeComponent();
        _model = model;
        _appState = appState;
        _navigationService = navigationService;
        DataContext = _model;

        _workbenchView = new WorkbenchView { DataContext = _model };
        _settingsView = new SettingsView { DataContext = settingsViewModel };
        _aboutView = new AboutView { DataContext = aboutViewModel };

        Closing += (_, _) => _model.CancelCommand.Execute(null);
        RootNavigation.SelectionChanged += OnNavigationSelectionChanged;
        _navigationService.Navigated += NavigateByTag;
        // Keep the side navigation in step with the review's own tab strip.
        _model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.ActiveWorkbenchTabIndex) && ReferenceEquals(RootNavigation.Content, _workbenchView))
                ShowContent(_workbenchView, $"Tab:{_model.ActiveWorkbenchTabIndex}");
        };
        _appState.UiScaleChanged += _ => Avalonia.Threading.Dispatcher.UIThread.Post(UpdateResponsiveLayout);

        ScalingChanged += (_, _) => _appState.SetDetectedRenderScaling(RenderScaling);
        Loaded += (_, _) => _appState.SetDetectedRenderScaling(RenderScaling);
        PropertyChanged += (_, e) =>
        {
            if (e.Property == WindowStateProperty)
                UpdateTitleBarMetrics();
        };

        UpdateTitleBarMetrics();
        ConfigureResponsiveLayout();
        NavigateByTag("Workbench");
    }

    public void NavigateByTag(string tag)
    {
        if (tag.StartsWith("Tab:", StringComparison.Ordinal) &&
            int.TryParse(tag.AsSpan(4), out var tabIndex))
        {
            _model.ActiveWorkbenchTabIndex = tabIndex;
            ShowContent(_workbenchView, tag);
            return;
        }

        switch (tag)
        {
            case "Settings":
                ShowContent(_settingsView, "Settings");
                break;
            case "About":
                ShowContent(_aboutView, "About");
                break;
            default:
                ShowContent(_workbenchView, "Workbench");
                break;
        }
    }

    private void ShowContent(Control view, string navTag)
    {
        if (!ReferenceEquals(RootNavigation.Content, view))
            RootNavigation.Content = view;

        _isSyncingNavigation = true;
        try
        {
            foreach (var item in RootNavigation.MenuItems.Concat(RootNavigation.FooterMenuItems))
            {
                if (item is NavigationViewItem navItem && string.Equals(navItem.Tag as string, navTag, StringComparison.Ordinal))
                {
                    if (!ReferenceEquals(RootNavigation.SelectedItem, navItem))
                        RootNavigation.SelectedItem = navItem;
                    break;
                }
            }
        }
        finally
        {
            _isSyncingNavigation = false;
        }
    }

    private void OnNavigationSelectionChanged(object? sender, NavigationViewSelectionChangedEventArgs e)
    {
        if (_isSyncingNavigation)
            return;

        if (e.SelectedItem is NavigationViewItem item && item.Tag is string tag)
            NavigateByTag(tag);
    }

    private void UpdateTitleBarMetrics()
    {
        if (OperatingSystem.IsWindows())
        {
            double rightClearance = WindowState == WindowState.Maximized ? 154 : 142;
            TitleBarLeadingContent.Margin = new Thickness(14, 0, 12, 0);
            TitleBarTrailingContent.Margin = new Thickness(0, 0, rightClearance, 0);
        }
        else if (OperatingSystem.IsMacOS())
        {
            TitleBarLeadingContent.Margin = new Thickness(78, 0, 12, 0);
            TitleBarTrailingContent.Margin = new Thickness(0, 0, 14, 0);
        }
        else
        {
            TitleBarLeadingContent.Margin = new Thickness(14, 0, 12, 0);
            TitleBarTrailingContent.Margin = new Thickness(0, 0, 14, 0);
        }
    }

    private void ConfigureResponsiveLayout()
    {
        SizeChanged += (_, _) => UpdateResponsiveLayout();
    }

    protected override void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        var screen = Screens.ScreenFromWindow(this) ?? Screens.Primary;
        if (screen is not null && WindowState == WindowState.Normal)
        {
            var area = screen.WorkingArea;
            double scale = double.IsFinite(RenderScaling) && RenderScaling > 0 ? RenderScaling : 1.0;
            double availableWidth = Math.Max(1, area.Width / scale - 16);
            double availableHeight = Math.Max(1, area.Height / scale - 16);
            MinWidth = Math.Min(560, availableWidth);
            MinHeight = Math.Min(360, availableHeight);
            Width = Math.Min(Width, availableWidth);
            Height = Math.Min(Height, availableHeight);
            Position = new PixelPoint(
                Math.Clamp(Position.X, area.X, Math.Max(area.X, area.Right - (int)Math.Ceiling(Width * scale))),
                Math.Clamp(Position.Y, area.Y, Math.Max(area.Y, area.Bottom - (int)Math.Ceiling(Height * scale))));
        }
        UpdateResponsiveLayout();

        // Only the real desktop lifetime checks for updates; headless test hosts stay offline.
        if (Application.Current?.ApplicationLifetime is IClassicDesktopStyleApplicationLifetime)
            _model.StartBackgroundUpdateCheck();
    }

    private void UpdateResponsiveLayout()
    {
        double width = ClientSize.Width > 0 ? ClientSize.Width : Width;
        double height = ClientSize.Height > 0 ? ClientSize.Height : Height;

        DeveloperTag.IsVisible = width >= 1000;
        ThemeButtonLabel.IsVisible = width >= 760;

        double scale = _appState.CurrentUiScale > 0 ? _appState.CurrentUiScale : 1.0;
        double contentWidth = width / scale;
        RootNavigation.Width = Math.Max(1000, contentWidth);
        RootNavigation.Height = Math.Max(600, (height - 64) / scale);
        // Navigation pane follows Network Health Reporter: PaneDisplayMode="Left", open by default,
        // collapsed only by the user via the hamburger button (no width-driven collapse).
    }

    // Keyboard shortcuts leave the current review tab alone when the workbench is already showing.
    private void ShowWorkbench()
    {
        if (!ReferenceEquals(RootNavigation.Content, _workbenchView))
            NavigateByTag("Workbench");
    }

    protected override void OnKeyDown(KeyEventArgs e)
    {
        base.OnKeyDown(e);
        if (e.Handled)
            return;
        if (e.KeyModifiers == KeyModifiers.Control && e.Key == Key.O)
        {
            ShowWorkbench();
            _ = _workbenchView.OpenEvidenceAsync();
            e.Handled = true;
            return;
        }
        if (e.KeyModifiers == KeyModifiers.None && e.Key == Key.F5)
        {
            ShowWorkbench();
            _ = _workbenchView.ReloadAsync();
            e.Handled = true;
            return;
        }
        if (e.KeyModifiers.HasFlag(KeyModifiers.Control))
        {
            if (e.Key is Key.OemPlus or Key.Add)
            {
                _model.ZoomInCommand.Execute(null);
                e.Handled = true;
            }
            else if (e.Key is Key.OemMinus or Key.Subtract)
            {
                _model.ZoomOutCommand.Execute(null);
                e.Handled = true;
            }
            else if (e.Key is Key.D0 or Key.NumPad0)
            {
                _model.ResetZoomCommand.Execute(null);
                e.Handled = true;
            }
        }
    }

    private void OnTitleBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
            return;
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(includeSelf: true) is not null)
            return;
        e.Handled = true;
        if (e.ClickCount == 2 && CanResize)
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
        else
            BeginMoveDrag(e);
    }

    private void OnTitleBarDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (e.Source is Visual v && v.FindAncestorOfType<Button>(includeSelf: true) is not null)
        {
            e.Handled = true;
            return;
        }
        if (CanResize)
            WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    }
}
