using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using FirewallReview.Desktop.Services;

namespace FirewallReview.Desktop.ViewModels;

public partial class SettingsViewModel : ObservableObject
{
    private readonly AppState _appState;
    private readonly MainViewModel? _mainViewModel;

    [ObservableProperty] private int _selectedThemeIndex;
    [ObservableProperty] private int _selectedUiScaleIndex;
    [ObservableProperty] private string _detectedScalingSummary = string.Empty;

    public string DefaultSite
    {
        get => _mainViewModel?.Site ?? "Firewall review";
        set
        {
            if (_mainViewModel is not null && _mainViewModel.Site != value)
            {
                _mainViewModel.Site = value;
                OnPropertyChanged();
            }
        }
    }

    public int DefaultVendorIndex
    {
        get => _mainViewModel?.VendorIndex ?? 0;
        set
        {
            if (_mainViewModel is not null && _mainViewModel.VendorIndex != value)
            {
                _mainViewModel.VendorIndex = value;
                OnPropertyChanged();
            }
        }
    }

    public string[] VendorOptions => _mainViewModel?.VendorOptions ?? ["Auto-detect", "Palo Alto", "Fortinet"];

    public SettingsViewModel(AppState appState, MainViewModel? mainViewModel = null)
    {
        _appState = appState;
        _mainViewModel = mainViewModel;

        _selectedThemeIndex = _appState.CurrentThemeIndex;
        _selectedUiScaleIndex = _appState.CurrentUiScaleIndex;
        UpdateDetectedScalingSummary();

        _appState.ThemeChanged += OnAppStateThemeChanged;
        _appState.UiScaleChanged += OnAppStateUiScaleChanged;

        if (_mainViewModel is not null)
        {
            _mainViewModel.PropertyChanged += (_, e) =>
            {
                if (e.PropertyName == nameof(MainViewModel.Site))
                    OnPropertyChanged(nameof(DefaultSite));
                else if (e.PropertyName == nameof(MainViewModel.VendorIndex))
                    OnPropertyChanged(nameof(DefaultVendorIndex));
            };
        }
    }

    private void OnAppStateThemeChanged(int themeIndex)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (SelectedThemeIndex != themeIndex)
                SelectedThemeIndex = themeIndex;
        });
    }

    partial void OnSelectedThemeIndexChanged(int value)
    {
        if (_appState.CurrentThemeIndex != value)
            _appState.SetTheme(value);
    }

    private void OnAppStateUiScaleChanged(double _)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (SelectedUiScaleIndex != _appState.CurrentUiScaleIndex && _appState.CurrentUiScaleIndex >= 0)
                SelectedUiScaleIndex = _appState.CurrentUiScaleIndex;
            UpdateDetectedScalingSummary();
        });
    }

    partial void OnSelectedUiScaleIndexChanged(int value)
    {
        if (value >= 0 && _appState.CurrentUiScaleIndex != value)
            _appState.SetUiScale(value);
    }

    private void UpdateDetectedScalingSummary()
    {
        var pct = (int)Math.Round(_appState.DetectedRenderScaling * 100);
        DetectedScalingSummary = $"Windows Host DPI: {pct}%  •  Active Compensator Scale: {_appState.CurrentUiScaleText}";
    }
}
