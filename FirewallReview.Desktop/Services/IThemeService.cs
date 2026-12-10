namespace FirewallReview.Desktop.Services;

public interface IThemeService
{
    int CurrentThemeIndex { get; } // 0 = System Default, 1 = Dark, 2 = Light
    double CurrentUiScale { get; }
    int CurrentUiScaleIndex { get; }
    string CurrentUiScaleText { get; }
    double DetectedRenderScaling { get; }
    event Action<int>? ThemeChanged;
    event Action<double>? UiScaleChanged;
    void SetTheme(int themeIndex);
    void CycleTheme();
    void SetDetectedRenderScaling(double renderScaling);
    void SetUiScale(int scaleIndex);
    void StepUiScale(bool zoomIn);
}
