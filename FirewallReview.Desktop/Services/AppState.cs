using Avalonia;
using Avalonia.Styling;

namespace FirewallReview.Desktop.Services;

public sealed class AppState : IThemeService
{
    public int CurrentThemeIndex { get; private set; } = 1; // Default Dark
    public event Action<int>? ThemeChanged;

    public double DetectedRenderScaling { get; private set; } = 1.0;
    public int CurrentUiScaleIndex { get; private set; } // 0 = Auto
    public double CurrentUiScale { get; private set; } = 1.0;
    public string CurrentUiScaleText => CurrentUiScaleIndex == 0
        ? $"{(int)Math.Round(CurrentUiScale * 100)}% (Auto)"
        : $"{(int)Math.Round(CurrentUiScale * 100)}%";

    public event Action<double>? UiScaleChanged;

    public void SetTheme(int themeIndex)
    {
        CurrentThemeIndex = Math.Clamp(themeIndex, 0, 2);
        if (Application.Current is { } app)
        {
            app.RequestedThemeVariant = CurrentThemeIndex switch
            {
                0 => ThemeVariant.Default,
                1 => ThemeVariant.Dark,
                2 => ThemeVariant.Light,
                _ => ThemeVariant.Dark
            };
        }
        ThemeChanged?.Invoke(CurrentThemeIndex);
    }

    public void CycleTheme()
    {
        var next = CurrentThemeIndex switch
        {
            1 => 2,
            2 => 0,
            _ => 1
        };
        SetTheme(next);
    }

    public void SetDetectedRenderScaling(double renderScaling)
    {
        if (!double.IsFinite(renderScaling) || renderScaling <= 0)
            return;

        DetectedRenderScaling = renderScaling;
        if (CurrentUiScaleIndex == 0)
        {
            ApplyAutoScaling();
        }
    }

    public void SetUiScale(int scaleIndex)
    {
        CurrentUiScaleIndex = scaleIndex;
        if (scaleIndex == 0)
        {
            ApplyAutoScaling();
            return;
        }

        CurrentUiScale = scaleIndex switch
        {
            1 => 0.75,
            2 => 0.80,
            3 => 0.85,
            4 => 0.90,
            5 => 1.00,
            6 => 1.10,
            7 => 1.25,
            _ => 1.00
        };
        UiScaleChanged?.Invoke(CurrentUiScale);
    }

    public void StepUiScale(bool zoomIn)
    {
        CurrentUiScaleIndex = -1; // Custom step
        double next = zoomIn ? CurrentUiScale + 0.05 : CurrentUiScale - 0.05;
        CurrentUiScale = Math.Clamp(Math.Round(next, 2), 0.70, 1.30);
        UiScaleChanged?.Invoke(CurrentUiScale);
    }

    /// <summary>Restores a scale reached with the zoom buttons (not one of the presets).</summary>
    public void SetCustomUiScale(double scale)
    {
        if (!double.IsFinite(scale))
            return;
        CurrentUiScaleIndex = -1;
        CurrentUiScale = Math.Clamp(Math.Round(scale, 2), 0.70, 1.30);
        UiScaleChanged?.Invoke(CurrentUiScale);
    }

    private void ApplyAutoScaling()
    {
        CurrentUiScale = DetectedRenderScaling >= 1.75 ? 0.75
            : DetectedRenderScaling >= 1.35 ? 0.85
            : 1.00;
        UiScaleChanged?.Invoke(CurrentUiScale);
    }
}
