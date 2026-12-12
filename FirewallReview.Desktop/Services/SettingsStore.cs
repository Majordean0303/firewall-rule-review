using System.ComponentModel;
using System.Text.Json;

namespace FirewallReview.Desktop.Services;

/// <summary>Preferences kept between launches: theme, interface scale, default site name and vendor.</summary>
public sealed record UserSettings(int Theme = 1, int ScaleIndex = 0, double Scale = 1.0, string Site = "Firewall review", int Vendor = 0);

public static class SettingsStore
{
    public static string DefaultPath { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), BuildChannel.AppDataFolderName, "settings.json");

    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    public static UserSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<UserSettings>(File.ReadAllText(path)) ?? new();
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            AppLogger.LogWarning("SettingsStore", $"Settings could not be read and defaults were used: {ex.Message}");
        }
        return new();
    }

    public static void Save(string path, UserSettings settings)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(settings, Options));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppLogger.LogWarning("SettingsStore", $"Settings could not be saved: {ex.Message}");
        }
    }

    /// <summary>Applies saved preferences, then saves whenever one of them changes.</summary>
    public static void Attach(AppState state, MainViewModel model, string path)
    {
        var saved = Load(path);
        state.SetTheme(saved.Theme);
        if (saved.ScaleIndex >= 0)
            state.SetUiScale(saved.ScaleIndex);
        else
            state.SetCustomUiScale(saved.Scale);
        model.Site = string.IsNullOrWhiteSpace(saved.Site) ? "Firewall review" : saved.Site;
        model.VendorIndex = Math.Clamp(saved.Vendor, 0, 2);

        void Persist() => Save(path, new(state.CurrentThemeIndex, state.CurrentUiScaleIndex, state.CurrentUiScale, model.Site, model.VendorIndex));
        state.ThemeChanged += _ => Persist();
        state.UiScaleChanged += _ => Persist();
        model.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(MainViewModel.Site) or nameof(MainViewModel.VendorIndex))
                Persist();
        };
    }
}
