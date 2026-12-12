using Avalonia;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using FirewallReview.Desktop.Services;
using FirewallReview.Desktop.ViewModels;

namespace FirewallReview.Desktop;

public partial class App : Application
{
    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override void OnFrameworkInitializationCompleted()
    {
        if (ApplicationLifetime is IClassicDesktopStyleApplicationLifetime desktop)
        {
            var appState = new AppState();
            var updateService = new UpdateService();
            var navigationService = new NavigationService();
            var aboutViewModel = new AboutViewModel(updateService, () => desktop.Shutdown());
            var mainViewModel = new MainViewModel(appState, updateService, navigationService, aboutViewModel);
            // Saved preferences apply only to the real app; tests and headless hosts start from defaults.
            SettingsStore.Attach(appState, mainViewModel, SettingsStore.DefaultPath);
            var settingsViewModel = new SettingsViewModel(appState, mainViewModel);

            desktop.MainWindow = new MainWindow(mainViewModel, appState, navigationService, settingsViewModel, aboutViewModel);
        }

        base.OnFrameworkInitializationCompleted();
    }
}
