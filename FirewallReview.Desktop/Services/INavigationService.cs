namespace FirewallReview.Desktop.Services;

public interface INavigationService
{
    event Action<string>? Navigated;
    void Navigate(string tag);
}

public sealed class NavigationService : INavigationService
{
    public event Action<string>? Navigated;
    public void Navigate(string tag) => Navigated?.Invoke(tag);
}
