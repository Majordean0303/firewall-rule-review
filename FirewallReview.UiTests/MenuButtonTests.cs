using Avalonia;
using Avalonia.Controls;
using Avalonia.Headless;
using Avalonia.Headless.XUnit;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using FirewallReview.Desktop;
using FluentAvalonia.UI.Controls;
using Xunit;

namespace FirewallReview.UiTests;

/// <summary>The menu button in the title bar opens and closes the side menu.</summary>
public class MenuButtonTests
{
    [AvaloniaFact]
    public void The_title_bar_button_closes_and_opens_the_menu_without_overlap_in_a_small_window()
    {
        var window = new MainWindow();
        try
        {
            window.Show();
            // The window takes its opening size first; a size set before that is lost.
            Settle(window);
            window.Width = 560;
            window.Height = 360;
            Settle(window);

            Assert.True(window.ClientSize.Width < 1000 && window.ClientSize.Height < 600, $"Not a small window: {window.ClientSize}");

            var button = window.FindControl<Button>("PaneToggleButton")!;
            var menu = window.FindControl<NavigationView>("RootNavigation")!;
            var page = (Control)menu.Content!;
            Assert.True(menu.IsPaneOpen);
            Assert.False(menu.IsPaneToggleButtonVisible);
            var openLeft = Left(page, window);
            AssertNothingOverlaps(window, menu);

            Click(window, button);
            Assert.False(menu.IsPaneOpen);
            Assert.True(Left(page, window) < openLeft, "The page did not take the room of the closed menu.");
            AssertNothingOverlaps(window, menu);

            Click(window, button);
            Assert.True(menu.IsPaneOpen);
            Assert.Equal(openLeft, Left(page, window), 1.0);
            AssertNothingOverlaps(window, menu);
        }
        finally { window.Close(); }
    }

    private static void AssertNothingOverlaps(MainWindow window, NavigationView menu)
    {
        // Title bar: menu button, icon, title, then the controls on the right.
        var button = Area(window.FindControl<Button>("PaneToggleButton")!, window);
        var leading = window.FindControl<Grid>("TitleBarLeadingContent")!;
        var icon = Area(leading.Children.OfType<Image>().Single(), window);
        var title = Area(leading.Children.OfType<TextBlock>().Single(), window);
        var trailing = Area(window.FindControl<StackPanel>("TitleBarTrailingContent")!, window);
        Assert.True(button.Left >= 0 && button.Bottom <= 38, $"Menu button outside the title bar: {button}");
        Assert.True(button.Right <= icon.Left, $"Menu button {button} covers the icon {icon}");
        Assert.True(icon.Right <= title.Left, $"Icon {icon} covers the title {title}");
        Assert.True(title.Right <= trailing.Left, $"Title {title} runs into the title bar controls {trailing}");
        Assert.True(trailing.Right <= window.ClientSize.Width, $"Title bar controls {trailing} leave the window");

        // Below it, no menu entry reaches into the page.
        var page = Area((Control)menu.Content!, window);
        var entries = menu.GetVisualDescendants().OfType<NavigationViewItem>().Where(i => i.IsEffectivelyVisible).ToList();
        Assert.NotEmpty(entries);
        Assert.True(page.Left >= 0 && page.Top >= button.Bottom, $"The page {page} starts outside its place in the window");
        // The menu template lets an entry overhang its pane by a pixel.
        Assert.All(entries, entry =>
        {
            var area = Area(entry, window);
            Assert.True(area.Left >= -1.5, $"Menu entry '{entry.Content}' {area} is cut off at the left edge of the window");
            Assert.True(area.Right <= page.Left + 0.5, $"Menu entry '{entry.Content}' {area} covers the page {page}");
            Assert.True(area.Top >= button.Bottom, $"Menu entry '{entry.Content}' {area} is under the menu button {button}");
        });
    }

    private static Rect Area(Control control, Visual window) =>
        new Rect(control.Bounds.Size).TransformToAABB(control.TransformToVisual(window)!.Value);

    private static double Left(Control control, Visual window) => Area(control, window).Left;

    private static void Click(MainWindow window, Control control)
    {
        var centre = Area(control, window).Center;
        window.MouseDown(centre, MouseButton.Left);
        window.MouseUp(centre, MouseButton.Left);
        Settle(window);
    }

    private static void Settle(Window window)
    {
        // The menu slides; run the headless render clock until it stands still.
        for (int i = 0; i < 60; i++)
        {
            AvaloniaHeadlessPlatform.ForceRenderTimerTick();
            Dispatcher.UIThread.RunJobs();
            window.UpdateLayout();
        }
    }
}
