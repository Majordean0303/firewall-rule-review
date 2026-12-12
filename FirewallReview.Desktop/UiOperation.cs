using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
namespace FirewallReview.Desktop;

public partial class UiOperation : ObservableObject
{
    [ObservableProperty] private bool isBusy;
    [ObservableProperty] private string status = "Ready";
    private CancellationTokenSource? _cancellation;
    public async Task RunAsync(Func<CancellationToken, Task> work, string failureTitle = "Something went wrong")
    {
        if (IsBusy)
            return;
        using var cancellation = new CancellationTokenSource();
        _cancellation = cancellation;
        IsBusy = true;
        try
        {
            await work(cancellation.Token);
        }
        catch (OperationCanceledException) { Status = "Canceled"; }
        catch (Exception ex) { OnFailed(failureTitle, ex); }
        finally { _cancellation = null; IsBusy = false; }
    }

    /// <summary>Reports a failed operation. The base class only updates the status line.</summary>
    protected virtual void OnFailed(string title, Exception ex) => Status = ex.Message;

    protected virtual void OnBusyChanged() { }
    partial void OnIsBusyChanged(bool value) => OnBusyChanged();

    [RelayCommand] private void Cancel() => _cancellation?.Cancel();
}
