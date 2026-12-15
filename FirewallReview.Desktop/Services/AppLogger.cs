using System.Text;

namespace FirewallReview.Desktop.Services;

public static class AppLogger
{
    private static readonly object Sync = new();

    public static string LogDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        BuildChannel.AppDataFolderName,
        "Logs");

    public static void LogInfo(string source, string message) => Write("INFO", source, message);
    public static void LogWarning(string source, string message) => Write("WARN", source, message);
    public static void LogError(string source, string message, Exception? ex = null) =>
        Write("ERROR", source, ex is null ? message : $"{message}: {ex.Message}");

    private static void Write(string level, string source, string message)
    {
        try
        {
            Directory.CreateDirectory(LogDirectory);
            var file = Path.Combine(LogDirectory, $"app-{DateTime.UtcNow:yyyy-MM-dd}.log");
            var line = $"{DateTime.UtcNow:O} [{level}] [{source}] {message}{Environment.NewLine}";
            lock (Sync)
            {
                File.AppendAllText(file, line, Encoding.UTF8);
            }
        }
        catch
        {
            // Logging must never crash desktop UI flows.
        }
    }
}
