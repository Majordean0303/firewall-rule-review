using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace FirewallReview.Desktop.Services;

public sealed record UpdateCheckResult(
    bool UpdateAvailable,
    string CurrentVersion,
    string LatestVersion,
    string ReleaseUrl,
    string DownloadUrl,
    string AssetName,
    string ReleaseNotes,
    string ExpectedSha256,
    long? ExpectedSizeBytes,
    string ErrorMessage,
    bool FromOfficialSource)
{
    public static UpdateCheckResult UpToDate(string current, string latest, string releaseUrl, bool official = true) =>
        new(false, current, latest, releaseUrl, "", "", "", "", null, "", official);

    public static UpdateCheckResult Failed(string current, string error) =>
        new(false, current, current, "", "", "", "", "", null, error, false);
}

public interface IUpdateService
{
    string CurrentVersion { get; }
    string ReleasePageUrl { get; }
    bool SupportsInstallation { get; }
    Task<UpdateCheckResult> CheckForUpdatesAsync(string? customManifestUrlOrPath = null, CancellationToken cancellationToken = default);
    Task<string> DownloadUpdateAsync(UpdateCheckResult update, IProgress<double>? progress = null, CancellationToken cancellationToken = default);
    void LaunchInstallerAndExit(string installerPath, Action shutdownAction);
}

/// <summary>
/// Hardened GitHub Releases updater reading zero-rate-limit update_manifest.json with strict origin lock,
/// mandatory SHA-256 verification, atomic .part downloads, and PE binary validation.
/// </summary>
public sealed class UpdateService : IUpdateService
{
    public const string GitHubRepo = "LazyAutomatar/Firewall-Rule-Review";
    public const string ManifestAssetUrl = $"https://github.com/{GitHubRepo}/releases/latest/download/update_manifest.json";
    public const string ReleasesBaseUrl = $"https://github.com/{GitHubRepo}/releases";
    private const string TrustedDownloadPrefix = $"https://github.com/{GitHubRepo}/releases/download/";

    private static readonly HttpClient Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var handler = new HttpClientHandler
        {
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate,
            UseProxy = true,
            DefaultProxyCredentials = CredentialCache.DefaultCredentials
        };
        var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"FirewallRuleReview/{ResolveCurrentVersion()}");
        return client;
    }

    public string CurrentVersion { get; } = ResolveCurrentVersion();
    public string ReleasePageUrl => ReleasesBaseUrl;
    public bool SupportsInstallation => OperatingSystem.IsWindows();

    public static string ResolveCurrentVersion()
    {
        // Always read the desktop assembly so hosts such as test runners report the app version.
        var asm = typeof(UpdateService).Assembly;
        var info = asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        if (!string.IsNullOrWhiteSpace(info))
        {
            var plusIdx = info.IndexOf('+');
            return plusIdx >= 0 ? info[..plusIdx] : info;
        }
        var ver = asm.GetName().Version;
        return ver is not null ? $"{ver.Major}.{ver.Minor}.{Math.Max(0, ver.Build)}" : "2.3.0";
    }

    public async Task<UpdateCheckResult> CheckForUpdatesAsync(string? customManifestUrlOrPath = null, CancellationToken cancellationToken = default)
    {
        try
        {
            string json;
            bool isOfficial = string.IsNullOrWhiteSpace(customManifestUrlOrPath);
            // A local beta must never offer to "update" itself to the public release.
            if (BuildChannel.IsLocalBeta && isOfficial)
                return UpdateCheckResult.Failed(CurrentVersion, "Update checks are turned off in this local beta build.");

            if (!isOfficial && File.Exists(customManifestUrlOrPath))
            {
                json = await File.ReadAllTextAsync(customManifestUrlOrPath, cancellationToken);
            }
            else
            {
                var target = isOfficial ? ManifestAssetUrl : customManifestUrlOrPath!.Trim();
                if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps)
                    return UpdateCheckResult.Failed(CurrentVersion, "Update manifest URL must use HTTPS.");

                using var resp = await Http.GetAsync(uri, cancellationToken);
                // No manifest means the check could not be made; saying "up to date" would hide a broken release.
                if (resp.StatusCode == HttpStatusCode.NotFound)
                    return UpdateCheckResult.Failed(CurrentVersion, "No update information was found for the latest release. Check the releases page for a newer version.");

                resp.EnsureSuccessStatusCode();
                json = await resp.Content.ReadAsStringAsync(cancellationToken);
            }

            var manifest = JsonSerializer.Deserialize<UpdateManifest>(json, new JsonSerializerOptions
            {
                PropertyNameCaseInsensitive = true
            });
            if (manifest is null || string.IsNullOrWhiteSpace(manifest.Version))
                return UpdateCheckResult.Failed(CurrentVersion, "Malformed update manifest.");

            return EvaluateManifest(manifest, CurrentVersion, isOfficial);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            AppLogger.LogWarning("UpdateService", $"Update check failed: {ex.Message}");
            return UpdateCheckResult.Failed(CurrentVersion, $"Update check failed: {ex.Message}");
        }
    }

    public static UpdateCheckResult EvaluateManifest(UpdateManifest manifest, string currentVersion, bool enforceOfficialSource)
    {
        var latest = manifest.Version.Trim().TrimStart('v', 'V');
        if (CompareVersions(latest, currentVersion) <= 0)
            return UpdateCheckResult.UpToDate(currentVersion, latest, manifest.ReleaseUrl ?? ReleasesBaseUrl, enforceOfficialSource);

        var dl = manifest.DownloadUrl?.Trim() ?? "";
        if (!Uri.TryCreate(dl, UriKind.Absolute, out var dlUri) || dlUri.Scheme != Uri.UriSchemeHttps)
            return UpdateCheckResult.Failed(currentVersion, "Download URL must use HTTPS.");

        // Check the URL that will actually be fetched: a raw prefix match let "releases/download/../../other/repo" through.
        if (enforceOfficialSource && (!dl.StartsWith(TrustedDownloadPrefix, StringComparison.OrdinalIgnoreCase)
            || !dlUri.AbsoluteUri.StartsWith(TrustedDownloadPrefix, StringComparison.OrdinalIgnoreCase)
            || dl.Contains("..", StringComparison.Ordinal) || dl.Contains("%2e", StringComparison.OrdinalIgnoreCase)))
            return UpdateCheckResult.Failed(currentVersion, "Download URL rejected: outside official repository releases.");

        if (!Path.GetExtension(dlUri.AbsolutePath).Equals(".exe", StringComparison.OrdinalIgnoreCase))
            return UpdateCheckResult.Failed(currentVersion, "Download URL rejected: the update must be a Windows installer (.exe).");

        var sha = (manifest.Sha256 ?? "").Trim().ToLowerInvariant();
        if (sha.Length != 64 || !IsHex(sha))
            return UpdateCheckResult.Failed(currentVersion, "Manifest missing mandatory 64-character SHA-256 digest.");

        return new UpdateCheckResult(
            UpdateAvailable: true,
            CurrentVersion: currentVersion,
            LatestVersion: latest,
            ReleaseUrl: string.IsNullOrWhiteSpace(manifest.ReleaseUrl) ? ReleasesBaseUrl : manifest.ReleaseUrl,
            DownloadUrl: dl,
            AssetName: string.IsNullOrWhiteSpace(manifest.AssetName) ? Path.GetFileName(dlUri.LocalPath) : manifest.AssetName,
            ReleaseNotes: manifest.ReleaseNotes ?? "",
            ExpectedSha256: sha,
            ExpectedSizeBytes: manifest.SizeBytes ?? manifest.FileSizeBytes,
            ErrorMessage: "",
            FromOfficialSource: enforceOfficialSource);
    }

    public async Task<string> DownloadUpdateAsync(UpdateCheckResult update, IProgress<double>? progress = null, CancellationToken cancellationToken = default)
    {
        if (!update.UpdateAvailable || string.IsNullOrWhiteSpace(update.DownloadUrl))
            throw new InvalidOperationException("No downloadable update is selected.");
        if (update.ExpectedSha256.Length != 64 || !IsHex(update.ExpectedSha256))
            throw new InvalidOperationException("Missing valid SHA-256 checksum for update verification.");

        var tempDir = Path.Combine(Path.GetTempPath(), "FirewallRuleReview", "Updates");
        Directory.CreateDirectory(tempDir);
        var safeFile = Path.GetFileName(update.AssetName);
        if (string.IsNullOrWhiteSpace(safeFile))
            safeFile = $"FirewallRuleReview_Setup_v{update.LatestVersion}.exe";

        var finalPath = Path.Combine(tempDir, safeFile);
        var partPath = finalPath + ".part";
        if (File.Exists(partPath))
            File.Delete(partPath);

        try
        {
            using var resp = await Http.GetAsync(update.DownloadUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
            resp.EnsureSuccessStatusCode();

            var total = resp.Content.Headers.ContentLength ?? update.ExpectedSizeBytes ?? -1;
            long received = 0;

            await using (var netStream = await resp.Content.ReadAsStreamAsync(cancellationToken))
            await using (var fs = new FileStream(partPath, FileMode.Create, FileAccess.Write, FileShare.None, 81920, true))
            {
                var buffer = new byte[81920];
                int read;
                while ((read = await netStream.ReadAsync(buffer, cancellationToken)) > 0)
                {
                    await fs.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    received += read;
                    if (update.ExpectedSizeBytes is > 0 and var expected && received > expected)
                        throw new InvalidDataException("The download is larger than the release manifest states, so it was stopped.");
                    if (total > 0)
                        progress?.Report(Math.Clamp((double)received / total * 100.0, 0, 100));
                }
            }

            await ValidateDownloadAsync(partPath, update.ExpectedSha256, cancellationToken);
            File.Move(partPath, finalPath, overwrite: true);
            progress?.Report(100);
            return finalPath;
        }
        catch
        {
            try { if (File.Exists(partPath)) File.Delete(partPath); } catch { }
            throw;
        }
    }

    private static async Task ValidateDownloadAsync(string path, string expectedSha256, CancellationToken ct)
    {
        await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var magic = new byte[2];
        if (await fs.ReadAsync(magic.AsMemory(0, 2), ct) < 2 || magic[0] != (byte)'M' || magic[1] != (byte)'Z')
            throw new InvalidDataException("Downloaded update is not a valid Windows PE executable (missing MZ header).");

        fs.Position = 0;
        var hash = await SHA256.HashDataAsync(fs, ct);
        var actualHex = Convert.ToHexString(hash).ToLowerInvariant();
        if (!string.Equals(actualHex, expectedSha256.ToLowerInvariant(), StringComparison.Ordinal))
            throw new InvalidDataException($"SHA-256 verification failed. Expected {expectedSha256}, got {actualHex}.");
    }

    public void LaunchInstallerAndExit(string installerPath, Action shutdownAction)
    {
        if (!File.Exists(installerPath))
            throw new FileNotFoundException("Downloaded installer not found.", installerPath);

        using var fs = new FileStream(installerPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        var magic = new byte[2];
        if (fs.Read(magic, 0, 2) < 2 || magic[0] != (byte)'M' || magic[1] != (byte)'Z')
            throw new InvalidDataException("Installer is not a valid Windows PE executable.");

        Process.Start(new ProcessStartInfo
        {
            FileName = installerPath,
            Arguments = "/VERYSILENT /SP- /SUPPRESSMSGBOXES /NORESTART /CLOSEAPPLICATIONS /NORESTARTAPPLICATIONS /RELAUNCH",
            UseShellExecute = true
        });
        shutdownAction();
    }

    public static int CompareVersions(string left, string right)
    {
        var a = ParseSemVer(left);
        var b = ParseSemVer(right);
        int cmp = a.Major.CompareTo(b.Major);
        if (cmp != 0) return cmp;
        cmp = a.Minor.CompareTo(b.Minor);
        if (cmp != 0) return cmp;
        cmp = a.Patch.CompareTo(b.Patch);
        if (cmp != 0) return cmp;
        return ComparePreRelease(a.PreRelease, b.PreRelease);
    }

    private static (int Major, int Minor, int Patch, string PreRelease) ParseSemVer(string raw)
    {
        var s = (raw ?? "").Trim().TrimStart('v', 'V');
        var plus = s.IndexOf('+');
        if (plus >= 0) s = s[..plus];
        var dash = s.IndexOf('-');
        var core = dash >= 0 ? s[..dash] : s;
        var pre = dash >= 0 ? s[(dash + 1)..] : "";
        var parts = core.Split('.');
        int maj = parts.Length > 0 && int.TryParse(parts[0], out var p0) ? p0 : 0;
        int min = parts.Length > 1 && int.TryParse(parts[1], out var p1) ? p1 : 0;
        int pat = parts.Length > 2 && int.TryParse(parts[2], out var p2) ? p2 : 0;
        return (maj, min, pat, pre);
    }

    private static int ComparePreRelease(string left, string right)
    {
        if (string.IsNullOrEmpty(left) && string.IsNullOrEmpty(right)) return 0;
        if (string.IsNullOrEmpty(left)) return 1;
        if (string.IsNullOrEmpty(right)) return -1;

        var lp = left.Split('.');
        var rp = right.Split('.');
        int count = Math.Min(lp.Length, rp.Length);
        for (int i = 0; i < count; i++)
        {
            bool ln = int.TryParse(lp[i], out var li);
            bool rn = int.TryParse(rp[i], out var ri);
            int c = (ln, rn) switch
            {
                (true, true) => li.CompareTo(ri),
                (true, false) => -1,
                (false, true) => 1,
                _ => string.Compare(lp[i], rp[i], StringComparison.OrdinalIgnoreCase)
            };
            if (c != 0) return c;
        }
        return lp.Length.CompareTo(rp.Length);
    }

    private static bool IsHex(string s)
    {
        foreach (char c in s)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    public sealed class UpdateManifest
    {
        [JsonPropertyName("version")] public string Version { get; set; } = "";
        [JsonPropertyName("tag")] public string? Tag { get; set; }
        [JsonPropertyName("releaseUrl")] public string? ReleaseUrl { get; set; }
        [JsonPropertyName("downloadUrl")] public string? DownloadUrl { get; set; }
        [JsonPropertyName("assetName")] public string? AssetName { get; set; }
        [JsonPropertyName("sha256")] public string? Sha256 { get; set; }
        [JsonPropertyName("sizeBytes")] public long? SizeBytes { get; set; }
        [JsonPropertyName("fileSizeBytes")] public long? FileSizeBytes { get; set; }
        [JsonPropertyName("publishedAt")] public string? PublishedAt { get; set; }
        [JsonPropertyName("releaseNotes")] public string? ReleaseNotes { get; set; }
    }
}
