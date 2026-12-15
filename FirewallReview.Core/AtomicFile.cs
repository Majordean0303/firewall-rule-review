using System.Text;

namespace FirewallReview.Core;

public static class AtomicFile
{
    public static Task WriteAsync(string path, string content, CancellationToken token = default) =>
        WriteAsync(path, content, new UTF8Encoding(false), token);

    /// <summary>Writes with the given encoding; CSV for Excel needs a UTF-8 byte-order mark or non-ASCII names are read as ANSI.</summary>
    public static async Task WriteAsync(string path, string content, Encoding encoding, CancellationToken token = default)
    {
        var full = Path.GetFullPath(path);
        Directory.CreateDirectory(Path.GetDirectoryName(full)!);
        var temporary = full + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            await File.WriteAllTextAsync(temporary, content, encoding, token);
            token.ThrowIfCancellationRequested();
            File.Move(temporary, full, true);
        }
        finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}
