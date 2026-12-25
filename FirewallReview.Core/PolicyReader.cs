using System.Text;
using System.Text.RegularExpressions;
using ClosedXML.Excel;
using Microsoft.VisualBasic.FileIO;
namespace FirewallReview.Core;

public static class PolicyReader
{
    private const int MaxRules = 100_000;
    private const int MaxListedProblems = 8;

    // Columns the analysis cannot run without. Everything else the vendor template lists is
    // optional: when absent, each rule gets "unknown" and the dependent checks report
    // "Needs evidence" instead of the whole import being refused.
    private static readonly string[] PaloCore = ["Name", "Source Address", "Destination Address", "Service", "Action"];
    private static readonly string[] PaloOptional = ["Source Zone", "Destination Zone", "Application", "URL Category", "Profile", "Options", "Tags"];
    // Most Palo Alto CSV exports have no negation columns. They are recorded as unknown so the negation checks report
    // Needs evidence rather than a pass, without an import notice on every ordinary export.
    private static readonly string[] PaloQuietOptional = ["Negate Source", "Negate Destination"];
    private static readonly string[] FortiCore = ["Status", "Source", "Destination", "Service", "Action"];
    private static readonly string[] FortiOptional = ["From", "To", "Security Profiles", "Log", "Hit Count"];
    private static readonly string[] PaloMarkers = ["Rule Usage Hit Count", "Rule Usage Rule Usage", "URL Category", "Source Zone", "Last Hit Date"];
    private static readonly string[] FortiMarkers = ["Policy", "Security Profiles", "Hit Count", "From"];

    // Selectors where an empty cell can only mean the value was not exported. Blank profile and log cells stay blank:
    // in a policy export they mean "none configured", which the checks report as a finding.
    private static readonly HashSet<string> BlankMeansUnknown = new(StringComparer.OrdinalIgnoreCase)
    {
        "Status", "Action", "From", "To", "Source", "Destination", "Service",
        "Source Zone", "Source Address", "Destination Zone", "Destination Address", "Application", "URL Category"
    };

    // Rule identity and selectors are never redacted: they are matched against hit counters and shown as evidence.
    private static readonly HashSet<string> KeyColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        "Name", "Policy", "Policy ID", "ID", "Status", "Disabled", "Action", "From", "To", "Source", "Destination", "Service",
        "Source Zone", "Source Address", "Destination Zone", "Destination Address", "Application", "URL Category",
        "Schedule", "VDOM", "VSYS", "Virtual System", "Device Group", "Hit Count", "Rule Usage Hit Count", "Last Hit Date"
    };

    // Settings that the checks read or compare. Hiding the rest of the cell after a word like "password" would make two different
    // user groups look equal and one rule look shadowed, so these cells are read as configuration, not as free text.
    private static readonly HashSet<string> SettingColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        "Source User", "User", "Source HIP", "Destination HIP", "Source Device", "Destination Device", "Target", "Rule Type", "Rulebase", "Scope",
        "Source Address6", "Destination Address6", "Negate Source", "Negate Destination", "negate-source", "negate-destination", "Unsupported Constraints",
        "Profile", "Security Profiles", "Options", "Log", "Log At Session Start", "Log At Session End", "NIST Documented", "Rule Usage Rule Usage"
    };

    /// <summary>How the secrets in the cells of a column are hidden. A column this app does not know holds text someone wrote, or a secret by its name.</summary>
    private static Func<string, string> SecretHiding(string column) =>
        KeyColumns.Contains(column) ? value => value
        : SettingColumns.Contains(column) ? SecretRedactor.Redact
        : SecretRedactor.NamesSecret(column) ? value => string.IsNullOrWhiteSpace(value) ? value : SecretRedactor.Mark
        : SecretRedactor.RedactComment;

    /// <summary>A field of a rule without the secrets in it, as the import stores it.</summary>
    public static string HideSecrets(string column, string value) => SecretHiding(column)(value);

    private const string GuideHint = "Policy review › Evidence guide lists the supported captures and commands.";

    public static async Task<PolicyInput> ReadAsync(string path, FirewallVendor vendor = FirewallVendor.Auto, CancellationToken token = default)
    {
        token.ThrowIfCancellationRequested();
        if (!File.Exists(path))
            throw new FileNotFoundException("The file no longer exists at this location. It may have been moved, renamed or deleted.", path);
        var length = new FileInfo(path).Length;
        if (length == 0)
            throw new InvalidDataException("The file is empty. Check that the export or capture finished before it was saved.");
        if (length > 128L * 1024 * 1024)
            throw new InvalidDataException("The file is larger than 128 MiB. Export one rulebase or virtual system at a time.");

        var extension = Path.GetExtension(path).ToLowerInvariant();
        switch (extension)
        {
            case ".txt" or ".conf" or ".cfg" or ".log" or ".xml":
                return ReadText(await ReadAllTextShared(path, token), extension, vendor, token);
            case ".csv":
                return Build(ReadCsv(path, token), vendor, token);
            case ".xlsx" or ".xlsm":
                return Build(ReadWorkbook(path, token), vendor, token);
            case ".xls":
                throw new InvalidDataException("Older .xls workbooks are not supported. Open the file in Excel and save it as .xlsx or .csv, then open that copy.");
            default:
                throw new InvalidDataException($"'{extension}' files are not supported. Open a CSV or XLSX policy export, a PAN-OS brace-format capture or a FortiOS configuration (.txt, .conf, .cfg). {GuideHint}");
        }
    }

    // ---- Text captures -------------------------------------------------------------------

    private static PolicyInput ReadText(string raw, string extension, FirewallVendor vendor, CancellationToken token)
    {
        if (string.IsNullOrWhiteSpace(raw))
            throw new InvalidDataException("The file contains no text. Check that the capture finished before it was saved.");
        var fortios = Regex.IsMatch(raw, @"(?m)^\s*config (firewall policy|vdom|system global)\s*$");
        if (!fortios)
            RejectUnsupportedPanosFormat(raw, extension);
        if (vendor == FirewallVendor.Fortinet || (vendor == FirewallVendor.Auto && fortios))
            return FortiConfigParser.Parse(raw, token);
        if (fortios)
            throw new InvalidDataException("This is a FortiOS configuration, but Palo Alto is selected. Choose Fortinet or Auto-detect next to Open evidence, then select Reload.");
        return PanosParser.Parse(raw, token);
    }

    private static void RejectUnsupportedPanosFormat(string raw, string extension)
    {
        var head = raw.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        if (head.StartsWith("<?xml", StringComparison.OrdinalIgnoreCase) || head.StartsWith("<config", StringComparison.OrdinalIgnoreCase) || head.StartsWith("<response", StringComparison.OrdinalIgnoreCase))
        {
            if (Regex.IsMatch(raw, @"<(rulebase|devices|mgt-config|vsys)\b", RegexOptions.IgnoreCase))
                throw new InvalidDataException("This is a PAN-OS XML configuration, which the app does not read. On the firewall CLI run 'set cli config-output-format default', then 'configure' and 'show', and save that output as a .txt file. " + GuideHint);
            throw new InvalidDataException("XML files are not supported. Export the policy as CSV or XLSX, or capture the PAN-OS brace-format configuration as text. " + GuideHint);
        }
        if (extension == ".xml")
            throw new InvalidDataException("XML files are not supported. Export the policy as CSV or XLSX, or capture the PAN-OS brace-format configuration as text. " + GuideHint);

        var hasBraces = Regex.IsMatch(raw, @"(?m)\{\s*$");
        var setRulebase = Regex.IsMatch(raw, @"(?m)^\s*set\s+(?:vsys\s+\S+\s+|device-group\s+\S+\s+)?(?:pre-|post-)?rulebase\s+security\b");
        var setLines = Regex.Matches(raw, @"(?m)^\s*set\s+(?:deviceconfig|mgt-config|network|zone|address|address-group|service|shared|vsys)\b").Count;
        if (!hasBraces && (setRulebase || setLines >= 3))
            throw new InvalidDataException("This is PAN-OS set-format output, which the app does not read. Run 'set cli config-output-format default' before 'show' so the configuration is printed with braces, and save that output. " + GuideHint);
    }

    // ---- Tabular exports -----------------------------------------------------------------

    private sealed record RawRow(int Line, string[] Fields);
    private sealed record RawTable(List<RawRow> Rows, List<string> Problems, string? EncodingNote = null);

    private static RawTable ReadCsv(string path, CancellationToken token)
    {
        var rows = new List<RawRow>();
        var problems = new List<string>();
        var encoding = DetectTextEncoding(path, token);
        var delimiter = SniffDelimiter(path, encoding);
        using var stream = OpenShared(path);
        using var reader = new StreamReader(stream, encoding, detectEncodingFromByteOrderMarks: true);
        using var parser = new TextFieldParser(reader);
        parser.SetDelimiters(delimiter);
        parser.HasFieldsEnclosedInQuotes = true;
        parser.TrimWhiteSpace = false;
        while (!parser.EndOfData)
        {
            token.ThrowIfCancellationRequested();
            var line = (int)parser.LineNumber;
            try
            {
                var fields = parser.ReadFields();
                if (fields is not null)
                    rows.Add(new(line, fields.Select(f => f.Replace("\r\n", "\n").Replace('\r', '\n')).ToArray()));
            }
            catch (MalformedLineException ex)
            {
                // An opening quote that is never closed makes the parser read on to the end of the file looking
                // for it, so every later row would be lost while the warning named one line. Refuse instead.
                var next = parser.LineNumber;
                if ((next < 0 && ex.LineNumber < CountLines(path, encoding)) || next > ex.LineNumber + 1)
                    throw new InvalidDataException($"Line {ex.LineNumber} opens a quoted value that is never closed, so the rows after it cannot be read reliably. Fix the quotes on that line or export the policies again, then open the file again.");
                problems.Add($"line {ex.LineNumber} (unbalanced quotes)");
            }
            if (rows.Count > MaxRules + 1)
                throw new InvalidDataException("The export has more than 100,000 rules. Export one rulebase or virtual system at a time.");
        }
        return new(rows, problems, encoding.CodePage == Encoding.Latin1.CodePage
            ? "The file is not UTF-8 text, so it was read as Western European (Latin-1). If names with accented letters look wrong, save the export as CSV UTF-8 and open it again."
            : null);
    }

    /// <summary>UTF-8 (with or without a byte-order mark) when every byte sequence is valid; otherwise Latin-1,
    /// which is how Excel's plain "CSV" is saved on Western European Windows systems.</summary>
    private static Encoding DetectTextEncoding(string path, CancellationToken token)
    {
        var strict = new UTF8Encoding(false, throwOnInvalidBytes: true).GetDecoder();
        using var stream = OpenShared(path);
        // A UTF-16 byte-order mark names the encoding; the strict UTF-8 check below would wrongly call it Latin-1.
        var mark = new byte[2];
        if (stream.Read(mark, 0, 2) == 2 && ((mark[0] == 0xFF && mark[1] == 0xFE) || (mark[0] == 0xFE && mark[1] == 0xFF)))
            return mark[0] == 0xFF ? Encoding.Unicode : Encoding.BigEndianUnicode;
        stream.Position = 0;
        // Text exports never hold NUL bytes; a binary file would otherwise be blamed on an unclosed quote.
        var head = new byte[8192];
        int headLength = stream.Read(head, 0, head.Length);
        if (Array.IndexOf(head, (byte)0, 0, headLength) >= 0)
            throw new InvalidDataException("This file is not a text policy export (it contains binary data). Open the CSV, XLSX or configuration text exported from the firewall.");
        stream.Position = 0;
        var bytes = new byte[81920];
        var chars = new char[strict.GetCharCount(bytes, 0, bytes.Length, flush: false) + 8];
        int read;
        try
        {
            while ((read = stream.Read(bytes, 0, bytes.Length)) > 0)
            {
                token.ThrowIfCancellationRequested();
                strict.GetChars(bytes, 0, read, chars, 0, flush: false);
            }
            strict.GetChars(bytes, 0, 0, chars, 0, flush: true);
            return Encoding.UTF8;
        }
        catch (DecoderFallbackException)
        {
            return Encoding.Latin1;
        }
    }

    private static int CountLines(string path, Encoding encoding)
    {
        using var stream = OpenShared(path);
        using var reader = new StreamReader(stream, encoding, detectEncodingFromByteOrderMarks: true);
        int count = 0;
        string? line;
        int lastNonBlank = 0;
        while ((line = reader.ReadLine()) is not null)
        {
            count++;
            if (line.Trim().Length > 0)
                lastNonBlank = count;
        }
        return lastNonBlank;
    }

    private static string SniffDelimiter(string path, Encoding encoding)
    {
        using var stream = OpenShared(path);
        using var reader = new StreamReader(stream, encoding, detectEncodingFromByteOrderMarks: true);
        // Guess from the first line with content: exports sometimes start with a blank line.
        string? line;
        var first = "";
        while ((line = reader.ReadLine()) is not null)
            if (line.Trim().Length > 0) { first = line; break; }
        int Count(char c) => first.Count(ch => ch == c);
        // Excel in many European locales saves "CSV" with semicolons; some tools use tabs.
        var best = new[] { ',', ';', '\t' }.OrderByDescending(Count).First();
        return Count(best) > 0 ? best.ToString() : ",";
    }

    private static RawTable ReadWorkbook(string path, CancellationToken token)
    {
        using var stream = OpenShared(path);
        XLWorkbook workbook;
        try
        {
            workbook = new XLWorkbook(stream);
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not IOException)
        {
            throw new InvalidDataException("The workbook could not be opened. It may be password-protected, damaged or not a real .xlsx file. Save an unprotected copy as .xlsx or .csv and open that.", ex);
        }
        using (workbook)
        {
            var sheets = workbook.Worksheets.Where(s => s.RangeUsed() is not null).ToList();
            var sheet = sheets.FirstOrDefault(s => s.Name == "Master Sheet")
                ?? sheets.FirstOrDefault(s => s.FirstRowUsed()!.CellsUsed().Any(c => c.GetFormattedString().Trim().Equals("Action", StringComparison.OrdinalIgnoreCase)))
                ?? sheets.FirstOrDefault()
                ?? throw new InvalidDataException("The workbook has no data on any sheet.");
            var range = sheet.RangeUsed()!;
            if (range.RowCount() > MaxRules + 1 || range.ColumnCount() > 500)
                throw new InvalidDataException("The workbook is larger than the import limits (100,000 rules or 500 columns). Export one rulebase at a time.");
            var rows = new List<RawRow>();
            foreach (var row in range.Rows())
            {
                token.ThrowIfCancellationRequested();
                // A merged cell keeps its value only in its top-left cell; every rule it spans shares that value.
                rows.Add(new(row.RowNumber(), row.Cells().Select(c => (c.IsMerged() ? c.MergedRange().FirstCell() : c).GetFormattedString()).ToArray()));
            }
            return new(rows, []);
        }
    }

    private static PolicyInput Build(RawTable table, FirewallVendor vendor, CancellationToken token)
    {
        var warnings = new List<string>();
        if (table.EncodingNote is { } encodingNote)
            warnings.Add(encodingNote);
        var problems = new List<string>(table.Problems);
        var data = table.Rows.Where(r => r.Fields.Any(f => !string.IsNullOrWhiteSpace(f))).ToList();
        if (data.Count == 0)
            throw new InvalidDataException("The export has no header row or policy rows.");

        // Hand-saved workbooks often carry a title row above the headers; both vendors' headers name an Action column.
        var headerIndex = data.Take(10).ToList().FindIndex(r => r.Fields.Any(f => f.Trim().Equals("Action", StringComparison.OrdinalIgnoreCase)));
        if (headerIndex > 0)
        {
            warnings.Add($"Skipped {headerIndex} row(s) above the column headers.");
            data = data.Skip(headerIndex).ToList();
        }
        var headers = NormalizeHeaders(data[0].Fields, data.Skip(1).Select(r => r.Fields), warnings);
        var palo = headers.Any(h => PaloMarkers.Contains(h, StringComparer.OrdinalIgnoreCase));
        var forti = headers.Any(h => FortiMarkers.Contains(h, StringComparer.OrdinalIgnoreCase));
        if (vendor == FirewallVendor.Auto)
        {
            if (palo == forti)
                throw new InvalidDataException("Could not tell whether this is a Palo Alto or a Fortinet export from its column headers. Choose the vendor next to Open evidence, then select Reload.");
            vendor = palo ? FirewallVendor.PaloAlto : FirewallVendor.Fortinet;
        }
        else if (vendor == FirewallVendor.PaloAlto && forti && !palo)
            throw new InvalidDataException("These columns look like a Fortinet export, but Palo Alto is selected. Choose Fortinet or Auto-detect next to Open evidence, then select Reload.");
        else if (vendor == FirewallVendor.Fortinet && palo && !forti)
            throw new InvalidDataException("These columns look like a Palo Alto export, but Fortinet is selected. Choose Palo Alto or Auto-detect next to Open evidence, then select Reload.");

        bool Has(string h) => headers.Contains(h, StringComparer.OrdinalIgnoreCase);
        var pa = vendor == FirewallVendor.PaloAlto;
        var missing = (pa ? PaloCore : FortiCore).Where(h => !Has(h)).ToList();
        if (!pa && !Has("Name") && !Has("Policy"))
            missing.Insert(0, "Name or Policy");
        if (missing.Count > 0)
            throw new InvalidDataException($"Missing required columns: {string.Join(", ", missing)}. Save a CSV template from Evidence guide to see the expected {(pa ? "Palo Alto" : "Fortinet")} headers.");

        var absent = (pa ? PaloOptional : FortiOptional).Where(h => !Has(h)).ToList();
        if (pa && !Has("Rule Usage Hit Count") && !Has("Rule Usage Rule Usage"))
            absent.Add("Rule Usage Hit Count");
        if (absent.Count > 0)
            warnings.Add($"Columns not in this export: {string.Join(", ", absent)}. Each rule records them as unknown, and the checks that need them are marked Needs evidence.");
        if (pa)
            absent.AddRange(PaloQuietOptional.Where(h => !Has(h)));

        var hiding = headers.Select(SecretHiding).ToArray();
        var rules = new List<PolicyRule>();
        var blankRows = new SortedSet<int>();
        var skipped = new List<string>(problems);
        foreach (var row in data.Skip(1))
        {
            token.ThrowIfCancellationRequested();
            var fields = row.Fields;
            // Trailing delimiters add empty fields; they carry no data, so drop them.
            if (fields.Length > headers.Length && fields.Skip(headers.Length).All(string.IsNullOrWhiteSpace))
                fields = fields[..headers.Length];
            if (fields.Length != headers.Length)
            {
                skipped.Add($"line {row.Line} ({fields.Length} fields, expected {headers.Length})");
                continue;
            }
            var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            for (int j = 0; j < headers.Length; j++)
            {
                var value = fields[j];
                // A blank selector is missing evidence, not a narrow rule: record it as unknown so no check can pass on it.
                if (string.IsNullOrWhiteSpace(value) && BlankMeansUnknown.Contains(headers[j]))
                {
                    map[headers[j]] = "unknown";
                    blankRows.Add(rules.Count + 1);
                    continue;
                }
                // Secrets only appear in free text; redacting names and selectors would rewrite "Password reset portal".
                map[headers[j]] = hiding[j](value);
            }
            foreach (var column in absent)
                map[column] = "unknown";
            rules.Add(new(rules.Count + 1, map));
        }

        if (blankRows.Count > 0)
            warnings.Add($"{blankRows.Count} rule(s) have blank source, destination, service, zone, action or status cells (rows {string.Join(", ", blankRows.Take(MaxListedProblems))}{(blankRows.Count > MaxListedProblems ? ", …" : "")}). Blank cells are recorded as unknown, and the checks that need them are marked Needs evidence.");
        if (skipped.Count > 0)
        {
            var listed = string.Join(", ", skipped.Take(MaxListedProblems)) + (skipped.Count > MaxListedProblems ? $" and {skipped.Count - MaxListedProblems} more" : "");
            if (rules.Count == 0)
                throw new InvalidDataException($"None of the policy rows could be read: {listed}. Check that the file was exported with one rule per row and was not edited by hand.");
            warnings.Insert(0, $"Skipped {skipped.Count} row(s) that could not be read: {listed}. They are not part of this review; fix them in the export and select Reload.");
        }
        if (rules.Count == 0)
            throw new InvalidDataException("The export has a header row but no policy rows.");
        return new(vendor, rules, []) { ImportWarnings = warnings };
    }

    private static string[] NormalizeHeaders(string[] raw, IEnumerable<string[]> body, List<string> warnings)
    {
        var headers = raw.Select(h => h.Trim().TrimStart('\uFEFF').Trim()).ToArray();
        var bodyRows = body.ToList();
        // Excel often saves empty trailing columns with a blank header; drop those silently.
        int width = headers.Length;
        while (width > 0 && headers[width - 1].Length == 0 && bodyRows.All(r => r.Length < width || string.IsNullOrWhiteSpace(r[width - 1])))
            width--;
        headers = headers[..width];

        var renamed = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int j = 0; j < headers.Length; j++)
        {
            var original = headers[j];
            var name = original.Length == 0 ? $"Column {j + 1}" : original;
            for (int n = 2; !seen.Add(name); n++)
                name = $"{(original.Length == 0 ? $"Column {j + 1}" : original)} ({n})";
            if (name != original)
                renamed.Add(original.Length == 0 ? $"blank header in column {j + 1} → '{name}'" : $"repeated '{original}' → '{name}'");
            headers[j] = name;
        }
        if (renamed.Count > 0)
            warnings.Add($"Renamed {renamed.Count} column header(s): {string.Join("; ", renamed.Take(MaxListedProblems))}{(renamed.Count > MaxListedProblems ? "; …" : "")}. The first column with a repeated name is the one the review reads.");
        return headers;
    }

    /// <summary>Reads any CSV/XLSX as headers and rows, for side files such as hit-counter exports.</summary>
    internal static (string[] Headers, List<(int Line, string[] Fields)> Rows) ReadTable(string path, CancellationToken token)
    {
        var extension = Path.GetExtension(path).ToLowerInvariant();
        var table = extension is ".xlsx" or ".xlsm" ? ReadWorkbook(path, token)
            : extension == ".csv" ? ReadCsv(path, token)
            : throw new InvalidDataException($"'{extension}' files are not supported here. Use a CSV or XLSX export, or PAN-OS 'show rule-hit-count' output saved as .txt.");
        var data = table.Rows.Where(r => r.Fields.Any(f => !string.IsNullOrWhiteSpace(f))).ToList();
        if (data.Count < 2)
            throw new InvalidDataException("The file has no header row and data rows.");
        var headers = NormalizeHeaders(data[0].Fields, data.Skip(1).Select(r => r.Fields), []);
        return (headers, data.Skip(1).Select(r => (r.Line, r.Fields)).ToList());
    }

    internal static Task<string> ReadTextAsync(string path, CancellationToken token) => ReadAllTextShared(path, token);

    // ---- File access ---------------------------------------------------------------------

    // Excel and editors often keep the file open; read-sharing lets the review open it anyway.
    private static FileStream OpenShared(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        }
        catch (IOException ex) when (ex is not FileNotFoundException and not DirectoryNotFoundException)
        {
            throw new IOException("Another program has the file locked. Close it there (for example in Excel) and try again.", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            throw new UnauthorizedAccessException("Windows denied access to the file. Copy it to a folder you can read, such as Documents, and open the copy.", ex);
        }
    }

    private static async Task<string> ReadAllTextShared(string path, CancellationToken token)
    {
        using var stream = OpenShared(path);
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return await reader.ReadToEndAsync(token);
    }
}
