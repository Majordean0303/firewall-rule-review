using System.Text;
using System.Text.RegularExpressions;
using FirewallReview.Core;

namespace FirewallReview.Tests;

/// <summary>
/// Nothing that version 2.3.0 hides in a text may become readable, whatever the text is. The rules of 2.3.0 are copied here
/// unchanged, so a change to the app's own copy is noticed. Every secret is invented.
/// </summary>
public class SecretComparisonTests
{
    private const string Mark = "[REDACTED]";

    private static readonly (Regex Pattern, string Replacement)[] Rules230 =
    [
        (new(@"(?im)^(\s*enable\s+(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)^(\s*username\s+\S+.*?\b(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)^(\s*snmp-server\s+community\s+)\S+", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)^(\s*snmp-server\s+user\s+\S+.*?\b(?:auth|priv)\s+\S+\s+)\S+", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)(\b(?:crypto\s+isakmp\s+key|pre-shared-key)\s+)\S+", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)^(\s*set\s+(?:passwd|password|secret|psksecret|auth-pwd|priv-pwd|bind-password|api-key|private-key|key)\s+(?:ENC\s+)?)(?:""[^""]*""|\S+)", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)^(\s*(?:phash|password|bind-password|secret|psk|pre-shared-key|authpwd|privpwd|community)\s+)(?:""[^""]*""|'[^']*'|[^;\s]+)", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?i)(\b(?:password|passwd|secret|psk|psksecret|api[_-]?key|token|community)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;]+)", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"-----BEGIN (?<kind>[^\r\n]*PRIVATE KEY)-----[\s\S]*?(?:-----END \k<kind>-----|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled), "[REDACTED PRIVATE KEY]"),
        (new(@"(?im)(\b(?:key-string|passphrase|wpa-psk|shared-secret|auth-password|priv-password)[ \t]+(?:(?:ascii|hex|encrypted|clear|ENC|aes|[0-9])[ \t]+)*)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)((?:\b(?:tacacs-server|radius-server)[^\r\n]*?\bkey[ \t]+|\bencryption-key[ \t]+)(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled), "$1[REDACTED]"),
        (new(@"(?im)(\b(?:auth[ \t]+(?:md5|sha(?:-?\d+)?)|priv[ \t]+(?:aes(?:[ \t]+\d+)?|des|3des))[ \t]+(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled), "$1[REDACTED]")
    ];
    private static readonly string[] Hints230 = ["pass", "secret", "key", "community", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN"];

    /// <summary>What version 2.3.0 shows of a text.</summary>
    internal static string Redact230(string input)
    {
        if (!Hints230.Any(h => input.Contains(h, StringComparison.OrdinalIgnoreCase)))
            return input;
        foreach (var (pattern, replacement) in Rules230)
            input = pattern.Replace(input, replacement);
        return input;
    }

    /// <summary>Every readable piece of the one is a readable piece of the other, in the same order.</summary>
    internal static bool ShowsNoMore(string shown, string than)
    {
        int at = 0;
        foreach (var piece in shown.Split(Mark).Select(p => p.Trim()).Where(p => p.Length > 0))
        {
            int found = than.IndexOf(piece, at, StringComparison.Ordinal);
            if (found < 0)
                return false;
            at = found + piece.Length;
        }
        return true;
    }

    // Device commands and prose that name a secret; the value follows.
    private static readonly string[] Commands =
    [
        "enable secret", "enable secret 5", "enable password", "username admin secret", "username admin privilege 15 password 7", "snmp-server community",
        "snmp-server user u g v3 auth foo", "snmp-server user u g v3 auth sha", "snmp-server user u g v3 priv aes 128", "crypto isakmp key", "pre-shared-key",
        "set password", "set passwd ENC", "set psksecret", "set psksecret ENC", "set auth-pwd", "set api-key", "set private-key", "set key", "phash", "password",
        "bind-password", "secret", "psk", "PSK", "authpwd", "privpwd", "community", "password:", "passwd =", "secret=", "psksecret =", "api_key=", "api key:", "token:",
        "community =", "key-string 7", "passphrase", "passphrase hex", "wpa-psk ascii 0", "shared-secret", "auth-password", "priv-password", "tacacs-server host 192.0.2.5 key",
        "radius-server host 192.0.2.6 auth-port 1812 key 7", "encryption-key", "auth md5", "auth sha-256 0", "priv 3des", "priv aes",
        "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "to\u212Aen =", "commun\u0130ty :"
    ];
    private static readonly string[] Ordinary =
    [
        "change", "Change", "reset", "service", "management", "portal", "policy", "server", "account", "sync", "manager", "vault", "rotation", "authentication", "less", "through", "expiry"
    ];
    private static readonly string[] Prose =
    [
        "VPN", "to", "partner", "Contoso", "(PSK)", "JIRA", "KEY-1234", "KEY-123,", "web", "access", "LDAP", "DC", "key", "token", "is", "the", "for", "site B", "auth", "private", "Author:",
        "https://jira.example.com/browse/KEY-123", "https://portal.example.com/?token=", "https://ops:", "@192.0.2.10/start", "(", ")", "\"", "'", ",", ";", ".", ":", "=", "->", "-", "\n", "\r\n", "\t",
        "10.0.0.1", "CHG0012345", "[REDACTED]", "[REDACTED PRIVATE KEY]", "username", "enable", "set", "pw", "monkey", "Kennwort", "\u00A0", "\u200B", "\u00E9"
    ];
    private static readonly string[] Joins = ["-", ".", "_", "/", "-", ".", "_", "/", "+", "@", ":", ",", ";", "=", "\"", "'", "(", ")", "!", "\\", "\u200B", ""];
    private static readonly string[] Gaps = [" ", " ", " ", " ", " ", "", "  ", "\t", "\n", ", ", "; ", "\r\n"];

    private static IEnumerable<string> Texts(int count, int seed)
    {
        var random = new Random(seed);
        string One(string[] list) => list[random.Next(list.Length)];
        int number = 0;
        string Value()
        {
            var value = new StringBuilder();
            for (int parts = random.Next(3); parts >= 0; parts--)
                value.Append(random.Next(3) == 0 ? "Zebra" + number++ : One(Ordinary)).Append(One(Joins));
            value.Append(random.Next(3) == 0 ? One(Ordinary) : "Zebra" + number++);
            return random.Next(6) switch { 0 => $"\"{value}\"", 1 => $"'{value} Zebra{number++}'", _ => value.ToString() };
        }
        for (int i = 0; i < count; i++)
        {
            var text = new StringBuilder();
            for (int parts = random.Next(1, 7); parts > 0; parts--)
                text.Append(random.Next(5) switch
                {
                    0 or 1 => One(Commands) + (random.Next(8) == 0 ? One(Gaps) : " ") + Value(),
                    2 => Value(),
                    3 => One(Ordinary),
                    _ => One(Prose)
                }).Append(One(Gaps));
            yield return text.ToString();
        }
    }

    [Fact]
    public void Nothing_that_2_3_0_hides_becomes_readable_in_any_text()
    {
        int hidden = 0;
        var wrong = new List<string>();
        foreach (var text in Texts(150_000, 20261225))
        {
            var before = Redact230(text);
            var shown = SecretRedactor.RedactComment(text);
            if (before != text)
                hidden++;
            if (!ShowsNoMore(shown, before) || Regex.Matches(shown, "Zebra[0-9]+").Any(m => !Regex.IsMatch(before, m.Value + "(?![0-9])")))
                wrong.Add($"{text}  =>  {shown}  (2.3.0: {before})".Replace("\r", "\\r").Replace("\n", "\\n"));
        }
        Assert.True(hidden > 75_000, $"2.3.0 hides something in only {hidden} texts");
        Assert.True(wrong.Count == 0, string.Join(Environment.NewLine, wrong.OrderBy(w => w.Length).Take(20).Prepend($"{wrong.Count} show more than 2.3.0")));
    }

    /// <summary>A text longer than any firewall takes is not read by the rules of 2.3.0; it is hidden from the first place on where they could hide something.</summary>
    [Fact]
    public void Nothing_that_2_3_0_hides_becomes_readable_in_a_very_long_text()
    {
        var before = string.Concat(Enumerable.Repeat("Web access for the branch office. ", 130)) + "\n";
        Assert.Equal(before, SecretRedactor.RedactComment(before));
        string[] texts = [.. Texts(1_500, 42), "snmp-server user u g v3 auth foo Zebra1", "-----BEGIN PRIVATE KEY----- Zebra2", "tunnel -----BEGIN RSA PRIVATE KEY-----\nZebra3"];
        var wrong = texts.Where(t => !ShowsNoMore(SecretRedactor.RedactComment(before + t), Redact230(before + t))).ToArray();
        Assert.True(wrong.Length == 0, string.Join(Environment.NewLine, wrong.OrderBy(w => w.Length).Take(20).Prepend($"{wrong.Length} show more than 2.3.0")));
    }

    [Fact]
    public async Task Nothing_that_2_3_0_hides_becomes_readable_in_an_imported_comment()
    {
        var texts = Texts(4_000, 230).Where(t => t.Trim().Length > 0).Select(t => t.Replace("\r\n", "\n")).Select(t => Regex.Replace(t, "\n[\n\t ]*\n", "\n")).ToArray();
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await File.WriteAllTextAsync(path, "Name,Source Address,Destination Address,Service,Action,URL Category,Description,Request\n" + string.Concat(texts.Select((t, i) =>
                $"r{i},192.0.2.1,198.51.100.1,tcp-443,allow,any,\"{t.Replace("\"", "\"\"")}\",\"{t.Replace("\"", "\"\"")}\"\n")));
            var rules = (await PolicyReader.ReadAsync(path)).Rules;
            Assert.Equal(texts.Length, rules.Count);
            var wrong = rules.SelectMany(r => new[] { r.Get("Description"), r.Get("Request") }.Where(shown => !ShowsNoMore(shown, Redact230(texts[r.Position - 1])))).ToArray();
            Assert.True(wrong.Length == 0, string.Join(Environment.NewLine, wrong.Take(20).Prepend($"{wrong.Length} show more than 2.3.0")));
        }
        finally { File.Delete(path); }
    }

    /// <summary>2.3.0 stopped the import, or needed a second, for some of these. A text too long to compare is hidden from its first secret word on.</summary>
    [Theory]
    [InlineData("author\n", "\n")]
    [InlineData("author ", " ")]
    [InlineData("username ", "a")]
    [InlineData("username ", "a password")]
    [InlineData("", "radius-server ")]
    [InlineData("", "snmp-server user u auth ")]
    [InlineData("", "authentication\n")]
    [InlineData("", "-----BEGIN PRIVATE KEY")]
    [InlineData("", "token \t")]
    [InlineData("", "password reset, ")]
    [InlineData("", "https://a/KEY-1 ")]
    [InlineData("password reset", ";")]
    [InlineData("KEY-", "1")]
    [InlineData("password reset to ", " ")]
    public void No_text_takes_long(string start, string part)
    {
        foreach (int length in new[] { 1_000, 4_000, 5_000, 1_000_000 })
        {
            var text = start + string.Concat(Enumerable.Repeat(part, length / part.Length));
            var clock = System.Diagnostics.Stopwatch.StartNew();
            var shown = SecretRedactor.RedactComment(text);
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(2), $"{length} characters: {clock.Elapsed}");
            Assert.True(shown.Length <= text.Length + Mark.Length + 1);
        }
        var secret = SecretRedactor.RedactComment("Author of the rule" + string.Concat(Enumerable.Repeat(start + part, 6_000 / (start + part).Length)) + "\nenable secret Zebra-one\nsnmp-server user u g v3 auth foo Zebra");
        Assert.DoesNotContain("Zebra", secret);
    }

    // ---- Columns named after a secret -------------------------------------------------------------------------

    private static readonly string[] SecretColumns =
    [
        "Password", "password", "PASSWORD", "Passwd", "Password (old)", "VPN Password", "Admin_Password", "bind-password", "PasswordHash", "Token", "API Token", "TokenValue", "SNMP Community", "Community",
        "SNMP Community String", "SnmpCommunityString", "PSK", "PSK value", "psksecret", "wpa-psk", "Pre-shared key", "Pre Shared Key", "PreSharedKey", "PresharedKey", "Shared Secret", "Secret", "Client Secret",
        "API Key", "api_key", "apikey", "Private Key", "Encryption Key", "Key", "Passphrase", "Passcode", "phash", "pwd", "PW", "PIN", "Credential", "Credentials", "Auth SHA", "Kennwort", "Mot de passe", "MDP", "Clave"
    ];

    /// <summary>The column headers of Palo Alto and FortiGate policy exports, and others people add to them.</summary>
    private static readonly string[] UsualColumns =
    [
        "Tags", "Type", "Source User", "Source Device", "Source HIP", "Destination Device", "Destination HIP", "Profile", "Options", "Rule Usage Rule Usage", "Rule Usage Apps Seen", "Rule Usage Days With No New Apps",
        "Modified", "Created", "Target", "Group", "Rule Type", "Rulebase", "Scope", "Location", "Rule UUID", "Log Forwarding", "Security Profile Group", "Authentication", "Authentication Profile", "Authentication Method",
        "Passive Authentication", "Auth Cert", "auth-redirect-addr", "Captive Portal", "IP Pool", "NAT", "Security Profiles", "Log", "Bytes", "Packets", "Active Sessions", "First Used", "Last Used", "SSL Inspection",
        "ssl-ssh-profile", "SSL Bypass", "Bypass Inspection", "VPN Tunnel", "Users", "Groups", "Internet Service", "ZTNA Tag", "Comments", "Description", "Owner", "Ticket", "Jira Key", "Issue Key", "Review Date", "Request",
        "Private Access", "Privileged", "Passport Office", "Key Account", "Password Policy", "PasswordPolicy", "Password Expiry", "Password last changed", "Token Expiry", "SNMP", "RADIUS Server", "TACACS", "Column 7", "Secretary", "Turkey", "Keyword"
    ];

    private static string Quoted(string value) => $"\"{value.Replace("\"", "\"\"")}\"";

    private static async Task<PolicyInput> Import(string[] columns, string value, bool workbook = false)
    {
        string[] headers = ["Name", "Source Address", "Destination Address", "Service", "Action", "URL Category", .. columns];
        string[] values = ["r1", "192.0.2.1", "198.51.100.1", "tcp-443", "allow", "any", .. columns.Select(_ => value)];
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + (workbook ? ".xlsx" : ".csv"));
        try
        {
            if (workbook)
            {
                using var book = new ClosedXML.Excel.XLWorkbook();
                var sheet = book.AddWorksheet("Policies");
                for (int c = 0; c < headers.Length; c++)
                {
                    sheet.Cell(1, c + 1).SetValue(headers[c]);
                    sheet.Cell(2, c + 1).SetValue(values[c]);
                }
                book.SaveAs(path);
            }
            else
                await File.WriteAllTextAsync(path, string.Join(',', headers.Select(Quoted)) + "\n" + string.Join(',', values.Select(Quoted)) + "\n");
            return await PolicyReader.ReadAsync(path, FirewallVendor.PaloAlto);
        }
        finally { File.Delete(path); }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_column_named_after_a_secret_is_hidden_at_import(bool workbook)
    {
        var fields = Assert.Single((await Import(SecretColumns, "Zebracol", workbook)).Rules).Fields;
        var readable = fields.Where(f => f.Value.Contains("Zebracol")).Select(f => f.Key).ToArray();
        Assert.True(readable.Length == 0, "Readable: " + string.Join(", ", readable));
        Assert.Equal(Mark, fields["SNMP Community"]);
        Assert.All((await Import(SecretColumns, "")).Rules[0].Fields.Where(f => SecretColumns.Contains(f.Key)), f => Assert.Equal("", f.Value));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_usual_columns_of_an_export_stay_readable(bool workbook)
    {
        var fields = Assert.Single((await Import(UsualColumns, "Contoso\\ops", workbook)).Rules).Fields;
        var hidden = UsualColumns.Where(c => fields[c] != "Contoso\\ops").ToArray();
        Assert.True(hidden.Length == 0, "Hidden: " + string.Join(", ", hidden));
    }

    [Fact]
    public async Task No_report_type_shows_a_column_named_after_a_secret()
    {
        var report = ReviewEngine.Analyze(await Import(["Password", "Token", "SNMP Community", "PSK"], "Zebracol"), "Test");
        var folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string At(string name) => Path.Combine(folder, name);
            WorkbookExport.Write(report, At("r.xlsx"));
            ReportDocumentExporter.WriteWord(report, At("r.docx"));
            await ReportDocumentExporter.WriteCsvAsync(report.Rules, At("r.csv"));
            var texts = new List<string> { await File.ReadAllTextAsync(At("r.csv")), WorkbookExport.Json(report), ReportDocumentExporter.Markdown(report) };
            Assert.All(texts.Take(2), text => Assert.Contains(Mark, text));
            foreach (var name in new[] { "r.xlsx", "r.docx" })
            {
                using var zip = System.IO.Compression.ZipFile.OpenRead(At(name));
                foreach (var entry in zip.Entries.Where(e => e.FullName.EndsWith(".xml")))
                {
                    using var reader = new StreamReader(entry.Open());
                    texts.Add(await reader.ReadToEndAsync());
                }
            }
            Assert.All(texts, text => Assert.DoesNotContain("Zebracol", text));
        }
        finally { Directory.Delete(folder, true); }
    }

    /// <summary>These columns keep more text than a comment, because the checks compare them, but a secret in one is hidden as in 2.3.0.</summary>
    [Fact]
    public async Task A_secret_in_a_setting_column_is_hidden_at_import()
    {
        string[] columns =
        [
            "Source User", "User", "Source HIP", "Destination HIP", "Source Device", "Destination Device", "Target", "Rule Type", "Rulebase", "Scope",
            "Source Address6", "Destination Address6", "Unsupported Constraints", "Profile", "Security Profiles", "Options", "Log",
            "Log At Session Start", "Log At Session End", "NIST Documented", "Rule Usage Rule Usage"
        ];
        var fields = Assert.Single((await Import(columns, "ops password=Zebra-one staff")).Rules).Fields;
        Assert.All(columns, c => Assert.Equal("ops password=[REDACTED] staff", fields[c]));
    }
}
