using FirewallReview.Core;

namespace FirewallReview.Tests;

public class SecretRedactorTests
{
    [Fact]
    public void Redacts_cisco_fortios_and_panos_secrets()
    {
        const string sample = """
            enable secret 5 $1$abc$12345
            username admin secret 9 $9$xyz
            snmp-server community private RO
            set passwd ENC AAAA1111BBBB2222
            set psksecret "super-secret-psk"
            phash $5$saltedhash
            bind-password "ldap-secret"
            password=topsecret
            """;

        var redacted = SecretRedactor.Redact(sample);

        Assert.DoesNotContain("$1$abc$12345", redacted);
        Assert.DoesNotContain("$9$xyz", redacted);
        Assert.DoesNotContain("private", redacted);
        Assert.DoesNotContain("AAAA1111BBBB2222", redacted);
        Assert.DoesNotContain("super-secret-psk", redacted);
        Assert.DoesNotContain("$5$saltedhash", redacted);
        Assert.DoesNotContain("ldap-secret", redacted);
        Assert.DoesNotContain("topsecret", redacted);
        Assert.Contains("[REDACTED]", redacted);
    }

    [Fact]
    public void Forti_parser_redacts_secrets_in_policy_comments()
    {
        const string cfg = """
            config firewall policy
                edit 1
                    set name "vpn-rule"
                    set srcintf "lan"
                    set dstintf "wan"
                    set srcaddr "all"
                    set dstaddr "all"
                    set service "ALL"
                    set action accept
                    set status enable
                    set comments "Temporary psk: MySecretKey123!"
                next
            end
            """;

        var input = FortiConfigParser.Parse(cfg);
        var desc = Assert.Single(input.Rules).Get("Description");
        Assert.DoesNotContain("MySecretKey123!", desc);
        Assert.Contains("[REDACTED]", desc);
    }

    [Fact]
    public void Redacts_private_keys_server_keys_and_snmpv3_material()
    {
        const string sample = """
            -----BEGIN RSA PRIVATE KEY-----
            MIIEowIBAAKCAQEAsecretmaterial
            -----END RSA PRIVATE KEY-----
            tacacs-server host 10.0.0.5 key 7 0822455D0A16
            snmp-server user monitor v3group v3 auth sha AuthPass123 priv aes 128 PrivPass456
            key-string 7 105A0C1D1B
            api token: abc.def.ghi
            set password-policy enable
            """;

        var redacted = SecretRedactor.Redact(sample);

        Assert.DoesNotContain("secretmaterial", redacted);
        Assert.DoesNotContain("0822455D0A16", redacted);
        Assert.DoesNotContain("AuthPass123", redacted);
        Assert.DoesNotContain("PrivPass456", redacted);
        Assert.DoesNotContain("105A0C1D1B", redacted);
        Assert.DoesNotContain("abc.def.ghi", redacted);
        Assert.Contains("set password-policy enable", redacted);
        Assert.Contains("tacacs-server host 10.0.0.5", redacted);
    }

    // ---- Secrets in free text, through the real import. Every secret is invented. ---------------

    private static string Forti(string comment) => Assert.Single(FortiConfigParser.Parse($"""
        config firewall policy
            edit 1
                set action accept
                set comments "{comment.Replace("\\", "\\\\").Replace("\"", "\\\"")}"
            next
        end
        """).Rules).Get("Description");

    private static string Palo(string description) => Assert.Single(PanosParser.Parse($$"""
        rulebase {
         security {
          rules {
           app {
            action allow;
            description "{{description}}";
           }
          }
         }
        }
        """).Rules).Get("Description");

    private static async Task<List<PolicyRule>> CsvRules(params string[] descriptions)
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await File.WriteAllTextAsync(path, "Name,Source Address,Destination Address,Service,Action,URL Category,Description\n" +
                string.Concat(descriptions.Select((d, i) => $"r{i},192.0.2.1,198.51.100.1,tcp-443,allow,any,\"{d.Replace("\"", "\"\"")}\"\n")));
            return (await PolicyReader.ReadAsync(path)).Rules;
        }
        finally { File.Delete(path); }
    }

    private static async Task<string> Csv(string description) => Assert.Single(await CsvRules(description)).Get("Description");

    /// <summary>The comment as each import stores it. A Palo Alto capture is read line by line, so a comment of several lines only fits the other two.</summary>
    private static async Task<string[]> Imported(string text) =>
        text.Contains('\n') ? [Forti(text), await Csv(text)] : [Forti(text), Palo(text), await Csv(text)];

    [Theory]
    [InlineData("PSK = Zebra")]
    [InlineData("PSK=Zebra")]
    [InlineData("PSK : Zebra")]
    [InlineData("PSK: Zebra")]
    [InlineData("PSK -> Zebra")]
    [InlineData("PSK->Zebra")]
    [InlineData("PSK => Zebra")]
    [InlineData("PSK \u2192 Zebra")]
    [InlineData("PSK := Zebra")]
    [InlineData("PSK - Zebra")]
    [InlineData("PSK is Zebra")]
    [InlineData("PSK is now Zebra")]
    [InlineData("PSK is: Zebra")]
    [InlineData("PSK was set to Zebra")]
    [InlineData("PSK Zebra")]
    [InlineData("PSK \"Zebra\"")]
    [InlineData("PSK = \"Zebra\"")]
    [InlineData("PSK = \"Zebra Zebra\"")]
    [InlineData("PSK is 'Zebra Zebra'")]
    [InlineData("PSK = \u201CZebra Zebra\u201D")]
    [InlineData("Password = Zebra")]
    [InlineData("password is Zebra")]
    [InlineData("passwd -> Zebra")]
    [InlineData("pwd: Zebra")]
    [InlineData("secret = Zebra")]
    [InlineData("shared secret is Zebra")]
    [InlineData("shared-secret: Zebra")]
    [InlineData("pre-shared-key = Zebra")]
    [InlineData("pre-shared key is Zebra")]
    [InlineData("passphrase = Zebra")]
    [InlineData("passphrase is Zebra zebra Zebra")]
    [InlineData("community = Zebra")]
    [InlineData("community is Zebra")]
    [InlineData("snmp community Zebra")]
    [InlineData("SNMP community string is Zebra")]
    [InlineData("api key = Zebra")]
    [InlineData("API-key: Zebra")]
    [InlineData("token -> Zebra")]
    [InlineData("key = Zebra")]
    [InlineData("key is Zebra")]
    [InlineData("vpn_password = Zebra")]
    [InlineData("psk1 = Zebra")]
    [InlineData("wpa-psk = Zebra")]
    [InlineData("phash = Zebra")]
    [InlineData("credentials: ops/Zebra")]
    [InlineData("PSK = ENC Zebra")]
    // In the middle of a sentence.
    [InlineData("Tunnel to branch, PSK = Zebra until the move")]
    [InlineData("The vpn password is Zebra, ask the owner")]
    [InlineData("Uses the password \"Zebra Zebra\" for now")]
    [InlineData("PSK for site B is Zebra")]
    [InlineData("PSK for site B = Zebra")]
    [InlineData("password (temporary): Zebra")]
    [InlineData("Please set key of the tunnel to: Zebra")]
    [InlineData("**PSK**: Zebra")]
    [InlineData("password|Zebra")]
    [InlineData("password equals Zebra")]
    [InlineData("PSK value is Zebra")]
    [InlineData("the PSK's value is Zebra")]
    [InlineData("PSK (Zebra) for the branch")]
    [InlineData("PSK - branch: Zebra")]
    [InlineData("password for vpn Zebra42")]
    [InlineData("user ops pass Zebra42")]
    [InlineData("use Zebra42 as password")]
    [InlineData("Zebra42 is the PSK")]
    [InlineData("the psk\"Zebra Zebra\" is old")]
    [InlineData("PSK Zebra until further notice: ask ops")]
    // More than one secret in one text.
    [InlineData("PSK changed from Zebra to Zebra")]
    [InlineData("PSK = Zebra, password = Zebra")]
    [InlineData("PSK=Zebra;password=Zebra;token=Zebra")]
    [InlineData("old PSK is Zebra and new PSK is Zebra")]
    [InlineData("PSK \"Zebra\" and password \"Zebra Zebra\" and key 'Zebra'")]
    [InlineData("PSK = Zebra or Zebra")]
    [InlineData("passwords: Zebra, Zebra")]
    [InlineData("PSK site A: Zebra, site B: Zebra")]
    [InlineData("password: ops Zebra42! then Zebra43!")]
    // Secrets that stayed readable after the first attempt.
    [InlineData("password for site A is Zebratwo, for site B is Zebrathree")]
    [InlineData("PSK used is Zebra")]
    [InlineData("PSK needed is Zebra")]
    [InlineData("PSK set is Zebra")]
    [InlineData("PSK given is Zebra")]
    [InlineData("PSK since May is Zebra")]
    [InlineData("PSK with the partner is Zebra")]
    [InlineData("PresharedKey = Zebra")]
    [InlineData("PreSharedKey Zebra")]
    [InlineData("preshared key: Zebra")]
    [InlineData("pre shared key Zebra")]
    [InlineData("pass phrase: Zebra")]
    [InlineData("pass phrase Zebra")]
    [InlineData("pass-word Zebra")]
    [InlineData("PSK A is Zebra and B is Zebra")]
    [InlineData("PSK = \"Zebra\", \"Zebra\"")]
    [InlineData("PSK\nZebra")]
    [InlineData("password\nZebra")]
    [InlineData("password:\n\nZebra")]
    [InlineData("Tunnel to branch\nPSK\nfor site B\nZebra")]
    [InlineData("Tunnel to branch, PSK = Zebra until May")]
    // An ordinary word after the secret word, but the secret follows later.
    [InlineData("password reset portal: Zebra")]
    [InlineData("password policy is Zebra")]
    [InlineData("password reset to Zebra")]
    [InlineData("password reset \"Zebra\"")]
    [InlineData("password rotation Zebra42")]
    [InlineData("password vault - Zebra")]
    [InlineData("key account Contoso, PSK Zebra")]
    [InlineData("community server, password reset portal, PSK Zebra")]
    // The secret comes first.
    [InlineData("Zebra is the PSK")]
    [InlineData("Zebra is the PSK for site B")]
    [InlineData("Zebra is our new tunnel password")]
    [InlineData("Zebra = PSK")]
    [InlineData("Zebra (PSK)")]
    [InlineData("Tunnel to branch, use Zebra as pre-shared key")]
    [InlineData("Zebra42 PSK")]
    [InlineData("use \"Zebra\" PSK")]
    [InlineData("\"Zebra\" PSK for site B")]
    [InlineData("Zebra: PSK of site B")]
    // The secret is joined to the secret word.
    [InlineData("PSK-Zebra")]
    [InlineData("password_Zebra")]
    [InlineData("vpnpasswordZebra")]
    [InlineData("adminpass: Zebra")]
    [InlineData("pskZebra")]
    // Device commands pasted into a comment.
    [InlineData("snmp-server user monitor v3group v3 auth sha Zebra1 priv aes 128 Zebra2")]
    [InlineData("tacacs-server host 192.0.2.5 key 7 Zebra")]
    [InlineData("-----BEGIN RSA PRIVATE KEY----- Zebra -----END RSA PRIVATE KEY-----")]
    [InlineData("authpwd Zebra privpwd Zebra")]
    public async Task A_secret_in_a_rule_comment_is_hidden_in_every_form(string text)
    {
        foreach (var shown in await Imported(text))
        {
            Assert.DoesNotContain("zebra", shown, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("[REDACTED]", shown);
            // A report that was exported and imported again shows the same text.
            Assert.Equal(shown, await Csv(shown));
        }
    }

    [Theory]
    [InlineData("password reset portal")]
    [InlineData("Password reset portal for customers")]
    [InlineData("Enable password reset portal")]
    [InlineData("key account")]
    [InlineData("Key account Contoso, owner sales")]
    [InlineData("community server")]
    [InlineData("Community server for partners")]
    [InlineData("Community health portal")]
    [InlineData("Password policy change, approved by the owner")]
    [InlineData("secrets management and token service")]
    [InlineData("Password reset portal, second line")]
    [InlineData("password-reset portal")]
    [InlineData("passwordless access for staff")]
    [InlineData("Reset the password")]
    [InlineData("Pass through traffic for the lab")]
    [InlineData("SSL bypass: update servers")]
    [InlineData("Secretary office in Turkey")]
    [InlineData("Passphrase rotation every year")]
    [InlineData("monkey: zoo network")]
    [InlineData("Web access for branch, ticket CHG0012345, 10.20.30.40")]
    public async Task Ordinary_words_in_a_rule_comment_survive(string text) =>
        Assert.All(await Imported(text), shown => Assert.Equal(text, shown));

    [Theory]
    [InlineData("The password is stored in the vault", "The password [REDACTED]")]
    [InlineData("password is required", "password [REDACTED]")]
    public async Task A_sentence_that_may_name_the_secret_is_hidden_from_the_secret_word_on(string text, string expected) =>
        Assert.All(await Imported(text), shown => Assert.Equal(expected, shown));

    [Fact]
    public async Task The_text_before_a_secret_stays_readable_and_all_after_it_is_hidden()
    {
        Assert.All(await Imported("Tunnel to branch, PSK = Zebra until May, owner: ops, ticket CHG0012345"),
            shown => Assert.Equal("Tunnel to branch, PSK [REDACTED]", shown));
        Assert.All(await Imported("password \"Zebra Zebra\" for the \"old\" tunnel, sorry"),
            shown => Assert.Equal("password [REDACTED]", shown));
        Assert.All(await Imported("Zebra is the PSK"), shown => Assert.Equal("[REDACTED]", shown));
    }

    [Fact]
    public async Task Users_that_differ_stay_different_so_no_rule_looks_shadowed()
    {
        var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid() + ".csv");
        try
        {
            await File.WriteAllTextAsync(path, "Name,Source Address,Destination Address,Service,Action,URL Category,Source User\n" +
                "r1,192.0.2.1,198.51.100.1,tcp-443,allow,any,password-admins\nr2,192.0.2.1,198.51.100.1,tcp-443,allow,any,password-auditors\n");
            var report = ReviewEngine.Analyze(await PolicyReader.ReadAsync(path), "Test");
            Assert.Equal(["password-admins", "password-auditors"], report.Rules.Select(r => r.Get("Source User")));
            Assert.Empty(report.Tables["Shadowed Rules"]);
        }
        finally { File.Delete(path); }
    }

    [Fact]
    public async Task A_secret_in_a_comment_stays_out_of_a_csv_import_and_the_report()
    {
        var folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            foreach (var (name, csv) in new[]
            {
                ("palo", "Name,Source Address,Destination Address,Service,Action,URL Category,Description\nr1,192.0.2.1,198.51.100.1,tcp-443,allow,any,PSK = Zebra\nr2,192.0.2.2,198.51.100.2,tcp-443,allow,any,\"The password is \"\"Zebra Zebra\"\"\"\n"),
                ("forti", "Policy,Status,Source,Destination,Service,Action,Security Profiles,Description\n1,enable,192.0.2.1,198.51.100.1,HTTPS,accept,default,PSK = Zebra\n2,enable,192.0.2.2,198.51.100.2,HTTPS,accept,default,\"The password is \"\"Zebra Zebra\"\"\"\n")
            })
            {
                var path = Path.Combine(folder, name + ".csv");
                await File.WriteAllTextAsync(path, csv);
                var report = ReviewEngine.Analyze(await PolicyReader.ReadAsync(path), "Test");
                Assert.All(report.Rules, r => Assert.DoesNotContain("Zebra", r.Get("Description")));
                var output = Path.Combine(folder, name + "-out.csv");
                await ReportDocumentExporter.WriteCsvAsync(report.Rules, output, columns: ["Description"]);
                Assert.DoesNotContain("Zebra", await File.ReadAllTextAsync(output));
            }
        }
        finally { Directory.Delete(folder, true); }
    }

    [Fact]
    public async Task No_report_type_shows_a_secret_of_a_comment()
    {
        string[] comments = ["Tunnel to branch, PSK = Zebra until May", "PSK\nZebra", "password for site A is Zebratwo, for site B is Zebrathree", "Zebra is the PSK", "PresharedKey Zebra"];
        var report = ReviewEngine.Analyze(new(FirewallVendor.PaloAlto, await CsvRules(comments), []), "Test");
        var folder = Directory.CreateTempSubdirectory().FullName;
        try
        {
            string At(string name) => Path.Combine(folder, name);
            WorkbookExport.Write(report, At("r.xlsx"));
            ReportDocumentExporter.WriteWord(report, At("r.docx"));
            ReportDocumentExporter.WritePdf(report, At("r.pdf"));
            await ReportDocumentExporter.WriteCsvAsync(report.Rules, At("r.csv"));
            var texts = new List<string> { await File.ReadAllTextAsync(At("r.csv")), WorkbookExport.Json(report), ReportDocumentExporter.Markdown(report) };
            Assert.All(texts.Take(2), text => Assert.Contains("[REDACTED]", text));
            foreach (var name in new[] { "r.xlsx", "r.docx" })
            {
                using var zip = System.IO.Compression.ZipFile.OpenRead(At(name));
                foreach (var entry in zip.Entries.Where(e => e.FullName.EndsWith(".xml")))
                {
                    using var reader = new StreamReader(entry.Open());
                    texts.Add(await reader.ReadToEndAsync());
                }
            }
            // The PDF holds its text as glyph numbers, so only its making is checked here; it is built from the Markdown text.
            Assert.True(new FileInfo(At("r.pdf")).Length > 0);
            Assert.All(texts, text => Assert.DoesNotContain("Zebra", text));
        }
        finally { Directory.Delete(folder, true); }
    }

    [Theory]
    [InlineData("password ")]
    [InlineData("password\n")]
    [InlineData("password;")]
    [InlineData("password reset ")]
    [InlineData("key account, ")]
    [InlineData("a")]
    [InlineData("a ")]
    [InlineData("\n")]
    [InlineData(";")]
    [InlineData("= ")]
    [InlineData("psk-")]
    [InlineData("pass")]
    [InlineData("[REDACTED]")]
    public async Task A_comment_of_a_million_characters_is_redacted_in_a_moment(string part)
    {
        var filler = string.Concat(Enumerable.Repeat(part, 1_000_000 / part.Length));
        var clock = System.Diagnostics.Stopwatch.StartNew();
        // The second text is read to its end before the secret is found.
        foreach (var shown in new[] { await Csv("password " + filler + " = Zebra"), await Csv("key account " + filler + " PSK Zebra") })
        {
            Assert.DoesNotContain("Zebra", shown);
            Assert.Contains("[REDACTED]", shown);
        }
        Assert.True(clock.Elapsed < TimeSpan.FromSeconds(10), $"{clock.Elapsed}");
    }

    [Theory]
    [InlineData("\n")]
    [InlineData(";")]
    public async Task Many_line_breaks_or_semicolons_after_a_secret_word_do_not_stop_an_import(string part)
    {
        var shown = await Csv("password" + string.Concat(Enumerable.Repeat(part, 32_000)) + "Zebra");
        Assert.DoesNotContain("Zebra", shown);
        Assert.Contains("[REDACTED]", shown);
    }

    [Fact]
    public void Configuration_text_that_reaches_the_time_limit_is_hidden()
    {
        // Every line start is tried against all line breaks after it, which takes far longer than the limit.
        var shown = SecretRedactor.Redact("password" + new string('\n', 400_000) + "enable secret Zebra");
        Assert.DoesNotContain("Zebra", shown);
        Assert.Contains("[REDACTED]", shown);
    }

    /// <summary>The first comment with a secret must not cost more than building the patterns of version 2.2.0 did (deaa4b3). A second copy
    /// of the engine starts without anything prepared, as in a fresh process.</summary>
    [Fact]
    public void The_first_redaction_is_not_slower_than_in_version_2_2_0()
    {
        string[] patterns220 =
        [
            @"(?im)^(\s*enable\s+(?:secret|password)\s+(?:\d+\s+)?)\S+",
            @"(?im)^(\s*username\s+\S+.*?\b(?:secret|password)\s+(?:\d+\s+)?)\S+",
            @"(?im)^(\s*snmp-server\s+community\s+)\S+",
            @"(?im)^(\s*snmp-server\s+user\s+\S+.*?\b(?:auth|priv)\s+\S+\s+)\S+",
            @"(?im)(\b(?:crypto\s+isakmp\s+key|pre-shared-key)\s+)\S+",
            @"(?im)^(\s*set\s+(?:passwd|password|secret|psksecret|auth-pwd|priv-pwd|bind-password|api-key|private-key|key)\s+(?:ENC\s+)?)(?:""[^""]*""|\S+)",
            @"(?im)^(\s*(?:phash|password|bind-password|secret|psk|pre-shared-key|authpwd|privpwd|community)\s+)(?:""[^""]*""|'[^']*'|[^;\s]+)",
            @"(?i)(\b(?:password|passwd|secret|psk|psksecret|api[_-]?key|token|community)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;]+)"
        ];
        const string comment = "Tunnel to branch, PSK = Zebra until May";
        var context = new System.Runtime.Loader.AssemblyLoadContext("fresh", isCollectible: true);
        try
        {
            var fresh = context.LoadFromAssemblyPath(typeof(PolicyRule).Assembly.Location);
            Assert.NotSame(typeof(PolicyRule).Assembly, fresh);
            var parse = fresh.GetType("FirewallReview.Core.FortiConfigParser")!.GetMethod("Parse")!;
            object?[] Capture(string text) => [$"config firewall policy\nedit 1\nset action accept\nset comments \"{text}\"\nnext\nend\n", default(CancellationToken)];
            parse.Invoke(null, Capture("Web access for branch"));

            var clock = System.Diagnostics.Stopwatch.StartNew();
            parse.Invoke(null, Capture(comment));
            var first = clock.Elapsed;

            clock.Restart();
            foreach (var pattern in patterns220)
                new System.Text.RegularExpressions.Regex(pattern, System.Text.RegularExpressions.RegexOptions.Compiled).Replace(comment, "$1[REDACTED]");
            Assert.True(first <= clock.Elapsed, $"first redaction {first.TotalMilliseconds:0} ms, patterns of 2.2.0 {clock.Elapsed.TotalMilliseconds:0} ms");
        }
        finally { context.Unload(); }
    }
}
