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

    private static string[] Imported(string text) => [Forti(text), Palo(text)];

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
    public void A_secret_in_a_rule_comment_is_hidden_in_every_form(string text)
    {
        foreach (var shown in Imported(text))
        {
            Assert.DoesNotContain("zebra", shown, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("[REDACTED]", shown);
            // The reports redact the imported text once more; that must not change it.
            Assert.Equal(shown, SecretRedactor.Redact(shown));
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
    [InlineData("The password is stored in the vault")]
    [InlineData("password is required")]
    [InlineData("Passphrase rotation every year")]
    [InlineData("monkey: zoo network")]
    [InlineData("Web access for branch, ticket CHG0012345, 10.20.30.40")]
    public void Ordinary_words_in_a_rule_comment_survive(string text) =>
        Assert.All(Imported(text), shown => Assert.Equal(text, shown));

    [Fact]
    public void The_text_around_a_secret_stays_readable()
    {
        Assert.All(Imported("Tunnel to branch, PSK = Zebra until May, owner: ops, ticket CHG0012345"),
            shown => Assert.Equal("Tunnel to branch, PSK = [REDACTED] until May, owner: ops, ticket CHG0012345", shown));
        Assert.All(Imported("password \"Zebra Zebra\" for the \"old\" tunnel, sorry"),
            shown => Assert.Equal("password [REDACTED] for the \"old\" tunnel, sorry", shown));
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
    public void Long_comments_are_redacted_without_a_timeout()
    {
        foreach (var part in new[] { "password ", "key for ", "psk ", "a ", "psk-", "= ", "\"", "password is " })
            Assert.NotNull(SecretRedactor.Redact("password x " + string.Concat(Enumerable.Repeat(part, 5_000)) + "Zebra"));
    }
}
