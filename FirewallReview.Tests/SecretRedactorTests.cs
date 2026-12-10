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
}
