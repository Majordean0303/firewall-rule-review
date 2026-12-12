using System.Text.RegularExpressions;

namespace FirewallReview.Core;

/// <summary>
/// Redacts passwords, pre-shared keys, SNMP communities, and secret hashes before emitting
/// configuration evidence or report text.
/// </summary>
public static partial class SecretRedactor
{
    private static readonly (Regex Pattern, string Replacement)[] Rules =
    [
        // Cisco / general CLI secrets
        (new(@"(?im)^(\s*enable\s+(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)^(\s*username\s+\S+.*?\b(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)^(\s*snmp-server\s+community\s+)\S+", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)^(\s*snmp-server\s+user\s+\S+.*?\b(?:auth|priv)\s+\S+\s+)\S+", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)(\b(?:crypto\s+isakmp\s+key|pre-shared-key)\s+)\S+", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        // FortiOS set <secret-key> <value> (supports ENC ... or quoted strings)
        (new(@"(?im)^(\s*set\s+(?:passwd|password|secret|psksecret|auth-pwd|priv-pwd|bind-password|api-key|private-key|key)\s+(?:ENC\s+)?)(?:""[^""]*""|\S+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        // PAN-OS brace-style secret statements
        (new(@"(?im)^(\s*(?:phash|password|bind-password|secret|psk|pre-shared-key|authpwd|privpwd|community)\s+)(?:""[^""]*""|'[^']*'|[^;\s]+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        // Generic key=value / password=value fragments in comments or evidence
        (new(@"(?i)(\b(?:password|passwd|secret|psk|psksecret|api[_-]?key|token|community)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;]+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        // Shared device-evidence rules (kept in line with the sibling backup tool's sharing redactor)
        (new(@"-----BEGIN (?<kind>[^\r\n]*PRIVATE KEY)-----[\s\S]*?(?:-----END \k<kind>-----|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "[REDACTED PRIVATE KEY]"),
        (new(@"(?im)(\b(?:key-string|passphrase|wpa-psk|shared-secret|auth-password|priv-password)[ \t]+(?:(?:ascii|hex|encrypted|clear|ENC|aes|[0-9])[ \t]+)*)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)((?:\b(?:tacacs-server|radius-server)[^\r\n]*?\bkey[ \t]+|\bencryption-key[ \t]+)(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]"),
        (new(@"(?im)(\b(?:auth[ \t]+(?:md5|sha(?:-?\d+)?)|priv[ \t]+(?:aes(?:[ \t]+\d+)?|des|3des))[ \t]+(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "$1[REDACTED]")
    ];

    private static readonly string[] Hints = ["pass", "secret", "key", "community", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN"];

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        // Every pattern needs one of these words; skipping the regexes keeps bulk redaction of rule fields cheap.
        if (!Hints.Any(h => input.Contains(h, StringComparison.OrdinalIgnoreCase)))
            return input;

        var output = input;
        foreach (var (pattern, replacement) in Rules)
            output = pattern.Replace(output, replacement);
        return output;
    }
}
