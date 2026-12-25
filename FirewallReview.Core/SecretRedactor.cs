using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace FirewallReview.Core;

/// <summary>
/// Hides passwords, pre-shared keys, SNMP communities and secret hashes before evidence or report text is shown.
/// <see cref="RedactComment"/> is for free text such as rule comments, <see cref="Redact"/> for configuration lines.
/// </summary>
public static class SecretRedactor
{
    private const string Mark = "[REDACTED]";

    // A text without any of these holds nothing to hide; this check is cheaper than reading the text word by word or by patterns.
    private static readonly SearchValues<string> Hints = SearchValues.Create(
    [
        "pass", "secret", "key", "communit", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN", "pw", "cred",
        "kennwort", "schl", "contrase", "clave", "senha", "wachtwoord", "parola"
    ], StringComparison.OrdinalIgnoreCase);
    private static bool HasHint(string text) => text.AsSpan().ContainsAny(Hints);

    // ---- Free text --------------------------------------------------------------------------------------------

    // Names of a secret. Anything written directly behind one ("pskZebra", "psk1") counts as the next word.
    private static readonly string[] SecretAnywhere = ["password", "passwort", "passwd", "passw", "passphrase", "passcode", "secret", "pwd", "kennwort", "wachtwoord", "contrase\u00F1a", "contrasena"];
    private static readonly string[] SecretAtStart = ["psk", "phash"];
    private static readonly string[] SecretAtEnd = ["psk", "phash", "key", "token", "community", "communitie", "pass", "schl\u00FCssel", "schluessel"];
    private static readonly string[] SecretAlone = ["pw", "cred", "credential", "passe", "clave", "senha", "parola"];
    private static readonly string[] NoSecret =
    [
        "monkey", "donkey", "turkey", "turnkey", "hockey", "jockey", "whiskey", "mickey", "secretary", "secretaries", "secretariat", "pskov",
        "bypass", "compass", "encompass", "overpass", "underpass", "trespass", "surpass"
    ];

    // What follows the name of a secret in a text that holds none: "password reset portal", "key account".
    // Any other word may be the secret itself, so keep these lists short.
    private static readonly string[] OrdinaryNext =
    [
        "reset", "portal", "policy", "policies", "change", "changes", "management", "manager", "rotation", "vault", "expiry", "expiration", "recovery",
        "protected", "protection", "complexity", "history", "lockout", "requirement", "requirements", "generator", "synchronization", "synchronisation", "sync", "authentication", "less"
    ];
    // "key", "token", "community" and "pass" also have meanings of their own.
    private static readonly string[] OrdinaryNextOther =
    [
        "account", "accounts", "server", "servers", "service", "services", "center", "centre", "health", "college", "school", "clinic", "forum", "hub",
        "ring", "broker", "issuer", "exchange", "distribution", "through", "traffic", "infrastructure", "edition"
    ];
    private static readonly string[] Connectors =
        ["is", "are", "was", "were", "be", "been", "being", "as", "equals", "equal", "now", "use", "uses", "used", "using", "set", "ist", "est", "es", "\u00E9", "\u00E8"];

    // Letters with digits that people write in comments and that are no secret, and what a plain number belongs to.
    private static readonly string[] KnownNames =
    [
        "ipv4", "ipv6", "http2", "http3", "tls12", "tls13", "oauth2", "saml2", "ikev1", "ikev2", "x509", "h323", "office365", "o365", "m365",
        "md5", "sha1", "sha256", "sha384", "sha512", "aes128", "aes256"
    ];
    private static readonly string[] TicketStarts = ["CHG", "INC", "REQ", "RITM", "TASK", "PRB", "TKT"];
    private static readonly string[] NumberNames = ["tcp", "udp", "port", "ports", "vlan"];


    /// <summary>
    /// Hides the secret in a rule comment or another free text. From the first name of a secret on, the rest of the text is
    /// replaced, because prose has too many ways to state a value. The text stays whole only when an ordinary word follows and
    /// nothing after it can introduce or be a value. When the value may stand before the name ("x is the PSK"), all text is hidden.
    /// One pass without regular expressions: the time depends on the length alone and there is no limit to run into.
    /// </summary>
    public static string RedactComment(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        if (input.Contains("://", StringComparison.Ordinal))
            input = HideLogins(input);
        if (!HasHint(input))
            return input;
        var text = input.AsSpan();
        ReadOnlySpan<char> previous = default;
        int open = -1, kept = -1;                    // end of a secret name whose next word is not read yet; end of the first one an ordinary word followed
        bool openOther = false, openAll = false, keptAll = false, afterOrdinary = false;
        bool valueBefore = false, signInClause = false;  // what was read so far may state a value for a name that follows

        for (int i = 0; i < text.Length;)
        {
            if (char.IsLetterOrDigit(text[i]))
            {
                int start = i;
                while (i < text.Length && char.IsLetterOrDigit(text[i]))
                    i++;
                var word = text[start..i];
                if (open < 0)
                {
                    if (kept >= 0 && (IsOneOf(word, Connectors) || LooksLikeSecret(word, 1, previous) || (afterOrdinary && IsOneOf(word, ["to", "from"]))))
                        return Hide(input, kept, keptAll);
                    afterOrdinary = false;
                    int end = SecretNameEnd(word, previous, out openOther);
                    if (end < 0)
                        valueBefore |= IsOneOf(word, Connectors) || LooksLikeSecret(word, 6, previous);
                    previous = word;
                    if (end < 0)
                        continue;
                    open = start + end;
                    openAll = valueBefore || signInClause;
                    word = word[end..];
                    if (word.IsEmpty)
                        continue;
                }
                if (!IsOneOf(word, OrdinaryNext) && !(openOther && IsOneOf(word, OrdinaryNextOther)))
                    return Hide(input, open, openAll);
                if (kept < 0)
                    (kept, keptAll) = (open, openAll);
                open = -1;
                afterOrdinary = !IsOneOf(word, ["sync", "synchronization", "synchronisation"]);   // "password reset to x", but "password sync to the directory"
                previous = word;
                continue;
            }

            if (text[i] == '[' && text[i..].StartsWith(Mark))
            {
                if (open >= 0)
                    return Hide(input, open, openAll);
                i += Mark.Length;
                continue;
            }

            char c = text[i];
            bool joinsWords = c is '-' or '/' or '_' && i > 0 && i + 1 < text.Length && char.IsLetterOrDigit(text[i - 1]) && char.IsLetterOrDigit(text[i + 1]);
            if (!joinsWords && !char.IsWhiteSpace(c) && c is not (',' or '.' or ';' or '(' or ')' or '&'))
            {
                if (open >= 0)
                    return Hide(input, open, openAll);
                if (kept >= 0)
                    return Hide(input, kept, keptAll);
                // "Owner: ops, PSK = x": the first sign belongs to another clause. A quote or "=" always counts.
                if (c is ':' or '-' or '/')
                    signInClause = true;
                else
                    valueBefore = true;
            }
            else if (open >= 0 && openAll && !joinsWords && (c == '\n' || !char.IsWhiteSpace(c)))
                return Mark;                         // "x (PSK), reset it later": the clause ends with the name, so what follows cannot make it harmless
            else if (c == '(')
                signInClause = true;
            else if (c is ',' or '.' or ';' && (i + 1 == text.Length || char.IsWhiteSpace(text[i + 1])))
                signInClause = false;
            i++;
        }
        return open >= 0 && openAll ? Mark : input;
    }

    /// <summary>Hides name and password of a login inside a link ("https://name:password@host"), which no word announces.</summary>
    private static string HideLogins(string text)
    {
        StringBuilder? output = null;
        int copied = 0, end = 0, lastAt = -1;        // where the unbroken text around the link ends, and its last "@"
        for (int at = text.IndexOf("://", StringComparison.Ordinal); at >= 0; at = text.IndexOf("://", at, StringComparison.Ordinal))
        {
            at += 3;
            if (at > end)
            {
                lastAt = -1;
                for (end = at; end < text.Length && !char.IsWhiteSpace(text[end]) && text[end] is not ('"' or '<' or '>'); end++)
                    if (text[end] == '@')
                        lastAt = end;
            }
            int colon = lastAt > at && text[at] != '[' ? text.IndexOf(':', at, lastAt - at) : -1;
            if (colon < 0 || text.AsSpan(colon).StartsWith("://"))
                continue;
            int number = colon + 1;
            while (char.IsAsciiDigit(text[number]))
                number++;
            if (number > colon + 1 && text[number] is ('/' or '?' or '#' or ',' or ';' or ')'))
                continue;                            // a port, not a password
            (output ??= new StringBuilder()).Append(text, copied, at - copied).Append(Mark);
            at = copied = lastAt;
        }
        return output is null ? text : output.Append(text, copied, text.Length - copied).ToString();
    }

    private static string Hide(string text, int from, bool all) => all ? Mark : string.Concat(text.AsSpan(0, from), " ", Mark);

    /// <summary>Where the name of a secret ends inside <paramref name="word"/>, or -1. <paramref name="other"/>: a name that has other meanings too.</summary>
    private static int SecretNameEnd(ReadOnlySpan<char> word, ReadOnlySpan<char> previous, out bool other)
    {
        other = false;
        // "auth sha x" and "priv aes x" of an SNMPv3 user.
        if (IsOneOf(previous, ["auth", "priv"]) && IsOneOf(word.TrimEnd("0123456789"), ["md", "sha", "aes", "des", "3des"]))
            return word.Length;
        int digits = word.Length - word.TrimEnd("0123456789").Length;
        var name = word[..^digits];
        if (IsOneOf(name, NoSecret) || (IsS(name, name.Length - 1) && IsOneOf(name[..^1], NoSecret)))
            return -1;

        int first = int.MaxValue, end = -1;
        foreach (var stem in SecretAnywhere)
        {
            int at = word.IndexOf(stem, StringComparison.OrdinalIgnoreCase);
            if (at >= 0 && at < first)
                (first, end) = (at, at + stem.Length);
        }
        foreach (var stem in SecretAtStart)
            if (end < 0 && word.StartsWith(stem, StringComparison.OrdinalIgnoreCase))
                end = stem.Length;
        if (end >= 0)
            return IsS(word, end) && end + 1 == word.Length ? end + 1 : end;

        foreach (var form in (ReadOnlySpan<int>)[name.Length, IsS(name, name.Length - 1) ? name.Length - 1 : 0])
        {
            var singular = name[..form];
            foreach (var stem in SecretAtEnd)
                if (singular.EndsWith(stem, StringComparison.OrdinalIgnoreCase))
                {
                    other = stem is not ("psk" or "phash");
                    return name.Length;
                }
            if (IsOneOf(singular, SecretAlone))
                return name.Length;
        }
        return -1;
    }

    private static bool IsS(ReadOnlySpan<char> word, int at) => at >= 0 && at < word.Length && word[at] is 's' or 'S';

    /// <summary>Letters mixed with digits, or a number of more than three digits; not a ticket, a port or a known name such as "IPv6".</summary>
    private static bool LooksLikeSecret(ReadOnlySpan<char> word, int minimumLength, ReadOnlySpan<char> previous)
    {
        if (word.Length < minimumLength)
            return false;
        int digits = 0;
        foreach (var c in word)
            if (char.IsDigit(c))
                digits++;
        if (digits == 0)
            return false;
        if (digits == word.Length)
            return digits > 3 && minimumLength == 1 && !IsOneOf(previous, NumberNames);
        return !IsOneOf(word, KnownNames) && !(digits > 3 && word[^digits..].IndexOfAnyExceptInRange('0', '9') < 0 && IsOneOf(word[..^digits], TicketStarts));
    }

    private static bool IsOneOf(ReadOnlySpan<char> word, ReadOnlySpan<string> list)
    {
        foreach (var item in list)
            if (word.Equals(item, StringComparison.OrdinalIgnoreCase))
                return true;
        return false;
    }

    // ---- Configuration text -----------------------------------------------------------------------------------

    /// <summary>In a class of its own, so that the patterns are only built when configuration text needs them.</summary>
    private static class Configuration
    {
        public static readonly (Regex Pattern, string Replacement)[] Rules =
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
    }

    /// <summary>Hides the secrets in configuration lines. For free text use <see cref="RedactComment"/>.</summary>
    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        if (!HasHint(input))
            return input;

        var output = input;
        try
        {
            foreach (var (pattern, replacement) in Configuration.Rules)
                output = pattern.Replace(output, replacement);
        }
        catch (RegexMatchTimeoutException)
        {
            // A text that could not be searched to the end may still hold a secret; it must neither be shown nor stop the review.
            return Mark;
        }
        return output;
    }
}
