using System.Buffers;
using System.Text;
using System.Text.RegularExpressions;

namespace FirewallReview.Core;

/// <summary>
/// Hides passwords, pre-shared keys, SNMP communities and secret hashes before evidence or report text is shown.
/// <see cref="RedactComment"/> is for free text such as rule comments, <see cref="Redact"/> for configuration lines,
/// <see cref="NamesSecret"/> for tables with a column of secrets.
/// </summary>
public static partial class SecretRedactor
{
    internal const string Mark = "[REDACTED]";

    // Every name of a secret contains one of these. A text without any holds nothing to hide; this check is cheaper than reading the text word by word or by patterns.
    private static readonly SearchValues<string> Hints = SearchValues.Create(
    [
        "pass", "secret", "key", "communit", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN", "pw", "cred",
        "kennw", "mdp", "schl", "contrase", "clave", "senha", "wachtwoord", "parola"
    ], StringComparison.OrdinalIgnoreCase);
    private static bool HasHint(string text) => text.AsSpan().ContainsAny(Hints);

    // ---- Free text --------------------------------------------------------------------------------------------

    // Names of a secret. Anything written directly behind one ("pskZebra", "psk1") counts as the next word.
    private static readonly string[] SecretAnywhere = ["password", "passwort", "passwd", "passw", "passphrase", "passcode", "secret", "pwd", "kennwort", "kennw\u00F6rter", "wachtwoord", "contrase\u00F1a", "contrasena"];
    private static readonly string[] SecretAtStart = ["psk", "phash"];
    private static readonly string[] SecretAtEnd = ["psk", "phash", "key", "token", "community", "communitie", "pass", "schl\u00FCssel", "schluessel"];
    private static readonly string[] SecretAlone = ["pw", "cred", "credential", "passe", "mdp", "clave", "senha", "parola"];
    private static readonly string[] NoSecret =
    [
        "monkey", "donkey", "turkey", "turnkey", "hockey", "jockey", "whiskey", "mickey", "secretary", "secretaries", "secretariat", "pskov",
        "bypass", "compass", "encompass", "overpass", "underpass", "trespass", "surpass"
    ];

    // What follows the name of a secret in a text that holds none: "password reset portal", "key account".
    // Any other word may be the secret itself, so keep these lists short. The word must stand alone: "reset-x" is a value.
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

    // "password change to DC" names a place, "password change to x" the new password.
    private static readonly string[] Places =
    [
        "dc", "dcs", "ad", "ldap", "ldaps", "radius", "dmz", "lan", "wan", "domain", "directory", "active", "server", "servers", "controller", "controllers", "portal", "cloud", "internet"
    ];
    private static readonly string[] LinkStarts = ["http", "https", "ftp", "ftps", "sftp"];

    /// <summary>
    /// Hides the secret in a rule comment or another free text. Two readers look at the text as it was written, and a character is
    /// shown only when neither of them hides it: the rules of version 2.3.0 (<see cref="Rules230"/>), so that nothing it hides can
    /// become readable whatever the other reader makes of the text, and a scanner that reads word by word (<see cref="FindSecret"/>).
    /// </summary>
    public static string RedactComment(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        bool link = input.Contains("://", StringComparison.Ordinal);
        bool hint = HasHint(input);
        if (!link && !hint)
            return input;
        int first230 = hint ? Rules230.FirstPlace(input) : -1;

        int cut = hint ? FindSecret(input) : input.Length;
        if (cut < 0)
            return Mark;
        var hidden = new bool[input.Length];
        hidden.AsSpan(cut).Fill(true);
        if (link)
            HideLogins(input, hidden);
        // The rules of 2.3.0 hide nothing before their first place, so they add nothing when all after it is hidden already.
        if (first230 >= 0 && first230 < cut)
        {
            if (input.Length > Rules230.LongestText)
                hidden.AsSpan(first230).Fill(true);
            else if (!Rules230.Hide(input, hidden))
                return Mark;
        }
        return Shown(input, hidden);
    }

    private static string Shown(string text, ReadOnlySpan<bool> hidden)
    {
        if (!hidden.Contains(true))
            return text;
        var output = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length;)
        {
            int run = hidden[i..].IndexOf(!hidden[i]);
            int end = run < 0 ? text.Length : i + run;
            if (!hidden[i])
                output.Append(text, i, end - i);
            else
                output.Append(i > 0 && char.IsLetterOrDigit(text[i - 1]) ? " " : "").Append(Mark);
            i = end;
        }
        return output.ToString();
    }

    /// <summary>
    /// Where the hidden part of a text starts; its length when there is none, -1 when all of it must go. From the first name of a
    /// secret on, the rest is hidden, because prose has too many ways to state a value. The text stays whole only when an ordinary
    /// word follows and nothing after it can introduce or be a value. When the value may stand before the name ("x is the PSK"),
    /// all text is hidden. One pass without regular expressions: the time depends on the length alone.
    /// </summary>
    private static int FindSecret(ReadOnlySpan<char> text)
    {
        ReadOnlySpan<char> previous = default;
        int open = -1, kept = -1;                    // end of a secret name whose next word is not read yet; end of the first one an ordinary word followed
        bool openOther = false, openAll = false, keptAll = false, afterOrdinary = false;
        bool valueBefore = false, signInClause = false;  // what was read so far may state a value for a name that follows
        int words = 0;                               // words since the clause began; one joined by signs counts once
        int nextHint = 0;                            // where the next hint starts; only a word with one in it can name a secret
        static int Cut(int from, bool all) => all ? -1 : from;

        for (int i = 0; i < text.Length;)
        {
            if (char.IsLetterOrDigit(text[i]))
            {
                int start = i;
                while (i < text.Length && char.IsLetterOrDigit(text[i]))
                    i++;
                var word = text[start..i];
                if (start == 0 || char.IsWhiteSpace(text[start - 1]) || text[start - 1] == '(')
                    words++;
                if (open < 0)
                {
                    int after = TicketEnd(text, start, i);
                    if (after < 0 && text[i..].StartsWith("://") && IsOneOf(word, LinkStarts))
                    {
                        after = LinkEnd(text, i + 3, out int secret);
                        if (secret >= 0)
                            return Cut(kept >= 0 ? kept : secret, kept >= 0 && keptAll);
                    }
                    if (after >= 0)
                    {
                        i = after;
                        previous = default;
                        afterOrdinary = false;
                        continue;
                    }
                    if (kept >= 0 && (IsOneOf(word, Connectors) || LooksLikeSecret(word, 1, previous)
                        || (afterOrdinary && IsOneOf(word, ["to", "from"]) && !(word.Length == 2 && NamesPlace(text[i..])))))
                        return Cut(kept, keptAll);
                    afterOrdinary = false;
                    if (nextHint < start)
                    {
                        nextHint = text[start..].IndexOfAny(Hints);
                        nextHint = nextHint < 0 ? text.Length : start + nextHint;
                    }
                    int end = nextHint < i || IsOneOf(previous, ["auth", "priv"]) ? SecretNameEnd(word, previous, out openOther) : -1;
                    if (end < 0)
                    {
                        valueBefore = valueBefore || IsOneOf(word, Connectors) || LooksLikeSecret(word, 6, previous);
                        previous = word;
                        continue;
                    }
                    previous = word;
                    open = start + end;
                    openAll = valueBefore || signInClause;
                    word = word[end..];
                    if (word.IsEmpty)
                        continue;
                }
                if (!IsWhole(text, i) || (!IsOneOf(word, OrdinaryNext) && !(openOther && IsOneOf(word, OrdinaryNextOther))))
                    return Cut(open, openAll);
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
                    return Cut(open, openAll);
                i += Mark.Length;
                continue;
            }

            char c = text[i];
            bool joinsWords = c is '-' or '/' or '_' && i > 0 && i + 1 < text.Length && char.IsLetterOrDigit(text[i - 1]) && char.IsLetterOrDigit(text[i + 1]);
            if (!joinsWords && !char.IsWhiteSpace(c) && c is not (',' or '.' or ';' or '(' or ')' or '&'))
            {
                if (open >= 0)
                    return Cut(open, openAll);
                if (kept >= 0)
                    return Cut(kept, keptAll);
                if (c is ':' or '-' or '/')
                    (signInClause, words) = (true, 0);
                else
                    valueBefore = true;
            }
            else if (open >= 0 && openAll && !joinsWords && (c == '\n' || !char.IsWhiteSpace(c)))
                return -1;                           // "x (PSK), reset it later": the clause ends with the name, so what follows cannot make it harmless
            else if (c == ')' && open == i && EndsClause(text, i + 1))
                (kept, keptAll, open) = kept < 0 ? (open, openAll, -1) : (kept, keptAll, -1);   // "VPN to Contoso (PSK), ticket 1234": the name is a label
            else if (c == '(')
                signInClause = words < 2;            // "x (PSK)" may state the value, "VPN to Contoso (PSK)" says what the tunnel uses
            else if (c == '\n')
                words = 0;
            else if (c is ',' or '.' or ';' && (i + 1 == text.Length || char.IsWhiteSpace(text[i + 1])))
                (signInClause, words) = (false, 0);
            i++;
        }
        return open >= 0 && openAll ? -1 : text.Length;
    }

    /// <summary>Whether the word that ends here stands alone: "reset", "reset," and "(reset)", but not "reset-x" or "reset.x".</summary>
    private static bool IsWhole(ReadOnlySpan<char> text, int end)
    {
        for (; end < text.Length && !char.IsWhiteSpace(text[end]); end++)
            if (char.IsLetterOrDigit(text[end]))
                return false;
        return true;
    }

    private static bool EndsClause(ReadOnlySpan<char> text, int at) =>
        at == text.Length || text[at] is '\r' or '\n' || (text[at] is ',' or '.' or ';' && (at + 1 == text.Length || char.IsWhiteSpace(text[at + 1])));

    private static bool NamesPlace(ReadOnlySpan<char> text)
    {
        for (int words = 0, i = 0; words < 2; words++)
        {
            while (i < text.Length && char.IsWhiteSpace(text[i]))
                i++;
            int start = i;
            while (i < text.Length && char.IsLetterOrDigit(text[i]))
                i++;
            if (IsOneOf(text[start..i], Places))
                return IsWhole(text, i);
            if (!IsOneOf(text[start..i], ["the", "our"]))
                return false;
        }
        return false;
    }

    /// <summary>The end of a ticket such as "KEY-1234", whose project happens to be called KEY; otherwise -1.</summary>
    private static int TicketEnd(ReadOnlySpan<char> text, int start, int end)
    {
        if (text[start..end] is not "KEY" || end == text.Length || text[end] != '-' || (start > 0 && !char.IsWhiteSpace(text[start - 1]) && text[start - 1] is not ('(' or '[')))
            return -1;
        int digits = end + 1;
        while (digits < text.Length && char.IsAsciiDigit(text[digits]))
            digits++;
        return digits - end - 1 is >= 1 and <= 6 && IsWhole(text, digits) ? digits : -1;
    }

    /// <summary>The end of a link. A name in its path is only an address ("/browse/KEY-123"); one that a value is given to states a secret ("?token=x").</summary>
    private static int LinkEnd(ReadOnlySpan<char> text, int i, out int secret)
    {
        secret = -1;
        while (i < text.Length && !char.IsWhiteSpace(text[i]) && text[i] is not ('"' or '<' or '>' or ',' or ';' or ')' or '|'))
        {
            int start = i;
            while (i < text.Length && char.IsLetterOrDigit(text[i]))
                i++;
            if (i == start)
                i++;
            else if (i < text.Length && text[i] is '=' or ':' or '%' && SecretNameEnd(text[start..i], default, out _) is >= 0 and var end)
            {
                secret = start + end;
                return i;
            }
        }
        return i;
    }

    // A login in a link has no name before it: "https://ops:x@192.0.2.10". The name of the user is hidden with the password.
    private static void HideLogins(string text, Span<bool> hidden)
    {
        int end = 0, lastAt = -1;                    // where the unbroken text around the link ends, and its last "@"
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
            hidden[at..lastAt].Fill(true);
            at = lastAt;
        }
    }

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

    // ---- Columns ----------------------------------------------------------------------------------------------

    // "Password expiry" and "Issue Key" are no secrets. "Community name" is one.
    private static readonly string[] ColumnNext = ["last", "date", "age", "owner", "expires", "expired", "changed", "updated", "created", "required", "status", "type", "length", "fail", "failed"];
    private static readonly string[] KeyOwners = ["issue", "jira", "ticket", "project", "public", "primary", "foreign", "sort", "row", "record", "rule"];

    /// <summary>Whether a column is named after a secret ("SNMP Community", "psk_value"), so that every value in it is one.</summary>
    public static bool NamesSecret(string column)
    {
        var words = new List<string>();
        for (int i = 0; i < column.Length;)
        {
            int start = i++;
            if (!char.IsLetterOrDigit(column[start]))
                continue;
            while (i < column.Length && char.IsLetterOrDigit(column[i]) && !(char.IsUpper(column[i]) && char.IsLower(column[i - 1])))
                i++;
            words.Add(column[start..i]);
        }
        for (int i = 0; i < words.Count; i++)
        {
            var previous = i > 0 ? words[i - 1] : "";
            bool other = false;
            int end = IsOneOf(words[i], ["pin"]) ? 3 : SecretNameEnd(words[i], previous, out other);
            if (end < 0 || (IsOneOf(words[i], ["key", "keys"]) && IsOneOf(previous, KeyOwners)))
                continue;
            var next = end < words[i].Length ? words[i][end..] : i + 1 < words.Count ? words[i + 1] : "";
            if (!IsOneOf(next, OrdinaryNext) && !IsOneOf(next, ColumnNext) && !(other && IsOneOf(next, OrdinaryNextOther)))
                return true;
        }
        return false;
    }

    // ---- Configuration text -----------------------------------------------------------------------------------

    /// <summary>
    /// The rules of version 2.3.0, word for word and in its order. Do not remove or narrow one: <see cref="RedactComment"/> relies on
    /// them to hide at least what 2.3.0 hides. In a class of its own, so that nothing is built before a text needs it.
    /// </summary>
    private static partial class Rules230
    {
        /// <summary>No firewall takes a longer comment (about 1,000 characters). The time of some rules grows with the square of the length.</summary>
        public const int LongestText = 4096;
        private const int LimitMs = 1000;
        private const string Culture = "en-US";      // its "i" also matches the Turkish capital, so no other culture finds more

        // Cisco and other command lines
        [GeneratedRegex(@"(?im)^(\s*enable\s+(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex Enable();
        [GeneratedRegex(@"(?im)^(\s*username\s+\S+.*?\b(?:secret|password)\s+(?:\d+\s+)?)\S+", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex Username();
        [GeneratedRegex(@"(?im)^(\s*snmp-server\s+community\s+)\S+", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex SnmpCommunity();
        [GeneratedRegex(@"(?im)^(\s*snmp-server\s+user\s+\S+.*?\b(?:auth|priv)\s+\S+\s+)\S+", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex SnmpUser();
        [GeneratedRegex(@"(?im)(\b(?:crypto\s+isakmp\s+key|pre-shared-key)\s+)\S+", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex IkeKey();
        // FortiOS set <secret-key> <value> (supports ENC ... or quoted strings)
        [GeneratedRegex(@"(?im)^(\s*set\s+(?:passwd|password|secret|psksecret|auth-pwd|priv-pwd|bind-password|api-key|private-key|key)\s+(?:ENC\s+)?)(?:""[^""]*""|\S+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex FortiSet();
        // PAN-OS brace-style secret statements
        [GeneratedRegex(@"(?im)^(\s*(?:phash|password|bind-password|secret|psk|pre-shared-key|authpwd|privpwd|community)\s+)(?:""[^""]*""|'[^']*'|[^;\s]+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex PanosStatement();
        // key=value and password=value fragments in comments or evidence
        [GeneratedRegex(@"(?i)(\b(?:password|passwd|secret|psk|psksecret|api[_-]?key|token|community)\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;]+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex NameAndValue();
        // Shared device-evidence rules (kept in line with the sibling backup tool's sharing redactor)
        [GeneratedRegex(@"(?im)(\b(?:key-string|passphrase|wpa-psk|shared-secret|auth-password|priv-password)[ \t]+(?:(?:ascii|hex|encrypted|clear|ENC|aes|[0-9])[ \t]+)*)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex KeyString();
        [GeneratedRegex(@"(?im)((?:\b(?:tacacs-server|radius-server)[^\r\n]*?\bkey[ \t]+|\bencryption-key[ \t]+)(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex ServerKey();
        [GeneratedRegex(@"(?im)(\b(?:auth[ \t]+(?:md5|sha(?:-?\d+)?)|priv[ \t]+(?:aes(?:[ \t]+\d+)?|des|3des))[ \t]+(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)", RegexOptions.None, LimitMs, Culture)]
        private static partial Regex SnmpV3();

        public static readonly (Regex Pattern, string Replacement)[] Patterns =
        [
            (Enable(), "$1[REDACTED]"),
            (Username(), "$1[REDACTED]"),
            (SnmpCommunity(), "$1[REDACTED]"),
            (SnmpUser(), "$1[REDACTED]"),
            (IkeKey(), "$1[REDACTED]"),
            (FortiSet(), "$1[REDACTED]"),
            (PanosStatement(), "$1[REDACTED]"),
            (NameAndValue(), "$1[REDACTED]"),
            (new(@"-----BEGIN (?<kind>[^\r\n]*PRIVATE KEY)-----[\s\S]*?(?:-----END \k<kind>-----|$)", RegexOptions.IgnoreCase, TimeSpan.FromMilliseconds(LimitMs)), "[REDACTED PRIVATE KEY]"),   // the generator has no support for \k
            (KeyString(), "$1[REDACTED]"),
            (ServerKey(), "$1[REDACTED]"),
            (SnmpV3(), "$1[REDACTED]"),
        ];

        private static readonly SearchValues<string> Hints = SearchValues.Create(
            ["pass", "secret", "key", "community", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN"], StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// A place before which these rules hide nothing, or -1 when they do not apply to the text. Each rule names one of the hints and
        /// hides what comes after that word, except for a private key, which is hidden from its dashes on.
        /// </summary>
        public static int FirstPlace(string text)
        {
            int place = text.AsSpan().IndexOfAny(Hints);
            if (place < 0)
                return -1;
            int alike = text.AsSpan(0, place).IndexOfAny("\u0130\u0131\u017F\u212A");   // letters the patterns take for i, s and k, but the hints do not
            while (place < text.Length && char.IsLetterOrDigit(text[place]))
                place++;
            if (alike >= 0)
                place = alike;
            int dashes = text.IndexOf("-----", StringComparison.Ordinal);
            return dashes < 0 ? place : Math.Min(place, dashes);
        }

        /// <summary>Marks every character of the input that the rules hide. False when the time limit was reached.</summary>
        public static bool Hide(string input, Span<bool> hidden)
        {
            var text = input;
            int[]? places = null;                    // where each character of the text stands in the input; -1 inside a mark
            try
            {
                foreach (var (pattern, replacement) in Patterns)
                {
                    var match = pattern.Match(text);
                    if (!match.Success)
                        continue;
                    bool named = replacement.StartsWith("$1", StringComparison.Ordinal);
                    var mark = named ? replacement[2..] : replacement;
                    places ??= [.. Enumerable.Range(0, input.Length)];
                    var output = new StringBuilder();
                    var outputPlaces = new List<int>();
                    int copied = 0;
                    for (; match.Success; match = match.NextMatch())
                    {
                        int from = named ? match.Groups[1].Index + match.Groups[1].Length : match.Index;
                        int to = match.Index + match.Length;
                        output.Append(text, copied, from - copied).Append(mark);
                        outputPlaces.AddRange(places.AsSpan(copied, from - copied));
                        outputPlaces.AddRange(Enumerable.Repeat(-1, mark.Length));
                        foreach (int place in places.AsSpan(from, to - from))
                            if (place >= 0)
                                hidden[place] = true;
                        copied = to;
                    }
                    outputPlaces.AddRange(places.AsSpan(copied));
                    text = output.Append(text, copied, text.Length - copied).ToString();
                    places = [.. outputPlaces];
                }
            }
            catch (RegexMatchTimeoutException)
            {
                return false;                        // what could not be searched to the end may still hold a secret
            }
            return true;
        }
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
            foreach (var (pattern, replacement) in Rules230.Patterns)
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
