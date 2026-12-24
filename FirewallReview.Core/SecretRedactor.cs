using System.Text.RegularExpressions;

namespace FirewallReview.Core;

/// <summary>
/// Redacts passwords, pre-shared keys, SNMP communities, and secret hashes before emitting
/// configuration evidence or report text.
/// </summary>
public static partial class SecretRedactor
{
    private const string Mark = "[REDACTED]";

    // ---- Words of the free-text rules. A rule comment is prose, so the connector and the filler words between
    // the name of a secret and its value ("PSK = x", "the password is now x") must never be taken for the value.
    private const string Space = @"[^\S\r\n]";
    private const string Strong = @"(?:pass(?:word|wort|wd|phrase|code)|pwd|psk(?:secret)?|phash|secret(?:[-_ ]key)?|(?:pre[-_ ]?)?shared[-_ ]key|(?:api|wpa2?|wep|encryption)[-_ ]?key)s?\d{0,3}(?!\w)";
    // These words also have ordinary meanings, so without a connector only a value that looks like a secret is hidden.
    private const string Weak = @"(?<![A-Za-z])(?:key|token|community(?:[-_ ]string)?)s?\d{0,3}(?!\w)";
    private const string Label = @"(?<![A-Za-z])(?:creds?|credentials?|pass|pw)(?!\w)";
    private const string Suffix = @"(?:[-_]\w{1,30}){0,3}(?!\w)[*`""'”’)\]]{0,2}";
    private const string Word = Space + @"+(?!\[REDACTED)(?:[^\s=:,;""'＝：→>]*[^\s=:,;.""'＝：→>-]|-(?=\s))";
    private const string About = "(?:" + Space + "+(?:for|of|on|at|to|in|from)(?:" + Word + "){1,4}?)?";
    private const string Symbol = Space + @"*-*[:=＝：→>|]+\s*";
    private const string Verb = "(?:['’]s)?(?:" + Space + "+value)?" + Space + "+(?:is|was|are|were|equals|now|(?:will|should|must|to|has|have)" + Space + "+(?:be|been)|(?:set|changed|reset|updated)" + Space + "+to)" + Space + "+";
    private const string Filler = @"(?>(?:(?:is|now|still|currently|temporarily|value|equals|the|a|an|new|old|(?:set|changed|reset)" + Space + "+to|enc|ascii|hex|encrypted|clear|[0-9]|[^\\w\\s\"'“‘«„`\\\\\\[(]{1,3})" + Space + "+)*)";
    private const string Quoted = @"(?:\\""[^""\r\n]*(?:""|(?=[\r\n])|\z)|""(?:\\.|[^""\\\r\n])*(?:""|(?=[\r\n])|\z)|'[^'\r\n]*(?:'|(?=[\r\n])|\z)|`[^`\r\n]*(?:`|(?=[\r\n])|\z)|‘[^’\r\n]*(?:’|(?=[\r\n])|\z)|[“„«][^”“»\r\n]*(?:[”“»]|(?=[\r\n])|\z))";
    private const string Value = @"(?!\[REDACTED PRIVATE)(?:" + Quoted + @"|\S*[^\s,;.)]|\S)";
    // What usually follows "password", "secret", "community" in a sentence that holds no secret. Any other word is hidden: rather too much than too little.
    private const string OrdinaryWord = @"\(?(?:" +
        "for|of|on|at|to|in|into|from|after|before|by|with|without|via|until|per|when|if|as|than|that|this|these|and|or|but|is|are|was|were|be|been|being|has|have|had|must|should|shall|will|can|cannot|may|not|no|never|see|using|during|between|under|over|which|who|where|because|since|while|it|its|we|they|our|your|their|does|do|did|a|an|the|any|all|each|every|only|always|already|there|" +
        "reset|portal|policy|policies|change|changed|changing|manager|management|server|service|vault|rotation|rotate|rotated|sync|synchroni[sz]ation|expiry|expiration|expire|expired|protected|protection|self|recovery|recover|requirement|required|based|less|account|holder|exchange|store|stored|storage|safe|update|updated|complexity|length|history|lockout|hash|hashes|hashing|generator|generation|app|application|tool|system|database|access|authentication|login|prompt|page|form|field|file|audit|review|reviewed|check|test|team|project|group|user|owner|customer|partner|business|edition|center|centre|hub|forum|health|college|school|clinic|cloud|network|ring|bucket|broker|issuer|validation|lifetime|refresh|renewal|request|provider|endpoint|gateway|proxy|card|contact|escrow|distribution|agreement|replication|filter|spraying|stuffing|attack|cracking|guessing|enforcement|enforced|free|scanning|scanner|detection|leak|handling|usage|migration|rollout|documentation|documented|ticket|helpdesk|support|process|procedure|entry|name|type|index|id|input|verification|notice|notification|mail|email|event|area|housing|wifi|meeting|garden|pharmacy|care|library|radio|" +
        "needed|need|managed|known|unknown|mandatory|optional|set|kept|held|owned|shared|valid|sent|given|provided|available|missing|disabled|enabled|same|different|compromised|recorded|saved|located|configured|handled|maintained|assigned|issued|due|used" +
        @")s?(?:[/-][A-Za-z]+)*[.,;:!?)]*";
    private const string NotOrdinary = "(?!" + OrdinaryWord + @"(?:\s|\z))";
    // A device command names its secret directly. A connector, or an ordinary word with more text after it, means prose, which the free-text rules have read.
    private const string NotProse = @"(?![-:=＝：→>]+(?:\s|\z))(?!" + OrdinaryWord + Space + @"+\S)";
    private const string ManySecrets = @"(?:pass(?:words|wds|codes|phrases?)|pwds|psks|secrets)(?!\w)";

    // A token that looks like a secret wherever it stands: six characters or more, letters with digits or signs, and no ticket number or protocol name.
    private const string Lookalike = @"(?!\[REDACTED)(?!\w+://)(?!(?:CHG|INC|REQ|RITM|TASK|SCTASK|PRB|CR|SR|TICKET|SITE|VLAN|PORT|TCP|UDP|AES|SHA|MD|IKEv?|SNMPv?)[-#/]?\d)(?=\S{6})(?=\S*[A-Za-z])(?=\S*[0-9!@#$%^&*?~+=])" + Value;

    private static (Regex, string) Rule(string pattern, string replacement = "$1" + Mark) =>
        (new(pattern, RegexOptions.IgnoreCase | RegexOptions.Multiline | RegexOptions.Compiled | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1)), replacement);

    private static readonly (Regex Pattern, string Replacement)[] Rules =
    [
        (new(@"-----BEGIN (?<kind>[^\r\n]*PRIVATE KEY)-----[\s\S]*?(?:-----END \k<kind>-----|$)", RegexOptions.IgnoreCase | RegexOptions.Compiled, TimeSpan.FromSeconds(1)), "[REDACTED PRIVATE KEY]"),
        // Free text: a passphrase or a list of secrets runs to the end of the sentence.
        Rule("(" + ManySecrets + "(?:" + About + "(?:" + Symbol + "|" + Verb + NotOrdinary + ")|" + Space + "+" + NotOrdinary + ")" + Filler + NotOrdinary + @")(?:(?!\.\s|;)[^\r\n])*[^\s;.]"),
        // Free text: "PSK = x", "PSK for site B: x", "password (temporary) -> x".
        Rule("(" + Strong + Suffix + "(?:" + Word + "){0,5}?" + Symbol + Filler + ")" + Value),
        Rule("((?:" + Weak + "|" + Label + ")" + Suffix + About + Symbol + Filler + ")" + Value),
        // Free text: "the PSK changed from x to y".
        Rule("((?:" + Strong + "|" + Weak + ")" + Space + "+(?:(?:is|was|has been)" + Space + "+)?(?:changed|updated|reset)" + Space + "+from" + Space + "+)" + Value + "(" + Space + "+to" + Space + "+)" + Value, "$1" + Mark + "$2" + Mark),
        // Free text: "the password is x", "PSK for site B was set to x", "PSK site B is x".
        Rule("((?:" + Strong + "|" + Weak + @")[""'”’]?" + About + Verb + Filler + ")" + NotOrdinary + Value),
        Rule("(" + Strong + Space + "+" + NotOrdinary + @"(?!\[REDACTED)\S+(?:" + Word + "){0,3}?" + Space + "+(?:is|was|are|were)" + Space + "+" + Filler + ")" + NotOrdinary + Value),
        // Free text and brace-style statements: "psk x", "community x;".
        Rule("(" + Strong + Space + "+" + Filler + ")" + NotOrdinary + Value),
        Rule("(" + Strong + @")(?=\\?[""“][^\s""=:,;\]}])" + Quoted),
        Rule(@"((?:^\s*|\bsnmp\S*" + Space + "+)(?:community(?:[-_ ]string)?|(?:auth|priv)pwd)" + Space + "+" + Filler + ")" + NotOrdinary + Value),
        Rule("((?:" + Weak + "|" + Label + ")" + Space + "+" + Filler + ")(?:" + Lookalike + "|" + Quoted + ")"),
        // Free text: "password for vpn x1", "PSK, x1" and "x1 is the PSK", when x1 looks like a secret.
        Rule("(" + Strong + "(?:" + About + Space + "+|[,;]" + Space + "+))" + Lookalike),
        Rule(@"(?<![^\s,;(])" + Lookalike + "(?=" + Space + "+(?:is|as)" + Space + "+(?:(?:the|a|an|our|new|old|vpn)" + Space + "+)*(?:" + Strong + "|" + Weak + "))", Mark),
        // Cisco / general CLI secrets
        Rule(@"^(\s*enable\s+(?:secret|password)\s+(?:\d+\s+)?)" + NotProse + @"\S+"),
        Rule(@"^(\s*username\s+\S+.*?\b(?:secret|password)\s+(?:\d+\s+)?)" + NotProse + @"\S+"),
        Rule(@"^(\s*snmp-server\s+community\s+)\S+"),
        Rule(@"^(\s*snmp-server\s+user\s+\S+.*?\b(?:auth|priv)\s+\S+\s+)\S+"),
        Rule(@"(\b(?:crypto\s+isakmp\s+key|pre-shared-key)\s+)" + NotProse + @"\S+"),
        // FortiOS set <secret-key> <value> (supports ENC ... or quoted strings)
        Rule(@"^(\s*set\s+(?:passwd|password|secret|psksecret|auth-pwd|priv-pwd|bind-password|api-key|private-key|key)\s+(?:ENC\s+)?)" + NotProse + @"(?:""[^""]*""|\S+)"),
        // Shared device-evidence rules (kept in line with the sibling backup tool's sharing redactor)
        Rule(@"(\b(?:key-string|passphrase|wpa-psk|shared-secret|auth-password|priv-password)[ \t]+(?:(?:ascii|hex|encrypted|clear|ENC|aes|[0-9])[ \t]+)*)" + NotProse + @"(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)"),
        Rule(@"((?:\b(?:tacacs-server|radius-server)[^\r\n]*?\bkey[ \t]+|\bencryption-key[ \t]+)(?:[0-9][ \t]+)?)" + NotProse + @"(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)"),
        Rule(@"(\b(?:auth[ \t]+(?:md5|sha(?:-?\d+)?)|priv[ \t]+(?:aes(?:[ \t]+\d+)?|des|3des))[ \t]+(?:[0-9][ \t]+)?)(?:""[^""\r\n]*""|'[^'\r\n]*'|\S+)")
    ];

    // ---- After the first secret of a line, "or x", "site B: x" and tokens such as "Winter42!" are most likely secrets too.
    private static readonly (Regex Pattern, string) RestOfLine = Rule(@"(?<=\[REDACTED\])[^\r\n]+");
    private static readonly (Regex Pattern, string) Alternative = Rule(@"((?<=^" + Space + "*)(?:or|and|then|[/&|+])" + Space + "*)(?!(?:" + Facts + ")\\b)(?!\\[REDACTED)(?!" + Strong + "|" + Weak + ")" + NotOrdinary + Value);
    private static readonly (Regex Pattern, string) Pair = Rule(@"((?<![\w-])(?!(?:" + Facts + @"|\d+)" + Symbol + @")[\w-]+" + Symbol + ")(?!//)(?!\\[REDACTED)" + Value);
    private static readonly (Regex Pattern, string) Leftover = Rule(@"(?<![^\s,;(])" + Lookalike, Mark);
    private const string Facts = "owner|contact|ticket|change|chg|inc|req|request|requested|date|expires|expiry|valid|until|approved|approver|by|site|zone|vlan|port|see|ref|reference|note|team|created|updated|review|reviewed|https?";

    private static readonly string[] Hints = ["pass", "secret", "key", "community", "psk", "token", "phash", "auth", "priv", "snmp", "tacacs", "radius", "BEGIN", "pw", "cred"];

    public static string Redact(string? input)
    {
        if (string.IsNullOrEmpty(input))
            return string.Empty;
        // Every pattern needs one of these words; skipping the regexes keeps bulk redaction of rule fields cheap.
        if (!Hints.Any(h => input.Contains(h, StringComparison.OrdinalIgnoreCase)))
            return input;

        var output = RejoinQuotes(input);
        foreach (var (pattern, replacement) in Rules)
            output = pattern.Replace(output, replacement);
        return RestOfLine.Pattern.Replace(output, rest =>
        {
            var text = Alternative.Pattern.Replace(rest.Value, "$1" + Mark);
            text = Pair.Pattern.Replace(text, "$1" + Mark);
            return Leftover.Pattern.Replace(text, Mark);
        });
    }

    /// <summary>The FortiOS import splits a comment at an escaped quote and joins the words with commas: <c>psk \"a b\" ok</c> arrives as
    /// <c>psk \, a, b\", ok"</c>. Put the text back together, or the comma would be hidden and the secret shown.</summary>
    private static string RejoinQuotes(string text)
    {
        int split = text.IndexOf("\\, ", StringComparison.Ordinal);
        if (split < 0)
            return text;
        text = text[..split] + (split > 0 && char.IsLetter(text[split - 1]) ? " \"" : "\"") + text[(split + 3)..].Replace(", ", " ").Replace("\\\"", "\"");
        return text.EndsWith('"') && text.Count(c => c == '"') % 2 == 1 ? text[..^1] : text;
    }
}
