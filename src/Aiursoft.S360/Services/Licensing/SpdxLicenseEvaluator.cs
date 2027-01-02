using Aiursoft.S360.Entities;

namespace Aiursoft.S360.Services.Licensing;

public enum SpdxVerdict
{
    Allow = 0,
    Warn = 1,
    Block = 2
}

public sealed record SpdxEvaluationResult(SpdxVerdict Verdict, string Reason);

/// <summary>
/// Profile-aware SPDX expression evaluator implementing Legal Spec v1.0.1:
/// - Disjunction (A OR B): takes minimum risk (dual-license election).
/// - Conjunction (A AND B): takes maximum risk (cumulative obligations).
/// - Strict distinction between allowed permissive licenses (incl. v1.0.1 PostgreSQL, BlueOak-1.0.0,
///   CC-BY-4.0, CC-BY-3.0, MS-PL), profile-sensitive GPL, weak copyleft/file-based WARN, and absolute BLOCK.
/// </summary>
public sealed class SpdxLicenseEvaluator
{
    private readonly HashSet<string> _allowedIds;
    private readonly string[] _absoluteBlockedPatterns;

    private static readonly Lazy<SpdxLicenseEvaluator> LazyBuiltIn = new(CreateFromBuiltInPolicy);

    private static readonly string[] BuiltInAdditionalBlockPatterns =
    [
        "Fair-Source*",
        "CPAL-1.0",
        "OSMF*",
        "Commercial",
        "PROPRIETARY",
        "Proprietary",
        "UNLICENSED",
        "EULA",
        "LicenseRef-*Commercial*"
    ];

    public static SpdxLicenseEvaluator BuiltIn => LazyBuiltIn.Value;

    public SpdxLicenseEvaluator(IEnumerable<string> allowedSpdxIds, IEnumerable<string> absoluteBlockedSpdxPatterns)
    {
        _allowedIds = new HashSet<string>(
            allowedSpdxIds.Where(id => !string.IsNullOrWhiteSpace(id)).Select(id => id.Trim()),
            StringComparer.OrdinalIgnoreCase);
        _absoluteBlockedPatterns = absoluteBlockedSpdxPatterns
            .Concat(BuiltInAdditionalBlockPatterns)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static SpdxLicenseEvaluator CreateFromBuiltInPolicy()
    {
        var policy = LicensePolicyDocument.LoadBuiltIn();
        return new SpdxLicenseEvaluator(policy.AllowedSpdxIds, policy.AbsoluteBlockedSpdxPatterns);
    }

    public SpdxEvaluationResult Evaluate(string? expression, string policyProfile = PolicyProfileNames.MitOrB2B)
    {
        if (string.IsNullOrWhiteSpace(expression))
            return new SpdxEvaluationResult(SpdxVerdict.Warn, "Missing or empty SPDX license expression; manual verification required.");

        var trimmed = expression.Trim();
        if (trimmed.Equals("UNKNOWN", StringComparison.OrdinalIgnoreCase) ||
            trimmed.Equals("NOASSERTION", StringComparison.OrdinalIgnoreCase) ||
            trimmed.StartsWith("SEE LICENSE IN ", StringComparison.OrdinalIgnoreCase))
        {
            return new SpdxEvaluationResult(SpdxVerdict.Warn, $"Non-SPDX or file-referenced license '{trimmed}'; manual review required.");
        }

        var tokens = Tokenize(trimmed);
        if (tokens.Count == 0)
            return new SpdxEvaluationResult(SpdxVerdict.Warn, "Unable to parse SPDX expression; manual review required.");

        var cursor = 0;
        var effectiveProfile = PolicyProfileNames.IsValidRepositoryProfile(policyProfile)
            ? policyProfile
            : PolicyProfileNames.MitOrB2B;

        if (!TryParseOr(tokens, ref cursor, effectiveProfile, depth: 0, out var result) || cursor != tokens.Count)
        {
            return new SpdxEvaluationResult(SpdxVerdict.Warn, $"Malformed SPDX expression '{trimmed}'; manual review required.");
        }

        return result;
    }

    private const int MaxNestingDepth = 32;

    // OR has lower precedence than AND in SPDX 2.x/3.x specification.
    private bool TryParseOr(List<string> tokens, ref int cursor, string profile, int depth, out SpdxEvaluationResult result)
    {
        if (!TryParseAnd(tokens, ref cursor, profile, depth, out result))
            return false;

        while (cursor < tokens.Count && tokens[cursor].Equals("OR", StringComparison.OrdinalIgnoreCase))
        {
            cursor++;
            if (!TryParseAnd(tokens, ref cursor, profile, depth, out var right))
                return false;

            // Disjunction: pick the branch with lowest legal risk.
            if (right.Verdict < result.Verdict)
                result = right;
        }

        return true;
    }

    private bool TryParseAnd(List<string> tokens, ref int cursor, string profile, int depth, out SpdxEvaluationResult result)
    {
        if (!TryParseAtom(tokens, ref cursor, profile, depth, out result))
            return false;

        while (cursor < tokens.Count && tokens[cursor].Equals("AND", StringComparison.OrdinalIgnoreCase))
        {
            cursor++;
            if (!TryParseAtom(tokens, ref cursor, profile, depth, out var right))
                return false;

            // Conjunction: pick the branch with highest legal risk.
            if (right.Verdict > result.Verdict)
                result = right;
        }

        return true;
    }

    private bool TryParseAtom(List<string> tokens, ref int cursor, string profile, int depth, out SpdxEvaluationResult result)
    {
        result = new SpdxEvaluationResult(SpdxVerdict.Warn, "Unexpected end of SPDX expression.");
        if (depth > MaxNestingDepth || cursor >= tokens.Count)
            return false;

        if (tokens[cursor] == "(")
        {
            cursor++;
            if (!TryParseOr(tokens, ref cursor, profile, depth + 1, out result))
                return false;
            if (cursor >= tokens.Count || tokens[cursor] != ")")
                return false;
            cursor++;
            return true;
        }

        var id = tokens[cursor++];
        if (id is ")" || id.Equals("AND", StringComparison.OrdinalIgnoreCase) ||
            id.Equals("OR", StringComparison.OrdinalIgnoreCase) ||
            id.Equals("WITH", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string? exceptionId = null;
        if (cursor < tokens.Count && tokens[cursor].Equals("WITH", StringComparison.OrdinalIgnoreCase))
        {
            cursor++;
            if (cursor >= tokens.Count || tokens[cursor] is "(" or ")")
                return false;
            exceptionId = tokens[cursor++];
        }

        result = EvaluateSingleIdentifier(id, exceptionId, profile);
        return true;
    }

    private static readonly HashSet<string> AllowedPermissiveExceptions = new(StringComparer.OrdinalIgnoreCase)
    {
        "LLVM-exception",
        "Swift-exception"
    };

    private SpdxEvaluationResult EvaluateSingleIdentifier(string id, string? exceptionId, string profile)
    {
        var full = exceptionId == null ? id : $"{id} WITH {exceptionId}";

        if (_absoluteBlockedPatterns.Any(pattern => MatchesWildcard(pattern, id)) ||
            (exceptionId != null && _absoluteBlockedPatterns.Any(pattern =>
                MatchesWildcard(pattern, exceptionId) || MatchesWildcard(pattern, full))))
        {
            return new SpdxEvaluationResult(SpdxVerdict.Block, $"Blocked redline license '{full}'.");
        }

        // GPL-1.0* / GPL-2.0* / GPL-3.0* are profile-dependent:
        // mit-or-b2b => BLOCK; os-gpl => ALLOW; internal-tool => WARN.
        if (MatchesWildcard("GPL-1.0*", id) || MatchesWildcard("GPL-2.0*", id) || MatchesWildcard("GPL-3.0*", id) ||
            id.Equals("GPL-1.0", StringComparison.OrdinalIgnoreCase) ||
            id.Equals("GPL-2.0", StringComparison.OrdinalIgnoreCase) ||
            id.Equals("GPL-3.0", StringComparison.OrdinalIgnoreCase))
        {
            return profile switch
            {
                PolicyProfileNames.OsGpl when id.Equals("GPL-2.0-only", StringComparison.OrdinalIgnoreCase) =>
                    new SpdxEvaluationResult(SpdxVerdict.Allow, $"GPL license '{full}' allowed under os-gpl profile (verify GPLv2-only compatibility with GPLv3 repositories)."),
                PolicyProfileNames.OsGpl => new SpdxEvaluationResult(SpdxVerdict.Allow, $"GPL license '{full}' allowed under os-gpl profile."),
                PolicyProfileNames.InternalTool => new SpdxEvaluationResult(SpdxVerdict.Warn, $"GPL license '{full}' requires internal-only distribution verification under internal-tool profile."),
                _ => new SpdxEvaluationResult(SpdxVerdict.Block, $"GPL license '{full}' is blocked under mit-or-b2b profile.")
            };
        }

        var allowLookupId = id.EndsWith('+') && id.Length > 1 ? id[..^1] : id;
        if (_allowedIds.Contains(id) || _allowedIds.Contains(allowLookupId))
        {
            if (exceptionId == null || AllowedPermissiveExceptions.Contains(exceptionId))
                return new SpdxEvaluationResult(SpdxVerdict.Allow, $"Permissive SPDX license '{full}' is allowed.");

            return new SpdxEvaluationResult(SpdxVerdict.Warn, $"Permissive license '{id}' has unverified WITH exception '{exceptionId}'; manual legal review required.");
        }

        // Weak copyleft / fonts / ShareAlike / MS-RL / unknown => WARN for manual review
        return new SpdxEvaluationResult(SpdxVerdict.Warn, $"License '{full}' requires manual legal/notice verification.");
    }

    private static bool MatchesWildcard(string pattern, string value)
    {
        if (!pattern.Contains('*'))
            return value.Equals(pattern, StringComparison.OrdinalIgnoreCase);

        var segments = pattern.Split('*');
        var pos = 0;
        for (var i = 0; i < segments.Length; i++)
        {
            var seg = segments[i];
            if (seg.Length == 0) continue;
            if (i == 0)
            {
                if (!value.StartsWith(seg, StringComparison.OrdinalIgnoreCase)) return false;
                pos = seg.Length;
            }
            else if (i == segments.Length - 1)
            {
                if (!value.EndsWith(seg, StringComparison.OrdinalIgnoreCase) || value.Length - seg.Length < pos)
                    return false;
                pos = value.Length;
            }
            else
            {
                var found = value.IndexOf(seg, pos, StringComparison.OrdinalIgnoreCase);
                if (found < 0) return false;
                pos = found + seg.Length;
            }
        }
        return true;
    }

    private static List<string> Tokenize(string expression)
    {
        var tokens = new List<string>();
        var i = 0;
        while (i < expression.Length)
        {
            var c = expression[i];
            if (char.IsWhiteSpace(c))
            {
                i++;
                continue;
            }
            if (c is '(' or ')')
            {
                tokens.Add(c.ToString());
                i++;
                continue;
            }
            var start = i;
            while (i < expression.Length && !char.IsWhiteSpace(expression[i]) && expression[i] is not ('(' or ')'))
                i++;
            tokens.Add(expression[start..i]);
        }
        return tokens;
    }
}
