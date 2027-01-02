using Aiursoft.S360.SDK;
using Aiursoft.S360.Services.Vulnerability;

namespace Aiursoft.S360.Services.Licensing;

/// <summary>
/// Evaluates both legacy S360 version patterns ("*", "3.*", exact) and SemVer comparator ranges
/// (e.g. "&gt;=2023.4.0", "&gt;=4.20.0 &lt;=4.20.1", "&gt;=4.159.0 &lt;5.0.0") using OsvRangeMatcher's version parser.
/// </summary>
public static class VersionRangeMatcher
{
    private enum ComparatorOp { Equal, GreaterThan, GreaterOrEqual, LessThan, LessOrEqual }
    private sealed record Comparator(ComparatorOp Op, OsvRangeMatcher.ParsedPackageVersion Version);

    public static bool IsComparatorRange(string? pattern)
    {
        if (string.IsNullOrWhiteSpace(pattern)) return false;
        var trimmed = pattern.Trim();
        return trimmed.StartsWith(">=", StringComparison.Ordinal) ||
               trimmed.StartsWith("<=", StringComparison.Ordinal) ||
               trimmed.StartsWith('>') ||
               trimmed.StartsWith('<') ||
               trimmed.StartsWith('=');
    }

    public static bool IsValidRangeOrPattern(string? expression, string ecosystem = "nuget")
    {
        if (string.IsNullOrWhiteSpace(expression) || expression.Length > 128)
            return false;
        var trimmed = expression.Trim();
        if (IsComparatorRange(trimmed))
            return TryParseComparators(trimmed, ecosystem, out _);
        return TrustPattern.IsValidVersionPattern(trimmed);
    }

    public static bool HasBoundedUpperVersion(string? expression, string ecosystem = "nuget")
    {
        if (string.IsNullOrWhiteSpace(expression))
            return false;
        var trimmed = expression.Trim();
        if (trimmed == "*")
            return false;
        if (!IsComparatorRange(trimmed))
            return TrustPattern.IsValidVersionPattern(trimmed);
        return TryParseComparators(trimmed, ecosystem, out var comparators) &&
               comparators.Any(c => c.Op is ComparatorOp.Equal or ComparatorOp.LessThan or ComparatorOp.LessOrEqual);
    }

    /// <summary>
    /// Returns true when <paramref name="rangeExpression"/> has a finite upper version bound and
    /// <paramref name="concreteVersion"/> lies strictly above that bound (including prereleases of
    /// an exclusive upper bound such as "4.0.0-alpha.1" against "&lt;4.0.0").
    /// </summary>
    public static bool IsStrictlyAboveRange(string? rangeExpression, string concreteVersion, string ecosystem = "nuget")
    {
        if (string.IsNullOrWhiteSpace(rangeExpression) || string.IsNullOrWhiteSpace(concreteVersion))
            return false;
        var trimmed = rangeExpression.Trim();
        if (trimmed == "*")
            return false;
        if (!OsvRangeMatcher.TryParseComparableVersion(concreteVersion.Trim(), ecosystem, out var candidate) ||
            candidate == null)
        {
            return false;
        }

        if (!IsComparatorRange(trimmed))
        {
            if (trimmed.EndsWith(".*", StringComparison.Ordinal))
            {
                var prefixText = trimmed[..^2];
                var parts = prefixText.Split('.');
                if (parts.Length > 3 || !OsvRangeMatcher.TryParseComparableVersion(prefixText, ecosystem, out var prefix) ||
                    prefix == null || prefix.Prerelease != null || prefix.Parts[parts.Length - 1] == int.MaxValue)
                {
                    return false;
                }
                var upperParts = prefix.Parts.ToArray();
                upperParts[parts.Length - 1]++;
                for (var i = parts.Length; i < upperParts.Length; i++) upperParts[i] = 0;
                var exclusiveUpper = new OsvRangeMatcher.ParsedPackageVersion(upperParts, null, ecosystem == "nuget");
                return candidate.CompareTo(exclusiveUpper) >= 0 ||
                       (candidate.Prerelease != null && SameNumericParts(candidate.Parts, exclusiveUpper.Parts));
            }

            if (!OsvRangeMatcher.TryParseComparableVersion(trimmed, ecosystem, out var exact) || exact == null)
                return false;
            return candidate.CompareTo(exact) > 0;
        }

        if (!TryParseComparators(trimmed, ecosystem, out var comparators))
            return false;

        OsvRangeMatcher.ParsedPackageVersion? upper = null;
        var upperInclusive = true;
        foreach (var c in comparators)
        {
            switch (c.Op)
            {
                case ComparatorOp.Equal:
                case ComparatorOp.LessOrEqual:
                    if (upper == null || c.Version.CompareTo(upper) < 0)
                    {
                        upper = c.Version;
                        upperInclusive = true;
                    }
                    break;
                case ComparatorOp.LessThan:
                    if (upper == null || c.Version.CompareTo(upper) <= 0)
                    {
                        upper = c.Version;
                        upperInclusive = false;
                    }
                    break;
            }
        }

        if (upper == null)
            return false;

        var cmp = candidate.CompareTo(upper);
        if (upperInclusive)
            return cmp > 0;

        return cmp >= 0 ||
               (upper.Prerelease == null && candidate.Prerelease != null && SameNumericParts(candidate.Parts, upper.Parts));
    }

    /// <summary>
    /// Evaluates whether a concrete version satisfies a pattern or SemVer comparator range.
    /// When <paramref name="excludeUpperBoundPrerelease"/> is true, a strict upper bound like "&lt;5.0.0"
    /// excludes prereleases of 5.0.0 (such as "5.0.0-alpha.1"), preventing major-version prereleases
    /// from slipping into a major-locked exemption.
    /// When <paramref name="includeLowerBoundPrerelease"/> is true, an inclusive lower bound like "&gt;=8.0.0"
    /// also matches prereleases of 8.0.0 (such as "8.0.0-rc.1"), preventing commercial/copyleft cutoff
    /// prereleases from bypassing block rules.
    /// </summary>
    public static bool Matches(
        string pattern,
        string concreteVersion,
        string ecosystem,
        bool includePrerelease = true,
        bool excludeUpperBoundPrerelease = false,
        bool includeLowerBoundPrerelease = false)
    {
        if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(concreteVersion))
            return false;

        var trimmed = pattern.Trim();
        if (!IsComparatorRange(trimmed))
            return TrustPattern.VersionMatches(trimmed, concreteVersion, ecosystem, includePrerelease);

        if (!TryParseComparators(trimmed, ecosystem, out var comparators) ||
            !OsvRangeMatcher.TryParseComparableVersion(concreteVersion.Trim(), ecosystem, out var candidate) ||
            candidate == null)
        {
            return false;
        }

        foreach (var clause in comparators)
        {
            var cmp = candidate.CompareTo(clause.Version);
            var ok = clause.Op switch
            {
                ComparatorOp.Equal => cmp == 0,
                ComparatorOp.GreaterThan => cmp > 0,
                ComparatorOp.GreaterOrEqual => cmp >= 0 || (includeLowerBoundPrerelease &&
                    clause.Version.Prerelease == null && candidate.Prerelease != null &&
                    SameNumericParts(candidate.Parts, clause.Version.Parts)),
                ComparatorOp.LessThan => cmp < 0 && !(excludeUpperBoundPrerelease &&
                    clause.Version.Prerelease == null && candidate.Prerelease != null &&
                    SameNumericParts(candidate.Parts, clause.Version.Parts)),
                ComparatorOp.LessOrEqual => cmp <= 0,
                _ => false
            };
            if (!ok) return false;
        }

        return true;
    }

    /// <summary>
    /// Conservative overlap check between a block rule version pattern/range and an approval rule version pattern.
    /// Used by the Rule Version Spectrum to warn when an approval overlaps a block rule.
    /// </summary>
    public static bool OverlapsApprovalPattern(
        string blockVersion,
        string approvalVersion,
        string ecosystem,
        bool approvalIncludesPrerelease)
    {
        if (string.IsNullOrWhiteSpace(blockVersion) || string.IsNullOrWhiteSpace(approvalVersion))
            return false;

        var trimmedBlock = blockVersion.Trim();
        if (!IsComparatorRange(trimmedBlock))
        {
            if (trimmedBlock == "*" || approvalVersion == "*") return true;
            var blockWild = trimmedBlock.EndsWith(".*", StringComparison.Ordinal);
            var approvalWild = approvalVersion.EndsWith(".*", StringComparison.Ordinal);
            if (!blockWild && !approvalWild)
                return TrustPattern.VersionMatches(trimmedBlock, approvalVersion, ecosystem, includePrerelease: true);
            if (blockWild && !approvalWild)
                return TrustPattern.VersionMatches(trimmedBlock, approvalVersion, ecosystem, includePrerelease: true);
            if (!blockWild && approvalWild)
                return TrustPattern.VersionMatches(approvalVersion, trimmedBlock, ecosystem, approvalIncludesPrerelease);
            var blockPrefix = trimmedBlock[..^2];
            var approvalPrefix = approvalVersion[..^2];
            return string.Equals(blockPrefix, approvalPrefix, StringComparison.Ordinal) ||
                   blockPrefix.StartsWith(approvalPrefix + ".", StringComparison.Ordinal) ||
                   approvalPrefix.StartsWith(blockPrefix + ".", StringComparison.Ordinal);
        }

        if (!TryParseComparators(trimmedBlock, ecosystem, out var comparators))
            return false;

        if (!approvalVersion.EndsWith(".*", StringComparison.Ordinal) && approvalVersion != "*")
            return Matches(trimmedBlock, approvalVersion, ecosystem, includePrerelease: true, includeLowerBoundPrerelease: true);

        // Compute the approval interval [approvalLower, approvalUpper)
        var approvalLower = new OsvRangeMatcher.ParsedPackageVersion(
            new int[4],
            approvalIncludesPrerelease ? ["0"] : null,
            ecosystem == "nuget");
        OsvRangeMatcher.ParsedPackageVersion? approvalUpper = null;

        if (approvalVersion != "*")
        {
            var prefixText = approvalVersion[..^2];
            var parts = prefixText.Split('.');
            if (parts.Length > 3 || !OsvRangeMatcher.TryParseComparableVersion(prefixText, ecosystem, out var prefix) ||
                prefix == null || prefix.Prerelease != null || prefix.Parts[parts.Length - 1] == int.MaxValue)
            {
                return false;
            }
            approvalLower = new OsvRangeMatcher.ParsedPackageVersion(
                prefix.Parts,
                approvalIncludesPrerelease ? ["0"] : null,
                ecosystem == "nuget");
            var upperParts = prefix.Parts.ToArray();
            upperParts[parts.Length - 1]++;
            for (var i = parts.Length; i < upperParts.Length; i++) upperParts[i] = 0;
            approvalUpper = new OsvRangeMatcher.ParsedPackageVersion(upperParts, ["0"], ecosystem == "nuget");
        }

        // Compute the block interval bounds from its comparators
        OsvRangeMatcher.ParsedPackageVersion? blockLower = null;
        var blockLowerInclusive = true;
        OsvRangeMatcher.ParsedPackageVersion? blockUpper = null;
        var blockUpperInclusive = true;

        foreach (var c in comparators)
        {
            switch (c.Op)
            {
                case ComparatorOp.Equal:
                    if (blockLower == null || c.Version.CompareTo(blockLower) > 0)
                    {
                        blockLower = c.Version;
                        blockLowerInclusive = true;
                    }
                    if (blockUpper == null || c.Version.CompareTo(blockUpper) < 0)
                    {
                        blockUpper = c.Version;
                        blockUpperInclusive = true;
                    }
                    break;
                case ComparatorOp.GreaterOrEqual:
                    if (blockLower == null || c.Version.CompareTo(blockLower) > 0)
                    {
                        blockLower = c.Version;
                        blockLowerInclusive = true;
                    }
                    break;
                case ComparatorOp.GreaterThan:
                    if (blockLower == null || c.Version.CompareTo(blockLower) >= 0)
                    {
                        blockLower = c.Version;
                        blockLowerInclusive = false;
                    }
                    break;
                case ComparatorOp.LessOrEqual:
                    if (blockUpper == null || c.Version.CompareTo(blockUpper) < 0)
                    {
                        blockUpper = c.Version;
                        blockUpperInclusive = true;
                    }
                    break;
                case ComparatorOp.LessThan:
                    if (blockUpper == null || c.Version.CompareTo(blockUpper) <= 0)
                    {
                        blockUpper = c.Version;
                        blockUpperInclusive = false;
                    }
                    break;
            }
        }

        // Check block interval itself is non-empty
        if (blockLower != null && blockUpper != null)
        {
            var cmp = blockLower.CompareTo(blockUpper);
            if (cmp > 0 || (cmp == 0 && (!blockLowerInclusive || !blockUpperInclusive)))
                return false;
        }

        // Overlap of [approvalLower, approvalUpper) with block interval
        if (blockUpper != null)
        {
            var cmp = approvalLower.CompareTo(blockUpper);
            if (cmp > 0 || (cmp == 0 && !blockUpperInclusive))
                return false;
        }

        if (approvalUpper != null && blockLower != null)
        {
            var cmp = blockLower.CompareTo(approvalUpper);
            if (cmp >= 0)
                return false;
        }

        return true;
    }

    private static bool TryParseComparators(string expression, string ecosystem, out List<Comparator> comparators)
    {
        comparators = [];
        // Normalize comma separators and whitespace around operators (e.g. ">= 2023.4.0, <= 2024.1.0")
        var rawParts = expression
            .Replace(',', ' ')
            .Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (rawParts.Length == 0)
            return false;

        for (var i = 0; i < rawParts.Length; i++)
        {
            var token = rawParts[i];
            ComparatorOp op;
            string versionText;

            if (token is ">=" or "<=" or ">" or "<" or "=")
            {
                if (i + 1 >= rawParts.Length) return false;
                op = ParseOp(token);
                versionText = rawParts[++i];
            }
            else if (token.StartsWith(">=", StringComparison.Ordinal))
            {
                op = ComparatorOp.GreaterOrEqual;
                versionText = token[2..];
            }
            else if (token.StartsWith("<=", StringComparison.Ordinal))
            {
                op = ComparatorOp.LessOrEqual;
                versionText = token[2..];
            }
            else if (token.StartsWith('>'))
            {
                op = ComparatorOp.GreaterThan;
                versionText = token[1..];
            }
            else if (token.StartsWith('<'))
            {
                op = ComparatorOp.LessThan;
                versionText = token[1..];
            }
            else if (token.StartsWith('='))
            {
                op = ComparatorOp.Equal;
                versionText = token[1..];
            }
            else
            {
                return false;
            }

            if (!OsvRangeMatcher.TryParseComparableVersion(versionText, ecosystem, out var parsed) || parsed == null)
                return false;

            comparators.Add(new Comparator(op, parsed));
        }

        return comparators.Count > 0;
    }

    private static ComparatorOp ParseOp(string token) => token switch
    {
        ">=" => ComparatorOp.GreaterOrEqual,
        "<=" => ComparatorOp.LessOrEqual,
        ">" => ComparatorOp.GreaterThan,
        "<" => ComparatorOp.LessThan,
        "=" => ComparatorOp.Equal,
        _ => throw new ArgumentOutOfRangeException(nameof(token), token, "Unsupported comparator operator.")
    };

    private static bool SameNumericParts(int[] left, int[] right)
    {
        if (left.Length != right.Length) return false;
        for (var i = 0; i < left.Length; i++)
            if (left[i] != right[i]) return false;
        return true;
    }
}
