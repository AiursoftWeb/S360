using System.Text.RegularExpressions;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Licensing;

namespace Aiursoft.S360.Services;

public static partial class BlockRulePolicy
{
    public static bool MatchesExactPackageName(string expected, string actual, string ecosystem) =>
        ecosystem.ToLowerInvariant() switch
        {
            "nuget" => actual.Equals(expected, StringComparison.OrdinalIgnoreCase),
            "pypi" => NormalizePyPiName(actual).Equals(NormalizePyPiName(expected), StringComparison.Ordinal),
            _ => actual.Equals(expected, StringComparison.Ordinal)
        };

    /// <summary>
    /// Matches a package identifier against an exact or trailing-* prefix block pattern.
    /// For NuGet prefix rules without a trailing '.' or '-' (e.g. "MassTransit*", "PDFsharp*"),
    /// strictly enforces package boundary matching (exact, id + ".", or id + "-") to prevent
    /// false positives against unrelated package names.
    /// </summary>
    public static bool MatchesPackage(string pattern, string name, string ecosystem)
    {
        if (string.IsNullOrWhiteSpace(pattern) || string.IsNullOrWhiteSpace(name))
            return false;

        var eco = ecosystem.ToLowerInvariant();
        if (!pattern.EndsWith('*'))
            return MatchesExactPackageName(pattern, name, eco);

        var prefix = pattern[..^1];
        if (prefix.Length == 0)
            return false;

        if (eco == "nuget")
        {
            if (prefix.EndsWith('.') || prefix.EndsWith('-'))
                return name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);

            return name.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                   name.StartsWith(prefix + ".", StringComparison.OrdinalIgnoreCase) ||
                   name.StartsWith(prefix + "-", StringComparison.OrdinalIgnoreCase);
        }

        if (eco == "pypi")
        {
            var normalizedPrefix = NormalizePyPiName(prefix);
            var normalizedName = NormalizePyPiName(name);
            if (prefix.EndsWith('-') || prefix.EndsWith('_') || prefix.EndsWith('.'))
                return normalizedName.StartsWith(normalizedPrefix, StringComparison.Ordinal);

            return normalizedName.Equals(normalizedPrefix, StringComparison.Ordinal) ||
                   normalizedName.StartsWith(normalizedPrefix + "-", StringComparison.Ordinal);
        }

        // npm: exact case-sensitive prefix matching (e.g. "@ckeditor/ckeditor5-*", "@fullcalendar/resource*")
        return name.StartsWith(prefix, StringComparison.Ordinal);
    }

    public static bool MatchesVersion(string ruleVersion, string concreteVersion, string ecosystem) =>
        VersionRangeMatcher.Matches(
            ruleVersion,
            concreteVersion,
            ecosystem,
            includePrerelease: true,
            excludeUpperBoundPrerelease: false,
            includeLowerBoundPrerelease: true);

    public static PackageRule? Match(
        IEnumerable<PackageRule> rules,
        string ecosystem,
        string name,
        string version,
        string policyProfile = PolicyProfileNames.MitOrB2B,
        IReadOnlyCollection<LicenseExemption>? exemptions = null,
        string? repository = null,
        DateTime? nowUtc = null)
    {
        var activeMatches = rules.Where(rule =>
                rule.Status == RuleStatus.Approved &&
                string.Equals(rule.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase) &&
                MatchesPackage(rule.PackagePattern, name, ecosystem) &&
                MatchesVersion(rule.Version, version, ecosystem))
            .ToList();

        if (activeMatches.Count == 0)
            return null;

        // Security incident blocks always take precedence and cannot be bypassed by a license exemption.
        var securityBlock = activeMatches.FirstOrDefault(rule =>
            rule.RuleCategory == RuleCategory.Security &&
            PolicyProfileNames.AppliesToProfile(rule.PolicyProfiles, policyProfile));
        if (securityBlock != null)
            return securityBlock;

        var licenseBlock = activeMatches.FirstOrDefault(rule =>
            rule.RuleCategory != RuleCategory.Security &&
            PolicyProfileNames.AppliesToProfile(rule.PolicyProfiles, policyProfile));
        if (licenseBlock == null)
            return null;

        // Highest priority for license-category rules: exact non-expired LicenseExemption overrides license block.
        var exemption = LicenseExemptionPolicy.FindActiveMatch(
            exemptions,
            repository,
            ecosystem,
            name,
            version,
            nowUtc ?? DateTime.UtcNow);

        return exemption != null ? null : licenseBlock;
    }

    public static string Explain(PackageRule rule, string name, string version, string? introductionPath = null)
    {
        var categorySuffix = rule.RuleCategory == RuleCategory.Security
            ? string.Empty
            : $" [{rule.RuleCategory}]";
        return $"Absolutely blocked: {name}@{version} matches {rule.PackagePattern} @ {rule.Version}. " +
               $"Introduction path: {introductionPath ?? "not supplied"}. Reason: {rule.Justification}{categorySuffix}";
    }

    private static string NormalizePyPiName(string name) =>
        PyPiSeparatorRegex().Replace(name.Trim().ToLowerInvariant(), "-");

    [GeneratedRegex("[-_.]+", RegexOptions.CultureInvariant)]
    private static partial Regex PyPiSeparatorRegex();
}
