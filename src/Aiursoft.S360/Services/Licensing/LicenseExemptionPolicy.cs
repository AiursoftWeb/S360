using Aiursoft.S360.Entities;

namespace Aiursoft.S360.Services.Licensing;

/// <summary>
/// Validation and matching logic for structured, time-bounded license exemptions.
/// </summary>
public static class LicenseExemptionPolicy
{
    public static LicenseExemption? FindActiveMatch(
        IReadOnlyCollection<LicenseExemption>? exemptions,
        string? repository,
        string ecosystem,
        string packageName,
        string version,
        DateTime nowUtc)
    {
        if (exemptions is null or { Count: 0 })
            return null;

        var normalizedRepo = PolicyProfileNames.NormalizeRepository(repository);

        // Prefer exact repository match before global permissive_file_verified wildcard ("*")
        LicenseExemption? wildcardMatch = null;
        foreach (var exemption in exemptions)
        {
            if (!exemption.IsEffective(nowUtc))
                continue;
            if (!string.Equals(exemption.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!BlockRulePolicy.MatchesExactPackageName(exemption.PackageName, packageName, ecosystem))
                continue;
            if (!VersionRangeMatcher.Matches(
                    exemption.VersionRange,
                    version,
                    ecosystem,
                    includePrerelease: true,
                    excludeUpperBoundPrerelease: true))
            {
                continue;
            }

            if (exemption.Repository == "*")
            {
                // Defense-in-depth: global "*" repository scope is valid ONLY for legal-verified permissive_file_verified
                // exemptions with an explicit upper-bounded version range.
                if (exemption.ExemptionType == LicenseExemptionType.PermissiveFileVerified &&
                    VersionRangeMatcher.HasBoundedUpperVersion(exemption.VersionRange, exemption.Ecosystem))
                {
                    wildcardMatch ??= exemption;
                }
                continue;
            }

            if (!string.IsNullOrEmpty(normalizedRepo) &&
                string.Equals(exemption.Repository, normalizedRepo, StringComparison.OrdinalIgnoreCase))
            {
                return exemption;
            }
        }

        return wildcardMatch;
    }

    public static string? ValidateForCreate(LicenseExemption exemption, DateTime nowUtc)
    {
        if (string.IsNullOrWhiteSpace(exemption.ExemptionCode) ||
            exemption.ExemptionCode.Length is < 3 or > 64 ||
            !exemption.ExemptionCode.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
        {
            return "Exemption code must be 3-64 ASCII characters (letters, digits, '.', '-', '_').";
        }

        if (exemption.Ecosystem is not ("nuget" or "npm" or "pypi"))
            return "Ecosystem must be nuget, npm, or pypi.";

        if (string.IsNullOrWhiteSpace(exemption.PackageName) ||
            exemption.PackageName.Length > 214 ||
            exemption.PackageName.Contains('*') ||
            !exemption.PackageName.All(c => char.IsAsciiLetterOrDigit(c) || c is '.' or '-' or '_' or '@' or '/'))
        {
            return "Package name must be a single concrete package identifier without wildcards.";
        }

        if (!Enum.IsDefined(exemption.ExemptionType))
            return "Exemption type is invalid.";

        if (!VersionRangeMatcher.IsValidRangeOrPattern(exemption.VersionRange, exemption.Ecosystem))
            return "Version range must be a valid version, wildcard prefix (e.g. 1.*), or SemVer range (e.g. >=4.159.0 <5.0.0).";

        if (exemption.ExpiresAtUtc <= nowUtc)
            return "Expiration time (UTC) is required and must be in the future.";

        if (exemption.ExpiresAtUtc > nowUtc.AddYears(2))
            return "Expiration time cannot exceed 2 years from now.";

        if (exemption.ExemptionType == LicenseExemptionType.LegacyMigrationGrace &&
            exemption.ExpiresAtUtc > nowUtc.AddDays(LicenseExemption.LegacyMigrationMaxDays))
        {
            return $"Legacy migration grace exemptions cannot exceed {LicenseExemption.LegacyMigrationMaxDays} days.";
        }

        var repo = exemption.Repository.Trim();
        if (repo == "*")
        {
            if (exemption.ExemptionType != LicenseExemptionType.PermissiveFileVerified)
                return "Global repository wildcard '*' is permitted only for permissive_file_verified exemptions.";
            if (!VersionRangeMatcher.HasBoundedUpperVersion(exemption.VersionRange, exemption.Ecosystem))
                return "Global permissive_file_verified exemptions must specify an upper-bounded version range (e.g. >=3.0.0 <4.0.0).";
        }
        else if (!IsValidRepositorySlug(repo))
        {
            return "Repository must be a valid repository path (e.g. aiursoft/rms) without wildcards or path traversal.";
        }

        if (string.IsNullOrWhiteSpace(exemption.ElectedLicense) || exemption.ElectedLicense.Length > 256)
            return "Elected license is required (up to 256 characters).";

        if (string.IsNullOrWhiteSpace(exemption.EvidenceRef) || exemption.EvidenceRef.Length > 500)
            return "Evidence reference (contract, Kanban card, or verification record) is required.";

        if (string.IsNullOrWhiteSpace(exemption.Reason) || exemption.Reason.Length is < 10 or > 2000)
            return "Reason must be between 10 and 2000 characters.";

        if (string.IsNullOrWhiteSpace(exemption.ApprovedBy) || exemption.ApprovedBy.Length > 450)
            return "Approver identity is required.";

        return null;
    }

    public static bool IsValidRepositorySlug(string? repository)
    {
        if (string.IsNullOrWhiteSpace(repository) || repository.Length > 240)
            return false;
        var trimmed = repository.Trim();
        if (trimmed.Contains('*') || trimmed.Contains("//", StringComparison.Ordinal))
            return false;
        var parts = trimmed.Split('/');
        if (parts.Length < 2)
            return false;
        return parts.All(part =>
            part.Length > 0 &&
            part is not ("." or "..") &&
            part.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'));
    }
}
