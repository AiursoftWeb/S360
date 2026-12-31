using System.ComponentModel.DataAnnotations;

namespace Aiursoft.S360.Entities;

public static class PolicyProfileNames
{
    public const string All = "all";
    public const string MitOrB2B = "mit-or-b2b";
    public const string OsGpl = "os-gpl";
    public const string InternalTool = "internal-tool";

    public static readonly string[] ValidRepositoryProfiles = [MitOrB2B, OsGpl, InternalTool];

    public static bool IsValidRepositoryProfile(string? profile) =>
        profile is MitOrB2B or OsGpl or InternalTool;

    public static string NormalizeRepository(string? projectOrRepository)
    {
        if (string.IsNullOrWhiteSpace(projectOrRepository))
            return string.Empty;
        var repo = projectOrRepository.Split("//", 2)[0].Trim();
        return repo.ToLowerInvariant();
    }

    public static bool AppliesToProfile(string? policyProfiles, string targetProfile)
    {
        var effectiveTarget = IsValidRepositoryProfile(targetProfile) ? targetProfile : MitOrB2B;
        if (string.IsNullOrWhiteSpace(policyProfiles))
            return true;

        foreach (var raw in policyProfiles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (raw.Equals(All, StringComparison.OrdinalIgnoreCase) ||
                raw.Equals(effectiveTarget, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsValidPolicyProfilesList(string? policyProfiles)
    {
        if (string.IsNullOrWhiteSpace(policyProfiles))
            return false;

        var items = policyProfiles.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (items.Length == 0)
            return false;

        return items.All(item =>
            item.Equals(All, StringComparison.Ordinal) ||
            IsValidRepositoryProfile(item));
    }

    public static string NormalizePolicyProfiles(IEnumerable<string> profiles)
    {
        var normalized = profiles
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Select(p => p.Trim().ToLowerInvariant())
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        if (normalized.Length == 0 || normalized.Contains(All, StringComparer.Ordinal))
            return All;
        return string.Join(',', normalized.OrderBy(p => p, StringComparer.Ordinal));
    }
}

/// <summary>
/// Explicit compliance policy profile override for a repository.
/// Unlisted repositories strictly default to "mit-or-b2b".
/// </summary>
public class RepositoryPolicyProfile
{
    [Key] public int Id { get; init; }
    [MaxLength(240)] public string Repository { get; set; } = string.Empty;
    [MaxLength(32)] public string Profile { get; set; } = PolicyProfileNames.MitOrB2B;
    [MaxLength(1000)] public string Reason { get; set; } = string.Empty;
    [MaxLength(450)] public string UpdatedByUserId { get; set; } = string.Empty;
    public DateTime UpdatedAtUtc { get; set; } = DateTime.UtcNow;
    [MaxLength(160)] public string? ManagedPolicyKey { get; set; }
}
