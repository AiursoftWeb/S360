using System.Text.Json;
using System.Text.Json.Serialization;
using Aiursoft.S360.Entities;
using Aiursoft.Scanner.Abstractions;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Services.Licensing;

public sealed class LicensePolicyDocument
{
    private const string EmbeddedResourceName = "Aiursoft.S360.Resources.Policies.license-policy.json";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip
    };

    [JsonPropertyName("specVersion")] public string SpecVersion { get; init; } = string.Empty;
    [JsonPropertyName("verifiedAt")] public string VerifiedAt { get; init; } = string.Empty;
    [JsonPropertyName("allowedSpdxIds")] public List<string> AllowedSpdxIds { get; init; } = [];
    [JsonPropertyName("absoluteBlockedSpdxPatterns")] public List<string> AbsoluteBlockedSpdxPatterns { get; init; } = [];
    [JsonPropertyName("defaultRepositoryProfiles")] public List<RepositoryProfileSeed> DefaultRepositoryProfiles { get; init; } = [];
    [JsonPropertyName("packageRules")] public List<PackageRuleSeed> PackageRules { get; init; } = [];
    [JsonPropertyName("exemptions")] public List<LicenseExemptionSeed> Exemptions { get; init; } = [];

    public static LicensePolicyDocument LoadBuiltIn()
    {
        using var stream = typeof(LicensePolicyDocument).Assembly.GetManifestResourceStream(EmbeddedResourceName)
            ?? throw new InvalidOperationException($"Embedded license policy resource '{EmbeddedResourceName}' is missing.");
        return JsonSerializer.Deserialize<LicensePolicyDocument>(stream, JsonOptions)
            ?? throw new InvalidOperationException("Failed to deserialize built-in license-policy.json.");
    }
}

public sealed class RepositoryProfileSeed
{
    [JsonPropertyName("repository")] public string Repository { get; init; } = string.Empty;
    [JsonPropertyName("profile")] public string Profile { get; init; } = PolicyProfileNames.MitOrB2B;
    [JsonPropertyName("reason")] public string Reason { get; init; } = string.Empty;
}

public sealed class PackageRuleSeed
{
    [JsonPropertyName("ecosystem")] public string Ecosystem { get; init; } = string.Empty;
    [JsonPropertyName("match")] public string Match { get; init; } = "exact";
    [JsonPropertyName("id")] public string Id { get; init; } = string.Empty;
    [JsonPropertyName("range")] public string Range { get; init; } = "*";
    [JsonPropertyName("severity")] public string Severity { get; init; } = "BLOCK";
    [JsonPropertyName("category")] public string Category { get; init; } = nameof(RuleCategory.LicenseCommercialCap);
    [JsonPropertyName("profiles")] public List<string> Profiles { get; init; } = [PolicyProfileNames.All];
    [JsonPropertyName("reason")] public string Reason { get; init; } = string.Empty;

    public string ToPackagePattern() => Match.Equals("prefix", StringComparison.OrdinalIgnoreCase)
        ? (Id.EndsWith('*') ? Id : Id + "*")
        : Id;

    public string ToManagedPolicyKey() =>
        $"license-policy:{Ecosystem.ToLowerInvariant()}:{Match.ToLowerInvariant()}:{Id.ToLowerInvariant()}";

    public RuleCategory ParseCategory() =>
        Enum.TryParse<RuleCategory>(Category, ignoreCase: true, out var parsed)
            ? parsed
            : RuleCategory.LicenseCommercialCap;
}

public sealed class LicenseExemptionSeed
{
    [JsonPropertyName("id")] public string Id { get; init; } = string.Empty;
    [JsonPropertyName("repo")] public string Repo { get; init; } = string.Empty;
    [JsonPropertyName("ecosystem")] public string Ecosystem { get; init; } = string.Empty;
    [JsonPropertyName("package")] public string Package { get; init; } = string.Empty;
    [JsonPropertyName("versionRange")] public string VersionRange { get; init; } = string.Empty;
    [JsonPropertyName("exemptionType")] public string ExemptionType { get; init; } = string.Empty;
    [JsonPropertyName("electedLicense")] public string ElectedLicense { get; init; } = string.Empty;
    [JsonPropertyName("reason")] public string Reason { get; init; } = string.Empty;
    [JsonPropertyName("evidenceRef")] public string EvidenceRef { get; init; } = string.Empty;
    [JsonPropertyName("approvedBy")] public string ApprovedBy { get; init; } = string.Empty;
    [JsonPropertyName("approvedAt")] public DateTime ApprovedAt { get; init; }
    [JsonPropertyName("expiresAt")] public DateTime ExpiresAt { get; init; }

    public string ToManagedPolicyKey() => $"license-exemption:{Id.ToLowerInvariant()}";

    public LicenseExemptionType ParseExemptionType() => ExemptionType.Trim().ToLowerInvariant() switch
    {
        "paid_commercial_license" => LicenseExemptionType.PaidCommercialLicense,
        "dual_license_election" => LicenseExemptionType.DualLicenseElection,
        "permissive_file_verified" => LicenseExemptionType.PermissiveFileVerified,
        "legacy_migration_grace" => LicenseExemptionType.LegacyMigrationGrace,
        _ => throw new InvalidOperationException($"Unsupported exemptionType '{ExemptionType}' in license-policy.json.")
    };
}

public sealed record LicensePolicySyncResult(
    string SpecVersion,
    int RulesCreated,
    int RulesUpdated,
    int ProfilesCreated,
    int ExemptionsCreated);

/// <summary>
/// Idempotently synchronizes the built-in declarative license-policy.json (v1.0.1) into S360's database
/// with full RuleChange audit history while respecting explicit administrative overrides.
/// </summary>
public sealed class LicensePolicySyncService(TemplateDbContext db, ILogger<LicensePolicySyncService> logger) : IScopedDependency
{
    public const string SystemActor = "system:license-policy";

    public Task<LicensePolicySyncResult> SyncBuiltInAsync(CancellationToken cancellationToken = default) =>
        SyncAsync(LicensePolicyDocument.LoadBuiltIn(), cancellationToken);

    public async Task<LicensePolicySyncResult> SyncAsync(
        LicensePolicyDocument policy,
        CancellationToken cancellationToken = default)
    {
        var rulesCreated = 0;
        var rulesUpdated = 0;
        var profilesCreated = 0;
        var exemptionsCreated = 0;
        var now = DateTime.UtcNow;

        // 1. Sync declarative package block rules with RuleChange audit trail
        var existingRules = await db.Rules
            .Where(r => r.ManagedPolicyKey != null)
            .ToDictionaryAsync(r => r.ManagedPolicyKey!, StringComparer.Ordinal, cancellationToken);

        foreach (var seed in policy.PackageRules)
        {
            if (!seed.Severity.Equals("BLOCK", StringComparison.OrdinalIgnoreCase))
                continue;

            var key = seed.ToManagedPolicyKey();
            var ecosystem = seed.Ecosystem.Trim().ToLowerInvariant();
            var pattern = seed.ToPackagePattern();
            var range = seed.Range.Trim();
            var profiles = PolicyProfileNames.NormalizePolicyProfiles(seed.Profiles);
            var category = seed.ParseCategory();
            var reason = seed.Reason.Trim();

            if (!existingRules.TryGetValue(key, out var existing))
            {
                var rule = new PackageRule
                {
                    Kind = RuleKind.Block,
                    Status = RuleStatus.Approved,
                    Ecosystem = ecosystem,
                    PackagePattern = pattern,
                    Version = range,
                    Justification = reason,
                    RequestedByUserId = SystemActor,
                    RuleCategory = category,
                    PolicyProfiles = profiles,
                    ManagedPolicyKey = key
                };
                db.Rules.Add(rule);
                db.RuleChanges.Add(new RuleChange
                {
                    Rule = rule,
                    Decision = RuleStatus.Approved,
                    ReviewerId = SystemActor,
                    Reason = $"Synced from license-policy.json v{policy.SpecVersion} ({category}, profiles={profiles}): {reason}",
                    ReviewedAtUtc = now
                });
                existingRules[key] = rule;
                rulesCreated++;
                continue;
            }

            // Respect explicit administrative revocation (do not silently re-enable disabled blocks).
            if (existing.Status != RuleStatus.Approved)
                continue;

            var changed = existing.Ecosystem != ecosystem ||
                          existing.PackagePattern != pattern ||
                          existing.Version != range ||
                          existing.Justification != reason ||
                          existing.RuleCategory != category ||
                          existing.PolicyProfiles != profiles;

            if (!changed)
                continue;

            var diff = $"Updated by license-policy.json v{policy.SpecVersion}: " +
                       $"{existing.PackagePattern} @ {existing.Version} [{existing.RuleCategory}, {existing.PolicyProfiles}] -> " +
                       $"{pattern} @ {range} [{category}, {profiles}] ({reason}).";

            existing.Ecosystem = ecosystem;
            existing.PackagePattern = pattern;
            existing.Version = range;
            existing.Justification = reason;
            existing.RuleCategory = category;
            existing.PolicyProfiles = profiles;

            db.RuleChanges.Add(new RuleChange
            {
                RuleId = existing.Id,
                Decision = RuleStatus.Approved,
                ReviewerId = SystemActor,
                Reason = diff,
                ReviewedAtUtc = now
            });
            rulesUpdated++;
        }

        // 2. Sync default repository policy profiles (seed-if-absent so explicit admin edits stick)
        var existingProfiles = await db.RepositoryPolicyProfiles
            .ToDictionaryAsync(p => p.Repository, StringComparer.OrdinalIgnoreCase, cancellationToken);

        foreach (var seed in policy.DefaultRepositoryProfiles)
        {
            var repo = PolicyProfileNames.NormalizeRepository(seed.Repository);
            if (string.IsNullOrEmpty(repo) || !PolicyProfileNames.IsValidRepositoryProfile(seed.Profile))
                continue;
            if (existingProfiles.ContainsKey(repo))
                continue;

            var profile = new RepositoryPolicyProfile
            {
                Repository = repo,
                Profile = seed.Profile,
                Reason = seed.Reason.Trim(),
                UpdatedByUserId = SystemActor,
                UpdatedAtUtc = now,
                ManagedPolicyKey = $"license-profile:{repo}"
            };
            db.RepositoryPolicyProfiles.Add(profile);
            existingProfiles[repo] = profile;
            profilesCreated++;
        }

        // 3. Sync built-in Legal-verified exemptions (seed-if-absent; never re-activate revoked exemptions)
        var existingExemptions = await db.LicenseExemptions
            .ToDictionaryAsync(e => e.ExemptionCode, StringComparer.OrdinalIgnoreCase, cancellationToken);

        foreach (var seed in policy.Exemptions)
        {
            if (existingExemptions.ContainsKey(seed.Id))
                continue;

            var repo = seed.Repo.Trim() == "*" ? "*" : PolicyProfileNames.NormalizeRepository(seed.Repo);
            var exemption = new LicenseExemption
            {
                ExemptionCode = seed.Id.Trim(),
                Repository = repo,
                Ecosystem = seed.Ecosystem.Trim().ToLowerInvariant(),
                PackageName = seed.Package.Trim(),
                VersionRange = seed.VersionRange.Trim(),
                ExemptionType = seed.ParseExemptionType(),
                ElectedLicense = seed.ElectedLicense.Trim(),
                Reason = seed.Reason.Trim(),
                EvidenceRef = seed.EvidenceRef.Trim(),
                ApprovedBy = seed.ApprovedBy.Trim(),
                ApprovedAtUtc = UtcExpiry.Normalize(seed.ApprovedAt),
                ExpiresAtUtc = UtcExpiry.Normalize(seed.ExpiresAt),
                Status = LicenseExemptionStatus.Active,
                ManagedPolicyKey = seed.ToManagedPolicyKey()
            };
            db.LicenseExemptions.Add(exemption);
            existingExemptions[exemption.ExemptionCode] = exemption;
            exemptionsCreated++;
        }

        if (rulesCreated > 0 || rulesUpdated > 0 || profilesCreated > 0 || exemptionsCreated > 0)
        {
            await db.SaveChangesAsync(cancellationToken);
            logger.LogInformation(
                "Synchronized license-policy.json v{SpecVersion}: {RulesCreated} rules created, {RulesUpdated} rules updated, {ProfilesCreated} profiles created, {ExemptionsCreated} exemptions created.",
                policy.SpecVersion, rulesCreated, rulesUpdated, profilesCreated, exemptionsCreated);
        }

        return new LicensePolicySyncResult(policy.SpecVersion, rulesCreated, rulesUpdated, profilesCreated, exemptionsCreated);
    }
}
