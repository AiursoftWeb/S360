using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Vulnerability;

namespace Aiursoft.S360.Services.Licensing;

public enum LicenseComplianceVerdict
{
    Unchecked = 0,
    Allowed = 1,
    ReviewRequired = 2,
    Blocked = 3
}

public sealed record PackageLicenseSnapshot(
    string Ecosystem,
    string Name,
    string Version,
    string Source,
    string? LicenseType,
    string? LicenseExpression,
    string? LicenseUrl,
    DateTime? LicenseCheckedAtUtc)
{
    public string DisplayLabel => LicenseType switch
    {
        PackageLicenseTypes.Expression when !string.IsNullOrWhiteSpace(LicenseExpression) => LicenseExpression!,
        PackageLicenseTypes.File when !string.IsNullOrWhiteSpace(LicenseExpression) => $"file: {LicenseExpression}",
        PackageLicenseTypes.File => "file (unspecified)",
        PackageLicenseTypes.Url when !string.IsNullOrWhiteSpace(LicenseUrl) => $"url: {LicenseUrl}",
        PackageLicenseTypes.Url => "url (unspecified)",
        PackageLicenseTypes.None => "none (missing license)",
        _ => "unchecked"
    };
}

public sealed record LicenseFlipInfo(
    string FromVersion,
    string FromLicenseDisplay,
    string ToVersion,
    string ToLicenseDisplay,
    bool IsCrossMajor,
    string Kind);

public sealed record LicenseComplianceAssessment(
    LicenseComplianceVerdict Verdict,
    string? LicenseType,
    string? LicenseExpression,
    string? LicenseUrl,
    string Reason,
    LicenseExemption? AppliedExemption = null,
    LicenseFlipInfo? Flip = null)
{
    public static readonly LicenseComplianceAssessment Unchecked = new(
        LicenseComplianceVerdict.Unchecked,
        null,
        null,
        null,
        "License metadata has not been audited from the package registry yet.");

    public string DisplayLabel => LicenseType switch
    {
        PackageLicenseTypes.Expression when !string.IsNullOrWhiteSpace(LicenseExpression) => LicenseExpression!,
        PackageLicenseTypes.File when !string.IsNullOrWhiteSpace(LicenseExpression) => $"file: {LicenseExpression}",
        PackageLicenseTypes.File => "file",
        PackageLicenseTypes.Url when !string.IsNullOrWhiteSpace(LicenseUrl) => $"url: {LicenseUrl}",
        PackageLicenseTypes.Url => "url",
        PackageLicenseTypes.None => "missing license",
        _ => "unchecked"
    };
}

/// <summary>
/// Evaluates cached registry license metadata against Legal Spec v1.0.1:
/// - Precedence: Active LicenseExemption &gt; SPDX Redline Block &gt; Cross-Major / Adjacent License Flip &gt;
///   Cross-Major Exemption Boundary &gt; P1 File/URL/Weak-Copyleft Review Warning &gt; Permissive Allow.
/// - Security incident blocks (RuleCategory.Security) and static block rules are evaluated prior to this stage.
/// </summary>
public static class LicenseComplianceEvaluator
{
    public static LicenseComplianceAssessment Evaluate(
        string ecosystem,
        string packageName,
        string version,
        string source,
        IReadOnlyCollection<PackageLicenseSnapshot>? auditedPackageVersions,
        SpdxLicenseEvaluator spdxEvaluator,
        string policyProfile = PolicyProfileNames.MitOrB2B,
        IReadOnlyCollection<LicenseExemption>? exemptions = null,
        string? repository = null,
        DateTime? nowUtc = null)
    {
        if (auditedPackageVersions is null or { Count: 0 })
            return LicenseComplianceAssessment.Unchecked;

        var matchingPackageVersions = auditedPackageVersions
            .Where(v => v.LicenseCheckedAtUtc != null &&
                        string.Equals(v.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase) &&
                        BlockRulePolicy.MatchesExactPackageName(v.Name, packageName, ecosystem))
            .ToList();
        if (matchingPackageVersions.Count == 0)
            return LicenseComplianceAssessment.Unchecked;

        var target = matchingPackageVersions.FirstOrDefault(v =>
                         string.Equals(v.Version, version, StringComparison.OrdinalIgnoreCase) &&
                         string.Equals(v.Source, source, StringComparison.OrdinalIgnoreCase)) ??
                     matchingPackageVersions.FirstOrDefault(v =>
                         string.Equals(v.Version, version, StringComparison.OrdinalIgnoreCase));

        if (target == null)
            return LicenseComplianceAssessment.Unchecked;

        var now = nowUtc ?? DateTime.UtcNow;
        var effectiveProfile = PolicyProfileNames.IsValidRepositoryProfile(policyProfile)
            ? policyProfile
            : PolicyProfileNames.MitOrB2B;

        var rawResult = EvaluateRawMetadata(target, spdxEvaluator, effectiveProfile);

        // 1. Highest license-layer priority: exact active non-expired LicenseExemption
        var activeExemption = LicenseExemptionPolicy.FindActiveMatch(
            exemptions,
            repository,
            ecosystem,
            packageName,
            version,
            now);
        if (activeExemption != null)
        {
            return new LicenseComplianceAssessment(
                LicenseComplianceVerdict.Allowed,
                target.LicenseType,
                target.LicenseExpression,
                target.LicenseUrl,
                $"Allowed by active license exemption {activeExemption.ExemptionCode} ({activeExemption.ElectedLicense}).",
                AppliedExemption: activeExemption);
        }

        // Compute any risky license flip from strictly older audited versions of the same package
        var flip = DetectLicenseFlip(target, rawResult.Verdict, matchingPackageVersions, spdxEvaluator, effectiveProfile);

        // 2. Absolute SPDX redline or profile-blocked GPL -> P0 BLOCK
        if (rawResult.Verdict == SpdxVerdict.Block)
        {
            var reason = flip != null
                ? $"Blocked by SPDX license policy and {(flip.IsCrossMajor ? "cross-major " : string.Empty)}license flip ({flip.FromVersion} [{flip.FromLicenseDisplay}] -> {flip.ToVersion} [{flip.ToLicenseDisplay}]): {rawResult.Reason}"
                : $"Blocked by SPDX license policy ({target.DisplayLabel}): {rawResult.Reason}";
            return new LicenseComplianceAssessment(
                LicenseComplianceVerdict.Blocked,
                target.LicenseType,
                target.LicenseExpression,
                target.LicenseUrl,
                reason,
                Flip: flip);
        }

        // 3. Risky license flip (expression -> file/url/none, or permissive Allow -> Warn) -> P0 BLOCK
        if (flip != null)
        {
            var scopeLabel = flip.IsCrossMajor ? "cross-major license flip" : "license flip";
            var reason =
                $"Blocked by {scopeLabel}: {packageName} changed license from {flip.FromVersion} ({flip.FromLicenseDisplay}) " +
                $"to {flip.ToVersion} ({flip.ToLicenseDisplay}); legal review or structured exemption required.";
            return new LicenseComplianceAssessment(
                LicenseComplianceVerdict.Blocked,
                target.LicenseType,
                target.LicenseExpression,
                target.LicenseUrl,
                reason,
                Flip: flip);
        }

        // 4. Cross-major exemption boundary: target has non-SPDX/review-required license and exceeds a prior
        // bounded active exemption (e.g. SQLite 4.0.0 exceeding EX-2026-002 >=3.0.0 <4.0.0) -> P0 BLOCK
        if (rawResult.Verdict == SpdxVerdict.Warn)
        {
            var exceededExemption = FindExceededBoundedExemption(
                exemptions, repository, ecosystem, packageName, version, now);
            if (exceededExemption != null)
            {
                var boundaryFlip = new LicenseFlipInfo(
                    exceededExemption.VersionRange,
                    $"exempted ({exceededExemption.ExemptionCode}: {exceededExemption.ElectedLicense})",
                    target.Version,
                    target.DisplayLabel,
                    IsCrossMajor: true,
                    Kind: "exemption-major-boundary");
                return new LicenseComplianceAssessment(
                    LicenseComplianceVerdict.Blocked,
                    target.LicenseType,
                    target.LicenseExpression,
                    target.LicenseUrl,
                    $"Blocked by cross-major exemption boundary: {packageName}@{version} exceeds verified exemption " +
                    $"{exceededExemption.ExemptionCode} ({exceededExemption.VersionRange}) with unverified license ({target.DisplayLabel}); " +
                    "legal re-verification required.",
                    Flip: boundaryFlip);
            }

            // 5. Standard P1 WARN (<license type="file"> / SEE LICENSE IN * / legacy URL / empty / weak copyleft)
            return new LicenseComplianceAssessment(
                LicenseComplianceVerdict.ReviewRequired,
                target.LicenseType,
                target.LicenseExpression,
                target.LicenseUrl,
                $"P1 license review required ({target.DisplayLabel}): {rawResult.Reason}");
        }

        // 6. Permissive SPDX ALLOW
        return new LicenseComplianceAssessment(
            LicenseComplianceVerdict.Allowed,
            target.LicenseType,
            target.LicenseExpression,
            target.LicenseUrl,
            rawResult.Reason);
    }

    public static SpdxEvaluationResult EvaluateRawMetadata(
        PackageLicenseSnapshot snapshot,
        SpdxLicenseEvaluator spdxEvaluator,
        string policyProfile = PolicyProfileNames.MitOrB2B)
    {
        return snapshot.LicenseType switch
        {
            PackageLicenseTypes.Expression => spdxEvaluator.Evaluate(snapshot.LicenseExpression, policyProfile),
            PackageLicenseTypes.File => new SpdxEvaluationResult(
                SpdxVerdict.Warn,
                $"File-based license '{snapshot.LicenseExpression ?? "unspecified"}' requires manual verification and permissive_file_verified exemption."),
            PackageLicenseTypes.Url => new SpdxEvaluationResult(
                SpdxVerdict.Warn,
                $"Legacy license URL '{snapshot.LicenseUrl ?? "unspecified"}' without SPDX expression requires manual verification."),
            PackageLicenseTypes.None => new SpdxEvaluationResult(
                SpdxVerdict.Warn,
                "Package declares no license metadata; manual legal review required."),
            _ => spdxEvaluator.Evaluate(snapshot.LicenseExpression, policyProfile)
        };
    }

    private static LicenseFlipInfo? DetectLicenseFlip(
        PackageLicenseSnapshot target,
        SpdxVerdict targetVerdict,
        List<PackageLicenseSnapshot> allPackageVersions,
        SpdxLicenseEvaluator spdxEvaluator,
        string policyProfile)
    {
        // A permissive SPDX expression target never triggers a risky downgrade flip
        if (target.LicenseType == PackageLicenseTypes.Expression && targetVerdict == SpdxVerdict.Allow)
            return null;

        if (!OsvRangeMatcher.TryParseComparableVersion(target.Version, target.Ecosystem, out var targetParsed) ||
            targetParsed == null)
        {
            return null;
        }

        var olderCandidates = allPackageVersions
            .Where(v => !string.Equals(v.Version, target.Version, StringComparison.OrdinalIgnoreCase))
            .GroupBy(v => v.Version, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.FirstOrDefault(v => string.Equals(v.Source, target.Source, StringComparison.OrdinalIgnoreCase)) ?? g.First())
            .Select(v => (Snapshot: v, Parsed: OsvRangeMatcher.TryParseComparableVersion(v.Version, v.Ecosystem, out var p) ? p : null))
            .Where(x => x.Parsed != null && x.Parsed.CompareTo(targetParsed) < 0)
            .OrderByDescending(x => x.Parsed)
            .ToList();

        if (olderCandidates.Count == 0)
            return null;

        var prevMajor = olderCandidates.FirstOrDefault(x => x.Parsed!.Parts[0] < targetParsed.Parts[0]);
        var immediatePrev = olderCandidates[0];

        // 1. Prefer reporting a cross-major flip against the highest audited lower-major version
        if (prevMajor.Snapshot != null)
        {
            var majorFlip = CheckTransition(prevMajor.Snapshot, prevMajor.Parsed!, target, targetParsed, targetVerdict, spdxEvaluator, policyProfile);
            if (majorFlip != null)
                return majorFlip;
        }

        // 2. Check immediate predecessor
        if (immediatePrev.Snapshot != prevMajor.Snapshot)
        {
            var adjacentFlip = CheckTransition(immediatePrev.Snapshot, immediatePrev.Parsed!, target, targetParsed, targetVerdict, spdxEvaluator, policyProfile);
            if (adjacentFlip != null)
                return adjacentFlip;
        }

        // 3. Anti-evasion: even if an intermediate version (e.g. 2.8.0) already flipped to 'file',
        // subsequent versions (e.g. 2.8.2) must still detect the flip against the latest strictly older
        // permissive/expression version (e.g. 2.7.7 Apache-2.0) rather than silently passing as file -> file.
        foreach (var older in olderCandidates)
        {
            if (older.Snapshot == prevMajor.Snapshot || older.Snapshot == immediatePrev.Snapshot)
                continue;
            var historicalFlip = CheckTransition(older.Snapshot, older.Parsed!, target, targetParsed, targetVerdict, spdxEvaluator, policyProfile);
            if (historicalFlip != null)
                return historicalFlip;
        }

        return null;
    }

    private static LicenseFlipInfo? CheckTransition(
        PackageLicenseSnapshot previous,
        OsvRangeMatcher.ParsedPackageVersion previousParsed,
        PackageLicenseSnapshot target,
        OsvRangeMatcher.ParsedPackageVersion targetParsed,
        SpdxVerdict targetVerdict,
        SpdxLicenseEvaluator spdxEvaluator,
        string policyProfile)
    {
        var previousVerdict = EvaluateRawMetadata(previous, spdxEvaluator, policyProfile).Verdict;
        var isCrossMajor = targetParsed.Parts[0] > previousParsed.Parts[0];

        var previousWasExpression = previous.LicenseType == PackageLicenseTypes.Expression;
        var targetIsNonExpression = target.LicenseType is PackageLicenseTypes.File or PackageLicenseTypes.Url or PackageLicenseTypes.None;

        // Pattern 1: SPDX expression -> file/url/none (classic open-source-to-commercial rug-pull)
        if (previousWasExpression && targetIsNonExpression && previousVerdict != SpdxVerdict.Block)
        {
            return new LicenseFlipInfo(
                previous.Version,
                previous.DisplayLabel,
                target.Version,
                target.DisplayLabel,
                isCrossMajor,
                "expression-to-file");
        }

        // Pattern 2: Permissive Allow -> Warn or Block (e.g. MIT -> AGPL-3.0-only / GPL / LGPL / unknown)
        if (previousVerdict == SpdxVerdict.Allow && targetVerdict is SpdxVerdict.Warn or SpdxVerdict.Block)
        {
            return new LicenseFlipInfo(
                previous.Version,
                previous.DisplayLabel,
                target.Version,
                target.DisplayLabel,
                isCrossMajor,
                "permissive-to-non-permissive");
        }

        // Pattern 3: Warn -> Block (e.g. LGPL -> Polyform-NC / AGPL)
        if (previousVerdict == SpdxVerdict.Warn && targetVerdict == SpdxVerdict.Block)
        {
            return new LicenseFlipInfo(
                previous.Version,
                previous.DisplayLabel,
                target.Version,
                target.DisplayLabel,
                isCrossMajor,
                "warn-to-block");
        }

        return null;
    }

    private static LicenseExemption? FindExceededBoundedExemption(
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
        foreach (var exemption in exemptions)
        {
            if (!exemption.IsEffective(nowUtc))
                continue;
            if (!string.Equals(exemption.Ecosystem, ecosystem, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!BlockRulePolicy.MatchesExactPackageName(exemption.PackageName, packageName, ecosystem))
                continue;

            var scopeApplies =
                (exemption.Repository == "*" && exemption.ExemptionType == LicenseExemptionType.PermissiveFileVerified) ||
                (!string.IsNullOrEmpty(normalizedRepo) &&
                 string.Equals(exemption.Repository, normalizedRepo, StringComparison.OrdinalIgnoreCase));

            if (!scopeApplies)
                continue;

            if (VersionRangeMatcher.IsStrictlyAboveRange(exemption.VersionRange, version, ecosystem))
                return exemption;
        }

        return null;
    }
}
