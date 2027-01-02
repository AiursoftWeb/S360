using Aiursoft.Scanner.Abstractions;
using Aiursoft.S360.Entities;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Services.Licensing;

public sealed class LicenseAuditAlertItem
{
    public required string Ecosystem { get; init; }
    public required string PackageName { get; init; }
    public required string Version { get; init; }
    public string? LicenseUrl { get; init; }
    public required string DisplayLabel { get; init; }
    public required string Reason { get; init; }
    public LicenseFlipInfo? Flip { get; init; }
}

public sealed record LicenseAuditOverview(
    int AuditedPackageVersionCount,
    int UncheckedPackageVersionCount,
    List<LicenseAuditAlertItem> BlockedFindings,
    List<LicenseAuditAlertItem> ReviewRequiredFindings);

/// <summary>
/// Summarizes audited PackageVersion license metadata for the License Governance and Alert Monitoring views,
/// surfacing P0 SPDX/License-Flip findings and P1 file/url/weak-copyleft review items.
/// </summary>
public sealed class LicenseGovernanceOverviewService(TemplateDbContext db) : IScopedDependency
{
    public async Task<LicenseAuditOverview> BuildAsync(CancellationToken cancellationToken = default)
    {
        var now = DateTime.UtcNow;
        var uncheckedCount = await db.PackageVersions.AsNoTracking()
            .CountAsync(v => (v.Ecosystem == "nuget" || v.Ecosystem == "npm") && v.LicenseCheckedAtUtc == null, cancellationToken);

        var auditedRows = await db.PackageVersions.AsNoTracking()
            .Where(v => v.LicenseCheckedAtUtc != null)
            .OrderBy(v => v.Ecosystem)
            .ThenBy(v => v.Name)
            .ThenBy(v => v.Version)
            .ToListAsync(cancellationToken);

        if (auditedRows.Count == 0)
            return new LicenseAuditOverview(0, uncheckedCount, [], []);

        var snapshots = auditedRows.Select(v => new PackageLicenseSnapshot(
            v.Ecosystem, v.Name, v.Version, v.Source,
            v.LicenseType, v.LicenseExpression, v.LicenseUrl, v.LicenseCheckedAtUtc)).ToList();

        var blocks = await db.Rules.AsNoTracking()
            .Where(r => r.Kind == RuleKind.Block && r.Status == RuleStatus.Approved)
            .ToListAsync(cancellationToken);

        var exemptions = await db.LicenseExemptions.AsNoTracking()
            .Where(e => e.Status == LicenseExemptionStatus.Active && e.ExpiresAtUtc > now)
            .ToListAsync(cancellationToken);

        var evaluator = SpdxLicenseEvaluator.BuiltIn;
        var byPackage = snapshots
            .GroupBy(s => (s.Ecosystem.ToLowerInvariant(), Key: s.Ecosystem == "nuget" ? s.Name.ToLowerInvariant() : s.Name))
            .ToDictionary(g => g.Key, g => g.ToList());

        var blockedFindings = new List<LicenseAuditAlertItem>();
        var reviewFindings = new List<LicenseAuditAlertItem>();

        foreach (var row in snapshots)
        {
            var pkgKey = (row.Ecosystem.ToLowerInvariant(), row.Ecosystem == "nuget" ? row.Name.ToLowerInvariant() : row.Name);
            var siblings = byPackage[pkgKey];

            var staticBlock = BlockRulePolicy.Match(
                blocks, row.Ecosystem, row.Name, row.Version,
                PolicyProfileNames.MitOrB2B, exemptions, repository: null, nowUtc: now);

            var assessment = LicenseComplianceEvaluator.Evaluate(
                row.Ecosystem, row.Name, row.Version, row.Source,
                siblings, evaluator, PolicyProfileNames.MitOrB2B, exemptions, repository: null, nowUtc: now);

            if (staticBlock != null && staticBlock.RuleCategory != RuleCategory.Security)
            {
                blockedFindings.Add(new LicenseAuditAlertItem
                {
                    Ecosystem = row.Ecosystem,
                    PackageName = row.Name,
                    Version = row.Version,
                    LicenseUrl = row.LicenseUrl,
                    DisplayLabel = row.DisplayLabel,
                    Reason = BlockRulePolicy.Explain(staticBlock, row.Name, row.Version),
                    Flip = assessment.Flip
                });
                continue;
            }

            if (assessment.Verdict == LicenseComplianceVerdict.Blocked)
            {
                blockedFindings.Add(new LicenseAuditAlertItem
                {
                    Ecosystem = row.Ecosystem,
                    PackageName = row.Name,
                    Version = row.Version,
                    LicenseUrl = row.LicenseUrl,
                    DisplayLabel = row.DisplayLabel,
                    Reason = assessment.Reason,
                    Flip = assessment.Flip
                });
            }
            else if (assessment.Verdict == LicenseComplianceVerdict.ReviewRequired)
            {
                reviewFindings.Add(new LicenseAuditAlertItem
                {
                    Ecosystem = row.Ecosystem,
                    PackageName = row.Name,
                    Version = row.Version,
                    LicenseUrl = row.LicenseUrl,
                    DisplayLabel = row.DisplayLabel,
                    Reason = assessment.Reason,
                    Flip = assessment.Flip
                });
            }
        }

        return new LicenseAuditOverview(
            auditedRows.Count,
            uncheckedCount,
            blockedFindings,
            reviewFindings);
    }
}
