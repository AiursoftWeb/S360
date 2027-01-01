using Aiursoft.S360.Authorization;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.SupplyChainViewModels;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.S360.Services.Resolution;
using Aiursoft.S360.Services.Vulnerability;
using Aiursoft.UiStack.Navigation;
using Aiursoft.WebTools.Attributes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Controllers;

[Authorize]
[LimitPerMin]
public class SupplyChainController(TemplateDbContext db, UserManager<User> users, TrustService trust,
    IConfiguration configuration, CatalogInventoryService inventory, IAuthorizationService authorization) : Controller
{
    [RenderInNavBar(NavGroupName = "Supply chain", NavGroupOrder = 10,
        CascadedLinksGroupName = "Compliance", CascadedLinksIcon = "shield-check", CascadedLinksOrder = 1,
        LinkText = "Projects", LinkOrder = 1)]
    public async Task<IActionResult> Index(string ecosystem = "all", string? query = null,
        string? lookupName = null, string? lookupVersion = null, string? lookupSource = null,
        string tab = "projects", string scope = "baseline", string filter = "all", string? project = null, int page = 1, int artifactPage = 1, string catalogView = "rules")
        => await VulnerabilityAuditSnapshot.ReadAsync(db, () => IndexSnapshotAsync(ecosystem, query,
            lookupName, lookupVersion, lookupSource, tab, scope, filter, project, page, artifactPage, catalogView));

    [RenderInNavBar(NavGroupName = "Supply chain", NavGroupOrder = 10,
        CascadedLinksGroupName = "Packages and rules", CascadedLinksIcon = "package-check", CascadedLinksOrder = 2,
        LinkText = "Rules & packages", LinkOrder = 1)]
    public IActionResult Rules() => RedirectToAction(nameof(Index), new { tab = "rules" });

    [Authorize(Policy = AppPermissionNames.CanReadSupplyChain)]
    public async Task<IActionResult> RuleDetails(int id)
        => await VulnerabilityAuditSnapshot.ReadAsync<IActionResult>(db, async () =>
        {
            var rule = await db.Rules.Where(r => r.Kind == RuleKind.Approval).AsNoTracking()
                .Include(r => r.Reviews).AsSplitQuery().SingleOrDefaultAsync(r => r.Id == id);
            if (rule == null) return NotFound();
            var exclusions = await db.Rules.Where(r => r.Kind == RuleKind.VulnerabilityExclusion).AsNoTracking()
                .Where(e => e.ParentRuleId == id).Include(e => e.Vulnerability)
                .OrderByDescending(e => e.RequestedAtUtc).ToListAsync();
            // Advisory ranges describe the pattern; concrete versions are assessed separately below.
            var advisories = await db.Vulnerabilities.AsNoTracking()
                .Where(v => v.Ecosystem == rule.Ecosystem && !v.Withdrawn).ToListAsync();
            var ranges = advisories.Where(v => rule.MatchesPackage(v.PackageName))
                .Select(v => new RuleAdvisoryRange(v, RuleVersionSpectrumBuilder.SafeIntersects(v.RawAffectedJson,
                    rule.Ecosystem, v.PackageName, rule.Version, rule.IncludePrerelease)))
                .Where(r => r.Intersection != RangeRisk.NotAffected)
                .OrderBy(r => r.Advisory.PackageName, StringComparer.Ordinal).ThenBy(r => r.Advisory.SourceId, StringComparer.Ordinal).ToList();
            var relationship = rule.IsLegacyTemplate ? null : await inventory.ReadPackageRelationshipAsync(rule.Ecosystem, rule.PackagePattern, rule.Source);
            var spectrum = await BuildPackageSpectrumAsync(rule.Ecosystem, rule.PackagePattern, rule.Source, rule, relationship, ranges, exclusions);
            return this.StackView(new RuleDetailsViewModel
            {
                Rule = rule,
                Relationship = relationship,
                Spectrum = spectrum,
                Exclusions = exclusions,
                AdvisoryRanges = ranges,
                DerivedRules = await db.Rules.Where(r => r.Kind == RuleKind.Approval).AsNoTracking().Where(r => r.LegacySourceRuleId == id)
                    .OrderBy(r => r.PackagePattern).ThenBy(r => r.Id).Take(101).ToListAsync()
            });
        });

    private async Task<IActionResult> IndexSnapshotAsync(string ecosystem, string? query,
        string? lookupName, string? lookupVersion, string? lookupSource, string tab, string scope,
        string filter, string? project, int page, int artifactPage, string catalogView)
    {
        if (catalogView is not ("rules" or "artifacts") || tab is not ("dependencies" or "projects" or "rules") ||
            ecosystem is not ("all" or "nuget" or "npm") || scope is not ("baseline" or "review" or "history") ||
            filter is not ("all" or "issues" or "pending" or "compliant" or "cve" or "risk-accepted") ||
            page is < 1 or > 10000 || artifactPage is < 1 or > 10000 || query?.Length > 214 || project?.Length > 750) return BadRequest();
        if (tab != "rules" && lookupName == null && lookupVersion == null && lookupSource == null)
        {
            var inventoryModel = new InventoryViewModel
            {
                Tab = tab,
                Scope = scope,
                Ecosystem = ecosystem,
                Filter = filter,
                Query = query?.Trim(),
                Project = string.IsNullOrWhiteSpace(project) ? null : project.Trim(),
                Page = page,
                CanRead = (await authorization.AuthorizeAsync(User, AppPermissionNames.CanReadSupplyChain)).Succeeded
            };
            if (inventoryModel.CanRead && tab == "projects" && inventoryModel.Project is { } repository &&
                !repository.Contains("//", StringComparison.Ordinal))
            {
                // Existing repository links resolve to explicit solution identities, never to a guessed csproj.
                var candidates = await db.BuildChecks.AsNoTracking()
                    .Where(c => c.Project != null && c.Project.StartsWith(repository + "//"))
                    .Select(c => new BuildCheck
                    {
                        Project = c.Project,
                        ContextJson = c.ContextJson,
                        RunId = c.RunId,
                        BatchIndex = c.BatchIndex,
                        BatchCount = c.BatchCount,
                        ScannedProjectCount = c.ScannedProjectCount,
                        Commit = c.Commit,
                        Pipeline = c.Pipeline,
                        GraphJson = c.GraphJson == null ? null : "[]"
                    }).ToListAsync();
                var solutions = candidates.GroupBy(c => c.RunId).Where(g => BuildCheckRun.IsComplete(g.ToList()))
                    .Where(g => BuildCheckRun.ReadContext(g.First().ContextJson) is { } context &&
                        context.Repository == repository && context.SolutionPath != null &&
                        BuildCheckRun.Purpose(g.First().ContextJson) == "baseline" &&
                        (ecosystem == "all" || context.Ecosystem == ecosystem || context.Ecosystem == null))
                    .Select(g => g.First().Project!).Distinct().ToList();
                if (solutions.Count == 1)
                    return RedirectToAction(nameof(Index), new { tab, scope, ecosystem, filter, project = solutions[0] });
                if (solutions.Count > 1)
                    return RedirectToAction(nameof(Index), new { tab, scope, ecosystem, filter, query = repository });
            }
            if (inventoryModel.CanRead) await inventory.PopulateAsync(inventoryModel);
            return this.StackView(new CatalogViewModel
            {
                Inventory = inventoryModel,
                PageTitle = inventoryModel is { Tab: "projects", Project: not null }
                    ? inventoryModel.Project.Replace("//", " · ", StringComparison.Ordinal) : "Dependency catalog"
            });
        }
        if (ecosystem == "all") ecosystem = "nuget";
        query = query?.Trim();
        if (query?.Length > 214) return BadRequest();
        if (lookupName != null && (!TrustPattern.IsValid(lookupName) || lookupName.Contains('*') ||
            string.IsNullOrWhiteSpace(lookupVersion) || lookupVersion.Contains('*') ||
            !TrustPattern.IsValidVersionPattern(lookupVersion) || string.IsNullOrWhiteSpace(lookupSource)))
            return BadRequest("Enter an exact package, version, and HTTPS source.");
        if (lookupName == null && (lookupVersion != null || lookupSource != null)) return BadRequest();
        if (lookupName != null)
        {
            try { lookupSource = TrustPattern.NormalizeSource(lookupSource!); }
            catch (ArgumentException) { return BadRequest("Invalid package source."); }
        }
        var allowedSources = AllowedPackageSources.ForEcosystem(configuration, ecosystem).ToArray();
        var now = DateTime.UtcNow;
        var allRules = await db.Rules.Where(r => r.Kind == RuleKind.Approval).AsNoTracking()
            .Where(r => r.Ecosystem == ecosystem && r.Status != RuleStatus.Pending).ToListAsync();
        var activeApprovedRules = allRules.Where(r => allowedSources.Contains(r.Source) &&
            !r.IsLegacyTemplate && r.Status == RuleStatus.Approved &&
            (r.ExpiresAtUtc == null || r.ExpiresAtUtc > now)).OrderBy(r => r.PackagePattern, StringComparer.Ordinal).ThenBy(r => r.Id).ToList();
        var audit = await db.VulnerabilitySyncStates.AsNoTracking()
            .Select(s => new { s.LastAttemptAtUtc, s.LastSuccessfulAttemptAtUtc, s.LastSuccessAtUtc, s.LastError }).FirstOrDefaultAsync();
        var auditStartedAtUtc = audit?.LastSuccessfulAttemptAtUtc;
        var completedAuditAtUtc = audit?.LastSuccessAtUtc;
        var auditStatus = completedAuditAtUtc == null || auditStartedAtUtc == null
            ? CatalogAuditStatus.Missing
            : completedAuditAtUtc <= now.AddHours(-12)
                ? CatalogAuditStatus.Stale
                : CatalogAuditStatus.Current;
        var artifactQuery = db.PackageVersions.AsNoTracking().Where(a => a.Ecosystem == ecosystem &&
            allowedSources.Contains(a.Source));
        if (!string.IsNullOrEmpty(query)) artifactQuery = artifactQuery.Where(a => a.Name.Contains(query));
        var blocks = await db.Rules.Where(r => r.Kind == RuleKind.Block).AsNoTracking().Where(b => b.Ecosystem == ecosystem && b.Status == RuleStatus.Approved).ToListAsync();
        var observed = (await artifactQuery.OrderBy(a => a.Name).ThenBy(a => a.Id).ToListAsync())
            .DistinctBy(a => TrustService.Identity(a.Ecosystem, a.Name, a.Version, a.Source)).ToList();
        var decisions = await trust.AssessAsync(observed.Select(a => new Dependency
        { Ecosystem = a.Ecosystem, Name = a.Name, Version = a.Version, Source = a.Source }));
        var available = new List<CatalogArtifactRow>();
        foreach (var (artifact, decision) in observed.Zip(decisions))
        {
            if (!decision.Trusted) continue;
            var authorizingRule = allRules.FirstOrDefault(r => r.Id == decision.RuleId);
            if (authorizingRule == null) continue;
            available.Add(new CatalogArtifactRow(artifact, authorizingRule));
        }
        var selectedCatalogRules = activeApprovedRules.Where(r => (string.IsNullOrEmpty(query) || r.MatchesPackage(query) ||
             r.PackagePattern.Contains(query, StringComparison.OrdinalIgnoreCase))).ToList();
        var packages = selectedCatalogRules.GroupBy(r => (r.Ecosystem, Name: r.Ecosystem == "nuget" ? r.PackagePattern.ToLowerInvariant() : r.PackagePattern, r.Source))
            .Select(g => g.ToList()).ToList();
        page = Math.Min(page, Math.Max(1, (packages.Count + 49) / 50));
        artifactPage = Math.Min(artifactPage, Math.Max(1, (available.Count + 49) / 50));
        var model = new CatalogViewModel
        {
            CatalogView = catalogView,
            Page = page,
            TotalRules = packages.Count,
            ArtifactPage = artifactPage,
            TotalArtifacts = available.Count,
            Ecosystem = ecosystem,
            AllowedSources = allowedSources.ToList(),
            Query = query,
            LookupName = lookupName,
            LookupVersion = lookupVersion,
            LookupSource = lookupSource,
            AuditStatus = auditStatus,
            LatestAuditFailed = VulnerabilityAuditFreshness.HasFailedLatestAttempt(
                audit?.LastAttemptAtUtc, completedAuditAtUtc, audit?.LastError),
            Rules = packages.Skip((page - 1) * 50).Take(50).SelectMany(g => g).ToList(),
            LegacyRuleCount = allRules.Count(r => r.IsLegacyTemplate),
            Artifacts = available.Skip((artifactPage - 1) * 50).Take(50).ToList()
        };
        foreach (var rule in model.Rules.Where(r => !r.PackagePattern.Contains('*') &&
                     !r.Version.Contains('*')))
        {
            var block = BlockRulePolicy.Match(blocks, rule.Ecosystem, rule.PackagePattern, rule.Version);
            if (block != null)
                model.BlockedRuleReasons[rule.Id] = BlockRulePolicy.Explain(block,
                    rule.PackagePattern, rule.Version, rule.PackagePattern);
        }
        if (model.Rules.Count > 0)
        {
            var pageRuleIds = model.Rules.Select(r => r.Id).Distinct().ToArray();
            var pagePackageNames = model.Rules
                .Where(r => !r.IsLegacyTemplate)
                .Select(r => ecosystem == "nuget" ? r.PackagePattern.ToLowerInvariant() : r.PackagePattern)
                .Distinct().ToArray();
            var exclusionCounts = await db.Rules.AsNoTracking()
                .Where(r => r.Kind == RuleKind.VulnerabilityExclusion && r.ParentRuleId.HasValue &&
                    pageRuleIds.Contains(r.ParentRuleId.Value) && r.Vulnerability != null && !r.Vulnerability.Withdrawn)
                .GroupBy(r => r.ParentRuleId!.Value)
                .Select(g => new { RuleId = g.Key, Count = g.Count() })
                .ToDictionaryAsync(x => x.RuleId, x => x.Count);
            var pageAdvisories = pagePackageNames.Length == 0 ? [] :
                await db.Vulnerabilities.AsNoTracking()
                    .Where(v => v.Ecosystem == ecosystem && !v.Withdrawn &&
                        (ecosystem == "nuget"
                            ? pagePackageNames.Contains(v.PackageName.ToLower())
                            : pagePackageNames.Contains(v.PackageName)))
                    .ToListAsync();
            model.RuleSignals = RuleVersionSpectrumBuilder.BuildRuleListSignals(
                model.Rules, blocks, exclusionCounts, pageAdvisories, now);
        }
        if (lookupName != null)
        {
            var selectedName = lookupName;
            var selectedVersion = lookupVersion!;
            var selectedSource = lookupSource!;
            var block = BlockRulePolicy.Match(blocks, ecosystem, selectedName, selectedVersion);
            if (block != null)
            {
                model.LookupStatus = "Blocked";
                model.LookupReason = $"{block.PackagePattern}: {block.Justification}";
            }
            else if (!allowedSources.Contains(selectedSource))
            {
                model.LookupStatus = "Source not permitted";
                model.LookupReason = "This package registry is no longer configured for S360 checks.";
            }
            else
            {
                var decision = (await trust.AssessAsync([new Dependency
                {
                    Ecosystem = ecosystem, Name = selectedName, Version = selectedVersion, Source = selectedSource
                }])).Single();
                model.LookupStatus = decision.Trusted ? "Allowed" :
                    decision.PendingVerification ? "Vulnerability data unavailable" : "Not allowed";
                model.LookupReason = decision.Reason;
            }
        }

        return this.StackView(model);
    }

    [HttpGet]
    public async Task<IActionResult> Details(int id)
        => await VulnerabilityAuditSnapshot.ReadAsync(db, () => DetailsSnapshotAsync(id));

    private async Task<IActionResult> DetailsSnapshotAsync(int id)
    {
        if (id < 1) return BadRequest();
        var artifact = await db.PackageVersions.AsNoTracking().SingleOrDefaultAsync(a => a.Id == id);
        if (artifact == null) return NotFound();
        if (!AllowedPackageSources.Contains(configuration, artifact.Ecosystem, artifact.Source)) return NotFound();
        var decision = (await trust.AssessAsync([new Dependency
        {
            Ecosystem = artifact.Ecosystem, Name = artifact.Name, Version = artifact.Version,
            Source = artifact.Source
        }])).Single();
        if (!decision.Trusted || decision.RuleId == null) return NotFound();
        var rule = await db.Rules.Where(r => r.Kind == RuleKind.Approval).AsNoTracking().Include(r => r.Reviews)
            .SingleOrDefaultAsync(r => r.Id == decision.RuleId);
        if (rule == null) return NotFound();

        return this.StackView(new CatalogArtifactDetailsViewModel
        {
            Artifact = artifact,
            Rule = rule,
            LatestApproval = rule.Reviews.Where(r => r.Decision == RuleStatus.Approved)
                .OrderByDescending(r => r.ReviewedAtUtc).FirstOrDefault()
        });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [RenderInNavBar(NavGroupName = "Supply chain", NavGroupOrder = 10,
        CascadedLinksGroupName = "Packages and rules", CascadedLinksIcon = "package-check", CascadedLinksOrder = 2,
        LinkText = "Blocklist", LinkOrder = 2)]
    public async Task<IActionResult> Blocklist(string ecosystem = "nuget", int page = 1)
    {
        if (ecosystem is not ("nuget" or "npm" or "pypi") || page is < 1 or > 10000) return BadRequest();
        var query = db.Rules.Where(r => r.Kind == RuleKind.Block).AsNoTracking().Where(b => b.Ecosystem == ecosystem);
        var total = await query.CountAsync();
        page = Math.Min(page, Math.Max(1, (total + 49) / 50));
        var rules = await query.Include(b => b.Reviews)
            .OrderByDescending(b => b.Status == RuleStatus.Approved).ThenByDescending(b => b.RequestedAtUtc).ThenByDescending(b => b.Id)
            .Skip((page - 1) * 50).Take(50).ToListAsync();
        var artifacts = await db.PackageVersions.AsNoTracking().Where(a => a.Ecosystem == ecosystem)
            .OrderByDescending(a => a.Id).Select(a => new { a.Id, a.Name, a.Version })
            .Take(5001).ToListAsync();
        var applicationPackages = await db.ApplicationPackages.AsNoTracking()
            .Where(p => p.PackageVersion.Ecosystem == ecosystem)
            .OrderByDescending(p => p.Id)
            .Select(p => new { p.ApplicationId, p.PackageVersionId }).Take(5001).ToListAsync();
        var checkDependencies = await db.BuildCheckDependencies.AsNoTracking()
            .Where(d => d.Ecosystem == ecosystem).OrderByDescending(d => d.Id)
            .Select(d => new { d.Name, d.Version, d.BuildCheck.RunId })
            .Take(5001).ToListAsync();
        var model = new BlocklistViewModel
        {
            Ecosystem = ecosystem,
            Rules = rules,
            Page = page,
            Total = total,
            PreviewLimited = artifacts.Count > 5000 || applicationPackages.Count > 5000 ||
                checkDependencies.Count > 5000
        };
        foreach (var rule in model.Rules.Where(r => r.Status == RuleStatus.Approved))
        {
            var affected = artifacts.Take(5000).Where(a =>
                BlockRulePolicy.MatchesPackage(rule.PackagePattern, a.Name, ecosystem) &&
                BlockRulePolicy.MatchesVersion(rule.Version, a.Version, ecosystem)).ToList();
            var affectedIds = affected.Select(a => a.Id).ToHashSet();
            model.Impacts[rule.Id] = new BlockRuleImpact(
                affected.Count,
                applicationPackages.Take(5000).Where(p => affectedIds.Contains(p.PackageVersionId))
                    .Select(p => p.ApplicationId).Distinct().Count(),
                checkDependencies.Take(5000).Where(d =>
                    BlockRulePolicy.MatchesPackage(rule.PackagePattern, d.Name, ecosystem) &&
                    BlockRulePolicy.MatchesVersion(rule.Version, d.Version, ecosystem))
                    .Select(d => d.RunId).Distinct().Count(),
                affected.Select(a => $"{a.Name}@{a.Version}").Distinct().Take(5).ToList());
        }
        return this.StackView(model);
    }

    [Authorize(Policy = AppPermissionNames.CanManageTrustRules)]
    [HttpGet]
    public async Task<IActionResult> MigrateLegacyRules([FromServices] LegacyRuleMigration migration) =>
        this.StackView(new LegacyMigrationViewModel { Plan = await migration.PreviewAsync() });

    [Authorize(Policy = AppPermissionNames.CanManageTrustRules)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> MigrateLegacyRules(string fingerprint, string[] selections, string reason,
        [FromServices] LegacyRuleMigration migration)
    {
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        try { await migration.ApplyAsync(fingerprint, selections, user, reason); }
        catch (ArgumentException ex) { return BadRequest(ex.Message); }
        catch (InvalidOperationException ex) { return Conflict(ex.Message); }
        return RedirectToAction(nameof(Index), new { tab = "rules" });
    }

    [Authorize(Policy = AppPermissionNames.CanReadSupplyChain)]
    [HttpGet]
    public async Task<IActionResult> PackageDetails(int ruleId, int page = 1)
        => await VulnerabilityAuditSnapshot.ReadAsync(db, () => PackageDetailsSnapshotAsync(ruleId, page));

    private async Task<IActionResult> PackageDetailsSnapshotAsync(int ruleId, int page)
    {
        if (page is < 1 or > 10000) return BadRequest();
        var policy = await db.Rules.AsNoTracking().SingleOrDefaultAsync(p => p.Id == ruleId && p.Kind == RuleKind.Approval);
        if (policy == null) return NotFound();
        var grants = db.Rules.Where(r => r.Kind == RuleKind.Approval).AsNoTracking().Where(r => r.Ecosystem == policy.Ecosystem && r.Source == policy.Source);
        grants = policy.Ecosystem == "nuget"
            ? grants.Where(r => r.PackagePattern.ToLower() == policy.PackagePattern.ToLower())
            : grants.Where(r => r.PackagePattern == policy.PackagePattern);
        var total = await grants.CountAsync();
        page = Math.Min(page, Math.Max(1, (total + 49) / 50));
        var recordedUses = db.BuildCheckDependencies.AsNoTracking().Where(d => d.Ecosystem == policy.Ecosystem &&
            d.Source == policy.Source);
        recordedUses = policy.Ecosystem == "nuget"
            ? recordedUses.Where(d => d.Name.ToLower() == policy.PackagePattern.ToLower())
            : recordedUses.Where(d => d.Name == policy.PackagePattern);
        var projects = await recordedUses.Where(d => d.BuildCheck.Project != null)
            .Select(d => d.BuildCheck.Project!).Distinct().OrderBy(name => name).Take(51).ToListAsync();
        var relationship = policy.IsLegacyTemplate ? null : await inventory.ReadPackageRelationshipAsync(policy.Ecosystem, policy.PackagePattern, policy.Source);
        var spectrum = await BuildPackageSpectrumAsync(policy.Ecosystem, policy.PackagePattern, policy.Source, null, relationship);
        return this.StackView(new PackagePolicyViewModel
        {
            Policy = policy,
            Relationship = relationship,
            Spectrum = spectrum,
            Grants = await grants.OrderBy(r => r.Version).ThenBy(r => r.Id)
                .Skip((page - 1) * 50).Take(50).ToListAsync(),
            Page = page,
            Total = total,
            RecordedProjects = projects.Take(50).ToList(),
            ProjectsLimited = projects.Count > 50
        });
    }

    private async Task<RuleVersionSpectrumViewModel?> BuildPackageSpectrumAsync(
        string ecosystem,
        string packageName,
        string source,
        PackageRule? focusedRule,
        PackageRelationshipViewModel? relationship,
        IReadOnlyCollection<RuleAdvisoryRange>? precomputedAdvisoryRanges = null,
        IReadOnlyCollection<PackageRule>? precomputedFocusedExclusions = null)
    {
        if (focusedRule?.IsLegacyTemplate == true || packageName.Contains('*')) return null;
        var now = DateTime.UtcNow;
        var approvals = (relationship?.Rules ?? [])
            .Concat(focusedRule != null ? [focusedRule] : [])
            .DistinctBy(r => r.Id)
            .ToList();
        var approvalIds = approvals.Select(r => r.Id).ToArray();
        var blocks = await db.Rules.AsNoTracking()
            .Where(r => r.Kind == RuleKind.Block && r.Status == RuleStatus.Approved && r.Ecosystem == ecosystem)
            .ToListAsync();
        var exclusions = approvalIds.Length == 0
            ? (precomputedFocusedExclusions?.ToList() ?? [])
            : await db.Rules.AsNoTracking()
                .Where(r => r.Kind == RuleKind.VulnerabilityExclusion && r.ParentRuleId.HasValue &&
                    approvalIds.Contains(r.ParentRuleId.Value))
                .Include(r => r.Vulnerability)
                .OrderByDescending(r => r.RequestedAtUtc)
                .ToListAsync();
        var normalizedName = ecosystem == "nuget" ? packageName.ToLowerInvariant() : packageName;
        var riskAcceptances = await db.Rules.AsNoTracking()
            .Where(r => r.Kind == RuleKind.RiskAcceptance && r.Status == RuleStatus.Approved &&
                r.ExpiresAtUtc > now && r.Ecosystem == ecosystem && r.Source == source &&
                (ecosystem == "nuget" ? r.PackagePattern.ToLower() == normalizedName : r.PackagePattern == packageName))
            .Include(r => r.Vulnerability)
            .OrderBy(r => r.ExpiresAtUtc)
            .ToListAsync();

        IReadOnlyCollection<RuleAdvisoryRange> advisoryRanges;
        if (precomputedAdvisoryRanges != null)
        {
            advisoryRanges = precomputedAdvisoryRanges;
        }
        else
        {
            var advisories = await db.Vulnerabilities.AsNoTracking()
                .Where(v => v.Ecosystem == ecosystem && !v.Withdrawn &&
                    (ecosystem == "nuget" ? v.PackageName.ToLower() == normalizedName : v.PackageName == packageName))
                .ToListAsync();
            var scopeRules = approvals
                .Where(r => r.Status == RuleStatus.Approved && !r.IsLegacyTemplate &&
                    (r.ExpiresAtUtc == null || r.ExpiresAtUtc > now))
                .ToList();
            if (scopeRules.Count == 0)
                scopeRules = approvals.Where(r => !r.IsLegacyTemplate).ToList();

            var computed = new List<RuleAdvisoryRange>();
            foreach (var advisory in advisories)
            {
                var worst = RangeRisk.NotAffected;
                foreach (var scopeRule in scopeRules)
                {
                    var risk = RuleVersionSpectrumBuilder.SafeIntersects(advisory.RawAffectedJson, ecosystem,
                        advisory.PackageName, scopeRule.Version, scopeRule.IncludePrerelease);
                    if (risk == RangeRisk.Affected) { worst = RangeRisk.Affected; break; }
                    if (risk == RangeRisk.Unknown) worst = RangeRisk.Unknown;
                }
                if (worst != RangeRisk.NotAffected)
                    computed.Add(new RuleAdvisoryRange(advisory, worst));
            }
            advisoryRanges = computed;
        }

        return RuleVersionSpectrumBuilder.Build(
            ecosystem,
            packageName,
            source,
            focusedRule,
            approvals,
            blocks,
            exclusions,
            advisoryRanges,
            riskAcceptances,
            relationship,
            now);
    }

    [Authorize(Policy = AppPermissionNames.CanManageTrustRules)]
    [HttpGet]
    public async Task<IActionResult> PreviewRule(string ecosystem, string packagePattern, string version,
        string source, bool includePrerelease = false)
    {
        if (ecosystem is not ("nuget" or "npm") || !TrustService.IsValidPackageName(ecosystem, packagePattern) ||
            !TrustPattern.IsValidVersionPattern(version)) return BadRequest();
        string normalizedSource;
        try { normalizedSource = TrustPattern.NormalizeSource(source); }
        catch (ArgumentException) { return BadRequest("Source must be an HTTPS URL."); }
        if (!AllowedPackageSources.Contains(configuration, ecosystem, normalizedSource))
            return BadRequest("Package source is not permitted for trust rules.");

        var versionPrefix = version.EndsWith(".*", StringComparison.Ordinal) ? version[..^1] : version;
        var candidates = db.PackageVersions.AsNoTracking()
            .Where(a => a.Ecosystem == ecosystem && a.Source == normalizedSource);
        candidates = ecosystem == "nuget"
            ? candidates.Where(a => a.Name.ToLower() == packagePattern.ToLower())
            : candidates.Where(a => a.Name == packagePattern);
        if (version != "*")
            candidates = version.EndsWith(".*", StringComparison.Ordinal)
                ? candidates.Where(a => a.Version.StartsWith(versionPrefix))
                : candidates.Where(a => a.Version == version);
        var known = await candidates.Select(a => new { a.Name, a.Version })
            .Distinct().OrderBy(a => a.Name).ThenBy(a => a.Version).Take(1001).ToListAsync();
        var matches = known.Where(a => TrustPattern.Matches(packagePattern, a.Name, ecosystem) &&
            TrustPattern.VersionMatches(version, a.Version, ecosystem, includePrerelease))
            .Select(a => new RulePreviewMatch(a.Name, a.Version)).ToList();
        return this.StackView(new RulePreviewViewModel
        {
            Ecosystem = ecosystem,
            PackagePattern = packagePattern,
            Version = version,
            Source = normalizedSource,
            IncludePrerelease = includePrerelease,
            Matches = matches.Take(30).ToList(),
            CandidateLimitReached = known.Count > 1000,
            ResultLimitReached = matches.Count > 30
        });
    }

    [Authorize(Policy = AppPermissionNames.CanManageTrustRules)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> AddRule(string ecosystem, string packagePattern,
        string version, string source, string? justification, DateTime expiresAtUtc, bool includePrerelease = false)
    {
        expiresAtUtc = UtcExpiry.Normalize(expiresAtUtc);
        if (ecosystem is not ("nuget" or "npm") || !TrustService.IsValidPackageName(ecosystem, packagePattern) ||
            !TrustPattern.IsValidVersionPattern(version) || justification?.Length is not (>= 10 and <= 2000) ||
            expiresAtUtc <= DateTime.UtcNow || expiresAtUtc > DateTime.UtcNow.AddYears(2)) return BadRequest();
        string normalized;
        try { normalized = TrustPattern.NormalizeSource(source); }
        catch (ArgumentException) { return BadRequest("Source must be an HTTPS URL."); }
        if (!AllowedPackageSources.Contains(configuration, ecosystem, normalized))
            return BadRequest("Package source is not permitted for trust rules.");
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        var rule = new PackageRule
        {
            ApplicationId = null,
            Ecosystem = ecosystem,
            PackagePattern = packagePattern,
            Version = version,
            Source = normalized,
            IncludePrerelease = includePrerelease,
            Justification = justification,
            RequestedByUserId = user,
            ExpiresAtUtc = expiresAtUtc,
            Status = RuleStatus.Approved
        };
        db.RuleChanges.Add(new RuleChange
        {
            RuleId = rule.Id,
            Rule = rule,
            Decision = RuleStatus.Approved,
            ReviewerId = user,
            Reason = justification,
            ExpiresAtUtc = expiresAtUtc
        });
        db.Rules.Add(rule);
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Index), new { ecosystem, tab = "rules" });
    }

    [Authorize(Policy = AppPermissionNames.CanManageTrustRules)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> RevokeRule(int id, string reason)
    {
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 2000) return BadRequest();
        var rule = await db.Rules.Where(r => r.Kind == RuleKind.Approval).SingleOrDefaultAsync(r => r.Id == id);
        if (rule == null) return NotFound();
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        rule.Status = RuleStatus.Revoked;
        db.RuleChanges.Add(new RuleChange
        {
            RuleId = id,
            Decision = RuleStatus.Revoked,
            ReviewerId = user,
            Reason = reason
        });
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Index), new { rule.Ecosystem, tab = "rules" });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> AddBlock(
        string ecosystem,
        string packagePattern,
        string version,
        string? reason,
        RuleCategory ruleCategory = RuleCategory.Security,
        string? policyProfiles = null)
    {
        var normalizedProfiles = string.IsNullOrWhiteSpace(policyProfiles)
            ? PolicyProfileNames.All
            : policyProfiles.Trim().ToLowerInvariant();
        if (!ModelState.IsValid || ecosystem is not ("nuget" or "npm" or "pypi") || !TrustPattern.IsValid(packagePattern) ||
            !VersionRangeMatcher.IsValidRangeOrPattern(version, ecosystem) ||
            !Enum.IsDefined(ruleCategory) ||
            !PolicyProfileNames.IsValidPolicyProfilesList(normalizedProfiles) ||
            reason?.Length is not (>= 10 and <= 2000)) return BadRequest();
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        var block = new PackageRule
        {
            Kind = RuleKind.Block,
            Status = RuleStatus.Approved,
            Ecosystem = ecosystem,
            PackagePattern = packagePattern,
            Version = version.Trim(),
            Justification = reason,
            RequestedByUserId = user,
            RuleCategory = ruleCategory,
            PolicyProfiles = PolicyProfileNames.NormalizePolicyProfiles(normalizedProfiles.Split(','))
        };
        db.RuleChanges.Add(new RuleChange
        {
            RuleId = block.Id,
            Rule = block,
            ReviewerId = user,
            Reason = "Created: " + reason
        });
        db.Rules.Add(block);
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Blocklist), new { ecosystem });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> EditBlock(
        int id,
        string packagePattern,
        string version,
        string reason,
        string changeReason,
        RuleCategory? ruleCategory = null,
        string? policyProfiles = null)
    {
        var block = await db.Rules.Where(r => r.Kind == RuleKind.Block).SingleOrDefaultAsync(r => r.Id == id);
        if (block == null) return NotFound();
        if (block.Status != RuleStatus.Approved) return BadRequest("Disabled block rules cannot be edited.");
        var normalizedProfiles = string.IsNullOrWhiteSpace(policyProfiles)
            ? block.PolicyProfiles
            : policyProfiles.Trim().ToLowerInvariant();
        if (!ModelState.IsValid || !TrustPattern.IsValid(packagePattern) || !VersionRangeMatcher.IsValidRangeOrPattern(version, block.Ecosystem) ||
            (ruleCategory.HasValue && !Enum.IsDefined(ruleCategory.Value)) ||
            !PolicyProfileNames.IsValidPolicyProfilesList(normalizedProfiles) ||
            string.IsNullOrWhiteSpace(reason) || reason.Length > 2000 ||
            string.IsNullOrWhiteSpace(changeReason) || changeReason.Length > 1000) return BadRequest();
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        var nextCategory = ruleCategory ?? block.RuleCategory;
        var nextProfiles = PolicyProfileNames.NormalizePolicyProfiles(normalizedProfiles.Split(','));
        var description = $"Reason: {changeReason.Trim()}. Changed {block.PackagePattern} @ {block.Version} " +
                          $"[{block.RuleCategory}, {block.PolicyProfiles}] ({block.Justification}) to " +
                          $"{packagePattern} @ {version.Trim()} [{nextCategory}, {nextProfiles}] ({reason}).";
        db.RuleChanges.Add(new RuleChange
        {
            RuleId = id,
            ReviewerId = user,
            Reason = description
        });
        block.PackagePattern = packagePattern;
        block.Version = version.Trim();
        block.Justification = reason;
        block.RuleCategory = nextCategory;
        block.PolicyProfiles = nextProfiles;
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Blocklist), new { block.Ecosystem });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> DisableBlock(int id, string reason)
    {
        if (string.IsNullOrWhiteSpace(reason) || reason.Length > 2000) return BadRequest();
        var block = await db.Rules.Where(r => r.Kind == RuleKind.Block).SingleOrDefaultAsync(r => r.Id == id);
        if (block == null) return NotFound();
        var user = users.GetUserId(User);
        if (user == null) return Unauthorized();
        block.Status = RuleStatus.Revoked;
        db.RuleChanges.Add(new RuleChange
        {
            RuleId = id,
            ReviewerId = user,
            Reason = "Disabled: " + reason
        });
        await db.SaveChangesAsync();
        return RedirectToAction(nameof(Blocklist), new { block.Ecosystem });
    }
}
