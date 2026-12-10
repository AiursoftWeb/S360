using System.Globalization;
using System.Text.Json;
using Aiursoft.AlertCenter.SDK.Models;
using Aiursoft.S360.Configuration;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.SupplyChainViewModels;
using Aiursoft.S360.Services.Vulnerability;
using Microsoft.EntityFrameworkCore;
using Newtonsoft.Json.Linq;

namespace Aiursoft.S360.Services.AlertMonitoring;

public sealed class BaselineMonitoringService(TemplateDbContext db, CatalogInventoryService inventory,
    AlertCenterSettingsProvider settingsProvider, IBaselineIncidentClient client, BaselineMonitorState state,
    ILogger<BaselineMonitoringService> logger, IBaselineLifecycle lifecycle, BaselineReviewControls reviewControls)
{
    public const string Source = "S360.ProductionBaseline";
    public const string InitialSeverity = "sev4";
    public const string ElevatedSeverity = "sev3";
    public const string EscalatedSeverity = "sev2";
    public static readonly TimeSpan ElevateAfter = TimeSpan.FromHours(24);
    public static readonly TimeSpan HighEscalateAfter = TimeSpan.FromHours(24);
    public static readonly TimeSpan EscalateAfter = TimeSpan.FromDays(3);

    public Task<BaselinePreview> PreviewAsync() => VulnerabilityAuditSnapshot.ReadAsync(db, async () =>
    {
        var stopped = await reviewControls.ReadStoppedAsync();
        var projects = await inventory.ReadBaselineProjectsAsync(stopped);
        var audit = await db.VulnerabilitySyncStates.AsNoTracking().FirstOrDefaultAsync();
        var fresh = audit?.LastSuccessAtUtc > DateTime.UtcNow.AddHours(-12) &&
            !VulnerabilityAuditFreshness.HasFailedLatestAttempt(audit.LastAttemptAtUtc, audit.LastSuccessAtUtc, audit.LastError);
        var current = projects.GroupBy(p => BaselineReviewControls.RepositoryOf(p.Name), StringComparer.Ordinal)
            .Where(g => IsCompanyRepository(g.Key)).Select(g =>
            {
                var items = g.OrderBy(p => p.Name, StringComparer.Ordinal).ToList();
                var verdict = items.Max(p => p.Status);
                var assessment = CvssScoreCalculator.Assess(items.SelectMany(p => p.Versions
                    .Where(v => v.Status == InventoryStatus.NonCompliant)
                    .SelectMany(v => v.State?.BlockingAdvisories ?? [])));
                var findings = items.SelectMany(p => p.Versions.Where(v => v.Status == InventoryStatus.NonCompliant)
                        .Select(v => new { project = p.Name, package = v.Dependency.Name, version = v.Dependency.Version,
                            reason = v.Reason, advisories = v.Advisories }))
                    .OrderBy(f => f.project, StringComparer.Ordinal).ThenBy(f => f.package, StringComparer.Ordinal)
                    .ThenBy(f => f.version, StringComparer.Ordinal).ToList();
                // Bound remote metadata and descriptions without changing the assessment itself.
                var summary = JsonSerializer.Serialize(new
                {
                    total = findings.Count,
                    severityTier = assessment.Tier.ToString().ToLowerInvariant(),
                    maxCvss = assessment.MaxCvssScore,
                    items = findings.Take(5).Select(f => new
                    {
                        project = f.project[..Math.Min(f.project.Length, 160)],
                        package = f.package[..Math.Min(f.package.Length, 160)],
                        version = f.version[..Math.Min(f.version.Length, 100)],
                        reason = f.reason[..Math.Min(f.reason.Length, 200)],
                        advisories = f.advisories.Take(3).Select(a => a[..Math.Min(a.Length, 80)])
                    }),
                    reports = items.SelectMany(p => p.Reports).OrderBy(r => r.CheckId).Select(r => r.CheckId).Take(100)
                });
                return new BaselineRepository(g.Key, verdict, fresh && verdict == InventoryStatus.Compliant,
                    items, summary, assessment.Tier, assessment.MaxCvssScore);
            }).OrderBy(p => p.Repository, StringComparer.Ordinal).ToList();
        return new BaselinePreview(current, stopped);
    });

    public static bool IsCompanyRepository(string repository) => repository.StartsWith("aiursoft/", StringComparison.Ordinal) &&
        repository.Length <= 240 && repository.Split('/').All(part => part.Length > 0 && part is not ("." or "..") &&
            part.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.')) && repository != "aiursoft/hom";

    public static string InitialSeverityFor(BaselineSeverityTier tier) => tier switch
    {
        BaselineSeverityTier.Critical => EscalatedSeverity,
        BaselineSeverityTier.High => ElevatedSeverity,
        _ => InitialSeverity
    };

    public static string TargetSeverity(DateTimeOffset occurredAtUtc, DateTimeOffset nowUtc) =>
        TargetSeverity(BaselineSeverityTier.Standard, occurredAtUtc, nowUtc);

    public static string TargetSeverity(BaselineSeverityTier tier, DateTimeOffset occurredAtUtc, DateTimeOffset nowUtc)
    {
        var age = nowUtc - occurredAtUtc;
        return tier switch
        {
            BaselineSeverityTier.Critical => EscalatedSeverity,
            BaselineSeverityTier.High => age >= HighEscalateAfter ? EscalatedSeverity : ElevatedSeverity,
            _ => age >= EscalateAfter ? EscalatedSeverity : age >= ElevateAfter ? ElevatedSeverity : InitialSeverity
        };
    }

    public async Task<bool> StopReviewAsync(string repository)
    {
        if (!IsCompanyRepository(repository)) return false;
        await state.Gate.WaitAsync();
        try
        {
            return await VulnerabilityAuditSnapshot.ExecuteAsync(db, async () =>
            {
                if (!await db.BuildChecks.AsNoTracking().AnyAsync(c => c.Project == repository ||
                        (c.Project != null && c.Project.StartsWith(repository + "//")))) return false;
                await reviewControls.StopAsync(repository);
                return true;
            });
        }
        finally { state.Gate.Release(); }
    }

    public async Task SynchronizeAsync()
    {
        await state.Gate.WaitAsync();
        var links = new Dictionary<string, Guid>(StringComparer.Ordinal);
        try
        {
            var settings = await settingsProvider.GetAsync();
            if (!settings.Enabled) return;
            settings.Validate();
            var preview = await PreviewAsync(); // Commit the database snapshot before any remote I/O.
            var active = await ReadActiveAsync();
            var owned = active.Where(i => i.Status == "new" && i.Metadata["source"] is JValue { Type: JTokenType.String } && i.Metadata.Value<string>("source") == Source &&
                    i.Metadata["repository"] is JValue { Type: JTokenType.String } && IsCompanyRepository(i.Metadata.Value<string>("repository")!))
                .GroupBy(i => i.Metadata.Value<string>("repository")!, StringComparer.Ordinal)
                .ToDictionary(g => g.Key, g => g.OrderBy(i => i.ReceivedAtUtc).ThenBy(i => i.IncidentId).ToList(), StringComparer.Ordinal);
            var success = true;
            if (settings.AutoMitigate)
                foreach (var (path, incidents) in owned.Where(entry => preview.StoppedRepositories.Contains(entry.Key)))
                    success &= await MitigateInactiveAsync(path, incidents, links,
                        $"Production baseline review was stopped for {path}. Historical checks are retained.");

            var lifecycleStates = await lifecycle.ReadAsync(preview.Repositories.Select(repository => repository.Repository)
                .Concat(owned.Keys.Where(path => !preview.StoppedRepositories.Contains(path))));
            foreach (var (path, incidents) in owned)
            {
                if (!settings.AutoMitigate || preview.StoppedRepositories.Contains(path) ||
                    lifecycleStates.GetValueOrDefault(path, BaselineLifecycleStatus.Unconfirmed) != BaselineLifecycleStatus.Retired)
                    continue;

                success &= await MitigateInactiveAsync(path, incidents, links,
                    $"S360 retired the baseline for {path} after its project path was absent from two verified GitLab inventories and project lookups. Historical checks are retained. This does not mean the dependency findings were fixed.");
            }

            foreach (var repository in preview.Repositories)
            {
                if (lifecycleStates.GetValueOrDefault(repository.Repository, BaselineLifecycleStatus.Unconfirmed) != BaselineLifecycleStatus.Active)
                    continue;

                try
                {
                    var incidents = owned.GetValueOrDefault(repository.Repository) ?? [];
                    if (repository.Status == InventoryStatus.NonCompliant)
                    {
                        if (incidents.Count == 0)
                        {
                            var link = settings.PublicBaseUrl.TrimEnd('/') + "/SupplyChain?tab=projects&scope=baseline&query=" + Uri.EscapeDataString(repository.Repository);
                            var created = await client.CreateAsync(new CreateIncidentRequest
                            {
                                ReportId = Guid.NewGuid(), Level = InitialSeverityFor(repository.SeverityTier), OccurredAtUtc = DateTimeOffset.UtcNow,
                                Title = $"Security findings in {repository.Repository}"[..Math.Min(200, 21 + repository.Repository.Length)],
                                Content = Describe(repository, settings),
                                InvestigateUrl = link,
                                ReferenceUrl = "https://worknote.aiursoft.com/AlertRunbooks/S360SecurityFindings.html",
                                Context = new JObject { ["repository"] = repository.Repository, ["findings"] = JObject.Parse(repository.FindingsJson) },
                                Metadata = new JObject { ["source"] = Source, ["repository"] = repository.Repository,
                                    ["assessment"] = JObject.Parse(repository.FindingsJson) }
                            });
                            links[repository.Repository] = created.IncidentId;
                        }
                        else
                        {
                            var primary = incidents[0];
                            var version = primary.Version;
                            links[repository.Repository] = primary.IncidentId;
                            if (!JToken.DeepEquals(primary.Metadata["assessment"], JObject.Parse(repository.FindingsJson)))
                            {
                                var patched = await client.PatchAsync(primary.IncidentId, new PatchIncidentMetadataRequest
                                    { Version = version, Property = "assessment", Value = JObject.Parse(repository.FindingsJson) });
                                if (patched.Version != Guid.Empty) version = patched.Version;
                            }
                            // Preserve one unmitigated incident even when a previous ambiguous request created duplicates.
                            if (settings.AutoMitigate)
                                foreach (var duplicate in incidents.Skip(1))
                                    await client.MitigateAsync(duplicate.IncidentId, new MitigateIncidentRequest
                                        { Version = duplicate.Version, Reason = $"Duplicate of S360 incident {primary.IncidentId}; the security findings remain active there." });

                            var nowUtc = DateTimeOffset.UtcNow;
                            var referenceTime = primary.OccurredAtUtc != default ? primary.OccurredAtUtc : primary.ReceivedAtUtc;
                            var targetLevel = referenceTime != default
                                ? TargetSeverity(repository.SeverityTier, referenceTime, nowUtc)
                                : InitialSeverityFor(repository.SeverityTier);
                            if (ShouldEscalate(primary.Level, targetLevel))
                            {
                                var elapsedHours = referenceTime != default
                                    ? Math.Max(0, (int)Math.Floor((nowUtc - referenceTime).TotalHours))
                                    : 0;
                                await client.ChangeSeverityAsync(primary.IncidentId, new ChangeIncidentSeverityRequest
                                {
                                    Version = version,
                                    Level = targetLevel,
                                    Reason = EscalationReason(repository, targetLevel, elapsedHours)
                                });
                            }
                        }
                    }
                    else if (repository.CanMitigate && settings.AutoMitigate)
                    {
                        foreach (var incident in incidents)
                        {
                            await client.MitigateAsync(incident.IncidentId, new MitigateIncidentRequest
                            {
                                Version = incident.Version,
                                Reason = RecoveryReason(repository) + $"S360 confirmed the complete production baseline for {repository.Repository} is compliant with current policy and vulnerability data. Baseline checks: {string.Join(", ", repository.Projects.SelectMany(p => p.Reports).Select(r => r.CheckId))}. This does not resolve any independent pipeline failure."
                            });
                            links[repository.Repository] = incident.IncidentId;
                        }
                    }
                    else if (incidents.Count > 0) links[repository.Repository] = incidents[0].IncidentId;
                }
                catch (Exception exception)
                {
                    success = false;
                    logger.LogError("Security incident synchronization failed for {Repository} with {ExceptionType}.", repository.Repository, exception.GetType().Name);
                }
            }
            state.LastRun = new BaselineMonitorRun(DateTime.UtcNow, success, links);
        }
        catch (Exception exception)
        {
            state.LastRun = new BaselineMonitorRun(DateTime.UtcNow, false, links);
            logger.LogError("Security incident synchronization failed with {ExceptionType}.", exception.GetType().Name);
        }
        finally { state.Gate.Release(); }
    }

    private static bool ShouldEscalate(string? currentLevel, string targetLevel) =>
        SeverityRank(currentLevel) is { } current && SeverityRank(targetLevel) is { } target && target < current;

    private static int? SeverityRank(string? level) => level?.ToLowerInvariant() switch
    {
        "sev0" => 0,
        "sev1" => 1,
        "sev2" => 2,
        "sev3" => 3,
        "sev4" => 4,
        _ => null
    };

    private static string EscalationReason(BaselineRepository repository, string targetLevel, int elapsedHours)
    {
        var scoreText = repository.SeverityTier == BaselineSeverityTier.Critical &&
                        repository.MaxCvssScore is not >= CvssScoreCalculator.CriticalThreshold
            ? "CRITICAL severity"
            : repository.MaxCvssScore is { } score
                ? $"CVSS {score.ToString("0.0", CultureInfo.InvariantCulture)}"
                : "CRITICAL severity";

        if (repository.SeverityTier == BaselineSeverityTier.Critical && targetLevel == EscalatedSeverity)
            return $"Production baseline security findings in {repository.Repository} include a critical vulnerability ({scoreText}); escalating incident severity to {EscalatedSeverity}.";
        if (repository.SeverityTier == BaselineSeverityTier.High && targetLevel == ElevatedSeverity)
            return $"Production baseline security findings in {repository.Repository} include a high-severity vulnerability ({scoreText}); escalating incident severity to {ElevatedSeverity}.";
        if (repository.SeverityTier == BaselineSeverityTier.High && targetLevel == EscalatedSeverity)
            return $"High-severity production baseline security findings ({scoreText}) in {repository.Repository} have remained unmitigated for {elapsedHours} hours (threshold: 24 hours); escalating incident severity to {EscalatedSeverity}.";

        return targetLevel switch
        {
            EscalatedSeverity => $"Production baseline security findings in {repository.Repository} have remained unmitigated for {elapsedHours} hours (threshold: 72 hours); escalating incident severity to {EscalatedSeverity}.",
            ElevatedSeverity => $"Production baseline security findings in {repository.Repository} have remained unmitigated for {elapsedHours} hours (threshold: 24 hours); escalating incident severity to {ElevatedSeverity}.",
            _ => $"Escalating incident severity for {repository.Repository} to {targetLevel} after {elapsedHours} hours unmitigated."
        };
    }

    private async Task<bool> MitigateInactiveAsync(string path, IReadOnlyList<IncidentDetails> incidents,
        Dictionary<string, Guid> links, string reason)
    {
        try
        {
            foreach (var incident in incidents)
            {
                await client.MitigateAsync(incident.IncidentId, new MitigateIncidentRequest
                    { Version = incident.Version, Reason = reason });
                links[path] = incident.IncidentId;
            }
            return true;
        }
        catch (Exception exception)
        {
            logger.LogError("Inactive baseline incident mitigation failed for {Repository} with {ExceptionType}.",
                path, exception.GetType().Name);
            return false;
        }
    }

    private static string RecoveryReason(BaselineRepository repository)
    {
        var accepted = repository.Projects.SelectMany(p => p.Versions)
            .SelectMany(v => v.State?.AcceptedVulnerabilities ?? []).DistinctBy(a => a.Rule.Id).ToList();
        return accepted.Count == 0 ? string.Empty :
            "Known vulnerability risks remain accepted by server-wide policy, not fixed by an upgrade. " +
            string.Join("; ", accepted.Take(5).Select(a => $"Rule {a.Rule.Id}: " +
                $"{a.Rule.Justification[..Math.Min(160, a.Rule.Justification.Length)]} (expires {a.Rule.ExpiresAtUtc:O})")) + ". ";
    }

    private async Task<List<IncidentDetails>> ReadActiveAsync()
    {
        var items = new List<IncidentDetails>();
        int? total = null;
        for (var page = 1; ; page++)
        {
            var response = await client.QueryAsync(new QueryIncidentsRequest
                { ActiveOnly = true, MetadataKey = "source", MetadataValue = Source, PageSize = 100, Page = page });
            total ??= response.TotalCount;
            if (response.Page != page || response.PageSize != 100 || total != response.TotalCount)
                throw new InvalidOperationException("The active incident listing changed; retry on the next synchronization.");
            items.AddRange(response.Items);
            if (items.Count >= total)
            {
                if (items.Count != total || items.Select(i => i.IncidentId).Distinct().Count() != items.Count)
                    throw new InvalidOperationException("The active incident listing is inconsistent.");
                return items;
            }
            if (response.Items.Count == 0) throw new InvalidOperationException("The incident listing ended early.");
        }
    }

    private static string Describe(BaselineRepository repository, AlertCenterSettings settings)
    {
        var details = string.Join('\n', repository.Projects.SelectMany(p => p.Versions.Where(v => v.Status == InventoryStatus.NonCompliant)
            .Select(FormatVersionFinding)));
        var reports = string.Join('\n', repository.Projects.SelectMany(p => p.Reports.Select(r =>
            $"{p.DisplayName}: commit {r.Commit ?? "unknown"}; pipeline {r.Pipeline ?? "unknown"}")));
        var link = settings.PublicBaseUrl.TrimEnd('/') + "/SupplyChain?tab=projects&scope=baseline&query=" + Uri.EscapeDataString(repository.Repository);
        var header = $"S360 found confirmed security or dependency-policy findings in the production dependency baseline for {repository.Repository}.\n\n";
        var footer = "\n\nNext steps: Upgrade the affected dependencies or correct the documented policy violation, then run the default-branch pipeline. " +
            "S360 automatically mitigates this incident when a complete production baseline is confirmed compliant with fresh vulnerability data, if automatic mitigation is enabled. " +
            "An MR review passing is not sufficient. A separate GitLab pipeline incident may share this cause; it recovers independently when the entire pipeline succeeds. " +
            "This baseline is a dependency observation, not proof of the version currently deployed. Final resolution remains manual.\n\nS360 details: " + link;
        var evidence = details[..Math.Min(details.Length, 1800)] + "\n\nBaseline evidence:\n" + reports[..Math.Min(reports.Length, 800)];
        var budget = 4000 - header.Length - footer.Length;
        return header + evidence[..Math.Min(evidence.Length, budget)] + footer;
    }

    private static string FormatVersionFinding(InventoryVersion version)
    {
        var baseLine = $"{version.Dependency.Name}@{version.Dependency.Version}: {version.Reason}";
        var blocking = version.State?.BlockingAdvisories;
        if (blocking == null || blocking.Count == 0) return baseLine;
        var assessment = CvssScoreCalculator.Assess(blocking);
        if (assessment.Tier == BaselineSeverityTier.Critical &&
            assessment.MaxCvssScore is { } lowerScore && lowerScore < CvssScoreCalculator.CriticalThreshold)
            return $"{baseLine} (CRITICAL; CVSS {lowerScore.ToString("0.0", CultureInfo.InvariantCulture)})";
        if (assessment.MaxCvssScore is { } score)
            return $"{baseLine} (CVSS {score.ToString("0.0", CultureInfo.InvariantCulture)})";
        if (assessment.Tier == BaselineSeverityTier.Critical)
            return $"{baseLine} (CRITICAL)";
        return baseLine;
    }
}
