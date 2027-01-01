using System.Text.Json;
using System.Security.Claims;
using Aiursoft.S360.Configuration;
using Aiursoft.WebTools.Attributes;
using Microsoft.AspNetCore.Authentication;
using Aiursoft.AiurProtocol.Models;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.AlertMonitoring;
using Aiursoft.S360.Services.BackgroundJobs;
using Aiursoft.S360.Services.Resolution;
using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.Canon.TaskQueue;
using Microsoft.Extensions.Caching.Memory;
using Aiursoft.S360.Entities;
using Microsoft.EntityFrameworkCore;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Services.Authentication;

namespace Aiursoft.S360.Controllers;

[Authorize(AuthenticationSchemes = S360CheckKeyHandler.SchemeName,
    Policy = AppPermissionNames.CanCheckDependencies)]
[Route("api/check")]
public class CheckController(TrustService trust, TemplateDbContext db,
    BackgroundJobRegistry jobs, IMemoryCache cache, IConfiguration configuration,
    GlobalSettingsService settings, IAuthorizationService authorization, ReviewAdmission admission, ServiceTaskQueue taskQueue,
    BaselineReviewControls baselineReview) : ControllerBase
{
    [HttpPost, AllowAnonymous, LimitPerMin(120)]
    [RequestSizeLimit(4 * 1024 * 1024)]
    public async Task<IActionResult> Check([FromBody] CheckRequest? request)
    {
        // Only review checks may bypass machine authentication.
        var purpose = request?.Context?.Purpose;
        if (string.IsNullOrEmpty(purpose)) purpose = "review";
        var authentication = await HttpContext.AuthenticateAsync(S360CheckKeyHandler.SchemeName);
        var anonymous = !authentication.Succeeded;
        if (anonymous)
        {
            if (Request.Headers.ContainsKey("X-S360-Key") || purpose != "review" ||
                !await settings.GetBoolSettingAsync(SettingsMap.AllowAnonymousReview))
                return Challenge(S360CheckKeyHandler.SchemeName);
        }
        else
        {
            HttpContext.User = authentication.Principal!;
            if (!(await authorization.AuthorizeAsync(User, AppPermissionNames.CanCheckDependencies)).Succeeded)
                return Forbid(S360CheckKeyHandler.SchemeName);
        }
        if (request == null || !ModelState.IsValid || request.ScannedProjectCount < 1 ||
            request.BatchIndex >= request.BatchCount ||
            (request.Dependencies.Count == 0 && request.GraphNodes is not { Count: > 0 } &&
                request.SolutionGraph is not { Nodes.Count: > 0 } && request.SolutionGraph is not { Contexts.Count: > 0 } &&
                (request.BatchIndex != 0 || request.BatchCount != 1)) ||
            request.Dependencies.Cast<Dependency?>().Any(d => d is null ||
                !TrustPattern.IsValidConcretePackage(d.Ecosystem, d.Name, d.Version)))
            return BadRequest();
        request.Context ??= new CheckContext();
        if (request.SolutionGraph != null)
        {
            if (request.Context.Ecosystem == "npm" || string.IsNullOrWhiteSpace(request.Context.Repository) ||
                !SolutionDependencyGraph.IsPortablePath(request.Context.Repository) || request.Context.Repository.StartsWith("..", StringComparison.Ordinal) ||
                request.Context.SolutionPath != request.SolutionGraph.SolutionPath)
                return BadRequest("A solution report must identify its repository and solution path.");
            request.Project = request.Context.Repository + "//" + request.Context.SolutionPath;
        }
        else if (request.Context.SolutionPath != null)
            return BadRequest("Solution provenance requires a solution graph.");
        request.Context.Purpose = purpose;
        request.Context.IsAnonymous = anonymous;
        request.Context.UserId = anonymous ? null : User.FindFirstValue(ClaimTypes.NameIdentifier);
        request.Context.ApiKeyId = anonymous ? null : User.FindFirstValue(S360CheckKeyHandler.KeyIdClaim);
        if (purpose == "baseline")
        {
            if (!User.HasClaim(S360CheckKeyHandler.BaselineClaim, "true"))
                return Forbid(S360CheckKeyHandler.SchemeName);
            if (string.IsNullOrWhiteSpace(request.Project))
                return BadRequest("A production baseline must identify its project.");
        }
        if (request.Context.Ecosystem is { Length: > 0 } ecosystem &&
            request.Dependencies.Any(dependency => dependency.Ecosystem != ecosystem))
            return BadRequest("Dependencies must belong to the declared ecosystem.");
        var repository = PolicyProfileNames.NormalizeRepository(request.Context.Repository ?? request.Project);
        if (purpose == "review")
        {
            // Reviews query policy and vulnerability data without saving project inventory.
            if (anonymous && !admission.AnonymousReviews.Wait(0))
            {
                Response.Headers.RetryAfter = "15";
                return StatusCode(StatusCodes.Status429TooManyRequests);
            }
            try
            {
                var graphError = DependencyReportGraph.Validate(request, [], request.Dependencies, request.BatchCount == 1);
                if (graphError != null) return BadRequest(graphError);
                var decisions = await CheckDependenciesAsync(request.Dependencies, persist: false, repository);
                QueueAudit(decisions);
                return Ok(new CheckResponse
                {
                    SolutionGraphVersion = request.SolutionGraph == null ? 0 : 1,
                    Code = Code.ResultShown,
                    Trusted = decisions.All(d => d.Trusted),
                    Decisions = decisions,
                    Message = "Dependency review completed. No project report was saved."
                });
            }
            catch (ArgumentException)
            {
                return BadRequest("Invalid package source.");
            }
            finally
            {
                if (anonymous) admission.AnonymousReviews.Release();
            }
        }
        var contextJson = JsonSerializer.Serialize(request.Context);
        var graphJson = DependencyReportGraph.Serialize(request);
        var priorBatches = await db.BuildChecks.AsNoTracking().Where(c => c.RunId == request.RunId)
            .Select(c => new
            {
                c.Project,
                c.Commit,
                c.Pipeline,
                c.BatchCount,
                c.BatchIndex,
                c.ScannedProjectCount,
                c.ContextJson,
                HasGraph = c.GraphJson != null,
                GraphLength = c.GraphJson == null ? 0 : c.GraphJson.Length
            }).ToListAsync();
        if (priorBatches.Sum(c => (long)c.GraphLength) + (graphJson?.Length ?? 0) > DependencyReportGraph.MaximumSerializedCharacters)
            return BadRequest("The complete dependency graph exceeds the report size limit.");
        if (priorBatches.Any(prior => prior.BatchCount != request.BatchCount || prior.Project != request.Project ||
            prior.Commit != request.Commit || prior.Pipeline != request.Pipeline ||
            prior.ScannedProjectCount != request.ScannedProjectCount || prior.ContextJson != contextJson ||
            prior.HasGraph != (request.GraphNodes != null || request.SolutionGraph != null)))
            return BadRequest("Batches in one run must have identical project, commit, pipeline, check context, scanned project count and batch count.");
        if (priorBatches.Any(prior => prior.BatchIndex == request.BatchIndex))
            return Conflict("This batch index has already been reported for the run. Start a new run to recheck current policy.");
        if (priorBatches.Count != request.BatchIndex ||
            !priorBatches.Select(prior => prior.BatchIndex).OrderBy(index => index)
                .SequenceEqual(Enumerable.Range(0, request.BatchIndex)))
            return BadRequest("Batches must be reported in order, starting at index zero.");
        if (request.GraphNodes != null || request.SolutionGraph != null)
        {
            var earlier = new List<DependencyReportGraph>();
            var graphDependencies = request.Dependencies.ToList();
            var completeGraph = request.BatchIndex == request.BatchCount - 1;
            if (completeGraph && priorBatches.Count > 0)
            {
                var prior = await db.BuildChecks.AsNoTracking().Include(c => c.Dependencies)
                    .Where(c => c.RunId == request.RunId).ToListAsync();
                try { earlier.AddRange(prior.Select(c => DependencyReportGraph.Read(c.GraphJson!))); }
                catch (JsonException) { return BadRequest("An earlier graph batch is unreadable. Start a new report."); }
                graphDependencies.AddRange(prior.SelectMany(c => c.Dependencies).Select(d => new Dependency
                {
                    Ecosystem = d.Ecosystem,
                    Name = d.Name,
                    Version = d.Version,
                    Source = d.Source
                }));
            }
            // Validate before policy evaluation or artifact writes. Relationships never grant trust.
            var graphError = DependencyReportGraph.Validate(request, earlier, graphDependencies, completeGraph);
            if (graphError != null) return BadRequest(graphError);
        }
        try
        {
            var sourceAllowed = request.Dependencies.Select(dependency =>
                AllowedPackageSources.Contains(configuration, dependency.Ecosystem, dependency.Source)).ToArray();
            var decisions = await CheckDependenciesAsync(request.Dependencies, persist: true, repository);
            var runTrusted = decisions.All(d => d.Trusted);
            string? runDenialReason = null;
            var requested = request.Dependencies.Where((_, index) => sourceAllowed[index]).ToList();
            var requestedKeys = requested.Select(d => ArtifactKey(d.Ecosystem, d.Name, d.Version,
                TrustPattern.NormalizeSource(d.Source))).ToHashSet(StringComparer.Ordinal);
            var artifactLookup = new Dictionary<string, PackageVersion>(StringComparer.Ordinal);
            foreach (var names in requested.Select(d => d.Name.ToLowerInvariant()).Distinct().Chunk(500))
            {
                var versions = requested.Select(d => d.Version).Distinct().ToList();
                var existing = await db.PackageVersions.Where(a => names.Contains(a.Name.ToLower()) &&
                    versions.Contains(a.Version)).OrderBy(a => a.Id).ToListAsync();
                foreach (var artifact in existing)
                {
                    var key = ArtifactKey(artifact.Ecosystem, artifact.Name, artifact.Version, artifact.Source);
                    if (requestedKeys.Contains(key)) artifactLookup.TryAdd(key, artifact);
                }
            }
            var check = new BuildCheck
            {
                GraphJson = graphJson,
                Project = request.Project,
                Commit = request.Commit,
                Pipeline = request.Pipeline,
                ContextJson = contextJson,
                RunId = request.RunId,
                BatchIndex = request.BatchIndex,
                BatchCount = request.BatchCount,
                ScannedProjectCount = request.ScannedProjectCount,
                Trusted = runTrusted,
                VulnerabilityDataCheckedAtUtc = await db.VulnerabilitySyncStates.AsNoTracking()
                    .Select(s => s.LastSuccessAtUtc).FirstOrDefaultAsync()
            };
            for (var decisionIndex = 0; decisionIndex < decisions.Count; decisionIndex++)
            {
                var decision = decisions[decisionIndex];
                var dependency = decision.Dependency;
                var source = TrustPattern.NormalizeSource(dependency.Source);
                PackageVersion? artifact = null;
                if (sourceAllowed[decisionIndex])
                {
                    var key = ArtifactKey(dependency.Ecosystem, dependency.Name, dependency.Version,
                        source);
                    if (!artifactLookup.TryGetValue(key, out artifact))
                    {
                        // Observation is not authorization. An unapproved or blocked package
                        // still needs a durable artifact so scheduled vulnerability audit sees it.
                        // A source outside policy is recorded in the check only: never fetch it.
                        artifact = new PackageVersion
                        {
                            Ecosystem = dependency.Ecosystem,
                            Name = dependency.Name,
                            Version = dependency.Version,
                            Source = source,

                        };
                        db.PackageVersions.Add(artifact);
                        artifactLookup.Add(key, artifact);
                    }
                }
                db.BuildCheckDependencies.Add(new BuildCheckDependency
                {
                    BuildCheckId = check.Id,
                    BuildCheck = check,
                    PackageVersionId = artifact?.Id,
                    PackageVersion = artifact,
                    Ecosystem = dependency.Ecosystem,
                    Name = dependency.Name,
                    Version = dependency.Version,
                    Source = source,
                    Trusted = decision.Trusted,
                    Reason = decision.Reason[..Math.Min(decision.Reason.Length, 1000)]
                });
            }
            BaselineReviewControls.ResumeToken? resume = null;
            if (request.BatchIndex == request.BatchCount - 1)
            {
                // A policy change between batches must not let an earlier approval
                // remain valid just because the last batch passed on its own.
                var previous = await db.BuildChecks.AsNoTracking().Include(c => c.Dependencies)
                    .Where(c => c.RunId == request.RunId).ToListAsync();
                var complete = BuildCheckRun.IsComplete(previous.Append(check).ToList());
                if (!complete)
                {
                    runTrusted = false;
                    runDenialReason = "The dependency-check run is incomplete; rerun the full check.";
                }
                else
                {
                    resume = await baselineReview.FindStopToResumeAsync(check, previous);
                    var entireRun = previous.SelectMany(c => c.Dependencies).Select(d => new Dependency
                    {
                        Ecosystem = d.Ecosystem,
                        Name = d.Name,
                        Version = d.Version,
                        Source = d.Source
                    }).Concat(request.Dependencies).ToList();
                    // A source can be removed after an earlier batch was accepted.
                    // Recheck the complete run against the current source policy,
                    // not only the current batch's sources.
                    var disallowedSource = entireRun.FirstOrDefault(dependency =>
                        !AllowedPackageSources.Contains(configuration, dependency.Ecosystem, dependency.Source));
                    if (disallowedSource != null)
                    {
                        runTrusted = false;
                        runDenialReason = $"Package {disallowedSource.Ecosystem} {disallowedSource.Name}@{disallowedSource.Version} " +
                            $"from {disallowedSource.Source}: package source is no longer permitted.";
                    }
                    else
                    {
                        var denied = (await trust.AssessAsync(entireRun, repository)).FirstOrDefault(d => !d.Trusted);
                        runTrusted = denied == null;
                        if (denied != null)
                            runDenialReason = $"Package {denied.Dependency.Ecosystem} " +
                                $"{denied.Dependency.Name}@{denied.Dependency.Version} " +
                                $"from {denied.Dependency.Source}: {denied.Reason}";
                    }
                }
                check.Trusted = runTrusted;
            }
            db.BuildChecks.Add(check);
            await db.SaveChangesAsync();
            if (resume != null)
            {
                if (!taskQueue.HasPendingOrProcessingTasks(nameof(BaselineIncidentSyncJob)))
                    jobs.TriggerNow<BaselineIncidentSyncJob>();
                await baselineReview.ClearResumedStopAsync(resume);
            }
            QueueAudit(decisions, check.Dependencies.Any(d => d.PackageVersion is { LastCheckedAtUtc: null }));
            QueueLicenseAudit(check.Dependencies.Any(d => d.PackageVersion is { LicenseCheckedAtUtc: null }));
            return Ok(new CheckResponse
            {
                SolutionGraphVersion = request.SolutionGraph == null ? 0 : 1,
                Code = Code.ResultShown,
                Message = runTrusted ? "Dependency trust checked." :
                    runDenialReason ?? "This batch does not pass current policy; rerun the complete check.",
                Trusted = runTrusted,
                Decisions = decisions
            });
        }
        catch (ArgumentException)
        {
            return BadRequest("Invalid package source.");
        }
    }

    private async Task<List<DependencyDecision>> CheckDependenciesAsync(
        List<Dependency> dependencies,
        bool persist,
        string? repository)
    {
        var sourceAllowed = dependencies.Select(dependency =>
            AllowedPackageSources.Contains(configuration, dependency.Ecosystem, dependency.Source)).ToArray();
        var permitted = dependencies.Where((_, index) => sourceAllowed[index]).ToList();
        var assessed = permitted.Count == 0 ? [] : persist
            ? await trust.CheckAsync(permitted, repository) : await trust.ReviewAsync(permitted, repository);
        var index = 0;
        return dependencies.Select((dependency, position) => sourceAllowed[position]
            ? assessed[index++]
            : new DependencyDecision
            {
                Dependency = dependency,
                Trusted = false,
                Reason = "Package source is not permitted for CI verification."
            }).ToList();
    }

    private void QueueAudit(List<DependencyDecision> decisions, bool observedPending = false)
    {
        if ((!observedPending && !decisions.Any(d => d.PendingVerification)) ||
            taskQueue.HasPendingOrProcessingTasks(nameof(VulnerabilityAuditJob)) ||
            !admission.TryQueueAudit()) return;
        cache.Set("s360-osv-audit-queued", true, TimeSpan.FromMinutes(5));
        jobs.TriggerNow<VulnerabilityAuditJob>();
    }

    private void QueueLicenseAudit(bool observedUnchecked)
    {
        if (!observedUnchecked ||
            cache.TryGetValue("s360-license-audit-queued", out _) ||
            taskQueue.HasPendingOrProcessingTasks(nameof(LicenseAuditJob)))
        {
            return;
        }
        cache.Set("s360-license-audit-queued", true, TimeSpan.FromMinutes(5));
        jobs.TriggerNow<LicenseAuditJob>();
    }

    private static string ArtifactKey(string ecosystem, string name, string version,
        string source) =>
        TrustService.Identity(ecosystem, name, version, source);
}
