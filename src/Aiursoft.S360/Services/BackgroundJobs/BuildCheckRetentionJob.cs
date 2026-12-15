using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.S360.Entities;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Services.BackgroundJobs;

/// <summary>
/// Prunes historical build checks and their dependency rows older than the configured
/// retention period while always preserving the latest complete baseline snapshot for
/// every project and ecosystem.
/// </summary>
public class BuildCheckRetentionJob(
    TemplateDbContext db,
    IConfiguration configuration,
    ILogger<BuildCheckRetentionJob> logger) : IBackgroundJob
{
    public const int DefaultRetentionDays = 30;
    private const int DeleteBatchSize = 100;
    private static readonly string[] Ecosystems = ["nuget", "npm"];

    public string Name => "Build Check Retention Cleanup";

    public string Description =>
        "Deletes historical build checks and their dependency snapshots older than the configured retention period " +
        "while always preserving the latest complete baseline for every project and ecosystem.";

    public async Task ExecuteAsync()
    {
        var retentionDays = configuration.GetValue("SupplyChain:BuildCheckRetentionDays", DefaultRetentionDays);
        if (retentionDays <= 0)
        {
            logger.LogInformation(
                "BuildCheckRetentionJob skipped because SupplyChain:BuildCheckRetentionDays is {RetentionDays}.",
                retentionDays);
            return;
        }

        var cutoff = DateTime.UtcNow.AddDays(-retentionDays);
        logger.LogInformation(
            "BuildCheckRetentionJob started with retention {RetentionDays} day(s) (cutoff {Cutoff:O}).",
            retentionDays, cutoff);

        // Project only metadata columns so large GraphJson payloads are never materialized into memory.
        var checks = await db.BuildChecks.AsNoTracking()
            .Select(c => new BuildCheck
            {
                Id = c.Id,
                Project = c.Project,
                Commit = c.Commit,
                Pipeline = c.Pipeline,
                ContextJson = c.ContextJson,
                RunId = c.RunId,
                BatchIndex = c.BatchIndex,
                BatchCount = c.BatchCount,
                ScannedProjectCount = c.ScannedProjectCount,
                CreatedAtUtc = c.CreatedAtUtc,
                GraphJson = c.GraphJson == null ? null : "[]"
            })
            .ToListAsync();

        if (checks.Count == 0)
        {
            logger.LogInformation("BuildCheckRetentionJob finished: no build checks exist.");
            return;
        }

        var protectedIds = CollectProtectedCheckIds(checks, cutoff);
        var expiredIds = checks
            .Where(c => !protectedIds.Contains(c.Id))
            .OrderBy(c => c.CreatedAtUtc)
            .ThenBy(c => c.Id)
            .Select(c => c.Id)
            .ToList();

        if (expiredIds.Count == 0)
        {
            logger.LogInformation(
                "BuildCheckRetentionJob finished: 0 expired checks (kept {ProtectedCount} checks).",
                protectedIds.Count);
            return;
        }

        var deletedChecks = 0;
        var deletedDependencies = 0;
        var strategy = db.Database.CreateExecutionStrategy();

        foreach (var batch in expiredIds.Chunk(DeleteBatchSize))
        {
            var batchIds = batch.ToArray();
            if (db.Database.IsRelational())
            {
                var (batchDeps, batchChecks) = await strategy.ExecuteAsync(async () =>
                {
                    await using var transaction = await db.Database.BeginTransactionAsync();
                    var deps = await db.BuildCheckDependencies
                        .Where(d => batchIds.Contains(d.BuildCheckId))
                        .ExecuteDeleteAsync();
                    var rows = await db.BuildChecks
                        .Where(c => batchIds.Contains(c.Id))
                        .ExecuteDeleteAsync();
                    await transaction.CommitAsync();
                    return (deps, rows);
                });
                deletedDependencies += batchDeps;
                deletedChecks += batchChecks;
            }
            else
            {
                var dependencies = await db.BuildCheckDependencies
                    .Where(d => batchIds.Contains(d.BuildCheckId))
                    .ToListAsync();
                db.BuildCheckDependencies.RemoveRange(dependencies);
                deletedDependencies += dependencies.Count;

                var rows = await db.BuildChecks
                    .Where(c => batchIds.Contains(c.Id))
                    .ToListAsync();
                db.BuildChecks.RemoveRange(rows);
                deletedChecks += rows.Count;

                await db.SaveChangesAsync();
            }
        }

        logger.LogInformation(
            "BuildCheckRetentionJob finished: deleted {DeletedChecks} build check(s) and {DeletedDependencies} dependency row(s); kept {ProtectedCount} check(s).",
            deletedChecks, deletedDependencies, protectedIds.Count);
    }

    private static HashSet<int> CollectProtectedCheckIds(IReadOnlyCollection<BuildCheck> checks, DateTime cutoff)
    {
        var protectedIds = new HashSet<int>();

        // 1. Always keep every check belonging to a run with activity within the retention window.
        // Grouping by RunId ensures multi-batch runs are never partially deleted across the cutoff boundary.
        foreach (var check in checks.Where(c => string.IsNullOrEmpty(c.RunId)))
        {
            if (check.CreatedAtUtc >= cutoff)
                protectedIds.Add(check.Id);
        }

        foreach (var run in checks.Where(c => !string.IsNullOrEmpty(c.RunId)).GroupBy(c => c.RunId))
        {
            if (run.Max(c => c.CreatedAtUtc) >= cutoff)
            {
                foreach (var check in run)
                    protectedIds.Add(check.Id);
            }
        }

        // 2. Always keep the latest complete baseline run per (Project, Ecosystem, ContextKey),
        // regardless of age or whether baseline monitoring was stopped for a retired repository.
        var baselineChecks = checks
            .Where(c => !string.IsNullOrWhiteSpace(c.Project) &&
                        !string.IsNullOrEmpty(c.RunId) &&
                        BuildCheckRun.Purpose(c.ContextJson) == "baseline")
            .ToList();

        foreach (var ecosystem in Ecosystems)
        {
            var scoped = BuildCheckRun.ForEcosystem(baselineChecks, ecosystem);
            var groups = scoped
                .GroupBy(c => c.RunId)
                .GroupBy(run => (run.First().Project!, Context: BuildCheckRun.ContextKey(run.First())));

            foreach (var group in groups)
            {
                var latestComplete = group
                    .OrderByDescending(g => g.Max(c => c.CreatedAtUtc))
                    .ThenByDescending(g => g.Max(c => c.Id))
                    .FirstOrDefault(g => BuildCheckRun.IsComplete(g.ToList()));

                if (latestComplete == null) continue;
                foreach (var check in latestComplete)
                    protectedIds.Add(check.Id);
            }
        }

        return protectedIds;
    }
}
