using System.Text.Json;
using Aiursoft.S360.Entities;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services.BackgroundJobs;
using Aiursoft.S360.Sqlite;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace Aiursoft.S360.Tests;

[TestClass]
public class BuildCheckRetentionJobTests
{
    private static string BaselineContext(string ecosystem, string? repository = null, string? solutionPath = null) =>
        JsonSerializer.Serialize(new CheckContext
        {
            Provider = "gitlab",
            Repository = repository,
            SolutionPath = solutionPath,
            Ref = "master",
            DefaultBranch = "master",
            PipelineSource = "push",
            Purpose = "baseline",
            Ecosystem = ecosystem
        });

    private static string ReviewContext(string ecosystem) =>
        JsonSerializer.Serialize(new CheckContext
        {
            Provider = "gitlab",
            Ref = "feature",
            DefaultBranch = "master",
            PipelineSource = "merge_request_event",
            Purpose = "review",
            Ecosystem = ecosystem
        });

    private static IConfiguration ConfigWithRetentionDays(int days) =>
        new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SupplyChain:BuildCheckRetentionDays"] = days.ToString()
            })
            .Build();

    [TestMethod]
    public async Task PrunesOldHistoricalChecksWhilePreservingLatestCompleteBaselinesAndRecentRuns()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var options = new DbContextOptionsBuilder<SqliteContext>().UseSqlite(connection).Options;
        await using var db = new SqliteContext(options);
        await db.Database.EnsureCreatedAsync();

        var pkg = new PackageVersion
        {
            Ecosystem = "nuget",
            Name = "Newtonsoft.Json",
            Version = "13.0.3",
            Source = "https://nupkg.aiursoft.com/v3/index.json"
        };
        db.PackageVersions.Add(pkg);
        await db.SaveChangesAsync();

        var now = DateTime.UtcNow;

        BuildCheck MakeCheck(string project, string runId, DateTime createdAt, string contextJson,
            int batchIndex = 0, int batchCount = 1)
        {
            var dep = new BuildCheckDependency
            {
                BuildCheckId = 0,
                PackageVersionId = pkg.Id,
                Ecosystem = "nuget",
                Name = pkg.Name,
                Version = pkg.Version,
                Source = pkg.Source,
                Trusted = true
            };
            var check = new BuildCheck
            {
                Project = project,
                RunId = runId,
                BatchIndex = batchIndex,
                BatchCount = batchCount,
                ScannedProjectCount = 1,
                CreatedAtUtc = createdAt,
                ContextJson = contextJson,
                GraphJson = """{"nodes":[]}""",
                Trusted = true,
                Dependencies = [dep]
            };
            dep.BuildCheck = check;
            return check;
        }

        // 1. Active solution project: old superseded historical baseline (45d), recent historical baseline (10d), latest baseline (1d).
        var slnCtx = BaselineContext("nuget", "aiursoft/demo", "Demo.sln");
        var oldBaseline = MakeCheck("aiursoft/demo//Demo.sln", "run-old", now.AddDays(-45), slnCtx);
        var recentBaseline = MakeCheck("aiursoft/demo//Demo.sln", "run-recent", now.AddDays(-10), slnCtx);
        var latestBaseline = MakeCheck("aiursoft/demo//Demo.sln", "run-latest", now.AddDays(-1), slnCtx);

        // 2. Legacy repo-level baseline superseded by the solution baseline above (50d old) -> should be pruned.
        var legacySuperseded = MakeCheck("aiursoft/demo", "run-legacy", now.AddDays(-50), BaselineContext("nuget"));

        // 3. Same repo's npm baseline (60d old, only npm baseline) -> must be preserved forever.
        var oldOnlyNpm = MakeCheck("aiursoft/demo", "run-npm-only", now.AddDays(-60), BaselineContext("npm"));

        // 4. Retired repo whose latest complete baseline is 90d old and spans 2 batches -> both batches must be preserved.
        var retiredCtx = BaselineContext("nuget");
        var retiredBatch0 = MakeCheck("aiursoft/retired", "run-retired", now.AddDays(-90), retiredCtx, 0, 2);
        var retiredBatch1 = MakeCheck("aiursoft/retired", "run-retired", now.AddDays(-90), retiredCtx, 1, 2);

        // 5. Old review check (40d old) -> should be pruned; recent review check (5d old) -> should be kept.
        var oldReview = MakeCheck("aiursoft/demo//Demo.sln", "run-review-old", now.AddDays(-40), ReviewContext("nuget"));
        var recentReview = MakeCheck("aiursoft/demo//Demo.sln", "run-review-new", now.AddDays(-5), ReviewContext("nuget"));

        // 6. Multi-batch run straddling cutoff (batch 0 at -31d, batch 1 at -29d) -> whole run kept atomically.
        var straddle0 = MakeCheck("aiursoft/demo//Demo.sln", "run-straddle", now.AddDays(-31), slnCtx, 0, 2);
        var straddle1 = MakeCheck("aiursoft/demo//Demo.sln", "run-straddle", now.AddDays(-29), slnCtx, 1, 2);

        db.BuildChecks.AddRange(
            oldBaseline, recentBaseline, latestBaseline,
            legacySuperseded, oldOnlyNpm,
            retiredBatch0, retiredBatch1,
            oldReview, recentReview,
            straddle0, straddle1);
        await db.SaveChangesAsync();

        var job = new BuildCheckRetentionJob(db, ConfigWithRetentionDays(30), NullLogger<BuildCheckRetentionJob>.Instance);
        await job.ExecuteAsync();

        var remainingRunIds = await db.BuildChecks.AsNoTracking()
            .Select(c => c.RunId)
            .ToListAsync();

        // Pruned runs: oldBaseline, legacySuperseded, oldReview (3 checks + 3 dependency rows).
        Assert.IsFalse(remainingRunIds.Contains("run-old"));
        Assert.IsFalse(remainingRunIds.Contains("run-legacy"));
        Assert.IsFalse(remainingRunIds.Contains("run-review-old"));

        // Preserved runs: recentBaseline, latestBaseline, oldOnlyNpm, retired (2 batches), recentReview, straddle (2 batches) = 8 checks.
        Assert.HasCount(8, remainingRunIds);
        Assert.AreEqual(2, remainingRunIds.Count(r => r == "run-retired"));
        Assert.AreEqual(2, remainingRunIds.Count(r => r == "run-straddle"));
        Assert.IsTrue(remainingRunIds.Contains("run-npm-only"));
        Assert.IsTrue(remainingRunIds.Contains("run-recent"));
        Assert.IsTrue(remainingRunIds.Contains("run-latest"));
        Assert.IsTrue(remainingRunIds.Contains("run-review-new"));

        // Cascaded/explicit dependency deletion leaves exactly 8 dependencies and preserves PackageVersions.
        Assert.AreEqual(8, await db.BuildCheckDependencies.CountAsync());
        Assert.AreEqual(1, await db.PackageVersions.CountAsync());
    }

    [TestMethod]
    public async Task ZeroRetentionDaysDisablesPruning()
    {
        await using var connection = new SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        var options = new DbContextOptionsBuilder<SqliteContext>().UseSqlite(connection).Options;
        await using var db = new SqliteContext(options);
        await db.Database.EnsureCreatedAsync();

        db.BuildChecks.Add(new BuildCheck
        {
            Project = "aiursoft/demo",
            RunId = "run-very-old",
            BatchIndex = 0,
            BatchCount = 1,
            ScannedProjectCount = 1,
            CreatedAtUtc = DateTime.UtcNow.AddDays(-365),
            ContextJson = ReviewContext("nuget"),
            GraphJson = "{}",
            Trusted = true
        });
        await db.SaveChangesAsync();

        var job = new BuildCheckRetentionJob(db, ConfigWithRetentionDays(0), NullLogger<BuildCheckRetentionJob>.Instance);
        await job.ExecuteAsync();

        Assert.AreEqual(1, await db.BuildChecks.CountAsync());
    }
}
