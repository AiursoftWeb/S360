using System.Collections.Concurrent;
using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.S360.Services.Resolution;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Services.BackgroundJobs;

/// <summary>
/// Periodically fetches NuGet .nuspec &lt;license&gt; and npm package.json license metadata from
/// administrator-permitted sources (e.g. nupkg/nopkg) for observed PackageVersion records.
/// </summary>
public sealed class LicenseAuditJob(
    TemplateDbContext db,
    ILicenseMetadataFetcher fetcher,
    IConfiguration configuration,
    ILogger<LicenseAuditJob> logger) : IBackgroundJob
{
    public const int DefaultMaxBatchSize = 500;
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromDays(30);

    public string Name => "S360 license metadata audit";
    public string Description => "Fetches NuGet .nuspec and npm package license metadata from permitted sources for SPDX and license-flip checks.";

    public Task ExecuteAsync() => ExecuteAsync(CancellationToken.None);

    public async Task<int> ExecuteAsync(CancellationToken cancellationToken)
    {
        var now = DateTime.UtcNow;
        var staleCutoff = now - RefreshInterval;

        var allowedNuGet = AllowedPackageSources.ForEcosystem(configuration, "nuget");
        var allowedNpm = AllowedPackageSources.ForEcosystem(configuration, "npm");
        if (allowedNuGet.Count == 0 && allowedNpm.Count == 0)
            return 0;

        var candidates = await db.PackageVersions.AsNoTracking()
            .Where(v => ((v.Ecosystem == "nuget" && allowedNuGet.Contains(v.Source)) ||
                         (v.Ecosystem == "npm" && allowedNpm.Contains(v.Source))) &&
                        (v.LicenseCheckedAtUtc == null || v.LicenseCheckedAtUtc < staleCutoff))
            .OrderBy(v => v.LicenseCheckedAtUtc.HasValue)
            .ThenBy(v => v.Id)
            .Take(DefaultMaxBatchSize)
            .ToListAsync(cancellationToken);

        var permitted = candidates
            .Where(v => AllowedPackageSources.Contains(configuration, v.Ecosystem, v.Source))
            .ToList();

        if (permitted.Count == 0)
            return 0;

        // Fetch outside any DB write transaction with bounded concurrency
        var fetched = new ConcurrentDictionary<int, FetchedPackageLicenseMetadata>();
        await Parallel.ForEachAsync(
            permitted,
            new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = cancellationToken },
            async (pv, ct) =>
            {
                try
                {
                    var result = await fetcher.FetchAsync(pv.Ecosystem, pv.Name, pv.Version, pv.Source, ct);
                    if (result != null)
                        fetched[pv.Id] = result;
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger.LogDebug(ex, "License metadata audit failed for {Ecosystem}:{Name}@{Version}.",
                        pv.Ecosystem, pv.Name, pv.Version);
                }
            });

        if (fetched.IsEmpty)
            return 0;

        var fetchedIds = fetched.Keys.ToArray();
        var checkedAtUtc = DateTime.UtcNow;
        var updated = 0;

        var strategy = db.Database.CreateExecutionStrategy();
        await strategy.ExecuteAsync(async () =>
        {
            db.ChangeTracker.Clear();
            var rows = await db.PackageVersions
                .Where(v => fetchedIds.Contains(v.Id))
                .ToListAsync(cancellationToken);

            foreach (var row in rows)
            {
                if (!fetched.TryGetValue(row.Id, out var metadata))
                    continue;

                row.LicenseType = metadata.LicenseType;
                row.LicenseExpression = metadata.LicenseExpression;
                row.LicenseUrl = metadata.LicenseUrl;
                row.LicenseCheckedAtUtc = checkedAtUtc;
                updated++;
            }

            await db.SaveChangesAsync(cancellationToken);
        });

        logger.LogInformation(
            "S360 license metadata audit updated {Updated}/{Permitted} package versions.",
            updated, permitted.Count);
        return updated;
    }
}
