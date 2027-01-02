using System.Collections.Concurrent;
using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.Scanner.Abstractions;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.S360.Services.Resolution;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Services.BackgroundJobs;

/// <summary>
/// Bounded in-memory cooldown table preventing permanently 404/delisted or oversized packages
/// from pinning the head of the license audit queue and starving newly reported packages.
/// </summary>
public sealed class LicenseAuditFailureBackoff : ISingletonDependency
{
    public static readonly TimeSpan CooldownDuration = TimeSpan.FromHours(6);
    private const int MaxTrackedEntries = 4096;

    private readonly ConcurrentDictionary<int, DateTime> _cooldownUntil = new();

    public void RecordFailure(int packageVersionId, DateTime nowUtc)
    {
        if (_cooldownUntil.Count >= MaxTrackedEntries)
            PruneExpired(nowUtc);
        _cooldownUntil[packageVersionId] = nowUtc + CooldownDuration;
    }

    public void Clear(int packageVersionId) => _cooldownUntil.TryRemove(packageVersionId, out _);

    public HashSet<int> GetActiveCooldownIds(DateTime nowUtc)
    {
        PruneExpired(nowUtc);
        return _cooldownUntil
            .Where(kv => kv.Value > nowUtc)
            .Select(kv => kv.Key)
            .ToHashSet();
    }

    private void PruneExpired(DateTime nowUtc)
    {
        foreach (var kv in _cooldownUntil)
        {
            if (kv.Value <= nowUtc)
                _cooldownUntil.TryRemove(kv.Key, out _);
        }
    }
}

/// <summary>
/// Periodically fetches NuGet .nuspec &lt;license&gt; and npm package.json license metadata from
/// administrator-permitted sources (e.g. nupkg/nopkg) for observed PackageVersion records.
/// </summary>
public sealed class LicenseAuditJob(
    TemplateDbContext db,
    ILicenseMetadataFetcher fetcher,
    IConfiguration configuration,
    LicenseAuditFailureBackoff backoff,
    ILogger<LicenseAuditJob> logger) : IBackgroundJob
{
    public const int DefaultMaxBatchSize = 500;
    public static readonly TimeSpan RefreshInterval = TimeSpan.FromDays(30);

    public string Name => "S360 license metadata audit";
    public string Description => "Fetches NuGet .nuspec and npm package license metadata from permitted sources for SPDX and license-flip checks.";

    public Task ExecuteAsync() => ExecuteAsync(CancellationToken.None);

    public async Task<int> ExecuteAsync(CancellationToken cancellationToken, int maxBatchSize = DefaultMaxBatchSize)
    {
        var now = DateTime.UtcNow;
        var staleCutoff = now - RefreshInterval;

        var allowedNuGet = AllowedPackageSources.ForEcosystem(configuration, "nuget");
        var allowedNpm = AllowedPackageSources.ForEcosystem(configuration, "npm");
        if (allowedNuGet.Count == 0 && allowedNpm.Count == 0)
            return 0;

        var cooledDownIds = backoff.GetActiveCooldownIds(now);
        var query = db.PackageVersions.AsNoTracking()
            .Where(v => ((v.Ecosystem == "nuget" && allowedNuGet.Contains(v.Source)) ||
                         (v.Ecosystem == "npm" && allowedNpm.Contains(v.Source))) &&
                        (v.LicenseCheckedAtUtc == null || v.LicenseCheckedAtUtc < staleCutoff));

        if (cooledDownIds.Count is > 0 and <= 500)
            query = query.Where(v => !cooledDownIds.Contains(v.Id));

        // Prioritize unchecked and newest packages (highest Id first) so newly reported CI dependencies
        // receive immediate SPDX and License-Flip auditing even during initial catalog backfill.
        var fetchLimit = cooledDownIds.Count > 500
            ? maxBatchSize + Math.Min(cooledDownIds.Count, 2000)
            : maxBatchSize;

        var candidates = await query
            .OrderBy(v => v.LicenseCheckedAtUtc.HasValue)
            .ThenByDescending(v => v.Id)
            .Take(fetchLimit)
            .ToListAsync(cancellationToken);

        var permitted = candidates
            .Where(v => !cooledDownIds.Contains(v.Id) && AllowedPackageSources.Contains(configuration, v.Ecosystem, v.Source))
            .Take(maxBatchSize)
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
                    {
                        fetched[pv.Id] = result;
                        backoff.Clear(pv.Id);
                    }
                    else
                    {
                        backoff.RecordFailure(pv.Id, DateTime.UtcNow);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    backoff.RecordFailure(pv.Id, DateTime.UtcNow);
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
