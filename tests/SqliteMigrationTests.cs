using Aiursoft.S360.Entities;
using Aiursoft.S360.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;

namespace Aiursoft.S360.Tests;

[TestClass]
public class SqliteMigrationTests
{
    [TestMethod]
    public async Task SupplyChainMigrationsCreateUsableRelationalSchema()
    {
        var file = Path.Combine(Path.GetTempPath(), "s360-migration-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var options = new DbContextOptionsBuilder<SqliteContext>()
                .UseSqlite($"Data Source={file}").Options;
            await using (var db = new SqliteContext(options))
            {
                await db.Database.MigrateAsync();


                db.Rules.Add(new PackageRule
                {
                    ApplicationId = null,
                    Ecosystem = "nuget",
                    PackagePattern = "Example.*",
                    Version = "1.*",
                    Source = "https://api.nuget.org/v3/index.json",
                    Status = RuleStatus.Approved,
                    Reviews = [new RuleChange {
                        RuleId = 0,
                        Decision = RuleStatus.Approved, ReportHash = new string('b', 64),
                        DecisionBatchId = new string('c', 32)
                    }]
                });
                db.PackageVersions.Add(new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "Example.Package",
                    Version = "1.0.0",
                    Source = "https://api.nuget.org/v3/index.json"
                });
                db.BuildChecks.Add(new BuildCheck
                {
                    RunId = Guid.NewGuid().ToString("N"),
                    ScannedProjectCount = 2,
                    Trusted = true,
                    GraphJson = "[]"
                });
                await db.SaveChangesAsync();
            }
            await using (var db = new SqliteContext(options))
            {
                Assert.AreEqual(1, await db.Rules.Where(r => r.Kind == RuleKind.Approval).CountAsync());
                Assert.AreEqual(1, await db.PackageVersions.CountAsync());
                var storedArtifact = await db.PackageVersions.SingleAsync();
                Assert.AreEqual("Example.Package", storedArtifact.Name);
                Assert.AreEqual("1.0.0", storedArtifact.Version);
                var review = await db.RuleChanges.SingleAsync();
                Assert.AreEqual(new string('b', 64), review.ReportHash);
                Assert.AreEqual(new string('c', 32), review.DecisionBatchId);
                Assert.AreEqual(2, (await db.BuildChecks.SingleAsync()).ScannedProjectCount);
                Assert.AreEqual("[]", (await db.BuildChecks.SingleAsync()).GraphJson);
                Assert.AreEqual(0, (await db.Database.GetPendingMigrationsAsync()).Count());
            }
        }
        finally
        {
            if (File.Exists(file)) File.Delete(file);
        }
    }

    [TestMethod]
    public async Task AdvisoryRevisionMigrationPreservesExistingCurrentState()
    {
        var file = Path.Combine(Path.GetTempPath(), "s360-revision-migration-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            var options = new DbContextOptionsBuilder<SqliteContext>()
                .UseSqlite($"Data Source={file}").Options;
            await using (var db = new SqliteContext(options))
            {
                await db.GetService<IMigrator>().MigrateAsync("20260923132803_RecordScannedProjectCount");
                db.Vulnerabilities.Add(new Vulnerability
                {
                    Ecosystem = "npm",
                    PackageName = "sample",
                    SourceId = "GHSA-test-1111-2222",
                    Aliases = "[\"CVE-2026-0001\"]",
                    Summary = "Original finding",
                    Severity = "HIGH",
                    ModifiedAtUtc = new DateTime(2026, 9, 23, 0, 0, 0, DateTimeKind.Utc),
                    FetchedAtUtc = new DateTime(2026, 9, 23, 1, 0, 0, DateTimeKind.Utc),
                    RawAffectedJson = "[]"
                });
                await db.SaveChangesAsync();
                await db.Database.MigrateAsync();
            }
            await using (var db = new SqliteContext(options))
            {
                var revision = await db.VulnerabilityRevisions.SingleAsync();
                Assert.AreEqual("Original finding", revision.Summary);
                Assert.AreEqual("HIGH", revision.Severity);
                Assert.AreEqual("[]", revision.RawAffectedJson);
                Assert.AreEqual(0, (await db.Database.GetPendingMigrationsAsync()).Count());
            }
        }
        finally
        {
            if (File.Exists(file)) File.Delete(file);
        }
    }
    [TestMethod]
    public async Task CheckContextMigrationPreservesLegacyChecksAsUnclassified()
    {
        var file = Path.Combine(Path.GetTempPath(), "s360-check-context-" + Guid.NewGuid().ToString("N") + ".db");
        try
        {
            await using var db = new SqliteContext(new DbContextOptionsBuilder<SqliteContext>()
                .UseSqlite($"Data Source={file}").Options);
            await db.GetService<IMigrator>().MigrateAsync("20260923142925_PreserveAdvisoryRevisions");
            await db.Database.ExecuteSqlRawAsync("""
                INSERT INTO BuildChecks (Project, "Commit", Pipeline, RunId, BatchIndex, BatchCount,
                    ScannedProjectCount, CreatedAtUtc, Trusted)
                VALUES ('legacy-project', 'legacy-commit', 'legacy-pipeline',
                    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', 0, 1, 1, '2026-10-17 12:00:00', 0);
                """);
            await db.Database.MigrateAsync();
            var legacy = await db.BuildChecks.SingleAsync();
            Assert.AreEqual("legacy-project", legacy.Project);
            Assert.AreEqual("legacy-commit", legacy.Commit);
            Assert.IsNull(legacy.ContextJson);
            Assert.AreEqual(Services.CheckKind.Unknown, Services.BuildCheckRun.Kind(legacy.ContextJson));
            legacy.ContextJson = "{\"Provider\":\"local\"}";
            await db.SaveChangesAsync();
            db.ChangeTracker.Clear();
            Assert.AreEqual(Services.CheckKind.Local,
                Services.BuildCheckRun.Kind((await db.BuildChecks.SingleAsync()).ContextJson));
        }
        finally { if (File.Exists(file)) File.Delete(file); }
    }
    [TestMethod]
    public async Task PublishedAuditMigrationPreservesCompletedLegacyRoundsWithoutGuessingFailedOnes()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = new SqliteContext(new DbContextOptionsBuilder<SqliteContext>()
            .UseSqlite(connection).Options);
        await db.GetService<IMigrator>().MigrateAsync("20261018134311_RecordDependencyGraphs");
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO VulnerabilitySyncStates (Id, LastAttemptAtUtc, LastSuccessAtUtc, LastError)
            VALUES (1, '2026-10-18 10:00:00', '2026-10-18 10:05:00', NULL),
                   (2, '2026-10-18 11:00:00', '2026-10-18 10:05:00', 'Interrupted legacy attempt'),
                   (3, NULL, NULL, NULL);
            """);
        await db.Database.MigrateAsync();
        var states = await db.VulnerabilitySyncStates.OrderBy(s => s.Id).ToListAsync();
        Assert.AreEqual(states[0].LastAttemptAtUtc, states[0].LastSuccessfulAttemptAtUtc);
        Assert.IsNull(states[1].LastSuccessfulAttemptAtUtc);
        Assert.IsNotNull(states[1].LastSuccessAtUtc);
        Assert.AreEqual("Interrupted legacy attempt", states[1].LastError);
        Assert.IsNull(states[2].LastSuccessfulAttemptAtUtc);
    }

    [TestMethod]
    public async Task ApiKeyTelemetryMigrationPreservesExistingKeysWithDefaults()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = new SqliteContext(new DbContextOptionsBuilder<SqliteContext>()
            .UseSqlite(connection).Options);
        await db.GetService<IMigrator>().MigrateAsync("20261114153852_SimplifyComplianceRules");
        var userId = Guid.NewGuid().ToString("D");
        var keyId = Guid.NewGuid().ToString("D").ToUpperInvariant();
        await db.Database.ExecuteSqlInterpolatedAsync($"""
            INSERT INTO AspNetUsers (Id, DisplayName, AvatarRelativePath, CreationTime, AccessFailedCount, EmailConfirmed, LockoutEnabled, PhoneNumberConfirmed, TwoFactorEnabled)
            VALUES ({userId}, 'Legacy User', 'avatar/default.png', '2026-11-14 00:00:00', 0, 1, 0, 0, 0);
            INSERT INTO ApiKeys (Id, Name, SecretHash, UserId, IsEnabled, CanPublishBaselines, CreatedAt, ExpirationTime, LastUsed)
            VALUES ({keyId}, 'Legacy Pre-Telemetry Key', '0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF', {userId}, 1, 0, '2026-11-14 00:00:00', '2027-11-14 00:00:00', NULL);
            """);
        await db.Database.MigrateAsync();
        var migrated = await db.ApiKeys.SingleAsync();
        Assert.AreEqual("Legacy Pre-Telemetry Key", migrated.Name);
        Assert.AreEqual(string.Empty, migrated.Prefix);
        Assert.AreEqual(0L, migrated.TotalUses);
        Assert.AreEqual(0, (await db.Database.GetPendingMigrationsAsync()).Count());
    }

    [TestMethod]
    public async Task LicenseRedlineMigrationPreservesLegacyRulesWithDefaultAllProfileAndSecurityCategory()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = new SqliteContext(new DbContextOptionsBuilder<SqliteContext>()
            .UseSqlite(connection).Options);
        await db.GetService<IMigrator>().MigrateAsync("20261129100810_AddApiKeyPrefixAndUsageTelemetry");
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO Rules (Kind, Status, Ecosystem, PackagePattern, Version, Source, IncludePrerelease, Justification, RequestedByUserId, RequestedAtUtc)
            VALUES (1, 1, 'nuget', 'Legacy.Blocked', '*', '', 0, 'Pre-migration block rule', 'admin', '2026-11-30 00:00:00');
            """);
        await db.Database.MigrateAsync();
        var rule = await db.Rules.SingleAsync();
        Assert.AreEqual("Legacy.Blocked", rule.PackagePattern);
        Assert.AreEqual(RuleCategory.Security, rule.RuleCategory);
        Assert.AreEqual(PolicyProfileNames.All, rule.PolicyProfiles);
        Assert.IsNull(rule.ManagedPolicyKey);
        Assert.AreEqual(0, await db.RepositoryPolicyProfiles.CountAsync());
        Assert.AreEqual(0, await db.LicenseExemptions.CountAsync());
        Assert.AreEqual(0, (await db.Database.GetPendingMigrationsAsync()).Count());
    }

    [TestMethod]
    public async Task PackageVersionLicenseMetadataMigrationPreservesExistingArtifactsWithNullMetadata()
    {
        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection("Data Source=:memory:");
        await connection.OpenAsync();
        await using var db = new SqliteContext(new DbContextOptionsBuilder<SqliteContext>()
            .UseSqlite(connection).Options);
        await db.GetService<IMigrator>().MigrateAsync("20261231181900_AddLicenseRedlineGovernance");
        await db.Database.ExecuteSqlRawAsync("""
            INSERT INTO PackageVersions (Ecosystem, Name, Version, Source, FirstSeenAtUtc)
            VALUES ('nuget', 'Newtonsoft.Json', '13.0.4', 'https://nupkg.aiursoft.com/v3/index.json', '2026-12-31 00:00:00');
            """);
        await db.Database.MigrateAsync();
        var artifact = await db.PackageVersions.SingleAsync();
        Assert.AreEqual("Newtonsoft.Json", artifact.Name);
        Assert.IsNull(artifact.LicenseType);
        Assert.IsNull(artifact.LicenseExpression);
        Assert.IsNull(artifact.LicenseUrl);
        Assert.IsNull(artifact.LicenseCheckedAtUtc);
        artifact.LicenseType = PackageLicenseTypes.Expression;
        artifact.LicenseExpression = "MIT";
        artifact.LicenseUrl = "https://licenses.nuget.org/MIT";
        artifact.LicenseCheckedAtUtc = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        await db.SaveChangesAsync();
        db.ChangeTracker.Clear();
        var reloaded = await db.PackageVersions.SingleAsync();
        Assert.AreEqual(PackageLicenseTypes.Expression, reloaded.LicenseType);
        Assert.AreEqual("MIT", reloaded.LicenseExpression);
        Assert.AreEqual(0, (await db.Database.GetPendingMigrationsAsync()).Count());
    }

}