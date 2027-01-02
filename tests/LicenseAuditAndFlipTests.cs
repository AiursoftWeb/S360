using System.Net;
using System.Text;
using Aiursoft.S360.Entities;
using Aiursoft.S360.InMemory;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.BackgroundJobs;
using Aiursoft.S360.Services.Licensing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace Aiursoft.S360.Tests;

[TestClass]
public class LicenseAuditAndFlipTests
{
    private const string NuGetSource = "https://nupkg.aiursoft.com/v3/index.json";
    private const string NpmSource = "https://nopkg.aiursoft.com/npm";

    private static InMemoryContext CreateDb() => new(
        new DbContextOptionsBuilder<InMemoryContext>()
            .UseInMemoryDatabase("s360-license-p2-" + Guid.NewGuid())
            .Options);

    [TestMethod]
    public void ParseNuspecHandlesExpressionFileUrlNoneMalformedAndBlocksXxe()
    {
        var expression = RegistryLicenseMetadataFetcher.ParseNuspec("""
            <?xml version="1.0" encoding="utf-8"?>
            <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
              <metadata>
                <id>Newtonsoft.Json</id>
                <version>13.0.4</version>
                <license type="expression">MIT</license>
                <licenseUrl>https://licenses.nuget.org/MIT</licenseUrl>
              </metadata>
            </package>
            """);
        Assert.IsNotNull(expression);
        Assert.AreEqual(PackageLicenseTypes.Expression, expression.LicenseType);
        Assert.AreEqual("MIT", expression.LicenseExpression);
        Assert.AreEqual("https://licenses.nuget.org/MIT", expression.LicenseUrl);

        var bomExpression = RegistryLicenseMetadataFetcher.ParseNuspec(
            "\uFEFF<?xml version=\"1.0\" encoding=\"utf-8\"?><package><metadata><license type=\"expression\">Apache-2.0</license></metadata></package>");
        Assert.IsNotNull(bomExpression);
        Assert.AreEqual(PackageLicenseTypes.Expression, bomExpression.LicenseType);
        Assert.AreEqual("Apache-2.0", bomExpression.LicenseExpression);

        var file = RegistryLicenseMetadataFetcher.ParseNuspec("""
            <package xmlns="http://schemas.microsoft.com/packaging/2012/06/nuspec.xsd">
              <metadata>
                <id>SQLite</id>
                <version>3.53.4</version>
                <license type="file">LICENSE.txt</license>
                <licenseUrl>https://aka.ms/deprecateLicenseUrl</licenseUrl>
              </metadata>
            </package>
            """);
        Assert.IsNotNull(file);
        Assert.AreEqual(PackageLicenseTypes.File, file.LicenseType);
        Assert.AreEqual("LICENSE.txt", file.LicenseExpression);
        Assert.AreEqual("https://aka.ms/deprecateLicenseUrl", file.LicenseUrl);

        var legacyUrl = RegistryLicenseMetadataFetcher.ParseNuspec("""
            <package>
              <metadata>
                <id>Open.Nat</id>
                <licenseUrl>http://opensource.org/licenses/MIT</licenseUrl>
              </metadata>
            </package>
            """);
        Assert.IsNotNull(legacyUrl);
        Assert.AreEqual(PackageLicenseTypes.Url, legacyUrl.LicenseType);
        Assert.IsNull(legacyUrl.LicenseExpression);
        Assert.AreEqual("http://opensource.org/licenses/MIT", legacyUrl.LicenseUrl);

        var none = RegistryLicenseMetadataFetcher.ParseNuspec("""
            <package><metadata><id>NoLicense</id><licenseUrl>javascript:alert(1)</licenseUrl></metadata></package>
            """);
        Assert.IsNotNull(none);
        Assert.AreEqual(PackageLicenseTypes.None, none.LicenseType);
        Assert.IsNull(none.LicenseExpression);
        Assert.IsNull(none.LicenseUrl);

        // XXE payload and malformed XML must return null (not "none") so callers do not poison the DB for 30 days
        var xxe = RegistryLicenseMetadataFetcher.ParseNuspec("""
            <?xml version="1.0"?>
            <!DOCTYPE package [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
            <package><metadata><license type="expression">&xxe;</license></metadata></package>
            """);
        Assert.IsNull(xxe);
        Assert.IsNull(RegistryLicenseMetadataFetcher.ParseNuspec("<package><metadata><broken"));
    }

    [TestMethod]
    public async Task FetcherStripsUtf8BomBytesAndMalformedNuspecDoesNotPoisonDatabase()
    {
        const string indexJson = """
            {"version":"3.0.0","resources":[{"@id":"https://nupkg.aiursoft.com/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"}]}
            """;
        var bomXmlBytes = Encoding.UTF8.GetPreamble()
            .Concat(Encoding.UTF8.GetBytes("""
                <?xml version="1.0" encoding="utf-8"?>
                <package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd">
                  <metadata>
                    <id>BomPackage</id>
                    <version>1.2.3</version>
                    <license type="expression">Apache-2.0</license>
                  </metadata>
                </package>
                """))
            .ToArray();
        var malformedBytes = Encoding.UTF8.GetBytes("<package><metadata><unclosed");

        var rawRoutes = new Dictionary<string, (HttpStatusCode Status, byte[] Body)>(StringComparer.OrdinalIgnoreCase)
        {
            [NuGetSource] = (HttpStatusCode.OK, Encoding.UTF8.GetBytes(indexJson)),
            ["https://nupkg.aiursoft.com/v3-flatcontainer/bompackage/1.2.3/bompackage.nuspec"] = (HttpStatusCode.OK, bomXmlBytes),
            ["https://nupkg.aiursoft.com/v3-flatcontainer/corruptpkg/1.0.0/corruptpkg.nuspec"] = (HttpStatusCode.OK, malformedBytes)
        };

        var fetcher = new RegistryLicenseMetadataFetcher(
            new StubHttpClientFactory(new RawBytesHttpHandler(rawRoutes)),
            NullLogger<RegistryLicenseMetadataFetcher>.Instance);

        var bomResult = await fetcher.FetchAsync("nuget", "BomPackage", "1.2.3", NuGetSource);
        Assert.IsNotNull(bomResult);
        Assert.AreEqual(PackageLicenseTypes.Expression, bomResult.LicenseType);
        Assert.AreEqual("Apache-2.0", bomResult.LicenseExpression);

        var corruptResult = await fetcher.FetchAsync("nuget", "CorruptPkg", "1.0.0", NuGetSource);
        Assert.IsNull(corruptResult);

        await using var db = CreateDb();
        db.PackageVersions.AddRange(
            new PackageVersion { Ecosystem = "nuget", Name = "BomPackage", Version = "1.2.3", Source = NuGetSource },
            new PackageVersion { Ecosystem = "nuget", Name = "CorruptPkg", Version = "1.0.0", Source = NuGetSource });
        await db.SaveChangesAsync();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["SupplyChain:NuGetSources:0"] = NuGetSource })
            .Build();
        var job = new LicenseAuditJob(db, fetcher, config, new LicenseAuditFailureBackoff(), NullLogger<LicenseAuditJob>.Instance);
        var updated = await job.ExecuteAsync(CancellationToken.None);
        Assert.AreEqual(1, updated);

        var bomRow = await db.PackageVersions.SingleAsync(v => v.Name == "BomPackage");
        Assert.AreEqual(PackageLicenseTypes.Expression, bomRow.LicenseType);
        Assert.AreEqual("Apache-2.0", bomRow.LicenseExpression);
        Assert.IsNotNull(bomRow.LicenseCheckedAtUtc);

        var corruptRow = await db.PackageVersions.SingleAsync(v => v.Name == "CorruptPkg");
        Assert.IsNull(corruptRow.LicenseType);
        Assert.IsNull(corruptRow.LicenseCheckedAtUtc);
    }

    [TestMethod]
    public void ParseNpmMetadataHandlesAllStandardAndLegacyLicenseFormats()
    {
        var spdx = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"jszip","version":"3.10.1","license":"(MIT OR GPL-3.0)"}""");
        Assert.IsNotNull(spdx);
        Assert.AreEqual(PackageLicenseTypes.Expression, spdx.LicenseType);
        Assert.AreEqual("(MIT OR GPL-3.0)", spdx.LicenseExpression);

        var file = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"ckeditor5","version":"49.3.2","license":"SEE LICENSE IN LICENSE.md"}""");
        Assert.IsNotNull(file);
        Assert.AreEqual(PackageLicenseTypes.File, file.LicenseType);
        Assert.AreEqual("SEE LICENSE IN LICENSE.md", file.LicenseExpression);

        var url = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"highcharts","version":"13.1.1","license":"https://www.highcharts.com/license"}""");
        Assert.IsNotNull(url);
        Assert.AreEqual(PackageLicenseTypes.Url, url.LicenseType);
        Assert.AreEqual("https://www.highcharts.com/license", url.LicenseUrl);

        var legacyObj = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"old","version":"1.0.0","license":{"type":"Apache-2.0","url":"https://www.apache.org/licenses/LICENSE-2.0"}}""");
        Assert.IsNotNull(legacyObj);
        Assert.AreEqual(PackageLicenseTypes.Expression, legacyObj.LicenseType);
        Assert.AreEqual("Apache-2.0", legacyObj.LicenseExpression);
        Assert.AreEqual("https://www.apache.org/licenses/LICENSE-2.0", legacyObj.LicenseUrl);

        var legacyArray = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"dual","version":"1.0.0","licenses":[{"type":"MIT"},{"type":"Apache-2.0"}]}""");
        Assert.IsNotNull(legacyArray);
        Assert.AreEqual(PackageLicenseTypes.Expression, legacyArray.LicenseType);
        Assert.AreEqual("MIT OR Apache-2.0", legacyArray.LicenseExpression);

        var packument = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata(
            """{"name":"@types/node","versions":{"22.10.0":{"version":"22.10.0","license":"MIT"}}}""",
            "22.10.0");
        Assert.IsNotNull(packument);
        Assert.AreEqual(PackageLicenseTypes.Expression, packument.LicenseType);
        Assert.AreEqual("MIT", packument.LicenseExpression);

        var missing = RegistryLicenseMetadataFetcher.ParseNpmVersionMetadata("""{"name":"mystery","version":"1.0.0"}""");
        Assert.IsNotNull(missing);
        Assert.AreEqual(PackageLicenseTypes.None, missing.LicenseType);
    }

    [TestMethod]
    public async Task RegistryFetcherEnforcesSameOriginHttpsSsrfGuardAndSizeLimit()
    {
        var routes = new Dictionary<string, (HttpStatusCode Status, string Body)>(StringComparer.OrdinalIgnoreCase)
        {
            ["https://nupkg.aiursoft.com/v3/index.json"] = (HttpStatusCode.OK, """
                {"version":"3.0.0","resources":[{"@id":"https://nupkg.aiursoft.com/v3/package","@type":"PackageBaseAddress/3.0.0"}]}
                """),
            ["https://nupkg.aiursoft.com/v3/package/npgsql/10.0.1/npgsql.nuspec"] = (HttpStatusCode.OK, """
                <package><metadata><license type="expression">PostgreSQL</license></metadata></package>
                """),
            ["https://nupkg.aiursoft.com/v3/package/fourpart/1.0.0/fourpart.nuspec"] = (HttpStatusCode.OK, """
                <package><metadata><license type="expression">MIT</license></metadata></package>
                """),
            ["https://nupkg.aiursoft.com/v3/package/huge/1.0.0/huge.nuspec"] = (HttpStatusCode.OK, new string('A', 1_200_000)),
            // Rogue index attempting SSRF redirect to AWS metadata / cross-host
            ["https://rogue.example/v3/index.json"] = (HttpStatusCode.OK, """
                {"version":"3.0.0","resources":[{"@id":"http://169.254.169.254/latest/meta-data","@type":"PackageBaseAddress/3.0.0"}]}
                """),
            // Scoped npm fallback to packument when single-version returns 404
            ["https://nopkg.aiursoft.com/npm/%40types/node"] = (HttpStatusCode.OK, """
                {"name":"@types/node","versions":{"22.0.0":{"version":"22.0.0","license":"MIT"}}}
                """)
        };

        var factory = new StubHttpClientFactory(new StubHttpHandler(routes));
        var fetcher = new RegistryLicenseMetadataFetcher(factory, NullLogger<RegistryLicenseMetadataFetcher>.Instance);

        var npgsql = await fetcher.FetchAsync("nuget", "Npgsql", "10.0.1", NuGetSource);
        Assert.IsNotNull(npgsql);
        Assert.AreEqual(PackageLicenseTypes.Expression, npgsql.LicenseType);
        Assert.AreEqual("PostgreSQL", npgsql.LicenseExpression);

        // 4-part version normalization fallback (1.0.0.0 -> 1.0.0)
        var fourPart = await fetcher.FetchAsync("nuget", "FourPart", "1.0.0.0", NuGetSource);
        Assert.IsNotNull(fourPart);
        Assert.AreEqual("MIT", fourPart.LicenseExpression);

        // Oversized > 1 MiB response aborted safely
        var oversized = await fetcher.FetchAsync("nuget", "Huge", "1.0.0", NuGetSource);
        Assert.IsNull(oversized);

        // SSRF cross-host/HTTP PackageBaseAddress and UserInfo injection rejected
        var ssrf = await fetcher.FetchAsync("nuget", "Victim", "1.0.0", "https://rogue.example/v3/index.json");
        Assert.IsNull(ssrf);

        var userInfoRoutes = new Dictionary<string, (HttpStatusCode Status, string Body)>(StringComparer.OrdinalIgnoreCase)
        {
            ["https://userinfo.example/v3/index.json"] = (HttpStatusCode.OK, """
                {"version":"3.0.0","resources":[{"@id":"https://user:pass@userinfo.example/v3/package","@type":"PackageBaseAddress/3.0.0"}]}
                """)
        };
        var userInfoFetcher = new RegistryLicenseMetadataFetcher(new StubHttpClientFactory(new StubHttpHandler(userInfoRoutes)), NullLogger<RegistryLicenseMetadataFetcher>.Instance);
        Assert.IsNull(await userInfoFetcher.FetchAsync("nuget", "Victim", "1.0.0", "https://userinfo.example/v3/index.json"));

        // Caller cancellation token must propagate instead of being swallowed
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelledTriggered = false;
        try
        {
            await fetcher.FetchAsync("nuget", "Npgsql", "10.0.1", NuGetSource, cts.Token);
        }
        catch (OperationCanceledException)
        {
            cancelledTriggered = true;
        }
        Assert.IsTrue(cancelledTriggered, "Caller cancellation token must propagate out of FetchAsync.");

        // Scoped npm fallback to packument
        var scoped = await fetcher.FetchAsync("npm", "@types/node", "22.0.0", NpmSource);
        Assert.IsNotNull(scoped);
        Assert.AreEqual(PackageLicenseTypes.Expression, scoped.LicenseType);
        Assert.AreEqual("MIT", scoped.LicenseExpression);
    }

    [TestMethod]
    public async Task LicenseAuditJobFetchesOnlyPermittedSourcesAndIsIdempotent()
    {
        await using var db = CreateDb();
        var staleTime = DateTime.UtcNow.AddDays(-40);
        var freshTime = DateTime.UtcNow.AddDays(-1);
        db.PackageVersions.AddRange(
            new PackageVersion { Ecosystem = "nuget", Name = "Npgsql", Version = "10.0.1", Source = NuGetSource },
            new PackageVersion { Ecosystem = "npm", Name = "lodash", Version = "4.18.1", Source = NpmSource },
            new PackageVersion { Ecosystem = "nuget", Name = "StalePkg", Version = "1.0.0", Source = NuGetSource, LicenseType = PackageLicenseTypes.None, LicenseCheckedAtUtc = staleTime },
            new PackageVersion { Ecosystem = "nuget", Name = "FreshPkg", Version = "1.0.0", Source = NuGetSource, LicenseType = PackageLicenseTypes.Expression, LicenseExpression = "MIT", LicenseCheckedAtUtc = freshTime },
            new PackageVersion { Ecosystem = "nuget", Name = "UntrustedPkg", Version = "1.0.0", Source = "https://evil.example/v3/index.json" });
        await db.SaveChangesAsync();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SupplyChain:NuGetSources:0"] = NuGetSource,
                ["SupplyChain:NpmSources:0"] = NpmSource
            })
            .Build();

        var fetchedKeys = new List<string>();
        var stubFetcher = new DelegateLicenseFetcher((eco, name, ver, src) =>
        {
            fetchedKeys.Add($"{eco}:{name}@{ver}|{src}");
            return name switch
            {
                "Npgsql" => new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, "PostgreSQL", "https://licenses.nuget.org/PostgreSQL"),
                "lodash" => new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, "MIT", null),
                "StalePkg" => new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, "Apache-2.0", null),
                _ => null
            };
        });

        var job = new LicenseAuditJob(db, stubFetcher, config, new LicenseAuditFailureBackoff(), NullLogger<LicenseAuditJob>.Instance);
        var firstUpdated = await job.ExecuteAsync(CancellationToken.None);
        Assert.AreEqual(3, firstUpdated);
        Assert.IsFalse(fetchedKeys.Any(k => k.Contains("UntrustedPkg", StringComparison.Ordinal)), "Unpermitted source must never be fetched.");
        Assert.IsFalse(fetchedKeys.Any(k => k.Contains("FreshPkg", StringComparison.Ordinal)), "Freshly audited package must not be re-fetched.");

        var npgsql = await db.PackageVersions.SingleAsync(v => v.Name == "Npgsql");
        Assert.AreEqual(PackageLicenseTypes.Expression, npgsql.LicenseType);
        Assert.AreEqual("PostgreSQL", npgsql.LicenseExpression);
        Assert.IsNotNull(npgsql.LicenseCheckedAtUtc);

        var untrusted = await db.PackageVersions.SingleAsync(v => v.Name == "UntrustedPkg");
        Assert.IsNull(untrusted.LicenseCheckedAtUtc);

        // Second run is idempotent (0 updates)
        fetchedKeys.Clear();
        var secondUpdated = await job.ExecuteAsync(CancellationToken.None);
        Assert.AreEqual(0, secondUpdated);
        Assert.AreEqual(0, fetchedKeys.Count);
    }

    [TestMethod]
    public async Task LicenseAuditJobPrioritizesNewestPackagesAndBacksOffFailingEntriesWithoutStarvation()
    {
        await using var db = CreateDb();
        db.PackageVersions.AddRange(
            new PackageVersion { Ecosystem = "nuget", Name = "OlderValid1", Version = "1.0.0", Source = NuGetSource },
            new PackageVersion { Ecosystem = "nuget", Name = "OlderValid2", Version = "1.0.0", Source = NuGetSource },
            new PackageVersion { Ecosystem = "nuget", Name = "Delisted404A", Version = "1.0.0", Source = NuGetSource },
            new PackageVersion { Ecosystem = "nuget", Name = "Delisted404B", Version = "1.0.0", Source = NuGetSource },
            new PackageVersion { Ecosystem = "nuget", Name = "NewestValid", Version = "2.0.0", Source = NuGetSource });
        await db.SaveChangesAsync();

        var config = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?>
            {
                ["SupplyChain:NuGetSources:0"] = NuGetSource
            })
            .Build();

        var attempts = new List<string>();
        var stubFetcher = new DelegateLicenseFetcher((_, name, _, _) =>
        {
            lock (attempts) attempts.Add(name);
            return name.StartsWith("Delisted", StringComparison.Ordinal)
                ? null
                : new FetchedPackageLicenseMetadata(PackageLicenseTypes.Expression, "MIT", null);
        });

        var backoff = new LicenseAuditFailureBackoff();
        var job = new LicenseAuditJob(db, stubFetcher, config, backoff, NullLogger<LicenseAuditJob>.Instance);

        // Batch 1 (size 2): picks newest 2 (NewestValid + Delisted404B) — NewestValid succeeds, Delisted404B enters 6h cooldown
        var run1 = await job.ExecuteAsync(CancellationToken.None, maxBatchSize: 2);
        Assert.AreEqual(1, run1);
        Assert.IsNotNull((await db.PackageVersions.SingleAsync(v => v.Name == "NewestValid")).LicenseCheckedAtUtc);
        Assert.IsNull((await db.PackageVersions.SingleAsync(v => v.Name == "Delisted404B")).LicenseCheckedAtUtc);

        // Batch 2 (size 2): Delisted404B is skipped due to cooldown; picks Delisted404A (fails -> cooldown) + OlderValid2 (succeeds)
        var run2 = await job.ExecuteAsync(CancellationToken.None, maxBatchSize: 2);
        Assert.AreEqual(1, run2);
        Assert.IsNotNull((await db.PackageVersions.SingleAsync(v => v.Name == "OlderValid2")).LicenseCheckedAtUtc);

        // Batch 3 (size 2): both Delisted packages are in cooldown so OlderValid1 is audited cleanly without starvation
        var run3 = await job.ExecuteAsync(CancellationToken.None, maxBatchSize: 2);
        Assert.AreEqual(1, run3);
        Assert.IsNotNull((await db.PackageVersions.SingleAsync(v => v.Name == "OlderValid1")).LicenseCheckedAtUtc);

        // Verify delisted packages were each attempted only once (not repeatedly hammering the registry)
        Assert.AreEqual(1, attempts.Count(a => a == "Delisted404A"));
        Assert.AreEqual(1, attempts.Count(a => a == "Delisted404B"));
    }

    [TestMethod]
    public async Task EvaluatorAppliesSpdxBooleanTreesFileAlertsExemptionsAndCrossMajorBoundary()
    {
        await using var db = CreateDb();
        var sync = new LicensePolicySyncService(db, NullLogger<LicensePolicySyncService>.Instance);
        await sync.SyncBuiltInAsync();
        var exemptions = await db.LicenseExemptions.AsNoTracking().ToListAsync();
        var spdx = SpdxLicenseEvaluator.BuiltIn;
        var now = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);

        PackageLicenseSnapshot Snap(string eco, string name, string ver, string type, string? expr, string? url = null) =>
            new(eco, name, ver, eco == "npm" ? NpmSource : NuGetSource, type, expr, url, now);

        // 1. Disjunction (OR) selects lowest risk: MIT OR GPL-3.0 => Allowed; EPL-2.0 OR GPL-3.0 => P1 ReviewRequired under mit-or-b2b, Allowed under os-gpl
        var jszip = Snap("npm", "jszip", "3.10.1", PackageLicenseTypes.Expression, "MIT OR GPL-3.0");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("npm", "jszip", "3.10.1", NpmSource, [jszip], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var elkjs = Snap("npm", "elkjs", "0.10.0", PackageLicenseTypes.Expression, "EPL-2.0 OR GPL-3.0");
        Assert.AreEqual(LicenseComplianceVerdict.ReviewRequired,
            LicenseComplianceEvaluator.Evaluate("npm", "elkjs", "0.10.0", NpmSource, [elkjs], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("npm", "elkjs", "0.10.0", NpmSource, [elkjs], spdx, PolicyProfileNames.OsGpl, exemptions, "aiursoft/anduinos-2", now).Verdict);

        // 2. Conjunction (AND) selects highest risk; UNLICENSED is blocked; Unlicense and Apache-2.0+ are allowed
        var andGpl = Snap("npm", "mixed", "1.0.0", PackageLicenseTypes.Expression, "MIT AND GPL-3.0-only");
        Assert.AreEqual(LicenseComplianceVerdict.Blocked,
            LicenseComplianceEvaluator.Evaluate("npm", "mixed", "1.0.0", NpmSource, [andGpl], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var andAgpl = Snap("npm", "agplmix", "1.0.0", PackageLicenseTypes.Expression, "MIT AND AGPL-3.0-only");
        Assert.AreEqual(LicenseComplianceVerdict.Blocked,
            LicenseComplianceEvaluator.Evaluate("npm", "agplmix", "1.0.0", NpmSource, [andAgpl], spdx, PolicyProfileNames.OsGpl, exemptions, "aiursoft/anduinos-2", now).Verdict);

        var unlicensed = Snap("npm", "closed", "1.0.0", PackageLicenseTypes.Expression, "UNLICENSED");
        Assert.AreEqual(LicenseComplianceVerdict.Blocked,
            LicenseComplianceEvaluator.Evaluate("npm", "closed", "1.0.0", NpmSource, [unlicensed], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var unlicensePublicDomain = Snap("npm", "pdlib", "1.0.0", PackageLicenseTypes.Expression, "Unlicense");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("npm", "pdlib", "1.0.0", NpmSource, [unlicensePublicDomain], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var apachePlus = Snap("nuget", "PlusLib", "1.0.0", PackageLicenseTypes.Expression, "Apache-2.0+");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("nuget", "PlusLib", "1.0.0", NuGetSource, [apachePlus], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        // 3. Seed permissive_file_verified exemptions EX-2026-002..005 allow exact locked major versions
        var sqlite3 = Snap("nuget", "SQLite", "3.53.4", PackageLicenseTypes.File, "LICENSE.txt");
        var sqlite3Res = LicenseComplianceEvaluator.Evaluate("nuget", "SQLite", "3.53.4", NuGetSource, [sqlite3], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now);
        Assert.AreEqual(LicenseComplianceVerdict.Allowed, sqlite3Res.Verdict);
        Assert.AreEqual("EX-2026-002", sqlite3Res.AppliedExemption?.ExemptionCode);

        var gera1 = Snap("nuget", "Gera.Chess", "1.2.0", PackageLicenseTypes.File, "LICENSE.md");
        Assert.AreEqual("EX-2026-003",
            LicenseComplianceEvaluator.Evaluate("nuget", "Gera.Chess", "1.2.0", NuGetSource, [gera1], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/chessserver", now).AppliedExemption?.ExemptionCode);

        var openNat2 = Snap("nuget", "Open.Nat", "2.1.0", PackageLicenseTypes.Url, null, "http://opensource.org/licenses/MIT");
        Assert.AreEqual("EX-2026-004",
            LicenseComplianceEvaluator.Evaluate("nuget", "Open.Nat", "2.1.0", NuGetSource, [openNat2], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).AppliedExemption?.ExemptionCode);

        var tencent3 = Snap("nuget", "TencentCloudSDK.Sms", "3.0.1499", PackageLicenseTypes.Url, null, "https://github.com/TencentCloud/tencentcloud-sdk-dotnet/blob/master/LICENSE");
        Assert.AreEqual("EX-2026-005",
            LicenseComplianceEvaluator.Evaluate("nuget", "TencentCloudSDK.Sms", "3.0.1499", NuGetSource, [tencent3], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).AppliedExemption?.ExemptionCode);

        // 4. Crossing major boundary above EX-2026-002 (SQLite 4.0.0 / 4.0.0-alpha.1 file) MUST BLOCK; switching to MIT ALLOWS
        var sqlite4File = Snap("nuget", "SQLite", "4.0.0", PackageLicenseTypes.File, "LICENSE.txt");
        var sqlite4Block = LicenseComplianceEvaluator.Evaluate("nuget", "SQLite", "4.0.0", NuGetSource, [sqlite3, sqlite4File], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now);
        Assert.AreEqual(LicenseComplianceVerdict.Blocked, sqlite4Block.Verdict);
        Assert.IsTrue(sqlite4Block.Flip?.IsCrossMajor);
        StringAssert.Contains(sqlite4Block.Reason, "EX-2026-002");

        var sqlite4PreFile = Snap("nuget", "SQLite", "4.0.0-alpha.1", PackageLicenseTypes.File, "LICENSE.txt");
        Assert.AreEqual(LicenseComplianceVerdict.Blocked,
            LicenseComplianceEvaluator.Evaluate("nuget", "SQLite", "4.0.0-alpha.1", NuGetSource, [sqlite4PreFile], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var sqlite4Mit = Snap("nuget", "SQLite", "4.0.0", PackageLicenseTypes.Expression, "MIT");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("nuget", "SQLite", "4.0.0", NuGetSource, [sqlite3, sqlite4Mit], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        // 5. Unexempted <license type="file"> / SEE LICENSE IN * / empty triggers P1 ReviewRequired
        var unknownFile = Snap("nuget", "UnknownFilePkg", "1.0.0", PackageLicenseTypes.File, "LICENSE.md");
        Assert.AreEqual(LicenseComplianceVerdict.ReviewRequired,
            LicenseComplianceEvaluator.Evaluate("nuget", "UnknownFilePkg", "1.0.0", NuGetSource, [unknownFile], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);

        var unknownEmpty = Snap("npm", "empty-license-pkg", "1.0.0", PackageLicenseTypes.None, null);
        Assert.AreEqual(LicenseComplianceVerdict.ReviewRequired,
            LicenseComplianceEvaluator.Evaluate("npm", "empty-license-pkg", "1.0.0", NpmSource, [unknownEmpty], spdx, PolicyProfileNames.MitOrB2B, exemptions, "aiursoft/kahla", now).Verdict);
    }

    [TestMethod]
    public void LicenseFlipBlocksRugPullsAcrossMajorAndMinorVersionsWithoutFalsePositives()
    {
        var spdx = SpdxLicenseEvaluator.BuiltIn;
        var now = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        PackageLicenseSnapshot Snap(string name, string ver, string type, string? expr, string? url = null) =>
            new("nuget", name, ver, NuGetSource, type, expr, url, now);

        // 1. Cross-major expression -> file (e.g. FutureTrap 2.1.13 Apache-2.0 -> 3.0.0 file: LICENSE.md) => BLOCKED
        var trapV2 = Snap("FutureTrap", "2.1.13", PackageLicenseTypes.Expression, "Apache-2.0");
        var trapV3 = Snap("FutureTrap", "3.0.0", PackageLicenseTypes.File, "LICENSE.md");
        var trapV3Result = LicenseComplianceEvaluator.Evaluate("nuget", "FutureTrap", "3.0.0", NuGetSource, [trapV2, trapV3], spdx, nowUtc: now);
        Assert.AreEqual(LicenseComplianceVerdict.Blocked, trapV3Result.Verdict);
        Assert.IsNotNull(trapV3Result.Flip);
        Assert.IsTrue(trapV3Result.Flip.IsCrossMajor);
        Assert.AreEqual("expression-to-file", trapV3Result.Flip.Kind);

        // 2. Same-major minor flip + anti-evasion patch (2.7.7 Apache-2.0 -> 2.8.0 file -> 2.8.2 file) => BOTH 2.8.0 and 2.8.2 BLOCKED
        var minor1 = Snap("MinorTrap", "2.7.7", PackageLicenseTypes.Expression, "Apache-2.0");
        var minor2 = Snap("MinorTrap", "2.8.0", PackageLicenseTypes.File, "OSMFEULA.txt");
        var minor3 = Snap("MinorTrap", "2.8.2", PackageLicenseTypes.File, "OSMFEULA.txt");
        var res280 = LicenseComplianceEvaluator.Evaluate("nuget", "MinorTrap", "2.8.0", NuGetSource, [minor1, minor2, minor3], spdx, nowUtc: now);
        var res282 = LicenseComplianceEvaluator.Evaluate("nuget", "MinorTrap", "2.8.2", NuGetSource, [minor1, minor2, minor3], spdx, nowUtc: now);
        Assert.AreEqual(LicenseComplianceVerdict.Blocked, res280.Verdict);
        Assert.AreEqual(LicenseComplianceVerdict.Blocked, res282.Verdict);
        Assert.AreEqual("2.7.7", res282.Flip?.FromVersion);

        // 3. Cross-major permissive -> weak copyleft (1.0.0 MIT -> 2.0.0 LGPL-3.0-only) => BLOCKED
        var lgplOld = Snap("ShiftLib", "1.0.0", PackageLicenseTypes.Expression, "MIT");
        var lgplNew = Snap("ShiftLib", "2.0.0", PackageLicenseTypes.Expression, "LGPL-3.0-only");
        var lgplRes = LicenseComplianceEvaluator.Evaluate("nuget", "ShiftLib", "2.0.0", NuGetSource, [lgplOld, lgplNew], spdx, nowUtc: now);
        Assert.AreEqual(LicenseComplianceVerdict.Blocked, lgplRes.Verdict);
        Assert.IsTrue(lgplRes.Flip?.IsCrossMajor);

        // 4. Benign permissive-to-permissive (BSD-3-Clause -> MIT) and url/file -> permissive expression => ALLOWED (zero false positives)
        var benign1 = Snap("BenignLib", "1.0.0", PackageLicenseTypes.Expression, "BSD-3-Clause");
        var benign2 = Snap("BenignLib", "2.0.0", PackageLicenseTypes.Expression, "MIT");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("nuget", "BenignLib", "2.0.0", NuGetSource, [benign1, benign2], spdx, nowUtc: now).Verdict);

        var upgrade1 = Snap("UpgradeLib", "1.0.0", PackageLicenseTypes.Url, null, "https://example.com/license");
        var upgrade2 = Snap("UpgradeLib", "2.0.0", PackageLicenseTypes.Expression, "Apache-2.0");
        Assert.AreEqual(LicenseComplianceVerdict.Allowed,
            LicenseComplianceEvaluator.Evaluate("nuget", "UpgradeLib", "2.0.0", NuGetSource, [upgrade1, upgrade2], spdx, nowUtc: now).Verdict);

        // 5. Explicit active LicenseExemption overrides a license flip for the exempted repo, but NEVER overrides a Security block
        var exemption = new LicenseExemption
        {
            ExemptionCode = "EX-2027-FLIP",
            Repository = "aiursoft/rms",
            Ecosystem = "nuget",
            PackageName = "FutureTrap",
            VersionRange = ">=3.0.0 <4.0.0",
            ExemptionType = LicenseExemptionType.PermissiveFileVerified,
            ElectedLicense = "MIT (verified file)",
            Reason = "Legal verified LICENSE.md in 3.x is still MIT.",
            EvidenceRef = "Board57#3025",
            ApprovedBy = "Anduin",
            ExpiresAtUtc = now.AddDays(90),
            Status = LicenseExemptionStatus.Active
        };
        var exemptedFlip = LicenseComplianceEvaluator.Evaluate(
            "nuget", "FutureTrap", "3.0.0", NuGetSource, [trapV2, trapV3], spdx,
            PolicyProfileNames.MitOrB2B, [exemption], "aiursoft/rms", now);
        Assert.AreEqual(LicenseComplianceVerdict.Allowed, exemptedFlip.Verdict);

        var approval = new PackageRule
        {
            Id = 10,
            Kind = RuleKind.Approval,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "FutureTrap",
            Version = "*",
            Source = NuGetSource,
            RequestedAtUtc = now.AddDays(-1),
            ExpiresAtUtc = now.AddDays(30)
        };
        var securityBlock = new PackageRule
        {
            Id = 11,
            Kind = RuleKind.Block,
            Status = RuleStatus.Approved,
            RuleCategory = RuleCategory.Security,
            PolicyProfiles = PolicyProfileNames.All,
            Ecosystem = "nuget",
            PackagePattern = "FutureTrap",
            Version = "*",
            Justification = "Active malicious package release"
        };
        var decision = TrustService.Evaluate(
            new Dependency { Ecosystem = "nuget", Name = "FutureTrap", Version = "3.0.0", Source = NuGetSource },
            [approval], [securityBlock], now,
            policyProfile: PolicyProfileNames.MitOrB2B,
            exemptions: [exemption],
            repository: "aiursoft/rms",
            licenseAssessment: exemptedFlip);
        Assert.IsFalse(decision.Trusted);
        StringAssert.Contains(decision.Reason, "Active malicious package release");
    }

    private sealed class StubHttpClientFactory(HttpMessageHandler handler) : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(handler, disposeHandler: false);
    }

    private sealed class StubHttpHandler(Dictionary<string, (HttpStatusCode Status, string Body)> routes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.AbsoluteUri ?? string.Empty;
            if (routes.TryGetValue(url, out var entry))
            {
                return Task.FromResult(new HttpResponseMessage(entry.Status)
                {
                    Content = new StringContent(entry.Body, Encoding.UTF8, "text/plain")
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class RawBytesHttpHandler(Dictionary<string, (HttpStatusCode Status, byte[] Body)> routes) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var url = request.RequestUri?.AbsoluteUri ?? string.Empty;
            if (routes.TryGetValue(url, out var entry))
            {
                return Task.FromResult(new HttpResponseMessage(entry.Status)
                {
                    Content = new ByteArrayContent(entry.Body)
                });
            }
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
        }
    }

    private sealed class DelegateLicenseFetcher(
        Func<string, string, string, string, FetchedPackageLicenseMetadata?> handler) : ILicenseMetadataFetcher
    {
        public Task<FetchedPackageLicenseMetadata?> FetchAsync(
            string ecosystem,
            string packageName,
            string version,
            string source,
            CancellationToken cancellationToken = default) =>
            Task.FromResult(handler(ecosystem, packageName, version, source));
    }
}
