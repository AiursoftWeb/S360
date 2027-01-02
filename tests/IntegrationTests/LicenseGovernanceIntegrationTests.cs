using System.Globalization;
using System.Net;
using Aiursoft.S360.Entities;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services.Authentication;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Tests.IntegrationTests;

[TestClass]
public class LicenseGovernanceIntegrationTests : TestBase
{
    private readonly string _secret = Guid.NewGuid().ToString("N");
    private readonly string _source = "https://nupkg.license.example/" + Guid.NewGuid().ToString("N") + "/index.json";
    private bool _touchedAuditState;
    private bool _createdAuditRow;
    private DateTime? _prevAttemptAtUtc;
    private DateTime? _prevSuccessfulAttemptAtUtc;
    private DateTime? _prevSuccessAtUtc;
    private int? _createdBlockId;

    [TestCleanup]
    public override async Task CleanServer()
    {
        if (Server != null)
        {
            GetService<IConfiguration>()["SupplyChain:NuGetSources:8"] = null;
            using var scope = Server.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var keyHash = ApiKeyPermissions.Hash(_secret);
            db.ApiKeys.RemoveRange(await db.ApiKeys.Where(k => k.SecretHash == keyHash).ToListAsync());
            db.Rules.RemoveRange(await db.Rules.Where(r => r.Source == _source).ToListAsync());
            db.PackageVersions.RemoveRange(await db.PackageVersions.Where(v => v.Source == _source).ToListAsync());
            if (_createdBlockId.HasValue)
            {
                var blockId = _createdBlockId.Value;
                db.RuleChanges.RemoveRange(await db.RuleChanges.Where(c => c.RuleId == blockId).ToListAsync());
                db.Rules.RemoveRange(await db.Rules.Where(r => r.Id == blockId).ToListAsync());
            }
            db.LicenseExemptions.RemoveRange(await db.LicenseExemptions.Where(e => e.ExemptionCode == "EX-INT-001").ToListAsync());
            if (_touchedAuditState)
            {
                var audit = await db.VulnerabilitySyncStates.FirstOrDefaultAsync();
                if (audit != null)
                {
                    if (_createdAuditRow)
                    {
                        db.VulnerabilitySyncStates.Remove(audit);
                    }
                    else
                    {
                        audit.LastAttemptAtUtc = _prevAttemptAtUtc;
                        audit.LastSuccessfulAttemptAtUtc = _prevSuccessfulAttemptAtUtc;
                        audit.LastSuccessAtUtc = _prevSuccessAtUtc;
                    }
                }
            }
            await db.SaveChangesAsync();
        }
        await base.CleanServer();
    }

    private async Task AuthorizeAndSeedApprovalsAsync(params string[] packageNames)
    {
        GetService<IConfiguration>()["SupplyChain:NuGetSources:8"] = _source;
        using var scope = Server!.Services.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
        var user = await db.Users.SingleAsync(u => u.Email == "admin@default.com");
        db.ApiKeys.Add(new ApiKey
        {
            Name = "License QA key",
            UserId = user.Id,
            SecretHash = ApiKeyPermissions.Hash(_secret),
            IsEnabled = true,
            CanPublishBaselines = true,
            ExpirationTime = DateTime.UtcNow.AddDays(1)
        });
        var now = DateTime.UtcNow;
        foreach (var pkg in packageNames)
        {
            db.Rules.Add(new PackageRule
            {
                Kind = RuleKind.Approval,
                Status = RuleStatus.Approved,
                Ecosystem = "nuget",
                PackagePattern = pkg,
                Version = "*",
                Source = _source,
                RequestedByUserId = user.Id,
                RequestedAtUtc = now.AddHours(-2),
                ExpiresAtUtc = now.AddDays(30)
            });
        }
        var audit = await db.VulnerabilitySyncStates.FirstOrDefaultAsync();
        if (audit == null)
        {
            _createdAuditRow = true;
            audit = new VulnerabilitySyncState();
            db.VulnerabilitySyncStates.Add(audit);
        }
        else if (!_touchedAuditState)
        {
            _prevAttemptAtUtc = audit.LastAttemptAtUtc;
            _prevSuccessfulAttemptAtUtc = audit.LastSuccessfulAttemptAtUtc;
            _prevSuccessAtUtc = audit.LastSuccessAtUtc;
        }
        _touchedAuditState = true;
        audit.LastAttemptAtUtc = now.AddMinutes(-2);
        audit.LastSuccessfulAttemptAtUtc = now.AddMinutes(-2);
        audit.LastSuccessAtUtc = now;
        await db.SaveChangesAsync();
        Http.DefaultRequestHeaders.Add("X-S360-Key", _secret);
    }

    private async Task<CheckResponse> CheckAsync(string repository, string packageName, string version)
    {
        using var res = await Http.PostAsJsonAsync("/api/check", new CheckRequest
        {
            Project = repository,
            RunId = Guid.NewGuid().ToString("N"),
            ScannedProjectCount = 1,
            Context = new CheckContext { Purpose = "review", Repository = repository },
            Dependencies = [new Dependency { Ecosystem = "nuget", Name = packageName, Version = version, Source = _source }]
        });
        res.EnsureSuccessStatusCode();
        return (await res.Content.ReadFromJsonAsync<CheckResponse>())!;
    }

    [TestMethod]
    public async Task StartupSeedsBuiltInRedlinePolicyAndMirrorAdmissionEnforcesSemVerCutoffs()
    {
        await AuthorizeAndSeedApprovalsAsync("MediatR", "QuestPDF", "Moq", "MySql.Data", "PDFsharp", "NPOI");

        var request = new MirrorCandidateRequest([
            new("nuget", "MediatR", "12.5.0", _source),
            new("nuget", "MediatR", "13.0.0", _source),
            new("nuget", "QuestPDF", "2024.10.1", _source),
            new("nuget", "Moq", "4.20.0", _source),
            new("nuget", "Moq", "4.20.2", _source),
            new("nuget", "MySql.Data", "9.6.0", _source),
            new("nuget", "PDFsharp", "6.2.4", _source),
            new("nuget", "PDFsharp", "6.5.0", _source),
            new("nuget", "NPOI", "2.7.7", _source),
            new("nuget", "NPOI", "2.8.0", _source)
        ]);

        using var response = await Http.PostAsJsonAsync("/api/artifacts/mirror/candidates", request);
        response.EnsureSuccessStatusCode();
        var result = await response.Content.ReadFromJsonAsync<MirrorCandidateResponse>();
        Assert.IsNotNull(result);

        CollectionAssert.AreEqual(
            new[] { true, false, false, false, true, false, true, false, true, false },
            result.Decisions.Select(d => d.CanFetch).ToArray(),
            "MirrorAdmission must allow safe pre-cutoff versions and block every redline version under default mit-or-b2b.");
    }

    [TestMethod]
    public async Task CheckApiRespectsRepositoryProfileAndScopedExemptionLifecycle()
    {
        await AuthorizeAndSeedApprovalsAsync("MySql.Data", "QuestPDF", "FluentAssertions");

        // MySql.Data blocked on unlisted mit-or-b2b repo, allowed on seeded os-gpl repo
        var rmsMysql = await CheckAsync("aiursoft/rms", "MySql.Data", "9.6.0");
        Assert.IsFalse(rmsMysql.Trusted);
        var osGplMysql = await CheckAsync("aiursoft/anduinos-2", "MySql.Data", "9.6.0");
        Assert.IsTrue(osGplMysql.Trusted, osGplMysql.Decisions.Single().Reason);

        // Commercial test library FluentAssertions 8.0.0 is never auto-exempted even on os-gpl or test repos
        var osGplFluent = await CheckAsync("aiursoft/anduinos-2", "FluentAssertions", "8.0.0");
        Assert.IsFalse(osGplFluent.Trusted);

        // QuestPDF 2024.10.1 is blocked before exemption
        var rmsQuestBefore = await CheckAsync("aiursoft/rms", "QuestPDF", "2024.10.1");
        Assert.IsFalse(rmsQuestBefore.Trusted);

        // Admin creates a <= 90-day legacy_migration_grace exemption via LicenseGovernanceController
        await LoginAsAdmin();

        // > 90-day legacy_migration_grace must be rejected with 400
        using (var tooLong = await PostForm("/LicenseGovernance/AddExemption", new Dictionary<string, string>
        {
            ["exemptionCode"] = "EX-BAD-999",
            ["repository"] = "aiursoft/rms",
            ["ecosystem"] = "nuget",
            ["packageName"] = "QuestPDF",
            ["versionRange"] = ">=2024.10.1 <2025.0.0",
            ["exemptionType"] = nameof(LicenseExemptionType.LegacyMigrationGrace),
            ["electedLicense"] = "QuestPDF Community Grace",
            ["evidenceRef"] = "Board57#2239",
            ["reason"] = "Attempting invalid 120-day legacy grace window.",
            ["expiresAtUtc"] = DateTime.UtcNow.AddDays(120).ToString("yyyy-MM-ddTHH:mm", CultureInfo.InvariantCulture)
        }, tokenUrl: "/LicenseGovernance/Index"))
        {
            Assert.AreEqual(HttpStatusCode.BadRequest, tooLong.StatusCode);
        }

        // Valid 20-day exemption (also triggers <=30-day warning banner!)
        using (var created = await PostForm("/LicenseGovernance/AddExemption", new Dictionary<string, string>
        {
            ["exemptionCode"] = "EX-INT-001",
            ["repository"] = "aiursoft/rms",
            ["ecosystem"] = "nuget",
            ["packageName"] = "QuestPDF",
            ["versionRange"] = ">=2024.10.1 <2025.0.0",
            ["exemptionType"] = nameof(LicenseExemptionType.LegacyMigrationGrace),
            ["electedLicense"] = "QuestPDF Community Grace",
            ["evidenceRef"] = "Board57#2239",
            ["reason"] = "Short migration window while migrating RMS to SkiaSharp.",
            ["expiresAtUtc"] = DateTime.UtcNow.AddDays(20).ToString("yyyy-MM-ddTHH:mm", CultureInfo.InvariantCulture)
        }, tokenUrl: "/LicenseGovernance/Index"))
        {
            AssertRedirect(created, "/LicenseGovernance?filter=active");
        }

        // Verify 30-day warning appears on both LicenseGovernance and AlertMonitoring pages
        var govHtml = await Http.GetStringAsync("/LicenseGovernance/Index?filter=expiring");
        StringAssert.Contains(govHtml, "EX-INT-001");
        StringAssert.Contains(govHtml, "Exemption renewal warning");
        var alertHtml = await Http.GetStringAsync("/AlertMonitoring/Index");
        StringAssert.Contains(alertHtml, "EX-INT-001");

        // Now QuestPDF 2024.10.1 passes in aiursoft/rms, but stays blocked in aiursoft/kahla
        var rmsQuestAfter = await CheckAsync("aiursoft/rms", "QuestPDF", "2024.10.1");
        Assert.IsTrue(rmsQuestAfter.Trusted, rmsQuestAfter.Decisions.Single().Reason);
        var kahlaQuest = await CheckAsync("aiursoft/kahla", "QuestPDF", "2024.10.1");
        Assert.IsFalse(kahlaQuest.Trusted);

        // Revoke exemption -> immediately blocked again in aiursoft/rms
        int exemptionId;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            exemptionId = (await db.LicenseExemptions.SingleAsync(e => e.ExemptionCode == "EX-INT-001")).Id;
        }
        using (var revoked = await PostForm("/LicenseGovernance/RevokeExemption", new Dictionary<string, string>
        {
            ["id"] = exemptionId.ToString(),
            ["reason"] = "Migration completed; QuestPDF removed."
        }, tokenUrl: "/LicenseGovernance/Index"))
        {
            AssertRedirect(revoked, "/LicenseGovernance?filter=inactive");
        }

        var rmsQuestRevoked = await CheckAsync("aiursoft/rms", "QuestPDF", "2024.10.1");
        Assert.IsFalse(rmsQuestRevoked.Trusted);
    }

    [TestMethod]
    public async Task LicenseGovernancePageAndBlocklistSupportPyPiAndEnforceAuthorization()
    {
        await RegisterAndLoginAsync();
        using (var denied = await Http.GetAsync("/LicenseGovernance/Index"))
            Assert.AreNotEqual(HttpStatusCode.OK, denied.StatusCode);

        await LoginAsAdmin();
        var govHtml = await Http.GetStringAsync("/LicenseGovernance/Index");
        StringAssert.Contains(govHtml, "v1.0.1");
        StringAssert.Contains(govHtml, "aiursoft/anduinos-2");
        StringAssert.Contains(govHtml, "EX-2026-001");
        StringAssert.Contains(govHtml, "EX-2026-002");

        var pypiBlocklist = await Http.GetStringAsync("/SupplyChain/Blocklist?ecosystem=pypi");
        StringAssert.Contains(pypiBlocklist, "PyMuPDF");
        StringAssert.Contains(pypiBlocklist, "ultralytics");
    }

    [TestMethod]
    public async Task EditBlockRejectsInvalidRuleCategoryAndAuditsCategoryAndProfileChanges()
    {
        await LoginAsAdmin();
        int blockId;
        var pkgName = "SecBlock" + Guid.NewGuid().ToString("N")[..8];
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var block = new PackageRule
            {
                Kind = RuleKind.Block,
                Status = RuleStatus.Approved,
                RuleCategory = RuleCategory.Security,
                PolicyProfiles = PolicyProfileNames.All,
                Ecosystem = "nuget",
                PackagePattern = pkgName,
                Version = "*",
                Justification = "Initial security incident block"
            };
            db.Rules.Add(block);
            await db.SaveChangesAsync();
            blockId = block.Id;
            _createdBlockId = blockId;
        }

        // Invalid enum value must return 400 and leave Security category intact
        using (var invalid = await PostForm("/SupplyChain/EditBlock", new Dictionary<string, string>
        {
            ["id"] = blockId.ToString(),
            ["packagePattern"] = pkgName,
            ["version"] = "*",
            ["reason"] = "Attempted category downgrade",
            ["changeReason"] = "Invalid enum attack test",
            ["ruleCategory"] = "99"
        }, tokenUrl: "/SupplyChain/Blocklist?ecosystem=nuget"))
        {
            Assert.AreEqual(HttpStatusCode.BadRequest, invalid.StatusCode);
        }

        using (var verifyAfterInvalid = Server!.Services.CreateScope())
        {
            var db = verifyAfterInvalid.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var untouched = await db.Rules.SingleAsync(r => r.Id == blockId);
            Assert.AreEqual(RuleCategory.Security, untouched.RuleCategory);
            Assert.AreEqual(PolicyProfileNames.All, untouched.PolicyProfiles);
        }

        // Valid category and profile update succeeds and records both in RuleChange audit trail
        using (var valid = await PostForm("/SupplyChain/EditBlock", new Dictionary<string, string>
        {
            ["id"] = blockId.ToString(),
            ["packagePattern"] = pkgName,
            ["version"] = ">=2.0.0",
            ["reason"] = "Reclassified as copyleft restriction",
            ["changeReason"] = "Legal review reclassified block category",
            ["ruleCategory"] = nameof(RuleCategory.LicenseCopyleft),
            ["policyProfiles"] = PolicyProfileNames.MitOrB2B
        }, tokenUrl: "/SupplyChain/Blocklist?ecosystem=nuget"))
        {
            Assert.AreEqual(HttpStatusCode.Redirect, valid.StatusCode);
        }

        using (var verifyAfterValid = Server!.Services.CreateScope())
        {
            var db = verifyAfterValid.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var updated = await db.Rules.SingleAsync(r => r.Id == blockId);
            Assert.AreEqual(RuleCategory.LicenseCopyleft, updated.RuleCategory);
            Assert.AreEqual(PolicyProfileNames.MitOrB2B, updated.PolicyProfiles);

            var change = await db.RuleChanges.SingleAsync(c => c.RuleId == blockId);
            StringAssert.Contains(change.Reason, "[Security, all]");
            StringAssert.Contains(change.Reason, "[LicenseCopyleft, mit-or-b2b]");
        }
    }

    [TestMethod]
    public async Task AuditedSpdxRedlineAndCrossMajorLicenseFlipBlockCheckMirrorAndSurfaceAlerts()
    {
        await AuthorizeAndSeedApprovalsAsync("RugPullPkg", "AgplPkg", "DualOrPkg", "WeakOrPkg", "SQLite", "UnverifiedFilePkg");

        var now = DateTime.UtcNow;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            db.PackageVersions.AddRange(
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "RugPullPkg",
                    Version = "1.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.Expression,
                    LicenseExpression = "MIT",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "RugPullPkg",
                    Version = "2.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.File,
                    LicenseExpression = "COMMERCIAL_LICENSE.md",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "AgplPkg",
                    Version = "1.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.Expression,
                    LicenseExpression = "MIT AND AGPL-3.0-only",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "DualOrPkg",
                    Version = "1.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.Expression,
                    LicenseExpression = "MIT OR GPL-3.0",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "WeakOrPkg",
                    Version = "1.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.Expression,
                    LicenseExpression = "EPL-2.0 OR GPL-3.0",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "SQLite",
                    Version = "3.53.4",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.File,
                    LicenseExpression = "LICENSE.txt",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "SQLite",
                    Version = "4.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.File,
                    LicenseExpression = "LICENSE.txt",
                    LicenseCheckedAtUtc = now
                },
                new PackageVersion
                {
                    Ecosystem = "nuget",
                    Name = "UnverifiedFilePkg",
                    Version = "1.0.0",
                    Source = _source,
                    LicenseType = PackageLicenseTypes.File,
                    LicenseExpression = "LICENSE.txt",
                    LicenseCheckedAtUtc = now
                });
            await db.SaveChangesAsync();
        }

        // Cross-major license flip: 1.0.0 MIT passes, 2.0.0 file is BLOCKED
        var rugV1 = await CheckAsync("aiursoft/kahla", "RugPullPkg", "1.0.0");
        Assert.IsTrue(rugV1.Trusted, rugV1.Decisions.Single().Reason);
        var rugV2 = await CheckAsync("aiursoft/kahla", "RugPullPkg", "2.0.0");
        Assert.IsFalse(rugV2.Trusted);
        StringAssert.Contains(rugV2.Decisions.Single().Reason, "cross-major license flip");

        // SPDX AND contagion (AGPL) blocked even in os-gpl; OR picks permissive (MIT OR GPL-3.0 allowed; EPL-2.0 OR GPL-3.0 P1 allowed)
        var agplInOsGpl = await CheckAsync("aiursoft/anduinos-2", "AgplPkg", "1.0.0");
        Assert.IsFalse(agplInOsGpl.Trusted);
        var dualOr = await CheckAsync("aiursoft/kahla", "DualOrPkg", "1.0.0");
        Assert.IsTrue(dualOr.Trusted, dualOr.Decisions.Single().Reason);
        var weakOr = await CheckAsync("aiursoft/kahla", "WeakOrPkg", "1.0.0");
        Assert.IsTrue(weakOr.Trusted, weakOr.Decisions.Single().Reason);

        // Seed EX-2026-002 allows SQLite 3.53.4 (<license type="file">), blocks SQLite 4.0.0 (cross-major boundary)
        var sqlite3 = await CheckAsync("aiursoft/kahla", "SQLite", "3.53.4");
        Assert.IsTrue(sqlite3.Trusted, sqlite3.Decisions.Single().Reason);
        var sqlite4 = await CheckAsync("aiursoft/kahla", "SQLite", "4.0.0");
        Assert.IsFalse(sqlite4.Trusted);
        StringAssert.Contains(sqlite4.Decisions.Single().Reason, "EX-2026-002");

        // Unverified <license type="file"> (not in blocklist, no prior flip) stays P1 warning (admitted, surfaced in review queue)
        var fileP1 = await CheckAsync("aiursoft/kahla", "UnverifiedFilePkg", "1.0.0");
        Assert.IsTrue(fileP1.Trusted, fileP1.Decisions.Single().Reason);

        // MirrorAdmission also blocks license flip & AGPL fail-closed
        var mirrorResponse = await Http.PostAsJsonAsync("/api/artifacts/mirror/candidates", new MirrorCandidateRequest([
            new("nuget", "RugPullPkg", "1.0.0", _source),
            new("nuget", "RugPullPkg", "2.0.0", _source),
            new("nuget", "AgplPkg", "1.0.0", _source),
            new("nuget", "SQLite", "3.53.4", _source),
            new("nuget", "SQLite", "4.0.0", _source)
        ]));
        Assert.AreEqual(HttpStatusCode.OK, mirrorResponse.StatusCode);
        var mirrorBody = await mirrorResponse.Content.ReadFromJsonAsync<MirrorCandidateResponse>();
        Assert.IsNotNull(mirrorBody);
        CollectionAssert.AreEqual(
            new[] { true, false, false, true, false },
            mirrorBody.Decisions.Select(c => c.CanFetch).ToArray());

        // LicenseGovernance & AlertMonitoring UI surface both P0 flips and P1 file-review queue + manual trigger works
        await LoginAsAdmin();
        var govHtml = await Http.GetStringAsync("/LicenseGovernance/Index");
        StringAssert.Contains(govHtml, "RugPullPkg");
        StringAssert.Contains(govHtml, "Cross-major flip");
        StringAssert.Contains(govHtml, "UnverifiedFilePkg");

        var alertHtml = await Http.GetStringAsync("/AlertMonitoring/Index");
        StringAssert.Contains(alertHtml, "License compliance audit alerts");
        StringAssert.Contains(alertHtml, "RugPullPkg@2.0.0");
        StringAssert.Contains(alertHtml, "UnverifiedFilePkg@1.0.0");

        using var trigger = await PostForm("/LicenseGovernance/TriggerLicenseAudit", new Dictionary<string, string>(), tokenUrl: "/LicenseGovernance/Index");
        AssertRedirect(trigger, "/LicenseGovernance");
    }
}
