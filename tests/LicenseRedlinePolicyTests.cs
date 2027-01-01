using Aiursoft.S360.Entities;
using Aiursoft.S360.InMemory;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.Licensing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;

namespace Aiursoft.S360.Tests;

[TestClass]
public class LicenseRedlinePolicyTests
{
    private const string NuGetSource = "https://nupkg.aiursoft.com/v3/index.json";

    private static InMemoryContext CreateDb() => new(
        new DbContextOptionsBuilder<InMemoryContext>()
            .UseInMemoryDatabase("s360-license-" + Guid.NewGuid())
            .Options);

    private static async Task<List<PackageRule>> SyncBuiltInAndLoadBlocksAsync(InMemoryContext db)
    {
        var sync = new LicensePolicySyncService(db, NullLogger<LicensePolicySyncService>.Instance);
        await sync.SyncBuiltInAsync();
        return await db.Rules.AsNoTracking()
            .Where(r => r.Kind == RuleKind.Block && r.Status == RuleStatus.Approved)
            .ToListAsync();
    }

    [TestMethod]
    public async Task BuiltInPolicySyncSeeds40Rules3ProfilesAnd5ExemptionsIdempotentlyWithAuditTrail()
    {
        await using var db = CreateDb();
        var sync = new LicensePolicySyncService(db, NullLogger<LicensePolicySyncService>.Instance);

        var first = await sync.SyncBuiltInAsync();
        Assert.AreEqual("1.0.1", first.SpecVersion);
        Assert.AreEqual(40, first.RulesCreated);
        Assert.AreEqual(0, first.RulesUpdated);
        Assert.AreEqual(3, first.ProfilesCreated);
        Assert.AreEqual(5, first.ExemptionsCreated);
        Assert.AreEqual(40, await db.Rules.CountAsync(r => r.Kind == RuleKind.Block && r.ManagedPolicyKey != null));
        Assert.AreEqual(40, await db.RuleChanges.CountAsync());
        Assert.AreEqual(27, await db.Rules.CountAsync(r => r.Kind == RuleKind.Block && r.Ecosystem == "nuget"));
        Assert.AreEqual(7, await db.Rules.CountAsync(r => r.Kind == RuleKind.Block && r.Ecosystem == "npm"));
        Assert.AreEqual(6, await db.Rules.CountAsync(r => r.Kind == RuleKind.Block && r.Ecosystem == "pypi"));

        var second = await sync.SyncBuiltInAsync();
        Assert.AreEqual(0, second.RulesCreated);
        Assert.AreEqual(0, second.RulesUpdated);
        Assert.AreEqual(0, second.ProfilesCreated);
        Assert.AreEqual(0, second.ExemptionsCreated);
        Assert.AreEqual(40, await db.RuleChanges.CountAsync());

        // Manual administrative revocation must not be silently overturned by sync
        var questPdf = await db.Rules.SingleAsync(r => r.PackagePattern == "QuestPDF");
        questPdf.Status = RuleStatus.Revoked;
        await db.SaveChangesAsync();

        var third = await sync.SyncBuiltInAsync();
        Assert.AreEqual(0, third.RulesUpdated);
        Assert.AreEqual(RuleStatus.Revoked, (await db.Rules.AsNoTracking().SingleAsync(r => r.Id == questPdf.Id)).Status);
    }

    [TestMethod]
    public async Task PolicySyncUpdatesManagedRuleInPlaceAndRecordsRuleChangeDiff()
    {
        await using var db = CreateDb();
        var sync = new LicensePolicySyncService(db, NullLogger<LicensePolicySyncService>.Instance);

        var initial = new LicensePolicyDocument
        {
            SpecVersion = "1.0.0",
            PackageRules =
            [
                new PackageRuleSeed
                {
                    Ecosystem = "nuget",
                    Match = "prefix",
                    Id = "PDFsharp",
                    Range = ">=7.0.0",
                    Severity = "BLOCK",
                    Category = nameof(RuleCategory.LicenseCopyleft),
                    Profiles = ["all"],
                    Reason = "Initial cutoff"
                }
            ]
        };
        await sync.SyncAsync(initial);

        var updated = new LicensePolicyDocument
        {
            SpecVersion = "1.0.1",
            PackageRules =
            [
                new PackageRuleSeed
                {
                    Ecosystem = "nuget",
                    Match = "prefix",
                    Id = "PDFsharp",
                    Range = ">=6.5.0",
                    Severity = "BLOCK",
                    Category = nameof(RuleCategory.LicenseCopyleft),
                    Profiles = ["all"],
                    Reason = "Switched to AGPL-3.0-only in 6.5.0+"
                }
            ]
        };
        var result = await sync.SyncAsync(updated);
        Assert.AreEqual(0, result.RulesCreated);
        Assert.AreEqual(1, result.RulesUpdated);

        var stored = await db.Rules.SingleAsync();
        Assert.AreEqual(">=6.5.0", stored.Version);
        var changes = await db.RuleChanges.OrderBy(c => c.Id).ToListAsync();
        Assert.HasCount(2, changes);
        StringAssert.Contains(changes[1].Reason, ">=7.0.0");
        StringAssert.Contains(changes[1].Reason, ">=6.5.0");
    }

    [TestMethod]
    // NuGet version cutoffs (including all 4 Legal-verified corrections)
    [DataRow("nuget", "QuestPDF", "2022.12.15", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "QuestPDF", "2023.4.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "QuestPDF", "2024.10.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.ImageSharp", "2.1.13", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "SixLabors.ImageSharp", "3.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.ImageSharp.Web", "2.0.2", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "SixLabors.ImageSharp.Web", "3.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.Fonts", "1.0.1", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "SixLabors.Fonts", "2.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.Fonts", "3.2.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.ImageSharp.Drawing", "1.0.0", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "SixLabors.ImageSharp.Drawing", "2.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "FluentAssertions", "7.2.2", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "FluentAssertions", "8.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MediatR", "12.5.0", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "MediatR", "13.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MediatR", "15.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "AutoMapper", "14.0.0", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "AutoMapper", "15.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MassTransit", "8.5.13", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "MassTransit", "9.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MassTransit.RabbitMQ", "9.3.2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "EPPlus", "4.5.3.3", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "EPPlus", "5.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "EPPlus", "9.0.0-rc", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "NPOI", "2.7.7", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "NPOI", "2.8.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "NPOI", "2.8.2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "PDFsharp", "6.2.4", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "PDFsharp", "6.5.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "PDFsharp-MigraDoc", "6.5.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "PDFsharp.Charting", "7.0.0-preview-2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Duende.IdentityServer", "5.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Duende.IdentityServer.EntityFramework", "8.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "itext", "8.0.5", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "itext7", "7.2.5", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Moq", "4.18.4", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "Moq", "4.20.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Moq", "4.20.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Moq", "4.20.2", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "Moq", "4.20.72", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "Devlooped.SponsorLink", "1.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "ServiceStack", "3.9.71", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "ServiceStack.Text", "4.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MySql.Data", "9.6.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MySql.Data", "9.6.0", PolicyProfileNames.OsGpl, false)]
    [DataRow("nuget", "MySql.Data", "9.6.0", PolicyProfileNames.InternalTool, false)]
    [DataRow("nuget", "MySqlConnector", "2.4.0", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("nuget", "QuestPDF", "2024.10.1", PolicyProfileNames.OsGpl, true)]
    [DataRow("nuget", "QuestPDF", "2024.10.1", PolicyProfileNames.InternalTool, true)]
    [DataRow("nuget", "FluentAssertions", "8.0.0", PolicyProfileNames.InternalTool, true)]
    [DataRow("nuget", "IronPdf", "2024.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "IronSoftware.System.Drawing", "2024.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Aspose.PDF", "24.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Syncfusion.Pdf.Net.Core", "26.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "DevExpress.Data", "24.1.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Telerik.UI.for.Blazor", "6.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "GemBox.Document", "35.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Spire.PDF", "10.1.0", PolicyProfileNames.MitOrB2B, true)]
    // Lower-bound prereleases at the commercial/AGPL/SponsorLink cutoff MUST be blocked
    [DataRow("nuget", "QuestPDF", "2023.4.0-alpha.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.ImageSharp", "3.0.0-rc.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.Fonts", "2.0.0-beta.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "SixLabors.ImageSharp.Drawing", "2.0.0-beta.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "FluentAssertions", "8.0.0-rc.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MediatR", "13.0.0-preview.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "AutoMapper", "15.0.0-rc.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "MassTransit", "9.0.0-develop.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "EPPlus", "5.0.0-beta", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "NPOI", "2.8.0-rc.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "PDFsharp", "6.5.0-preview-1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("nuget", "Moq", "4.20.0-rc1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "tinymce", "7.0.0-rc.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "handsontable", "7.0.0-beta.1", PolicyProfileNames.MitOrB2B, true)]
    // npm rules
    [DataRow("npm", "ag-grid-enterprise", "37.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "ag-grid-community", "37.0.0", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("npm", "highcharts", "13.1.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "ckeditor5", "49.3.2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "ckeditor5", "49.3.2", PolicyProfileNames.OsGpl, false)]
    [DataRow("npm", "@ckeditor/ckeditor5-core", "49.3.2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "@ckeditor/ckeditor5-core", "49.3.2", PolicyProfileNames.OsGpl, false)]
    [DataRow("npm", "tinymce", "6.8.3", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("npm", "tinymce", "7.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "tinymce", "7.0.0", PolicyProfileNames.OsGpl, false)]
    [DataRow("npm", "handsontable", "6.2.2", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("npm", "handsontable", "7.0.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "@fullcalendar/resource-timeline", "6.1.22", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("npm", "@fullcalendar/core", "6.1.22", PolicyProfileNames.MitOrB2B, false)]
    [DataRow("npm", "@fullcalendar/daygrid", "6.1.22", PolicyProfileNames.MitOrB2B, false)]
    // PyPI rules
    [DataRow("pypi", "PyMuPDF", "2.3.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "pymupdf", "2.3.0", PolicyProfileNames.OsGpl, true)]
    [DataRow("pypi", "fitz", "0.0.1", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "ultralytics", "8.4.269", PolicyProfileNames.OsGpl, true)]
    [DataRow("pypi", "PyQt5", "5.15.13", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "PyQt5", "5.15.13", PolicyProfileNames.OsGpl, false)]
    [DataRow("pypi", "PyQt6", "6.12.2", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "PyQt6", "6.12.2", PolicyProfileNames.OsGpl, false)]
    [DataRow("pypi", "mysql-connector-python", "26.10.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "mysql_connector_python", "26.10.0", PolicyProfileNames.MitOrB2B, true)]
    [DataRow("pypi", "mysql-connector-python", "26.10.0", PolicyProfileNames.OsGpl, false)]
    public async Task BuiltInRedlineRulesEnforceExactVersionCutoffsAndPolicyProfiles(
        string ecosystem,
        string packageName,
        string version,
        string profile,
        bool expectedBlocked)
    {
        await using var db = CreateDb();
        var blocks = await SyncBuiltInAndLoadBlocksAsync(db);

        var matched = BlockRulePolicy.Match(blocks, ecosystem, packageName, version, profile);
        Assert.AreEqual(expectedBlocked, matched != null,
            $"Expected {ecosystem}:{packageName}@{version} under profile '{profile}' blocked={expectedBlocked}, matched={matched?.PackagePattern} @ {matched?.Version}.");
    }

    [TestMethod]
    [DataRow("MassTransit*", "MassTransit", true)]
    [DataRow("MassTransit*", "MassTransit.RabbitMQ", true)]
    [DataRow("MassTransit*", "MassTransit-Core", true)]
    [DataRow("MassTransit*", "MassTransitHelper", false)]
    [DataRow("MassTransit*", "MassTransitFake", false)]
    [DataRow("PDFsharp*", "PDFsharp", true)]
    [DataRow("PDFsharp*", "PDFsharp.Charting", true)]
    [DataRow("PDFsharp*", "PDFsharp-MigraDoc", true)]
    [DataRow("PDFsharp*", "PDFsharpener", false)]
    [DataRow("PDFsharp*", "PDFsharpPlus", false)]
    [DataRow("ServiceStack*", "ServiceStack", true)]
    [DataRow("ServiceStack*", "ServiceStack.Text", true)]
    [DataRow("ServiceStack*", "ServiceStacker", false)]
    [DataRow("Duende.IdentityServer*", "Duende.IdentityServer", true)]
    [DataRow("Duende.IdentityServer*", "Duende.IdentityServer.Storage", true)]
    [DataRow("Duende.IdentityServer*", "Duende.IdentityServerExtra", false)]
    [DataRow("Duende.IdentityServer*", "Duende.IdentityModel", false)]
    [DataRow("IronPdf*", "IronPdf", true)]
    [DataRow("IronPdf*", "IronPdf.Linux", true)]
    [DataRow("IronPdf*", "IronPdf-Slim", true)]
    [DataRow("IronPdf*", "IronPdfViewer", false)]
    [DataRow("IronSoftware.*", "IronSoftware.System.Drawing", true)]
    [DataRow("IronSoftware.*", "IronSoftwareFake", false)]
    public void NuGetPrefixBoundaryMatchingPreventsFalsePositivesOnUnrelatedNames(
        string pattern,
        string candidate,
        bool expectedMatch)
    {
        Assert.AreEqual(expectedMatch, BlockRulePolicy.MatchesPackage(pattern, candidate, "nuget"));
    }

    [TestMethod]
    public async Task ExemptionOverridesLicenseBlockForScopedRepoOnlyAndNeverBypassesSecurityOrExpiry()
    {
        await using var db = CreateDb();
        var blocks = await SyncBuiltInAndLoadBlocksAsync(db);
        var now = DateTime.UtcNow;

        var approval = new PackageRule
        {
            Id = 1,
            Kind = RuleKind.Approval,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "QuestPDF",
            Version = "*",
            Source = NuGetSource,
            RequestedAtUtc = now.AddDays(-1),
            ExpiresAtUtc = now.AddDays(30)
        };
        var activeExemption = new LicenseExemption
        {
            ExemptionCode = "EX-TEST-001",
            Repository = "aiursoft/rms",
            Ecosystem = "nuget",
            PackageName = "QuestPDF",
            VersionRange = ">=2024.10.0 <2025.0.0",
            ExemptionType = LicenseExemptionType.LegacyMigrationGrace,
            ElectedLicense = "QuestPDF Community (90d migration grace)",
            Reason = "Temporary migration window to SkiaSharp",
            EvidenceRef = "Board57#2239",
            ApprovedBy = "Anduin",
            ApprovedAtUtc = now.AddDays(-1),
            ExpiresAtUtc = now.AddDays(30),
            Status = LicenseExemptionStatus.Active
        };
        var dep = new Dependency { Ecosystem = "nuget", Name = "QuestPDF", Version = "2024.10.1", Source = NuGetSource };

        // Allowed in exempted repo within range
        var allowedInRms = TrustService.Evaluate(dep, [approval], blocks, now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [activeExemption], repository: "aiursoft/rms");
        Assert.IsTrue(allowedInRms.Trusted, allowedInRms.Reason);

        // Still blocked in another repo
        var blockedInKahla = TrustService.Evaluate(dep, [approval], blocks, now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [activeExemption], repository: "aiursoft/kahla");
        Assert.IsFalse(blockedInKahla.Trusted);

        // Prereleases at BOTH ends of an exemption range (>=2024.10.0 <2025.0.0) must NOT slip in (strict-in, strict-out)
        var lowerPrerelease = new Dependency { Ecosystem = "nuget", Name = "QuestPDF", Version = "2024.10.0-alpha.1", Source = NuGetSource };
        var blockedLowerPre = TrustService.Evaluate(lowerPrerelease, [approval], blocks, now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [activeExemption], repository: "aiursoft/rms");
        Assert.IsFalse(blockedLowerPre.Trusted);

        var nextMajorPrerelease = new Dependency { Ecosystem = "nuget", Name = "QuestPDF", Version = "2025.0.0-alpha.1", Source = NuGetSource };
        var blockedMajorPre = TrustService.Evaluate(nextMajorPrerelease, [approval], blocks, now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [activeExemption], repository: "aiursoft/rms");
        Assert.IsFalse(blockedMajorPre.Trusted);

        // Expired exemption immediately restores blocking
        var expiredExemption = new LicenseExemption
        {
            ExemptionCode = "EX-TEST-EXP",
            Repository = "aiursoft/rms",
            Ecosystem = "nuget",
            PackageName = "QuestPDF",
            VersionRange = ">=2024.10.0 <2025.0.0",
            ExemptionType = LicenseExemptionType.LegacyMigrationGrace,
            ElectedLicense = "Grace",
            Reason = "Expired grace",
            EvidenceRef = "Board57#2239",
            ApprovedBy = "Anduin",
            ExpiresAtUtc = now.AddSeconds(-1),
            Status = LicenseExemptionStatus.Active
        };
        var blockedExpired = TrustService.Evaluate(dep, [approval], blocks, now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [expiredExemption], repository: "aiursoft/rms");
        Assert.IsFalse(blockedExpired.Trusted);

        // Security incident block is NEVER bypassed by a LicenseExemption
        var securityBlock = new PackageRule
        {
            Kind = RuleKind.Block,
            Status = RuleStatus.Approved,
            RuleCategory = RuleCategory.Security,
            PolicyProfiles = PolicyProfileNames.All,
            Ecosystem = "nuget",
            PackagePattern = "QuestPDF",
            Version = "*",
            Justification = "Supply chain compromise"
        };
        var blockedSecurity = TrustService.Evaluate(dep, [approval], [.. blocks, securityBlock], now,
            policyProfile: PolicyProfileNames.MitOrB2B, exemptions: [activeExemption], repository: "aiursoft/rms");
        Assert.IsFalse(blockedSecurity.Trusted);
        StringAssert.Contains(blockedSecurity.Reason, "Supply chain compromise");
    }

    [TestMethod]
    public void ExemptionValidationEnforces90DayLegacyGraceCapAndNoUnboundedWildcard()
    {
        var now = new DateTime(2026, 12, 31, 12, 0, 0, DateTimeKind.Utc);
        LicenseExemption Make(LicenseExemptionType type, string repo, string range, DateTime expires) => new()
        {
            ExemptionCode = "EX-2026-999",
            Repository = repo,
            Ecosystem = "nuget",
            PackageName = "QuestPDF",
            VersionRange = range,
            ExemptionType = type,
            ElectedLicense = "Commercial",
            EvidenceRef = "Board57#3025",
            Reason = "Valid structured justification for testing.",
            ApprovedBy = "Anduin",
            ExpiresAtUtc = expires
        };

        // LegacyMigrationGrace > 90 days rejected; <= 90 days accepted
        Assert.IsNotNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.LegacyMigrationGrace, "aiursoft/rms", ">=2024.10.0 <2025.0.0", now.AddDays(91)), now));
        Assert.IsNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.LegacyMigrationGrace, "aiursoft/rms", ">=2024.10.0 <2025.0.0", now.AddDays(90)), now));

        // Wildcard repo '*' rejected for non-permissive types, unbounded '*' range, and open-ended '>=0.0.0'
        Assert.IsNotNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.PaidCommercialLicense, "*", ">=2024.10.0 <2025.0.0", now.AddDays(30)), now));
        Assert.IsNotNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.PermissiveFileVerified, "*", "*", now.AddDays(30)), now));
        Assert.IsNotNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.PermissiveFileVerified, "*", ">=0.0.0", now.AddDays(30)), now));
        Assert.IsNotNull(LicenseExemptionPolicy.ValidateForCreate(
            Make((LicenseExemptionType)999, "aiursoft/rms", ">=3.0.0 <4.0.0", now.AddDays(30)), now));
        Assert.IsNull(LicenseExemptionPolicy.ValidateForCreate(
            Make(LicenseExemptionType.PermissiveFileVerified, "*", ">=3.0.0 <4.0.0", now.AddDays(30)), now));

        // 30-day warning window check
        var expiringSoon = Make(LicenseExemptionType.PaidCommercialLicense, "aiursoft/rms", ">=2024.10.0 <2025.0.0", now.AddDays(29));
        var notExpiringSoon = Make(LicenseExemptionType.PaidCommercialLicense, "aiursoft/rms", ">=2024.10.0 <2025.0.0", now.AddDays(31));
        Assert.IsTrue(expiringSoon.IsExpiringSoon(now));
        Assert.IsFalse(notExpiringSoon.IsExpiringSoon(now));
    }

    [TestMethod]
    [DataRow("MIT", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("PostgreSQL", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("BlueOak-1.0.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("CC-BY-4.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("CC-BY-3.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("MS-PL", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("MS-RL", PolicyProfileNames.MitOrB2B, SpdxVerdict.Warn)]
    [DataRow("CC-BY-NC-4.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Block)]
    [DataRow("CC-BY-SA-4.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Warn)]
    [DataRow("AGPL-3.0-only", PolicyProfileNames.OsGpl, SpdxVerdict.Block)]
    [DataRow("MIT OR GPL-3.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("EPL-2.0 OR GPL-3.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Warn)]
    [DataRow("MIT AND AGPL-3.0-only", PolicyProfileNames.MitOrB2B, SpdxVerdict.Block)]
    [DataRow("MIT AND Apache-2.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("GPL-1.0-only", PolicyProfileNames.MitOrB2B, SpdxVerdict.Block)]
    [DataRow("GPL-1.0-or-later", PolicyProfileNames.OsGpl, SpdxVerdict.Allow)]
    [DataRow("GPL-2.0-only WITH Universal-FOSS-exception-1.0", PolicyProfileNames.MitOrB2B, SpdxVerdict.Block)]
    [DataRow("GPL-2.0-only WITH Universal-FOSS-exception-1.0", PolicyProfileNames.OsGpl, SpdxVerdict.Allow)]
    [DataRow("GPL-2.0-only WITH Universal-FOSS-exception-1.0", PolicyProfileNames.InternalTool, SpdxVerdict.Warn)]
    [DataRow("Apache-2.0 WITH Commons-Clause", PolicyProfileNames.MitOrB2B, SpdxVerdict.Block)]
    [DataRow("Apache-2.0 WITH Commons-Clause-1.0", PolicyProfileNames.OsGpl, SpdxVerdict.Block)]
    [DataRow("Apache-2.0 WITH LLVM-exception", PolicyProfileNames.MitOrB2B, SpdxVerdict.Allow)]
    [DataRow("MIT WITH Unknown-Custom-Exception", PolicyProfileNames.MitOrB2B, SpdxVerdict.Warn)]
    [DataRow("SEE LICENSE IN LICENSE.md", PolicyProfileNames.MitOrB2B, SpdxVerdict.Warn)]
    public void SpdxEvaluatorImplementsV101AllowListAndCompositeLogic(
        string expression,
        string profile,
        SpdxVerdict expected)
    {
        var evaluator = SpdxLicenseEvaluator.CreateFromBuiltInPolicy();
        var result = evaluator.Evaluate(expression, profile);
        Assert.AreEqual(expected, result.Verdict, $"Expression '{expression}' under '{profile}': {result.Reason}");
    }

    [TestMethod]
    public void SpdxEvaluatorRejectsExcessiveParenthesisNestingAsWarn()
    {
        var evaluator = SpdxLicenseEvaluator.CreateFromBuiltInPolicy();
        var deep = new string('(', 64) + "MIT" + new string(')', 64);
        var result = evaluator.Evaluate(deep);
        Assert.AreEqual(SpdxVerdict.Warn, result.Verdict);
    }

    [TestMethod]
    public void SpectrumOverlapAccuratelyHandlesSemVerRangeBlocks()
    {
        var mediatrBlock = new PackageRule
        {
            Kind = RuleKind.Block,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "MediatR",
            Version = ">=13.0.0"
        };
        PackageRule Approval(string version) => new()
        {
            Kind = RuleKind.Approval,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "MediatR",
            Version = version,
            Source = NuGetSource
        };

        Assert.IsFalse(RuleVersionSpectrumBuilder.BlockOverlapsApproval(mediatrBlock, Approval("12.5.0")));
        Assert.IsFalse(RuleVersionSpectrumBuilder.BlockOverlapsApproval(mediatrBlock, Approval("12.*")));
        Assert.IsTrue(RuleVersionSpectrumBuilder.BlockOverlapsApproval(mediatrBlock, Approval("13.0.0")));
        Assert.IsTrue(RuleVersionSpectrumBuilder.BlockOverlapsApproval(mediatrBlock, Approval("13.*")));
        Assert.IsTrue(RuleVersionSpectrumBuilder.BlockOverlapsApproval(mediatrBlock, Approval("*")));

        var moqBlock = new PackageRule
        {
            Kind = RuleKind.Block,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "Moq",
            Version = ">=4.20.0 <=4.20.1"
        };
        PackageRule MoqApproval(string version) => new()
        {
            Kind = RuleKind.Approval,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "Moq",
            Version = version,
            Source = NuGetSource
        };
        Assert.IsFalse(RuleVersionSpectrumBuilder.BlockOverlapsApproval(moqBlock, MoqApproval("4.18.*")));
        Assert.IsFalse(RuleVersionSpectrumBuilder.BlockOverlapsApproval(moqBlock, MoqApproval("4.20.2")));
        Assert.IsTrue(RuleVersionSpectrumBuilder.BlockOverlapsApproval(moqBlock, MoqApproval("4.20.0")));
        Assert.IsTrue(RuleVersionSpectrumBuilder.BlockOverlapsApproval(moqBlock, MoqApproval("4.20.*")));
    }

    [TestMethod]
    public async Task TrustServiceAssessAsyncResolvesRepositoryProfileAndDefaultsUnlistedToMitOrB2B()
    {
        await using var db = CreateDb();
        await SyncBuiltInAndLoadBlocksAsync(db);
        var now = DateTime.UtcNow;

        db.Rules.Add(new PackageRule
        {
            Kind = RuleKind.Approval,
            Status = RuleStatus.Approved,
            Ecosystem = "nuget",
            PackagePattern = "MySql.Data",
            Version = "*",
            Source = NuGetSource,
            RequestedAtUtc = now.AddHours(-2),
            ExpiresAtUtc = now.AddDays(30)
        });
        db.VulnerabilitySyncStates.Add(new VulnerabilitySyncState
        {
            LastAttemptAtUtc = now.AddMinutes(-5),
            LastSuccessfulAttemptAtUtc = now.AddMinutes(-5),
            LastSuccessAtUtc = now.AddMinutes(-1)
        });
        await db.SaveChangesAsync();

        var trust = new TrustService(db);
        var mysqlData = new Dependency { Ecosystem = "nuget", Name = "MySql.Data", Version = "9.6.0", Source = NuGetSource };

        // Unlisted repository strictly defaults to mit-or-b2b -> blocked
        var unlisted = (await trust.AssessAsync([mysqlData], "aiursoft/unlisted-b2b-repo")).Single();
        Assert.IsFalse(unlisted.Trusted);
        StringAssert.Contains(unlisted.Reason, "LicenseCopyleft");

        // Null repository (mirror/global) strictly defaults to mit-or-b2b -> blocked
        var global = (await trust.AssessAsync([mysqlData], repository: null)).Single();
        Assert.IsFalse(global.Trusted);

        // Explicitly registered os-gpl repository -> allowed (both bare repo and solution path form)
        var osGpl = (await trust.AssessAsync([mysqlData], "aiursoft/anduinos-2//AnduinOS.sln")).Single();
        Assert.IsTrue(osGpl.Trusted, osGpl.Reason);
    }
}
