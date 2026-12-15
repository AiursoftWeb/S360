using System.Net;
using System.Text.Json;
using Aiursoft.AlertCenter.SDK.Models;
using Aiursoft.AiurProtocol.Models;
using Aiursoft.AiurProtocol.Services;
using Aiursoft.S360.Configuration;
using Aiursoft.S360.Entities;
using Aiursoft.S360.InMemory;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.AlertMonitoring;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging.Abstractions;
using Newtonsoft.Json.Linq;

namespace Aiursoft.S360.Tests.IntegrationTests;

[TestClass]
public class BaselineMonitoringTests : TestBase
{
    private readonly string _repository = "aiursoft/monitor-" + Guid.NewGuid().ToString("N");
    private readonly InMemoryContext _db = new(new DbContextOptionsBuilder<InMemoryContext>()
        .UseInMemoryDatabase("baseline-monitoring-" + Guid.NewGuid()).Options);

    [TestCleanup]
    public override async Task CleanServer()
    {
        if (Server != null)
        {
            using var scope = Server.Services.CreateScope();
            await scope.ServiceProvider.GetRequiredService<GlobalSettingsService>()
                .UpdateSettingAsync(SettingsMap.AlertCenterEnabled, "False");
        }
        await _db.DisposeAsync();
        await base.CleanServer();
    }

    private const string PackageSource = "https://nupkg.aiursoft.com/v3/index.json";

    private static BuildCheck Report(string project, bool clean, string purpose = "baseline", int batches = 1,
        string pipelineSource = "push", string ecosystem = "nuget") => new()
        {
            Project = project,
            RunId = Guid.NewGuid().ToString("N"),
            ScannedProjectCount = 1,
            BatchCount = batches,
            ContextJson = JsonSerializer.Serialize(new CheckContext
            {
                Purpose = purpose,
                Ecosystem = ecosystem,
                Provider = "gitlab",
                Ref = "master",
                DefaultBranch = "master",
                PipelineSource = pipelineSource
            }),
            Trusted = clean,
            Commit = "commit",
            Pipeline = "https://gitlab.aiursoft.com/aiursoft/test/-/pipelines/1",
            Dependencies = clean ? [] : [new BuildCheckDependency
        {
            BuildCheckId = 0, PackageVersionId = null, Name = "Unapproved.Package", Version = "1.0.0",
            Ecosystem = ecosystem, Source = ecosystem == "npm" ? "https://nopkg.aiursoft.com/npm" : PackageSource, Trusted = false
        }]
        };

    private async Task<BaselineMonitoringService> Monitor(IServiceScope scope, FakeClient client, BaselineMonitorState state,
        bool enabled = true, bool autoMitigate = true, IBaselineLifecycle? lifecycle = null)
    {
        var settings = scope.ServiceProvider.GetRequiredService<GlobalSettingsService>();
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterEnabled, enabled.ToString());
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterAutoMitigate, autoMitigate.ToString());
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterApiKey, "isolated-test-key");
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterEndpoint, "http://localhost:1");
        return new BaselineMonitoringService(_db,
            new CatalogInventoryService(_db, new PackageStatusService(new TrustService(_db), scope.ServiceProvider.GetRequiredService<IConfiguration>())), new AlertCenterSettingsProvider(settings),
            client, state, NullLogger<BaselineMonitoringService>.Instance,
            lifecycle ?? scope.ServiceProvider.GetRequiredService<IBaselineLifecycle>(),
            new BaselineReviewControls(_db, NullLogger<BaselineReviewControls>.Instance));
    }

    [TestMethod]
    public async Task StoppedReviewSkipsFindingsAndResumesOnlyOnACompleteNewBaseline()
    {
        using var scope = Server!.Services.CreateScope();
        var project = _repository + "//Example.sln";
        var older = Report(project, false, batches: 2);
        _db.BuildChecks.AddRange(Report(project, false), older);
        await _db.SaveChangesAsync();

        var client = new FakeClient();
        var owned = client.Add(_repository);
        var pipeline = client.Add(_repository, "GitLab.Pipeline");
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        Assert.IsTrue(await monitoring.StopReviewAsync(_repository));
        Assert.IsFalse(await monitoring.StopReviewAsync(_repository + "-missing"));
        await monitoring.SynchronizeAsync();
        CollectionAssert.AreEqual(new[] { owned.IncidentId }, client.Mitigated);
        StringAssert.Contains(client.RecoveryReasons.Single(), "review was stopped");
        Assert.AreEqual("new", pipeline.Status);
        Assert.IsEmpty(client.Created);
        Assert.AreEqual(2, await _db.BuildChecks.CountAsync());

        static BuildCheck LastBatch(BuildCheck first) => new()
        {
            Project = first.Project, ContextJson = first.ContextJson, RunId = first.RunId,
            Commit = first.Commit, Pipeline = first.Pipeline, ScannedProjectCount = first.ScannedProjectCount,
            BatchIndex = 1, BatchCount = 2, Trusted = false
        };

        var fresh = Report(project, false, batches: 2);
        _db.BuildChecks.AddRange(LastBatch(older), Report(project, false, purpose: "review"),
            Report(project, false, pipelineSource: "merge_request_event"), fresh);
        await _db.SaveChangesAsync();
        var stopped = await monitoring.PreviewAsync();
        Assert.IsTrue(stopped.StoppedRepositories.Contains(_repository));
        Assert.IsEmpty(stopped.Repositories);
        await monitoring.SynchronizeAsync();
        Assert.IsEmpty(client.Created);

        _db.BuildChecks.Add(LastBatch(fresh));
        await _db.SaveChangesAsync();
        var resumed = await monitoring.PreviewAsync();
        Assert.IsFalse(resumed.StoppedRepositories.Contains(_repository));
        Assert.AreEqual(_repository, resumed.Repositories.Single().Repository);
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        StringAssert.Contains(client.Created.Single().InvestigateUrl, "/SupplyChain?tab=projects&scope=baseline&query=");
        Assert.AreEqual(7, await _db.BuildChecks.CountAsync());
    }

    [TestMethod]
    public async Task RetiredBaselineMitigatesOwnedIncidentWithoutRemovingHistoryOrReopening()
    {
        using var scope = Server!.Services.CreateScope();
        _db.BuildChecks.Add(Report(_repository, false));
        await _db.SaveChangesAsync();
        var client = new FakeClient();
        var owned = client.Add(_repository);
        var unrelated = client.Add(_repository, "GitLab.Pipeline");
        var lifecycle = new TestLifecycle { Status = BaselineLifecycleStatus.Unconfirmed };
        var monitor = await Monitor(scope, client, new BaselineMonitorState(), lifecycle: lifecycle);

        await monitor.SynchronizeAsync();
        Assert.IsEmpty(client.Mitigated);
        Assert.IsEmpty(client.Created);

        lifecycle.Status = BaselineLifecycleStatus.Retired;
        await monitor.SynchronizeAsync();
        await monitor.SynchronizeAsync();
        CollectionAssert.AreEqual(new[] { owned.IncidentId }, client.Mitigated);
        StringAssert.Contains(client.RecoveryReasons.Single(), "Historical checks are retained");
        Assert.AreEqual("new", unrelated.Status);
        Assert.IsEmpty(client.Created);
        Assert.AreEqual(1, await _db.BuildChecks.CountAsync());

        lifecycle.Status = BaselineLifecycleStatus.Active;
        await monitor.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
    }

    private sealed class TestLifecycle : IBaselineLifecycle
    {
        public BaselineLifecycleStatus Status { get; set; }

        public Task<IReadOnlyDictionary<string, BaselineLifecycleStatus>> ReadAsync(IEnumerable<string> repositories) =>
            Task.FromResult<IReadOnlyDictionary<string, BaselineLifecycleStatus>>(
                repositories.Distinct(StringComparer.Ordinal).ToDictionary(path => path, _ => Status, StringComparer.Ordinal));
    }

    private static void FreshAudit(TemplateDbContext db, bool stale = false, bool failed = false)
    {
        db.VulnerabilitySyncStates.Add(new VulnerabilitySyncState
        {
            LastAttemptAtUtc = failed ? DateTime.UtcNow : DateTime.UtcNow.AddMinutes(-2),
            LastSuccessfulAttemptAtUtc = DateTime.UtcNow.AddMinutes(-2),
            LastSuccessAtUtc = DateTime.UtcNow.AddMinutes(-1).AddHours(stale ? -13 : 0),
            LastError = failed ? "Unavailable" : null
        });
    }

    [TestMethod]
    public async Task UnknownRangeKeepsTheIncidentOpenEvenWithAnApprovedException()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        var report = Report(_repository, false, ecosystem: "npm");
        var dependency = report.Dependencies.Single();
        dependency.Name = "picomatch";
        dependency.Version = "4.0.7";
        db.BuildChecks.Add(report);
        db.Rules.Add(new PackageRule { Ecosystem = "npm", PackagePattern = "picomatch", Version = "*",
            Source = dependency.Source, Status = RuleStatus.Approved, RequestedAtUtc = DateTime.UtcNow.AddDays(-1) });
        var advisory = RiskAcceptancePolicyTests.Advisory();
        db.Vulnerabilities.Add(advisory);
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        var acceptance = RiskAcceptancePolicyTests.Acceptance();
        acceptance.Source = dependency.Source;
        db.Rules.Add(acceptance);
        advisory.RawAffectedJson = "not-json";
        await db.SaveChangesAsync();
        var repository = (await monitoring.PreviewAsync()).Repositories.Single();
        Assert.AreEqual(Models.SupplyChainViewModels.InventoryStatus.Pending, repository.Status);
        await monitoring.SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated);
        Assert.HasCount(1, client.Created);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public async Task AcceptedRiskMitigatesExistingBaselineAndRevocationOrExpiryReopensIt(bool expired)
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        var report = Report(_repository, false, ecosystem: "npm");
        var dependency = report.Dependencies.Single();
        dependency.Name = "picomatch";
        dependency.Version = "4.0.7";
        db.BuildChecks.Add(report);
        db.Rules.Add(new PackageRule { Ecosystem = "npm", PackagePattern = "picomatch", Version = "*",
            Source = dependency.Source, Status = RuleStatus.Approved, RequestedAtUtc = DateTime.UtcNow.AddDays(-1) });
        db.Vulnerabilities.Add(RiskAcceptancePolicyTests.Advisory());
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        var acceptance = RiskAcceptancePolicyTests.Acceptance();
        acceptance.Source = dependency.Source;
        db.Rules.Add(acceptance);
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Mitigated);
        StringAssert.Contains(client.RecoveryReasons.Single(), "not fixed by an upgrade");
        StringAssert.Contains(client.RecoveryReasons.Single(), acceptance.Justification);
        Assert.IsFalse((await db.Vulnerabilities.SingleAsync()).Withdrawn);
        if (expired) acceptance.ExpiresAtUtc = DateTime.UtcNow.AddSeconds(-1);
        else acceptance.Status = RuleStatus.Revoked;
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(2, client.Created);
        Assert.HasCount(1, client.Mitigated);
    }

    [TestMethod]
    public async Task KnownFindingCreatesSev4AndRepeatedRunsOrProcessorRestartsDoNotDuplicate()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        for (var i = 0; i < 3; i++) await (await Monitor(scope, client, state)).SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Created[0].Level);
        Assert.IsEmpty(client.SeverityChanges);
        Assert.Contains("Unapproved.Package@1.0.0", client.Created[0].Content!);
        Assert.Contains("entire pipeline succeeds", client.Created[0].Content!);
        Assert.AreEqual(BaselineMonitoringService.Source, client.Created[0].Metadata!.Value<string>("source"));
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task UnmitigatedFindingEscalatesFromSev4ToSev3After24HoursAndSev2After3Days()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);

        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Items[0].Level);
        Assert.IsEmpty(client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-23).AddMinutes(-50);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev4", client.Items[0].Level);
        Assert.IsEmpty(client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-24).AddMinutes(-5);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);
        Assert.AreEqual("sev3", client.SeverityChanges[0].Level);
        StringAssert.Contains(client.SeverityChanges[0].Reason, "24 hours");

        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-71).AddMinutes(-50);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddDays(-3).AddMinutes(-5);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(2, client.SeverityChanges);
        Assert.AreEqual("sev2", client.SeverityChanges[1].Level);
        StringAssert.Contains(client.SeverityChanges[1].Reason, "72 hours");

        await monitoring.SynchronizeAsync();
        Assert.HasCount(2, client.SeverityChanges);
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task EscalationSkipsDirectlyToSev2After3DaysAndNeverDowngradesHigherSeverity()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);

        await monitoring.SynchronizeAsync();
        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddDays(-4);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);

        // Manually escalated or legacy higher-severity incidents are never downgraded.
        client.Items[0].Level = "sev1";
        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-1);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev1", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);

        client.Items[0].Level = "sev2";
        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-2);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task MetadataPatchAndSeverityEscalationChainUpdatedVersionAndFailureDoesNotDuplicate()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);

        await monitoring.SynchronizeAsync();
        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-25);
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();

        client.ThrowOnChangeSeverity = true;
        await monitoring.SynchronizeAsync();
        Assert.IsFalse(state.LastRun!.Succeeded);
        Assert.AreEqual(1, client.Patches);
        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Items[0].Level);

        client.ThrowOnChangeSeverity = false;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.IsTrue(state.LastRun!.Succeeded);
        Assert.AreEqual(2, client.Patches);
        Assert.HasCount(1, client.SeverityChanges);
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.HasCount(1, client.Created);
    }

    [TestMethod]
    [DataRow("nuget", PackageSource)]
    [DataRow("npm", "https://nopkg.aiursoft.com/npm")]
    public async Task NewlyDisclosedCveUsesExistingBaselineWithoutAnotherBuild(string ecosystem, string source)
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        var artifact = new PackageVersion
        {
            Ecosystem = ecosystem,
            Name = ecosystem == "npm" ? "approved-package" : "Approved.Package",
            Version = "1.0.0",
            Source = source,
            LastCheckedAtUtc = DateTime.UtcNow.AddSeconds(-90)
        };
        db.Rules.Add(new PackageRule
        {
            RequestedAtUtc = DateTime.UtcNow.AddDays(-1),
            ApplicationId = null,
            Ecosystem = ecosystem,
            Source = source,
            PackagePattern = artifact.Name,
            Version = "1.*",
            Status = RuleStatus.Approved
        });
        var report = Report(_repository, true, ecosystem: ecosystem);
        report = new BuildCheck
        {
            Project = report.Project,
            RunId = report.RunId,
            ScannedProjectCount = report.ScannedProjectCount,
            ContextJson = report.ContextJson,
            Trusted = true,
            Dependencies = [new BuildCheckDependency
        {
            BuildCheckId = 0, PackageVersionId = 0, PackageVersion = artifact, Ecosystem = ecosystem,
            Name = artifact.Name, Version = artifact.Version, Source = source, Trusted = true
        }]
        };
        db.BuildChecks.Add(report);
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();
        Assert.HasCount(0, client.Created);
        db.VulnerabilityMatches.Add(new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability { SourceId = "GHSA-test", Aliases = "[\"CVE-2099-1234\"]", Ecosystem = ecosystem, PackageName = artifact.Name }
        });
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Created[0].Level);
        Assert.Contains("CVE-2099-1234", client.Created[0].Content!);
        Assert.AreEqual(report.Id, (await db.BuildChecks.SingleAsync()).Id);
    }

    [TestMethod]
    public async Task NewCompliantBaselineMitigatesOnlyS360AndDoesNotWaitForPipelineSuccess()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();
        var pipelineIncident = client.Add(_repository, "GitLab.Pipeline");
        db.BuildChecks.Add(Report(_repository, true));
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Mitigated);
        Assert.AreEqual("new", pipelineIncident.Status);
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    [DataRow("review")]
    [DataRow("incomplete")]
    [DataRow("stale")]
    [DataRow("failed")]
    [DataRow("missing")]
    [DataRow("merge-request")]
    public async Task InadequateRecoveryEvidenceNeverMitigates(string condition)
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db, stale: condition == "stale", failed: condition == "failed");
        if (condition is not "missing") db.BuildChecks.Add(Report(_repository, true,
            purpose: condition == "review" ? "review" : "baseline", batches: condition == "incomplete" ? 2 : 1,
            pipelineSource: condition == "merge-request" ? "merge_request_event" : "push"));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        client.Add(_repository);
        await (await Monitor(scope, client, new BaselineMonitorState())).SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated);
        Assert.HasCount(0, client.Created);
    }

    [TestMethod]
    public async Task AggregatesSolutionsAndAnotherSolutionCannotClearTheRemainingFinding()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        db.BuildChecks.AddRange(Report(_repository + "//First.sln", true), Report(_repository + "//Second.sln", false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        await monitoring.SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated);
    }

    [TestMethod]
    public async Task CleanNugetBaselineCannotClearAnNpmFinding()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        db.BuildChecks.AddRange(Report(_repository, false, ecosystem: "npm"),
            Report(_repository + "//App.sln", true));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Created[0].Level);
        db.BuildChecks.Add(Report(_repository + "//App.sln", true));
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Created);
        Assert.HasCount(0, client.Mitigated);
        db.BuildChecks.Add(Report(_repository, true, ecosystem: "npm"));
        await db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.HasCount(1, client.Mitigated);
    }

    [TestMethod]
    public async Task ManualResolutionOrRecoveryFollowedByRecurrenceCreatesANewIncident()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();
        client.Items[0].Status = "resolved";
        await monitoring.SynchronizeAsync();
        Assert.HasCount(2, client.Created);
        client.Items[1].Status = "mitigated";
        await monitoring.SynchronizeAsync();
        Assert.HasCount(3, client.Created);
        Assert.AreEqual(3, client.Created.Select(c => c.ReportId).Distinct().Count());
    }

    [TestMethod]
    public async Task DisabledIntegrationAndInvalidConfigurationMakeNoRemoteCalls()
    {
        using var scope = Server!.Services.CreateScope();
        var client = new FakeClient();
        await (await Monitor(scope, client, new BaselineMonitorState(), enabled: false)).SynchronizeAsync();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await scope.ServiceProvider.GetRequiredService<GlobalSettingsService>().UpdateSettingAsync(SettingsMap.AlertCenterApiKey, "");
        await monitoring.SynchronizeAsync();
        Assert.AreEqual(0, client.Queries);
    }

    [TestMethod]
    public async Task DisablingRecoveryPreservesTheIncident()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db); db.BuildChecks.Add(Report(_repository, true)); await db.SaveChangesAsync();
        var client = new FakeClient(); client.Add(_repository);
        await (await Monitor(scope, client, new BaselineMonitorState(), autoMitigate: false)).SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated);
    }

    [TestMethod]
    public async Task InconsistentPaginationOrRemoteFailureStopsRecovery()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db); db.BuildChecks.Add(Report(_repository, true)); await db.SaveChangesAsync();
        var client = new FakeClient { BadPage = true }; client.Add(_repository);
        var state = new BaselineMonitorState();
        await (await Monitor(scope, client, state)).SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated); Assert.IsFalse(state.LastRun!.Succeeded);
        client.BadPage = false; client.ThrowOnQuery = true;
        await (await Monitor(scope, client, state)).SynchronizeAsync();
        Assert.HasCount(0, client.Mitigated); Assert.IsFalse(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task ChangedFindingsPatchSameIncidentAndUpdateFailureDoesNotDuplicateIt()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        db.BuildChecks.Add(Report(_repository, false)); await db.SaveChangesAsync();
        var client = new FakeClient(); var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();
        db.BuildChecks.Add(Report(_repository, false)); await db.SaveChangesAsync();
        client.ThrowOnPatch = true; await monitoring.SynchronizeAsync();
        Assert.IsFalse(state.LastRun!.Succeeded); Assert.HasCount(1, client.Created);
        client.ThrowOnPatch = false; await monitoring.SynchronizeAsync();
        Assert.IsTrue(state.LastRun!.Succeeded); Assert.AreEqual(1, client.Patches); Assert.HasCount(1, client.Created);
    }

    [TestMethod]
    public async Task MoreThanOnePageOfProjectsIsAssessedAndPersonalOrRetiredProjectsAreExcluded()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        for (var i = 0; i < 22; i++) db.BuildChecks.Add(Report(_repository + "-" + i, false));
        db.BuildChecks.AddRange(Report("anduin/private", false), Report("aiursoft/hom", false));
        await db.SaveChangesAsync();
        var client = new FakeClient();
        await (await Monitor(scope, client, new BaselineMonitorState())).SynchronizeAsync();
        Assert.HasCount(22, client.Created);
        Assert.IsFalse(client.Created.Any(c => c.Title.Contains("anduin/private") || c.Title.Contains("aiursoft/hom")));
    }

    [TestMethod]
    public async Task MonitoringPageRequiresItsOwnPermissionAndRetainsCsrfProtection()
    {
        Assert.AreEqual(HttpStatusCode.Redirect, (await Http.GetAsync("/AlertMonitoring")).StatusCode);
        await LoginAsAdmin();
        var response = await Http.GetAsync("/AlertMonitoring");
        Assert.AreEqual(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Two incidents, independent recovery", await response.Content.ReadAsStringAsync());
        Assert.AreEqual(HttpStatusCode.BadRequest, (await Http.PostAsync("/AlertMonitoring/SaveRecovery", new FormUrlEncodedContent(new Dictionary<string, string>()))).StatusCode);
    }

    [TestMethod]
    public async Task OrdinaryUserCannotManageIntegration()
    {
        await RegisterAndLoginAsync();
        var response = await Http.GetAsync("/AlertMonitoring");
        Assert.AreEqual(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Contains("/Error/Code403", response.Headers.Location!.ToString());
    }

    [TestMethod]
    public async Task PublishedSdkAdapterAuthenticatesAndUsesTheIncidentProtocolOverHttp()
    {
        using var scope = Server!.Services.CreateScope();
        var settings = scope.ServiceProvider.GetRequiredService<GlobalSettingsService>();
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        await using var endpoint = builder.Build();
        var requests = 0;
        var createdId = Guid.NewGuid();
        var version = Guid.NewGuid();
        endpoint.MapGet("/api/v1/incidents", (HttpRequest request) =>
        {
            Assert.AreEqual("Bearer isolated-sdk-key", request.Headers.Authorization.ToString());
            Assert.AreEqual(BaselineMonitoringService.Source, request.Query["MetadataValue"].ToString());
            requests++;
            return Results.Json(new QueryIncidentsResponse { Code = Code.ResultShown, Message = "Result shown.", ProtocolVersion = typeof(AiurProtocolClient).Assembly.GetName().Version, Page = 1, PageSize = 100 });
        });
        endpoint.MapPost("/api/v1/incidents", async (HttpRequest request) =>
        {
            Assert.AreEqual("Bearer isolated-sdk-key", request.Headers.Authorization.ToString());
            Assert.Contains("SDK protocol test", await new StreamReader(request.Body).ReadToEndAsync());
            requests++;
            return Results.Json(new CreateIncidentResponse { Code = Code.ResultShown, Message = "Result shown.", ProtocolVersion = typeof(AiurProtocolClient).Assembly.GetName().Version, IncidentId = createdId });
        });
        endpoint.MapPost("/api/v1/incidents/{id:guid}/severity", async (Guid id, HttpRequest request) =>
        {
            Assert.AreEqual("Bearer isolated-sdk-key", request.Headers.Authorization.ToString());
            Assert.AreEqual(createdId, id);
            var body = await new StreamReader(request.Body).ReadToEndAsync();
            Assert.Contains("\"sev3\"", body);
            requests++;
            return Results.Json(new ChangeIncidentSeverityResponse
            {
                Code = Code.JobDone,
                Message = "The incident severity was changed by its application.",
                ProtocolVersion = typeof(AiurProtocolClient).Assembly.GetName().Version,
                IncidentId = id,
                Version = Guid.NewGuid(),
                Level = "sev3"
            });
        });
        await endpoint.StartAsync();
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterEndpoint, endpoint.Urls.Single());
        await settings.UpdateSettingAsync(SettingsMap.AlertCenterApiKey, "isolated-sdk-key");
        var client = ActivatorUtilities.CreateInstance<BaselineIncidentClient>(scope.ServiceProvider, new AlertCenterSettingsProvider(settings));
        var result = await client.QueryAsync(new QueryIncidentsRequest
        {
            Page = 1,
            PageSize = 100,
            MetadataKey = "source",
            MetadataValue = BaselineMonitoringService.Source,
            ActiveOnly = true
        });
        Assert.AreEqual(0, result.TotalCount);
        var created = await client.CreateAsync(new CreateIncidentRequest
        {
            ReportId = Guid.NewGuid(),
            Title = "SDK protocol test",
            Level = "sev4",
            OccurredAtUtc = DateTimeOffset.UtcNow
        });
        Assert.AreEqual(createdId, created.IncidentId);
        var changed = await client.ChangeSeverityAsync(created.IncidentId, new ChangeIncidentSeverityRequest
        {
            Version = version,
            Level = "sev3",
            Reason = "Escalated after 24 hours."
        });
        Assert.AreEqual("sev3", changed.Level);
        Assert.AreEqual(3, requests);
        await endpoint.StopAsync();
    }

    private async Task<PackageVersion> SeedApprovedPackageBaselineAsync(string packageName = "Approved.Package",
        string ecosystem = "nuget", string? source = null)
    {
        source ??= ecosystem == "npm" ? "https://nopkg.aiursoft.com/npm" : PackageSource;
        FreshAudit(_db);
        var artifact = new PackageVersion
        {
            Ecosystem = ecosystem,
            Name = packageName,
            Version = "1.0.0",
            Source = source,
            LastCheckedAtUtc = DateTime.UtcNow.AddSeconds(-90)
        };
        _db.Rules.Add(new PackageRule
        {
            RequestedAtUtc = DateTime.UtcNow.AddDays(-1),
            ApplicationId = null,
            Ecosystem = ecosystem,
            Source = source,
            PackagePattern = artifact.Name,
            Version = "1.*",
            Status = RuleStatus.Approved
        });
        var template = Report(_repository, true, ecosystem: ecosystem);
        _db.BuildChecks.Add(new BuildCheck
        {
            Project = template.Project,
            RunId = template.RunId,
            ScannedProjectCount = template.ScannedProjectCount,
            ContextJson = template.ContextJson,
            Trusted = true,
            Commit = template.Commit,
            Pipeline = template.Pipeline,
            Dependencies = [new BuildCheckDependency
            {
                BuildCheckId = 0, PackageVersionId = 0, PackageVersion = artifact, Ecosystem = ecosystem,
                Name = artifact.Name, Version = artifact.Version, Source = source, Trusted = true
            }]
        });
        await _db.SaveChangesAsync();
        return artifact;
    }

    [TestMethod]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "(CVSS 9.8)")]
    [DataRow("CRITICAL", "(CRITICAL)")]
    public async Task CriticalCveCreatesSev2ImmediatelyAndIncludesCvssContext(string severity, string expectedContentMarker)
    {
        using var scope = Server!.Services.CreateScope();
        var artifact = await SeedApprovedPackageBaselineAsync();
        _db.VulnerabilityMatches.Add(new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-crit-1",
                Aliases = "[\"CVE-2099-9999\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = severity
            }
        });
        await _db.SaveChangesAsync();

        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();

        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev2", client.Created[0].Level);
        Assert.IsEmpty(client.SeverityChanges);
        Assert.Contains("CVE-2099-9999", client.Created[0].Content!);
        Assert.Contains(expectedContentMarker, client.Created[0].Content!);
        Assert.AreEqual("critical", client.Created[0].Metadata!["assessment"]!.Value<string>("severityTier"));
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task HighCvssCveStartsAtSev3AndEscalatesToSev2After24Hours()
    {
        using var scope = Server!.Services.CreateScope();
        var artifact = await SeedApprovedPackageBaselineAsync();
        _db.VulnerabilityMatches.Add(new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-high-1",
                Aliases = "[\"CVE-2099-8800\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
            }
        });
        await _db.SaveChangesAsync();

        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();

        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.Contains("(CVSS 8.8)", client.Created[0].Content!);
        Assert.AreEqual("high", client.Created[0].Metadata!["assessment"]!.Value<string>("severityTier"));
        Assert.IsEmpty(client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-23).AddMinutes(-50);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.IsEmpty(client.SeverityChanges);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-24).AddMinutes(-5);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);
        StringAssert.Contains(client.SeverityChanges[0].Reason, "CVSS 8.8");
        StringAssert.Contains(client.SeverityChanges[0].Reason, "24 hours");
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task StandardCvss75DosStartsAtSev4AndFollowsFullEscalationSchedule()
    {
        using var scope = Server!.Services.CreateScope();
        var artifact = await SeedApprovedPackageBaselineAsync();
        _db.VulnerabilityMatches.Add(new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-dos-75",
                Aliases = "[\"CVE-2026-128145\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
            }
        });
        await _db.SaveChangesAsync();

        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();

        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Items[0].Level);
        Assert.Contains("(CVSS 7.5)", client.Created[0].Content!);
        Assert.AreEqual("standard", client.Created[0].Metadata!["assessment"]!.Value<string>("severityTier"));

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddHours(-24).AddMinutes(-5);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev3", client.Items[0].Level);

        client.Items[0].OccurredAtUtc = DateTimeOffset.UtcNow.AddDays(-3).AddMinutes(-5);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(2, client.SeverityChanges);
    }

    [TestMethod]
    public async Task NewlyDisclosedHigherTierCveImmediatelyEscalatesOpenIncidentAndNeverDowngrades()
    {
        using var scope = Server!.Services.CreateScope();
        var artifact = await SeedApprovedPackageBaselineAsync();
        _db.VulnerabilityMatches.Add(new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-std-1",
                Aliases = "[\"CVE-2099-7500\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
            }
        });
        await _db.SaveChangesAsync();

        var client = new FakeClient();
        var state = new BaselineMonitorState();
        var monitoring = await Monitor(scope, client, state);
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev4", client.Items[0].Level);

        // High CVE arrives within 1 hour: chains metadata patch version and immediately escalates sev4 -> sev3.
        var highMatch = new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-high-2",
                Aliases = "[\"CVE-2099-8801\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H"
            }
        };
        _db.VulnerabilityMatches.Add(highMatch);
        await _db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev3", client.Items[0].Level);
        Assert.HasCount(1, client.SeverityChanges);
        StringAssert.Contains(client.SeverityChanges[0].Reason, "CVSS 8.8");

        // Critical CVE arrives: immediately escalates sev3 -> sev2.
        var critMatch = new VulnerabilityMatch
        {
            VulnerabilityId = 0,
            PackageVersion = artifact,
            PackageVersionId = artifact.Id,
            Active = true,
            Vulnerability = new Vulnerability
            {
                SourceId = "GHSA-crit-2",
                Aliases = "[\"CVE-2099-9801\"]",
                Ecosystem = "nuget",
                PackageName = artifact.Name,
                Severity = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
            }
        };
        _db.VulnerabilityMatches.Add(critMatch);
        await _db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(2, client.SeverityChanges);
        StringAssert.Contains(client.SeverityChanges[1].Reason, "CVSS 9.8");

        // Even if Critical and High CVEs are cleared while Standard CVE remains, severity never downgrades.
        highMatch.Active = false;
        critMatch.Active = false;
        await _db.SaveChangesAsync();
        await monitoring.SynchronizeAsync();
        Assert.AreEqual("sev2", client.Items[0].Level);
        Assert.HasCount(2, client.SeverityChanges);
        Assert.IsTrue(state.LastRun!.Succeeded);
    }

    [TestMethod]
    public async Task AcceptedCriticalCveDoesNotElevateTierForOtherStandardFindings()
    {
        using var scope = Server!.Services.CreateScope();
        var db = _db;
        FreshAudit(db);
        var template = Report(_repository, false, ecosystem: "npm");
        var unapproved = template.Dependencies.Single();
        var acceptedDependency = new BuildCheckDependency
        {
            BuildCheckId = 0, PackageVersionId = null, Name = "picomatch", Version = "4.0.7",
            Ecosystem = "npm", Source = unapproved.Source, Trusted = true
        };
        db.BuildChecks.Add(new BuildCheck
        {
            Project = template.Project,
            RunId = template.RunId,
            ScannedProjectCount = template.ScannedProjectCount,
            ContextJson = template.ContextJson,
            Trusted = false,
            Commit = template.Commit,
            Pipeline = template.Pipeline,
            Dependencies = [unapproved, acceptedDependency]
        });
        db.Rules.Add(new PackageRule
        {
            Ecosystem = "npm", PackagePattern = "picomatch", Version = "*",
            Source = unapproved.Source, Status = RuleStatus.Approved, RequestedAtUtc = DateTime.UtcNow.AddDays(-1)
        });
        var advisory = RiskAcceptancePolicyTests.Advisory();
        advisory.Severity = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H";
        db.Vulnerabilities.Add(advisory);
        var acceptance = RiskAcceptancePolicyTests.Acceptance();
        acceptance.Source = unapproved.Source;
        db.Rules.Add(acceptance);
        await db.SaveChangesAsync();

        var client = new FakeClient();
        var monitoring = await Monitor(scope, client, new BaselineMonitorState());
        await monitoring.SynchronizeAsync();

        Assert.HasCount(1, client.Created);
        Assert.AreEqual("sev4", client.Created[0].Level);
        Assert.AreEqual("standard", client.Created[0].Metadata!["assessment"]!.Value<string>("severityTier"));
    }

    private sealed class FakeClient : IBaselineIncidentClient
    {
        public List<IncidentDetails> Items { get; } = [];
        public List<CreateIncidentRequest> Created { get; } = [];
        public List<Guid> Mitigated { get; } = [];
        public List<string> RecoveryReasons { get; } = [];
        public List<ChangeIncidentSeverityRequest> SeverityChanges { get; } = [];
        public int Queries { get; private set; }
        public int Patches { get; private set; }
        public bool BadPage { get; set; }
        public bool ThrowOnQuery { get; set; }
        public bool ThrowOnPatch { get; set; }
        public bool ThrowOnChangeSeverity { get; set; }
        public IncidentDetails Add(string repository, string source = BaselineMonitoringService.Source)
        {
            var now = DateTimeOffset.UtcNow;
            var item = new IncidentDetails
            {
                IncidentId = Guid.NewGuid(),
                Version = Guid.NewGuid(),
                Status = "new",
                Level = BaselineMonitoringService.InitialSeverity,
                OccurredAtUtc = now,
                ReceivedAtUtc = now,
                Metadata = new JObject { ["source"] = source, ["repository"] = repository }
            };
            Items.Add(item); return item;
        }
        public Task<QueryIncidentsResponse> QueryAsync(QueryIncidentsRequest request)
        {
            Queries++;
            if (ThrowOnQuery) throw new HttpRequestException("Isolated failure");
            var active = Items.Where(i => i.Status == "new").ToList();
            return Task.FromResult(new QueryIncidentsResponse
            {
                Items = active.Skip((request.Page - 1) * 100).Take(100).ToList(),
                TotalCount = active.Count,
                PageSize = 100,
                Page = BadPage ? 0 : request.Page
            });
        }
        public Task<CreateIncidentResponse> CreateAsync(CreateIncidentRequest request)
        {
            Created.Add(request);
            var item = Add(request.Metadata!.Value<string>("repository")!);
            item.Level = request.Level;
            item.OccurredAtUtc = request.OccurredAtUtc;
            item.ReceivedAtUtc = request.OccurredAtUtc;
            item.Metadata = (JObject)request.Metadata.DeepClone();
            return Task.FromResult(new CreateIncidentResponse { IncidentId = item.IncidentId });
        }
        public Task<MitigateIncidentResponse> MitigateAsync(Guid id, MitigateIncidentRequest request)
        {
            RecoveryReasons.Add(request.Reason);
            Mitigated.Add(id); Items.Single(i => i.IncidentId == id).Status = "mitigated";
            return Task.FromResult(new MitigateIncidentResponse());
        }
        public Task<PatchIncidentMetadataResponse> PatchAsync(Guid id, PatchIncidentMetadataRequest request)
        {
            if (ThrowOnPatch) throw new InvalidOperationException("Version conflict");
            var item = Items.Single(i => i.IncidentId == id);
            if (item.Version != request.Version) throw new InvalidOperationException("Version mismatch on patch");
            Patches++;
            item.Metadata[request.Property] = request.Value;
            item.Version = Guid.NewGuid();
            return Task.FromResult(new PatchIncidentMetadataResponse { IncidentId = item.IncidentId, Version = item.Version, Metadata = item.Metadata });
        }
        public Task<ChangeIncidentSeverityResponse> ChangeSeverityAsync(Guid id, ChangeIncidentSeverityRequest request)
        {
            if (ThrowOnChangeSeverity) throw new InvalidOperationException("Severity change failed");
            var item = Items.Single(i => i.IncidentId == id);
            if (item.Version != request.Version) throw new InvalidOperationException("Version mismatch on severity change");
            SeverityChanges.Add(request);
            item.Level = request.Level;
            item.Version = Guid.NewGuid();
            return Task.FromResult(new ChangeIncidentSeverityResponse { IncidentId = item.IncidentId, Version = item.Version, Level = item.Level });
        }
    }
}
