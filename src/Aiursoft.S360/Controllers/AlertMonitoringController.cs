using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.Canon.TaskQueue;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Configuration;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.AlertMonitoring;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.AlertMonitoring;
using Aiursoft.S360.Services.BackgroundJobs;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.UiStack.Navigation;
using Aiursoft.WebTools.Attributes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Localization;

namespace Aiursoft.S360.Controllers;

[Authorize(Policy = AppPermissionNames.CanManageAlertCenterIntegration)]
[LimitPerMin]
public sealed class AlertMonitoringController(TemplateDbContext db, GlobalSettingsService settings, AlertCenterSettingsProvider settingsProvider,
    BaselineMonitoringService monitoring, BaselineMonitorState state, LicenseGovernanceOverviewService licenseOverview,
    BackgroundJobRegistry jobs, ServiceTaskQueue queue,
    IStringLocalizer<AlertMonitoringController> localizer) : Controller
{
    [RenderInNavBar(NavGroupName = "Account & Admin", NavGroupOrder = 9999, CascadedLinksGroupName = "Administration",
        CascadedLinksIcon = "settings", CascadedLinksOrder = 3, LinkText = "AlertCenter", LinkOrder = 1)]
    public async Task<IActionResult> Index()
    {
        var configuration = await settingsProvider.GetAsync();
        // Only validated URLs may become clickable links. Credentials never enter the view model.
        string? alertCenterUrl = null;
        if (Uri.TryCreate(configuration.Endpoint, UriKind.Absolute, out var endpoint) &&
            endpoint.Scheme is "http" or "https" && string.IsNullOrEmpty(endpoint.UserInfo) &&
            string.IsNullOrEmpty(endpoint.Query) && string.IsNullOrEmpty(endpoint.Fragment))
            alertCenterUrl = endpoint.AbsoluteUri.TrimEnd('/');
        var preview = await monitoring.PreviewAsync();
        var now = DateTime.UtcNow;
        var warningCutoff = now.AddDays(LicenseExemption.ExpiryWarningDays);
        var expiringExemptions = await db.LicenseExemptions.AsNoTracking()
            .Where(e => e.Status == LicenseExemptionStatus.Active && e.ExpiresAtUtc > now && e.ExpiresAtUtc <= warningCutoff)
            .OrderBy(e => e.ExpiresAtUtc)
            .ToListAsync();
        var licenseAudit = await licenseOverview.BuildAsync();
        return this.StackView(new MonitoringViewModel
        {
            Enabled = configuration.Enabled, ApiKeyConfigured = !string.IsNullOrWhiteSpace(configuration.ApiKey),
            AutoMitigate = configuration.AutoMitigate, RecoveryReadOnly = settings.IsOverriddenByConfig(SettingsMap.AlertCenterAutoMitigate),
            LastRun = state.LastRun, Repositories = preview.Repositories,
            StoppedRepositories = preview.StoppedRepositories.Order(StringComparer.Ordinal).ToList(),
            ExpiringLicenseExemptions = expiringExemptions,
            LicenseAuditOverview = licenseAudit,
            AlertCenterUrl = alertCenterUrl
        });
    }

    [HttpPost, ValidateAntiForgeryToken]
    public IActionResult Synchronize()
    {
        QueueSynchronization();
        return RedirectToAction(nameof(Index));
    }

    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> StopReview(string? repository)
    {
        if (!ModelState.IsValid || string.IsNullOrWhiteSpace(repository) || !await monitoring.StopReviewAsync(repository))
            return BadRequest();
        QueueSynchronization();
        return RedirectToAction(nameof(Index));
    }

    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> SaveRecovery(bool autoMitigate)
    {
        if (!ModelState.IsValid) return BadRequest();
        try { await settings.UpdateSettingAsync(SettingsMap.AlertCenterAutoMitigate, autoMitigate.ToString()); }
        catch (InvalidOperationException) { return Conflict(localizer["This setting is overridden by configuration."].Value); }
        return RedirectToAction(nameof(Index));
    }

    private void QueueSynchronization()
    {
        if (!queue.HasPendingOrProcessingTasks(nameof(BaselineIncidentSyncJob))) jobs.TriggerNow<BaselineIncidentSyncJob>();
    }
}
