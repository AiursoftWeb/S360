using Aiursoft.Canon.BackgroundJobs;
using Aiursoft.Canon.TaskQueue;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.SupplyChainViewModels;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.BackgroundJobs;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.UiStack.Navigation;
using Aiursoft.WebTools.Attributes;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Controllers;

[Authorize(Policy = AppPermissionNames.CanReadSupplyChain)]
[LimitPerMin]
public class LicenseGovernanceController(
    TemplateDbContext db,
    UserManager<User> users,
    IAuthorizationService authorization,
    LicensePolicySyncService policySync,
    LicenseGovernanceOverviewService auditOverview,
    BackgroundJobRegistry jobs,
    ServiceTaskQueue taskQueue) : Controller
{
    [RenderInNavBar(
        NavGroupName = "Supply chain",
        NavGroupOrder = 10,
        CascadedLinksGroupName = "Packages and rules",
        CascadedLinksIcon = "package-check",
        CascadedLinksOrder = 2,
        LinkText = "License governance",
        LinkOrder = 4)]
    [HttpGet]
    public async Task<IActionResult> Index(string filter = "active")
    {
        if (filter is not ("active" or "expiring" or "inactive" or "all"))
            return BadRequest();

        var now = DateTime.UtcNow;
        var warningCutoff = now.AddDays(LicenseExemption.ExpiryWarningDays);
        var builtIn = LicensePolicyDocument.LoadBuiltIn();

        var profiles = await db.RepositoryPolicyProfiles.AsNoTracking()
            .OrderBy(p => p.Profile)
            .ThenBy(p => p.Repository)
            .ToListAsync();

        var allExemptions = await db.LicenseExemptions.AsNoTracking()
            .OrderBy(e => e.Status)
            .ThenBy(e => e.ExpiresAtUtc)
            .ThenBy(e => e.ExemptionCode)
            .ToListAsync();

        var active = allExemptions.Where(e => e.IsEffective(now)).ToList();
        var expiring = allExemptions.Where(e => e.IsExpiringSoon(now)).ToList();
        var inactive = allExemptions.Where(e => !e.IsEffective(now)).ToList();

        var filtered = filter switch
        {
            "active" => active,
            "expiring" => expiring,
            "inactive" => inactive,
            _ => allExemptions
        };

        var managedBlocks = await db.Rules.AsNoTracking()
            .CountAsync(r => r.Kind == RuleKind.Block && r.Status == RuleStatus.Approved && r.ManagedPolicyKey != null);

        var canManage = (await authorization.AuthorizeAsync(User, AppPermissionNames.CanManageBlocklist)).Succeeded;
        var overview = await auditOverview.BuildAsync();

        var model = new LicenseGovernanceViewModel
        {
            SpecVersion = builtIn.SpecVersion,
            VerifiedAt = builtIn.VerifiedAt,
            ManagedBlockRuleCount = managedBlocks,
            AllowedSpdxCount = builtIn.AllowedSpdxIds.Count,
            Filter = filter,
            CanManage = canManage,
            Profiles = profiles,
            Exemptions = filtered,
            ExpiringSoon = expiring.Where(e => e.ExpiresAtUtc <= warningCutoff).ToList(),
            ActiveExemptionCount = active.Count,
            ExpiringSoonCount = expiring.Count,
            InactiveExemptionCount = inactive.Count,
            TotalExemptionCount = allExemptions.Count,
            AuditOverview = overview,
            StatusMessage = TempData["LicenseStatus"] as string,
            ErrorMessage = TempData["LicenseError"] as string
        };

        return this.StackView(model);
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> UpsertProfile(string? repository, string? profile, string? reason)
    {
        var normalizedRepo = PolicyProfileNames.NormalizeRepository(repository);
        var normalizedProfile = profile?.Trim().ToLowerInvariant() ?? string.Empty;
        if (!LicenseExemptionPolicy.IsValidRepositorySlug(normalizedRepo) ||
            !PolicyProfileNames.IsValidRepositoryProfile(normalizedProfile) ||
            string.IsNullOrWhiteSpace(reason) || reason.Trim().Length is < 10 or > 1000)
        {
            return BadRequest("Provide a valid repository path (e.g. aiursoft/anduinos-2), policy profile, and reason (10-1000 characters).");
        }

        if (!ModelState.IsValid)
            return BadRequest("Invalid request parameters.");

        var userId = users.GetUserId(User);
        if (userId == null) return Unauthorized();

        var existing = await db.RepositoryPolicyProfiles
            .SingleOrDefaultAsync(p => p.Repository == normalizedRepo);
        if (existing == null)
        {
            db.RepositoryPolicyProfiles.Add(new RepositoryPolicyProfile
            {
                Repository = normalizedRepo,
                Profile = normalizedProfile,
                Reason = reason.Trim(),
                UpdatedByUserId = userId,
                UpdatedAtUtc = DateTime.UtcNow
            });
        }
        else
        {
            existing.Profile = normalizedProfile;
            existing.Reason = reason.Trim();
            existing.UpdatedByUserId = userId;
            existing.UpdatedAtUtc = DateTime.UtcNow;
        }

        await db.SaveChangesAsync();
        TempData["LicenseStatus"] = $"Updated policy profile for {normalizedRepo} to '{normalizedProfile}'.";
        return RedirectToAction(nameof(Index));
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteProfile(int id)
    {
        var existing = await db.RepositoryPolicyProfiles.SingleOrDefaultAsync(p => p.Id == id);
        if (existing == null) return NotFound();

        var repo = existing.Repository;
        db.RepositoryPolicyProfiles.Remove(existing);
        await db.SaveChangesAsync();
        TempData["LicenseStatus"] = $"Removed policy profile override for {repo}; repository now defaults to '{PolicyProfileNames.MitOrB2B}'.";
        return RedirectToAction(nameof(Index));
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> AddExemption(
        string? exemptionCode,
        string? repository,
        string? ecosystem,
        string? packageName,
        string? versionRange,
        LicenseExemptionType exemptionType,
        string? electedLicense,
        string? evidenceRef,
        string? reason,
        DateTime expiresAtUtc)
    {
        if (!ModelState.IsValid)
            return BadRequest("Invalid request parameters.");

        var userId = users.GetUserId(User);
        if (userId == null) return Unauthorized();

        var now = DateTime.UtcNow;
        var normalizedRepo = repository?.Trim() == "*"
            ? "*"
            : PolicyProfileNames.NormalizeRepository(repository);
        var normalizedEco = ecosystem?.Trim().ToLowerInvariant() ?? string.Empty;

        var exemption = new LicenseExemption
        {
            ExemptionCode = exemptionCode?.Trim() ?? string.Empty,
            Repository = normalizedRepo,
            Ecosystem = normalizedEco,
            PackageName = packageName?.Trim() ?? string.Empty,
            VersionRange = versionRange?.Trim() ?? string.Empty,
            ExemptionType = exemptionType,
            ElectedLicense = electedLicense?.Trim() ?? string.Empty,
            EvidenceRef = evidenceRef?.Trim() ?? string.Empty,
            Reason = reason?.Trim() ?? string.Empty,
            ApprovedBy = userId,
            ApprovedAtUtc = now,
            ExpiresAtUtc = UtcExpiry.Normalize(expiresAtUtc),
            Status = LicenseExemptionStatus.Active
        };

        var error = LicenseExemptionPolicy.ValidateForCreate(exemption, now);
        if (error != null)
            return BadRequest(error);

        var normalizedCodeLower = exemption.ExemptionCode.ToLowerInvariant();
        var duplicate = await db.LicenseExemptions.AsNoTracking()
            .AnyAsync(e => e.ExemptionCode.ToLower() == normalizedCodeLower);
        if (duplicate)
            return Conflict($"Exemption code '{exemption.ExemptionCode}' already exists.");

        db.LicenseExemptions.Add(exemption);
        await db.SaveChangesAsync();
        TempData["LicenseStatus"] = $"Created license exemption {exemption.ExemptionCode} for {exemption.PackageName} ({exemption.VersionRange}).";
        return RedirectToAction(nameof(Index), new { filter = "active" });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> RevokeExemption(int id, string? reason)
    {
        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length > 2000)
            return BadRequest("A revocation reason (1-2000 characters) is required.");

        if (!ModelState.IsValid)
            return BadRequest("Invalid request parameters.");

        var userId = users.GetUserId(User);
        if (userId == null) return Unauthorized();

        var exemption = await db.LicenseExemptions.SingleOrDefaultAsync(e => e.Id == id);
        if (exemption == null) return NotFound();
        if (exemption.Status == LicenseExemptionStatus.Revoked)
            return BadRequest("This exemption is already revoked.");

        exemption.Status = LicenseExemptionStatus.Revoked;
        exemption.RevokedByUserId = userId;
        exemption.RevokedAtUtc = DateTime.UtcNow;
        exemption.RevokeReason = reason.Trim();
        await db.SaveChangesAsync();
        TempData["LicenseStatus"] = $"Revoked license exemption {exemption.ExemptionCode}.";
        return RedirectToAction(nameof(Index), new { filter = "inactive" });
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public async Task<IActionResult> SyncBuiltInPolicy()
    {
        var result = await policySync.SyncBuiltInAsync();
        TempData["LicenseStatus"] =
            $"Synchronized built-in license policy v{result.SpecVersion}: " +
            $"{result.RulesCreated} rules added, {result.RulesUpdated} updated, " +
            $"{result.ProfilesCreated} profiles added, {result.ExemptionsCreated} exemptions added.";
        return RedirectToAction(nameof(Index));
    }

    [Authorize(Policy = AppPermissionNames.CanManageBlocklist)]
    [HttpPost, ValidateAntiForgeryToken]
    public IActionResult TriggerLicenseAudit()
    {
        if (!taskQueue.HasPendingOrProcessingTasks(nameof(LicenseAuditJob)))
            jobs.TriggerNow<LicenseAuditJob>();
        TempData["LicenseStatus"] = "Queued license metadata audit job against permitted package sources.";
        return RedirectToAction(nameof(Index));
    }
}
