using System.Security.Claims;
using System.Security.Cryptography;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.ApiKeysViewModels;
using Aiursoft.S360.Services;
using Aiursoft.S360.Services.Authentication;
using Aiursoft.UiStack.Navigation;
using EFCoreSecondLevelCacheInterceptor;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Localization;

namespace Aiursoft.S360.Controllers;

[Authorize(Policy = AppPermissionNames.CanManageApiKeys)]
[ResponseCache(NoStore = true, Location = ResponseCacheLocation.None)]
public class ApiKeysController(
    TemplateDbContext db,
    ApiKeyPermissions permissions,
    IStringLocalizer<ApiKeysController> localizer) : Controller
{
    private string UserId => User.FindFirstValue(ClaimTypes.NameIdentifier)!;
    private Task<bool> CanManage() => permissions.HasAsync(UserId, AppPermissionNames.CanManageApiKeys);
    private Task<bool> CanPublishBaselines() => permissions.HasAsync(UserId, AppPermissionNames.CanPublishBaselines);

    [RenderInNavBar(NavGroupName = "Account & Admin", NavGroupOrder = 9999,
        CascadedLinksGroupName = "Personal", CascadedLinksIcon = "user-circle", CascadedLinksOrder = 1,
        LinkText = "API Keys", LinkOrder = 1)]
    [HttpGet]
    public async Task<IActionResult> Index()
    {
        if (!await CanManage()) return Forbid();
        var keys = await db.ApiKeys
            .AsNoTracking()
            .NotCacheable()
            .Where(k => k.UserId == UserId)
            .OrderByDescending(k => k.CreatedAt)
            .ToListAsync();

        return this.StackView(new IndexViewModel
        {
            ApiKeys = keys
        });
    }

    [HttpGet]
    public async Task<IActionResult> Usage(Guid id)
    {
        if (!await CanManage()) return Forbid();
        var key = await FindKeyAsync(id);
        if (key == null) return NotFound();

        return this.StackView(new UsageViewModel
        {
            Key = key,
            RawKey = TempData[$"S360NewApiKey:{id:D}"] as string,
            BaseUrl = $"{Request.Scheme}://{Request.Host}"
        });
    }

    [HttpGet]
    public async Task<IActionResult> Create()
    {
        if (!await CanManage()) return Forbid();
        return this.StackView(new CreateViewModel
        {
            UserCanPublishBaselines = await CanPublishBaselines()
        });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Create(CreateViewModel model)
    {
        if (!await CanManage()) return Forbid();
        var canPublish = await CanPublishBaselines();
        if (model.CanPublishBaselines && !canPublish) return Forbid();

        if (!ModelState.IsValid)
        {
            model.UserCanPublishBaselines = canPublish;
            return this.StackView(model);
        }

        var now = DateTime.UtcNow;
        var secret = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        var apiKey = new ApiKey
        {
            Name = model.Name.Trim(),
            UserId = UserId,
            IsEnabled = true,
            CanPublishBaselines = model.CanPublishBaselines,
            CreatedAt = now,
            ExpirationTime = now.AddDays(model.ExpirationDays),
            SecretHash = ApiKeyPermissions.Hash(secret),
            Prefix = secret[..12]
        };
        db.ApiKeys.Add(apiKey);
        await db.SaveChangesAsync();

        TempData[$"S360NewApiKey:{apiKey.Id:D}"] = secret;
        return RedirectToAction(nameof(Usage), new { id = apiKey.Id });
    }

    [HttpGet]
    public async Task<IActionResult> Edit(Guid id)
    {
        if (!await CanManage()) return Forbid();
        var key = await FindKeyAsync(id);
        if (key == null) return NotFound();

        return this.StackView(new EditViewModel
        {
            Id = key.Id,
            Prefix = key.Prefix,
            CreatedAt = key.CreatedAt,
            LastUsed = key.LastUsed,
            TotalUses = key.TotalUses,
            Name = key.Name,
            IsEnabled = key.IsEnabled,
            CanPublishBaselines = key.CanPublishBaselines,
            UserCanPublishBaselines = await CanPublishBaselines(),
            ExpirationTime = key.ExpirationTime
        });
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> Edit(Guid? id, EditViewModel model)
    {
        if (!await CanManage()) return Forbid();
        var targetId = id ?? model.Id;
        var key = await FindKeyAsync(targetId);
        if (key == null) return NotFound();

        var canPublish = await CanPublishBaselines();
        if (model.CanPublishBaselines && !canPublish) return Forbid();

        DateTime utcExpiration = default;
        if (model.ExpirationTime.HasValue)
        {
            utcExpiration = model.ExpirationTime.Value.Kind switch
            {
                DateTimeKind.Utc => model.ExpirationTime.Value,
                DateTimeKind.Local => model.ExpirationTime.Value.ToUniversalTime(),
                _ => DateTime.SpecifyKind(model.ExpirationTime.Value, DateTimeKind.Utc)
            };

            if (utcExpiration > DateTime.UtcNow.AddDays(CreateViewModel.MaxExpirationDays).AddMinutes(5))
            {
                ModelState.AddModelError(nameof(model.ExpirationTime),
                    localizer["Expiration cannot be more than 100 years from now."]);
            }
        }

        if (!ModelState.IsValid)
        {
            model.Id = key.Id;
            model.Prefix = key.Prefix;
            model.CreatedAt = key.CreatedAt;
            model.LastUsed = key.LastUsed;
            model.TotalUses = key.TotalUses;
            model.UserCanPublishBaselines = canPublish;
            return this.StackView(model);
        }

        key.Name = model.Name.Trim();
        key.IsEnabled = model.IsEnabled;
        key.CanPublishBaselines = model.CanPublishBaselines;
        key.ExpirationTime = utcExpiration;
        try
        {
            await db.SaveChangesAsync();
        }
        catch (DbUpdateConcurrencyException)
        {
            return NotFound();
        }

        TempData["SuccessMessage"] = "API key updated.";
        return RedirectToAction(nameof(Index));
    }

    [HttpGet]
    public async Task<IActionResult> Delete(Guid id)
    {
        if (!await CanManage()) return Forbid();
        var key = await FindKeyAsync(id);
        if (key == null) return NotFound();

        return this.StackView(new DeleteViewModel
        {
            Key = key
        });
    }

    [HttpPost, ActionName(nameof(Delete))]
    [ValidateAntiForgeryToken]
    public async Task<IActionResult> DeleteConfirmed(Guid id)
    {
        if (!await CanManage()) return Forbid();
        var key = await FindKeyAsync(id);
        if (key == null) return NotFound();

        db.ApiKeys.Remove(key);
        await db.SaveChangesAsync();
        TempData["SuccessMessage"] = "API key revoked.";
        return RedirectToAction(nameof(Index));
    }

    private Task<ApiKey?> FindKeyAsync(Guid id) =>
        db.ApiKeys.NotCacheable().SingleOrDefaultAsync(k => k.Id == id && k.UserId == UserId);
}
