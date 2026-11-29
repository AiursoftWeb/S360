using System.Globalization;
using System.Net;
using System.Text.RegularExpressions;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Models.ApiKeysViewModels;
using Aiursoft.S360.SDK;
using Aiursoft.S360.Services.Authentication;
using Microsoft.EntityFrameworkCore;

namespace Aiursoft.S360.Tests.IntegrationTests;

[TestClass]
public class S360ApiKeysTests : TestBase
{
    private static readonly Regex RawKeyPattern = new(@"id=""new-api-key""[^>]*>([A-F0-9]{64})<", RegexOptions.Compiled);

    private async Task<string> GrantApiKeyPermissionAndReloginAsync(string email, string password, bool baseline = false)
    {
        string userId;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var user = await db.Users.SingleAsync(u => u.Email == email);
            userId = user.Id;
            db.UserClaims.Add(new Microsoft.AspNetCore.Identity.IdentityUserClaim<string>
            {
                UserId = user.Id,
                ClaimType = AppPermissions.Type,
                ClaimValue = AppPermissionNames.CanManageApiKeys
            });
            if (baseline)
            {
                db.UserClaims.Add(new Microsoft.AspNetCore.Identity.IdentityUserClaim<string>
                {
                    UserId = user.Id,
                    ClaimType = AppPermissions.Type,
                    ClaimValue = AppPermissionNames.CanPublishBaselines
                });
            }
            await db.SaveChangesAsync();
        }

        await Http.GetAsync("/Account/LogOff");
        var login = await PostForm("/Account/Login", new Dictionary<string, string>
        {
            ["EmailOrUserName"] = email,
            ["Password"] = password
        });
        Assert.AreEqual(HttpStatusCode.Found, login.StatusCode);
        return userId;
    }

    [TestMethod]
    public async Task FullApiKeyLifecycleTelemetryEditDisableAndRevocation()
    {
        var (email, password) = await RegisterAndLoginAsync();
        await GrantApiKeyPermissionAndReloginAsync(email, password, baseline: true);

        // 1. Empty index shows unified KPI cards and Create CTA
        var emptyIndexHtml = await Http.GetStringAsync("/ApiKeys");
        StringAssert.Contains(emptyIndexHtml, "Active Keys");
        StringAssert.Contains(emptyIndexHtml, "Expiring Soon");
        StringAssert.Contains(emptyIndexHtml, "Expired / Disabled");
        StringAssert.Contains(emptyIndexHtml, "Total Calls");
        StringAssert.Contains(emptyIndexHtml, "/ApiKeys/Create");

        // 2. Create enforces 1..36500 day expiration cap
        var zeroDays = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Invalid Zero",
            ["ExpirationDays"] = "0"
        });
        Assert.AreEqual(HttpStatusCode.OK, zeroDays.StatusCode);

        var over100Years = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "Invalid Too Long",
            ["ExpirationDays"] = (CreateViewModel.MaxExpirationDays + 1).ToString(CultureInfo.InvariantCulture)
        });
        Assert.AreEqual(HttpStatusCode.OK, over100Years.StatusCode);

        // 3. Create with 36500 days (100 years) redirects to Usage
        var beforeCreate = DateTime.UtcNow;
        var createResponse = await PostForm("/ApiKeys/Create", new Dictionary<string, string>
        {
            ["Name"] = "  CI Supply Chain Bot  ",
            ["ExpirationDays"] = CreateViewModel.MaxExpirationDays.ToString(CultureInfo.InvariantCulture),
            ["CanPublishBaselines"] = "true"
        });
        AssertRedirect(createResponse, "/ApiKeys/Usage/", exact: false);
        var usagePath = createResponse.Headers.Location!.OriginalString;
        var keyId = Guid.Parse(usagePath.Split('/').Last());

        // 4. First visit to Usage displays 64-char hex secret once; reload hides secret
        var firstUsageHtml = await Http.GetStringAsync(usagePath);
        var match = RawKeyPattern.Match(firstUsageHtml);
        Assert.IsTrue(match.Success, "Expected newly created 64-char hex secret on first Usage render.");
        var rawSecret = match.Groups[1].Value;
        StringAssert.Contains(firstUsageHtml, "CI Supply Chain Bot");
        StringAssert.Contains(firstUsageHtml, "S360_CHECK_KEY");
        StringAssert.Contains(firstUsageHtml, "X-S360-Key");
        StringAssert.Contains(firstUsageHtml, "/api/check");

        var reloadUsageHtml = await Http.GetStringAsync(usagePath);
        Assert.IsFalse(reloadUsageHtml.Contains(rawSecret, StringComparison.Ordinal), "Secret must not reappear after reload.");
        StringAssert.Contains(reloadUsageHtml, rawSecret[..12]);

        string originalHash;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var created = await db.ApiKeys.AsNoTracking().SingleAsync(k => k.Id == keyId);
            Assert.AreEqual("CI Supply Chain Bot", created.Name);
            Assert.AreEqual(rawSecret[..12], created.Prefix);
            Assert.IsTrue(created.CanPublishBaselines);
            Assert.IsTrue(created.IsEnabled);
            Assert.IsTrue(created.ExpirationTime >= beforeCreate.AddDays(CreateViewModel.MaxExpirationDays - 1));
            Assert.IsNull(created.LastUsed);
            Assert.AreEqual(0L, created.TotalUses);
            originalHash = created.SecretHash;
        }

        // 5. Real X-S360-Key authentication increments TotalUses and updates LastUsed
        async Task<HttpStatusCode> CallCheckAsync(string secret)
        {
            using var apiClient = new HttpClient();
            apiClient.BaseAddress = Http.BaseAddress;
            apiClient.DefaultRequestHeaders.Add("X-S360-Key", secret);
            using var res = await apiClient.PostAsJsonAsync("/api/check", new CheckRequest
            {
                Project = "telemetry-test",
                RunId = Guid.NewGuid().ToString("N"),
                ScannedProjectCount = 1,
                Context = new CheckContext { Purpose = "review" }
            });
            return res.StatusCode;
        }

        Assert.AreEqual(HttpStatusCode.OK, await CallCheckAsync(rawSecret));
        Assert.AreEqual(HttpStatusCode.OK, await CallCheckAsync(rawSecret));

        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var used = await db.ApiKeys.AsNoTracking().SingleAsync(k => k.Id == keyId);
            Assert.AreEqual(2L, used.TotalUses);
            Assert.IsNotNull(used.LastUsed);
        }

        // 6. Populated index lists key with prefix, scope, filters (including Disabled), search, sort, and pagination markers
        var indexHtml = await Http.GetStringAsync("/ApiKeys");
        StringAssert.Contains(indexHtml, "CI Supply Chain Bot");
        StringAssert.Contains(indexHtml, rawSecret[..12]);
        StringAssert.Contains(indexHtml, "Production Baseline");
        StringAssert.Contains(indexHtml, "data-key-filter=\"disabled\"");
        StringAssert.Contains(indexHtml, "api-keys-search");
        StringAssert.Contains(indexHtml, "api-keys-sort");
        StringAssert.Contains(indexHtml, "api-keys-pagination");
        StringAssert.Contains(indexHtml, "data-page-size=\"50\"");
        StringAssert.Contains(indexHtml, "data-sort-key=\"calls\"");

        // 7. Non-rotating Edit rejects > 100 years, accepts valid UTC <= 100 years, toggles IsEnabled, preserves SecretHash & Prefix
        var editHtml = await Http.GetStringAsync($"/ApiKeys/Edit/{keyId}");
        StringAssert.Contains(editHtml, "CI Supply Chain Bot");
        StringAssert.Contains(editHtml, rawSecret[..12]);

        var invalidEdit = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
        {
            ["Id"] = keyId.ToString(),
            ["Name"] = "Too Far Future",
            ["IsEnabled"] = "true",
            ["CanPublishBaselines"] = "true",
            ["ExpirationTime"] = DateTime.UtcNow.AddDays(CreateViewModel.MaxExpirationDays + 10)
                .ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
        });
        Assert.AreEqual(HttpStatusCode.OK, invalidEdit.StatusCode);

        var updatedExpiry = DateTime.UtcNow.AddDays(60);
        var disableEdit = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
        {
            ["Id"] = keyId.ToString(),
            ["Name"] = "Renamed S360 Bot",
            ["IsEnabled"] = "false",
            ["CanPublishBaselines"] = "false",
            ["ExpirationTime"] = updatedExpiry.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
        });
        AssertRedirect(disableEdit, "/ApiKeys");

        // Disabled key returns 401
        Assert.AreEqual(HttpStatusCode.Unauthorized, await CallCheckAsync(rawSecret));

        // Re-enable without rotating secret -> old secret works again and TotalUses becomes 3
        var reenableEdit = await PostForm($"/ApiKeys/Edit/{keyId}", new Dictionary<string, string>
        {
            ["Id"] = keyId.ToString(),
            ["Name"] = "Renamed S360 Bot",
            ["IsEnabled"] = "true",
            ["CanPublishBaselines"] = "false",
            ["ExpirationTime"] = updatedExpiry.ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
        });
        AssertRedirect(reenableEdit, "/ApiKeys");

        Assert.AreEqual(HttpStatusCode.OK, await CallCheckAsync(rawSecret));

        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var edited = await db.ApiKeys.AsNoTracking().SingleAsync(k => k.Id == keyId);
            Assert.AreEqual("Renamed S360 Bot", edited.Name);
            Assert.AreEqual(originalHash, edited.SecretHash);
            Assert.AreEqual(rawSecret[..12], edited.Prefix);
            Assert.IsFalse(edited.CanPublishBaselines);
            Assert.AreEqual(3L, edited.TotalUses);
            Assert.IsTrue(Math.Abs((edited.ExpirationTime - updatedExpiry).TotalSeconds) < 5);
        }

        // 8. Dedicated Delete GET + POST revokes immediately
        var deleteGetHtml = await Http.GetStringAsync($"/ApiKeys/Delete/{keyId}");
        StringAssert.Contains(deleteGetHtml, "Renamed S360 Bot");
        StringAssert.Contains(deleteGetHtml, rawSecret[..12]);

        var deletePost = await PostForm($"/ApiKeys/Delete/{keyId}", new Dictionary<string, string>());
        AssertRedirect(deletePost, "/ApiKeys");
        Assert.AreEqual(HttpStatusCode.Unauthorized, await CallCheckAsync(rawSecret));
    }

    [TestMethod]
    public async Task LegacyEmptyPrefixKeyRenderingAndCrossUserIsolation()
    {
        var (ownerEmail, ownerPassword) = await RegisterAndLoginAsync();
        var ownerId = await GrantApiKeyPermissionAndReloginAsync(ownerEmail, ownerPassword, baseline: false);

        Guid legacyId;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var legacy = new ApiKey
            {
                UserId = ownerId,
                Name = "Pre-Migration Legacy S360 Key",
                SecretHash = ApiKeyPermissions.Hash("legacy-s360-secret-" + Guid.NewGuid().ToString("N")),
                Prefix = string.Empty,
                ExpirationTime = DateTime.UtcNow.AddDays(20)
            };
            db.ApiKeys.Add(legacy);
            await db.SaveChangesAsync();
            legacyId = legacy.Id;
        }

        foreach (var path in new[]
        {
            "/ApiKeys",
            $"/ApiKeys/Usage/{legacyId}",
            $"/ApiKeys/Edit/{legacyId}",
            $"/ApiKeys/Delete/{legacyId}"
        })
        {
            var html = await Http.GetStringAsync(path);
            StringAssert.Contains(html, "Pre-Migration Legacy S360 Key");
        }

        // Second user with CanManageApiKeys cannot access owner's key
        await PostForm("/Account/LogOff", new Dictionary<string, string>(), tokenUrl: "/ApiKeys/Create");
        var (otherEmail, otherPassword) = await RegisterAndLoginAsync();
        await GrantApiKeyPermissionAndReloginAsync(otherEmail, otherPassword, baseline: false);

        Assert.AreEqual(HttpStatusCode.NotFound, (await Http.GetAsync($"/ApiKeys/Usage/{legacyId}")).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await Http.GetAsync($"/ApiKeys/Edit/{legacyId}")).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await Http.GetAsync($"/ApiKeys/Delete/{legacyId}")).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await PostForm($"/ApiKeys/Edit/{legacyId}", new Dictionary<string, string>
        {
            ["Id"] = legacyId.ToString(),
            ["Name"] = "Hijacked",
            ["IsEnabled"] = "true",
            ["ExpirationTime"] = DateTime.UtcNow.AddDays(5).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture)
        }, tokenUrl: "/ApiKeys/Create")).StatusCode);
        Assert.AreEqual(HttpStatusCode.NotFound, (await PostForm($"/ApiKeys/Delete/{legacyId}", new Dictionary<string, string>(), tokenUrl: "/ApiKeys/Create")).StatusCode);
    }
}
