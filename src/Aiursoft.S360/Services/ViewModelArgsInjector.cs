using Aiursoft.Scanner.Abstractions;
using Aiursoft.S360.Authorization;
using Aiursoft.S360.Configuration;
using Aiursoft.S360.Controllers;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Authentication;
using Aiursoft.S360.Services.FileStorage;
using Aiursoft.UiStack.Layout;
using Aiursoft.UiStack.Navigation;
using Aiursoft.UiStack.Views.Shared.Components.FooterMenu;
using Aiursoft.UiStack.Views.Shared.Components.LanguagesDropdown;
using Aiursoft.UiStack.Views.Shared.Components.MegaMenu;
using Aiursoft.UiStack.Views.Shared.Components.Navbar;
using Aiursoft.UiStack.Views.Shared.Components.SideAdvertisement;
using Aiursoft.UiStack.Views.Shared.Components.Sidebar;
using Aiursoft.UiStack.Views.Shared.Components.SideLogo;
using Aiursoft.UiStack.Views.Shared.Components.SideMenu;
using Aiursoft.UiStack.Views.Shared.Components.UserDropdown;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Localization;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Localization;
using Microsoft.Extensions.Options;
using System.Diagnostics.CodeAnalysis;

namespace Aiursoft.S360.Services;

public class ViewModelArgsInjector(
    IStringLocalizer<ViewModelArgsInjector> localizer,
    StorageService storageService,
    NavigationState<Startup> navigationState,
    IAuthorizationService authorizationService,
    IOptions<AppSettings> appSettings,
    GlobalSettingsService globalSettingsService,
    SignInManager<User> signInManager,
    TemplateDbContext dbContext) : IScopedDependency
{

    [ExcludeFromCodeCoverage]
    // ReSharper disable once UnusedMember.Local
    private void _useless_for_localizer()
    {
        // Titles, navbar strings.
        _ = localizer["Features"];
        _ = localizer["Index"];
        _ = localizer["Directory"];
        _ = localizer["Users"];
        _ = localizer["Roles"];
        _ = localizer["Administration"];
        _ = localizer["Account & Admin"];
        _ = localizer["System"];
        _ = localizer["Info"];
        _ = localizer["Manage"];
        _ = localizer["Login"];
        _ = localizer["System Info"];
        _ = localizer["Create User"];
        _ = localizer["User Details"];
        _ = localizer["Edit User"];
        _ = localizer["Delete User"];
        _ = localizer["Create Role"];
        _ = localizer["Role Details"];
        _ = localizer["Edit Role"];
        _ = localizer["Delete Role"];
        _ = localizer["Change Profile"];
        _ = localizer["Change Avatar"];
        _ = localizer["Change Password"];
        _ = localizer["Home"];
        _ = localizer["Settings"];
        _ = localizer["Profile Settings"];
        _ = localizer["Personal"];
        _ = localizer["Unauthorized"];
        _ = localizer["Error"];
        _ = localizer["Permissions"];
        _ = localizer["Background Jobs"];
        _ = localizer["Global Settings"];
        _ = localizer["AlertCenter"];
        _ = localizer["AlertCenter monitoring"];
        _ = localizer["Monitoring"];

        _ = localizer["Access Denied"];
        _ = localizer["Bad Request"];
        _ = localizer["Dashboard"];
        _ = localizer["Internal Server Error"];
        _ = localizer["Lockout"];
        _ = localizer["Not Found"];
        _ = localizer["Permission Details"];
        _ = localizer["Register"];
    
        _ = localizer["Delete Account"];
    
        _ = localizer["Absolute blocklist"];
        _ = localizer["Approvals"];
        _ = localizer["Available dependencies"];
        _ = localizer["Available dependency details"];
        _ = localizer["Blocklist"];
        _ = localizer["License governance"];
        _ = localizer["Build check records"];
        _ = localizer["Build checks"];
        _ = localizer["Compliance"];
        _ = localizer["Dependency approvals"];
        _ = localizer["Vulnerability audit"];
        _ = localizer["My requests"];
        _ = localizer["Overview"];
        _ = localizer["Packages and rules"];
        _ = localizer["Preview trust rule"];
        _ = localizer["Projects"];
        _ = localizer["Request a package"];
        _ = localizer["Requests"];
        _ = localizer["Rules & packages"];
        _ = localizer["S360 overview"];
        _ = localizer["Supply chain"];

        _ = localizer["Dependencies"];
        _ = localizer["Policies"];
        _ = localizer["Security audit"];
        _ = localizer["Vulnerabilities"];

        _ = localizer["Dependency catalog"];
        _ = localizer["Request a new dependency"];

        _ = localizer["API Key"];
        _ = localizer["API Keys"];

        _ = localizer["Company overview"];
        _ = localizer["Compliance explorer"];
        _ = localizer["Existing rule set"];

        _ = localizer["Trust rule details"];
    
        _ = localizer["Package authorization"];
        _ = localizer["Review legacy package rules"];
    
        _ = localizer["Risk acceptance"];
        _ = localizer["Vulnerability risk acceptance"];
        _ = localizer["API Key Usage"];
        _ = localizer["Create API Key"];
        _ = localizer["Edit API Key"];
        _ = localizer["Revoke API Key"];
    }

    public void InjectSimple(
        HttpContext context,
        UiStackLayoutViewModel toInject)
    {
        var preferDarkTheme = context.Request.Cookies[ThemeController.ThemeCookieKey] == true.ToString();
#pragma warning disable DL0001
        toInject.PageTitle = localizer[toInject.PageTitle ?? "View"];
#pragma warning restore DL0001
        toInject.AppName = globalSettingsService.GetSettingValueAsync(SettingsMap.ProjectName).GetAwaiter().GetResult();
        toInject.Theme = preferDarkTheme ? UiTheme.Dark : UiTheme.Light;
        toInject.SidebarTheme = preferDarkTheme ? UiSidebarTheme.Dark : UiSidebarTheme.Default;
        toInject.Layout = UiLayout.Fluid;
        toInject.ContentNoPadding = true;
    }

    public void Inject(
        HttpContext context,
        UiStackLayoutViewModel toInject)
    {
        var preferDarkTheme = context.Request.Cookies[ThemeController.ThemeCookieKey] == true.ToString();
        var projectName = globalSettingsService.GetSettingValueAsync(SettingsMap.ProjectName).GetAwaiter().GetResult();
        var brandName = globalSettingsService.GetSettingValueAsync(SettingsMap.BrandName).GetAwaiter().GetResult();
        var brandHomeUrl = globalSettingsService.GetSettingValueAsync(SettingsMap.BrandHomeUrl).GetAwaiter().GetResult();
#pragma warning disable DL0001
        toInject.PageTitle = localizer[toInject.PageTitle ?? "View"];
#pragma warning restore DL0001
        toInject.AppName = projectName;
        toInject.Theme = preferDarkTheme ? UiTheme.Dark : UiTheme.Light;
        toInject.SidebarTheme = preferDarkTheme ? UiSidebarTheme.Dark : UiSidebarTheme.Default;
        toInject.Layout = UiLayout.Fluid;
        toInject.FooterMenu = new FooterMenuViewModel
        {
            AppBrand = new Link { Text = brandName, Href = brandHomeUrl },
            Links =
            [
                new Link { Text = localizer["Home"], Href = "/" },
                new Link { Text = "Aiursoft", Href = "https://www.aiursoft.com" },
            ]
        };
        toInject.Navbar = new NavbarViewModel
        {
            ThemeSwitchApiCallEndpoint = "/api/switch-theme"
        };

        var currentViewingController = context.GetRouteValue("controller")?.ToString();
        var currentViewingAction = context.GetRouteValue("action")?.ToString();
        var isAuthenticated = context.User.Identity?.IsAuthenticated == true;
        bool? canReadSupplyChain = null;
        bool? canReviewDependencyRequests = null;
        int? pendingReviewCount = null;
        var navGroupsForView = new List<NavGroup>();

        foreach (var groupDef in navigationState.NavMap)
        {
            var itemsForView = new List<CascadedSideBarItem>();
            foreach (var itemDef in groupDef.Items)
            {
                var linksForView = new List<CascadedLink>();
                foreach (var linkDef in itemDef.Links)
                {
                    bool isVisible;
                    if (string.Equals(linkDef.Href, "/SupplyChain/Index", StringComparison.OrdinalIgnoreCase))
                    {
                        canReadSupplyChain ??= isAuthenticated &&
                            authorizationService.AuthorizeAsync(context.User, AppPermissionNames.CanReadSupplyChain)
                                .GetAwaiter().GetResult().Succeeded;
                        isVisible = canReadSupplyChain.Value;
                    }
                    else if (string.Equals(linkDef.Href, "/DependencyReviews/Index", StringComparison.OrdinalIgnoreCase))
                    {
                        canReviewDependencyRequests ??= isAuthenticated &&
                            authorizationService.AuthorizeAsync(context.User, AppPermissionNames.CanReviewDependencyRequests)
                                .GetAwaiter().GetResult().Succeeded;
                        isVisible = canReviewDependencyRequests.Value;
                    }
                    else if (string.IsNullOrEmpty(linkDef.RequiredPolicy))
                    {
                        isVisible = true;
                    }
                    else
                    {
                        var authResult = authorizationService.AuthorizeAsync(context.User, linkDef.RequiredPolicy).GetAwaiter().GetResult();
                        isVisible = authResult.Succeeded;
                    }

                    if (isVisible)
                    {
#pragma warning disable DL0001
                        var linkText = localizer[linkDef.Text].Value;
#pragma warning restore DL0001
                        if (string.Equals(linkDef.Href, "/DependencyReviews/Index", StringComparison.OrdinalIgnoreCase))
                        {
                            pendingReviewCount ??= dbContext.DependencyApplications.AsNoTracking()
                                .Count(a => a.Status == ApplicationStatus.ReadyForReview);
                            if (pendingReviewCount.Value > 0)
                            {
                                linkText = $"{linkText} ({pendingReviewCount.Value})";
                            }
                        }
                        linksForView.Add(new CascadedLink
                        {
                            Href = linkDef.Href,
                            Text = linkText
                        });
                    }
                }

                if (linksForView.Any())
                {
                    itemsForView.Add(new CascadedSideBarItem
                    {
                        UniqueId = itemDef.UniqueId,
#pragma warning disable DL0001
                        Text = localizer[itemDef.Text],
#pragma warning restore DL0001
                        LucideIcon = itemDef.Icon,
                        IsActive = linksForView.Any(l => IsNavLinkActive(
                            context, l.Href, currentViewingController, currentViewingAction)),
                        Links = linksForView
                    });
                }
            }

            if (itemsForView.Any())
            {
                navGroupsForView.Add(new NavGroup
                {
#pragma warning disable DL0001
                    Name = localizer[groupDef.Name],
#pragma warning restore DL0001
                    Items = itemsForView.Select(t => (SideBarItem)t).ToList()
                });
            }
        }

        toInject.Sidebar = new SidebarViewModel
        {
            SideLogo = new SideLogoViewModel
            {
                AppName = projectName,
                LogoUrl = GetLogoUrl(context).GetAwaiter().GetResult(),
                Href = "/"
            },
            SideMenu = new SideMenuViewModel
            {
                Groups = navGroupsForView
            }
        };

        var currentCulture = context.Features
            .Get<IRequestCultureFeature>()?
            .RequestCulture.Culture.Name; // zh-CN

        // ReSharper disable once RedundantNameQualifier
        var suppportedCultures = Aiursoft.WebTools.OfficialPlugins.LocalizationPlugin.SupportedCultures
            .Select(c => new LanguageSelection
            {
                Culture = c.Key,
                Name = c.Value // 中文 - 中国
            })
            .ToArray();

        // ReSharper disable once RedundantNameQualifier
        toInject.Navbar.LanguagesDropdown = new LanguagesDropdownViewModel
        {
            SetCultureEndpoint = "/Culture/Set",
            ReturnUrl = $"{context.Request.Path}{context.Request.QueryString}",
            Languages = suppportedCultures,
            SelectedLanguage = new LanguageSelection
            {
                Culture = currentCulture ?? "en-US",
                Name = Aiursoft.WebTools.OfficialPlugins.LocalizationPlugin.SupportedCultures[currentCulture ?? "en-US"]
            }
        };

        if (signInManager.IsSignedIn(context.User))
        {
            var avatarPath = context.User.Claims.First(c => c.Type == UserClaimsPrincipalFactory.AvatarClaimType)
                .Value;
            toInject.Navbar.UserDropdown = new UserDropdownViewModel
            {
                UserName = context.User.Claims.First(c => c.Type == UserClaimsPrincipalFactory.DisplayNameClaimType).Value,
                UserAvatarUrl = $"{storageService.RelativePathToInternetUrl(avatarPath)}?w=100&square=true",
                IconLinkGroups =
                [
                    new IconLinkGroup
                    {
                        Links =
                        [
                            new IconLink { Icon = "user", Text = localizer["Profile"], Href = "/Manage" },
                        ]
                    },
                    new IconLinkGroup
                    {
                        Links =
                        [
                            new IconLink { Icon = "log-out", Text = localizer["Sign out"], Href = "/Account/Logoff" }
                        ]
                    }
                ]
            };
        }
        else
        {
            toInject.Sidebar.SideAdvertisement = new SideAdvertisementViewModel
            {
                Title = localizer["Login"],
                Description = localizer["Login to get access to all features."],
                Href = "/Account/Login",
                ButtonText = localizer["Login"]
            };

            var allowRegister = appSettings.Value.Local.AllowRegister;
            var links = new List<IconLink>
            {
                new()
                {
                    Text = localizer["Login"],
                    Href = "/Account/Login",
                    Icon = "user"
                }
            };
            if (allowRegister && appSettings.Value.LocalEnabled)
            {
                links.Add(new IconLink
                {
                    Text = localizer["Register"],
                    Href = "/Account/Register",
                    Icon = "user-plus"
                });
            }
            toInject.Navbar.UserDropdown = new UserDropdownViewModel
            {
                UserName = localizer["Click to login"],
                UserAvatarUrl = string.Empty,
                IconLinkGroups =
                [
                    new IconLinkGroup
                    {
                        Links = links.ToArray()
                    }
                ]
            };
        }
    }

    private static bool IsNavLinkActive(
        HttpContext context,
        string href,
        string? currentController,
        string? currentAction)
    {
        var pathOnly = href.Split('?', '#')[0];
        var segments = pathOnly.TrimStart('/').Split('/', StringSplitOptions.RemoveEmptyEntries);
        var hrefController = segments.ElementAtOrDefault(0);
        if (!string.Equals(hrefController, currentController, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.Equals(currentController, "SupplyChain", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var hrefAction = segments.ElementAtOrDefault(1) ?? "Index";
        var action = string.IsNullOrWhiteSpace(currentAction) ? "Index" : currentAction;
        var isRulesTab = string.Equals(context.Request.Query["tab"], "rules", StringComparison.OrdinalIgnoreCase);

        if (string.Equals(hrefAction, "Index", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(action, "Index", StringComparison.OrdinalIgnoreCase) && !isRulesTab;
        }

        if (string.Equals(hrefAction, "Blocklist", StringComparison.OrdinalIgnoreCase))
        {
            return string.Equals(action, "Blocklist", StringComparison.OrdinalIgnoreCase);
        }

        if (string.Equals(hrefAction, "Rules", StringComparison.OrdinalIgnoreCase))
        {
            return (string.Equals(action, "Index", StringComparison.OrdinalIgnoreCase) && isRulesTab) ||
                   string.Equals(action, "Rules", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(action, "RuleDetails", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(action, "PackageDetails", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(action, "Details", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(action, "PreviewRule", StringComparison.OrdinalIgnoreCase) ||
                   string.Equals(action, "MigrateLegacyRules", StringComparison.OrdinalIgnoreCase);
        }

        return string.Equals(hrefAction, action, StringComparison.OrdinalIgnoreCase);
    }

    private async Task<string> GetLogoUrl(HttpContext context)
    {
        var logoPath = await globalSettingsService.GetSettingValueAsync(SettingsMap.ProjectLogo);
        if (string.IsNullOrWhiteSpace(logoPath))
        {
            return "/logo.svg";
        }
        return storageService.RelativePathToInternetUrl(logoPath, context);
    }
}
