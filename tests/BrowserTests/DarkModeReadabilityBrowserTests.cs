using System.Text.Json;
using System.Text.RegularExpressions;
using Aiursoft.S360.Entities;
using Microsoft.EntityFrameworkCore;
using static Microsoft.Playwright.Assertions;

namespace Aiursoft.S360.Tests.BrowserTests;

[TestClass]
public class DarkModeReadabilityBrowserTests : BrowserTestBase
{
    private const string ContrastScript = """
        (selectors) => {
            const parseColor = (raw) => {
                if (!raw || raw === 'transparent') return [0, 0, 0, 0];
                const m = raw.match(/rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)/i);
                if (!m) return null;
                return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
            };
            const blend = (fg, bg) => {
                const a = fg[3];
                return [
                    fg[0] * a + bg[0] * (1 - a),
                    fg[1] * a + bg[1] * (1 - a),
                    fg[2] * a + bg[2] * (1 - a),
                    1
                ];
            };
            const effectiveBg = (el) => {
                const layers = [];
                let cur = el;
                while (cur && cur.nodeType === 1) {
                    const bg = parseColor(getComputedStyle(cur).backgroundColor);
                    if (bg && bg[3] > 0) layers.push(bg);
                    if (bg && bg[3] >= 0.999) break;
                    cur = cur.parentElement;
                }
                let result = [32, 38, 52, 1];
                for (let i = layers.length - 1; i >= 0; i--) {
                    result = blend(layers[i], result);
                }
                return result;
            };
            const luminance = ([r, g, b]) => {
                const toLin = (c) => {
                    const s = c / 255;
                    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
                };
                return 0.2126 * toLin(r) + 0.7152 * toLin(g) + 0.0722 * toLin(b);
            };
            const contrast = (fg, bg) => {
                const l1 = luminance(fg);
                const l2 = luminance(bg);
                return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
            };

            const findings = [];
            for (const item of selectors) {
                const els = Array.from(document.querySelectorAll(item.selector)).filter(el => {
                    const rect = el.getBoundingClientRect();
                    return rect.width > 0 && rect.height > 0 && getComputedStyle(el).visibility !== 'hidden';
                });
                if (els.length === 0) continue;
                const el = els[0];
                const style = getComputedStyle(el);
                const bg = effectiveBg(el);
                const fgRaw = parseColor(style.color) || [255, 255, 255, 1];
                const fg = fgRaw[3] < 1 ? blend(fgRaw, bg) : fgRaw;
                findings.push({
                    selector: item.selector,
                    bgLuminance: luminance(bg),
                    ratio: contrast(fg, bg),
                    minRatio: item.minRatio,
                    maxBgLuminance: item.maxBgLuminance,
                    fg: style.color,
                    bg: `rgb(${Math.round(bg[0])},${Math.round(bg[1])},${Math.round(bg[2])})`
                });
            }
            return JSON.stringify(findings);
        }
        """;

    private static readonly JsonSerializerOptions ContrastJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true
    };

    private sealed record ContrastFinding(
        string Selector,
        double BgLuminance,
        double Ratio,
        double MinRatio,
        double MaxBgLuminance,
        string Fg,
        string Bg);

    [TestMethod]
    public async Task LegacyS360PagesRemainDarkAndReadableInDarkMode()
    {
        var pageErrors = new List<string>();
        Page.PageError += (_, message) => pageErrors.Add(message);
        await Page.SetViewportSizeAsync(1440, 900);

        await SignInAsAdminAsync();

        int ruleId;
        using (var scope = Server!.Services.CreateScope())
        {
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var admin = await db.Users.FirstAsync(u => u.Email == "admin@default.com");
            var rule = new PackageRule
            {
                Kind = RuleKind.Approval,
                Status = RuleStatus.Approved,
                Ecosystem = "npm",
                PackagePattern = "reveal.js",
                Version = "6.0.2",
                Source = "https://nopkg.aiursoft.com/npm",
                Justification = "Dark mode contrast verification rule",
                RequestedByUserId = admin.Id
            };
            db.Rules.Add(rule);
            await db.SaveChangesAsync();
            ruleId = rule.Id;
        }

        try
        {
            var switchStatus = await Page.EvaluateAsync<int>(
                """
                async () => {
                    const res = await fetch('/api/switch-theme', {
                        method: 'POST',
                        credentials: 'same-origin',
                        headers: { 'Content-Type': 'application/json' },
                        body: JSON.stringify({ theme: 'dark' })
                    });
                    return res.status;
                }
                """);
            Assert.AreEqual(200, switchStatus, "Expected POST /api/switch-theme to return 200 OK.");

            // 1. Home page dark mode readability
            await NavigateAsync("/");
            await AssertDarkThemeActiveAsync();
            await AssertDarkReadabilityAsync("/",
            [
                new { selector = ".s360-proof-bar strong", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-feature h3", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-feature p", minRatio = 4.0, maxBgLuminance = 0.20 },
                new { selector = ".s360-step-grid article h3", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-ecosystem-cards article h3", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-ecosystem-cards code", minRatio = 4.0, maxBgLuminance = 0.25 }
            ]);

            // 2. Dashboard overview page dark mode readability
            await NavigateAsync("/Dashboard/Index");
            await AssertDarkThemeActiveAsync();
            await AssertDarkReadabilityAsync("/Dashboard/Index",
            [
                new { selector = ".s360-overview-heading h1", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-overview-metric strong", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-overview-metric small", minRatio = 3.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-chart-legend a", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-overview-personal strong", minRatio = 4.5, maxBgLuminance = 0.25 }
            ]);

            // 3. SupplyChain catalog rules tab at both 1440px and 390px mobile (directly covers Kanban #1885 rules-390-dark)
            foreach (var width in new[] { 1440, 390 })
            {
                await Page.SetViewportSizeAsync(width, 900);
                await NavigateAsync("/SupplyChain/Index?tab=rules&ecosystem=npm");
                await AssertDarkThemeActiveAsync();
                await AssertDarkReadabilityAsync($"/SupplyChain/Index?tab=rules&ecosystem=npm@{width}px",
                [
                    new { selector = ".s360-inventory-tabs a.active", minRatio = 4.5, maxBgLuminance = 0.20 },
                    new { selector = ".s360-workspace-jumps a", minRatio = 4.5, maxBgLuminance = 0.25 },
                    new { selector = ".s360-catalog-guide > summary", minRatio = 4.5, maxBgLuminance = 0.25 },
                    new { selector = ".s360-workspace .card-header h2", minRatio = 4.5, maxBgLuminance = 0.25 },
                    new { selector = ".s360-workspace .table thead th", minRatio = 4.0, maxBgLuminance = 0.25 },
                    new { selector = ".s360-workspace .table td code", minRatio = 4.5, maxBgLuminance = 0.25 }
                ]);
            }

            // 4. SupplyChain inventory projects tab dark mode readability
            await Page.SetViewportSizeAsync(1440, 900);
            await NavigateAsync("/SupplyChain/Index?tab=projects");
            await AssertDarkThemeActiveAsync();
            await AssertDarkReadabilityAsync("/SupplyChain/Index?tab=projects",
            [
                new { selector = ".s360-inventory-header h1", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-inventory-tabs a.active", minRatio = 4.5, maxBgLuminance = 0.20 },
                new { selector = ".s360-inventory-overview", minRatio = 4.0, maxBgLuminance = 0.25 },
                new { selector = ".s360-inventory-search label", minRatio = 4.0, maxBgLuminance = 0.25 }
            ]);

            // 5. Dependency request workspace & concept guide card dark mode readability
            await NavigateAsync("/DependencyRequests/Create");
            await AssertDarkThemeActiveAsync();
            await AssertDarkReadabilityAsync("/DependencyRequests/Create",
            [
                new { selector = ".s360-workspace .card-header h2", minRatio = 4.5, maxBgLuminance = 0.25 },
                new { selector = ".s360-field-help", minRatio = 4.0, maxBgLuminance = 0.25 },
                new { selector = ".s360-concept-card h2", minRatio = 4.5, maxBgLuminance = 0.25 },
                new { selector = ".s360-concept-card dt", minRatio = 4.5, maxBgLuminance = 0.25 },
                new { selector = ".s360-concept-tip", minRatio = 4.5, maxBgLuminance = 0.25 }
            ]);

            Assert.AreEqual(0, pageErrors.Count, "Unexpected page errors: " + string.Join("; ", pageErrors));
        }
        finally
        {
            using var scope = Server!.Services.CreateScope();
            var db = scope.ServiceProvider.GetRequiredService<TemplateDbContext>();
            var rule = await db.Rules.FindAsync(ruleId);
            if (rule != null)
            {
                db.Rules.Remove(rule);
                await db.SaveChangesAsync();
            }
        }
    }

    private async Task AssertDarkThemeActiveAsync()
    {
        var theme = await Page.EvaluateAsync<string?>("() => document.documentElement.getAttribute('data-bs-theme')");
        Assert.AreEqual("dark", theme, "Expected HTML root data-bs-theme='dark'.");
    }

    private async Task AssertDarkReadabilityAsync(string pageLabel, object[] checks)
    {
        var json = await Page.EvaluateAsync<string>(ContrastScript, checks);
        var findings = JsonSerializer.Deserialize<ContrastFinding[]>(json, ContrastJsonOptions);
        Assert.IsNotNull(findings, $"Failed to deserialize contrast findings on {pageLabel}.");
        Assert.AreEqual(checks.Length, findings.Length,
            $"Expected {checks.Length} visible elements on {pageLabel}, but matched {findings.Length} ({string.Join(", ", findings.Select(f => f.Selector))}).");
        foreach (var item in findings)
        {
            Assert.IsTrue(item.BgLuminance <= item.MaxBgLuminance,
                $"{pageLabel} {item.Selector}: expected dark background (luminance <= {item.MaxBgLuminance:F2}), got {item.Bg} (luminance={item.BgLuminance:F3}).");
            Assert.IsTrue(item.Ratio >= item.MinRatio,
                $"{pageLabel} {item.Selector}: contrast ratio {item.Ratio:F2} < {item.MinRatio:F2} (fg={item.Fg}, bg={item.Bg}).");
        }
    }

    private async Task SignInAsAdminAsync()
    {
        await NavigateAsync("/Account/Login");
        var form = Page.Locator("form").Filter(new() { Has = Page.Locator("#EmailOrUserName") });
        await form.Locator("#EmailOrUserName").FillAsync("admin@default.com");
        await form.Locator("#Password").FillAsync("Admin@123456!");
        await form.Locator("button[type=submit]").ClickAsync();
        await Expect(Page).Not.ToHaveURLAsync(new Regex("/Account/Login", RegexOptions.IgnoreCase));
    }

    private async Task NavigateAsync(string path)
    {
        var response = await Page.GotoAsync(path);
        Assert.IsNotNull(response);
        Assert.IsTrue(response.Ok, $"{path}: HTTP {response.Status}");
    }
}
