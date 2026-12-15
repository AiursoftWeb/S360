using Aiursoft.S360.Services.Resolution;

namespace Aiursoft.S360.Tests;

[TestClass]
public class AllowedPackageSourcesTests
{
    [TestMethod]
    public void OnlyConfiguredEcosystemSourcesAreAllowed()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SupplyChain:NuGetSources:0"] = "https://nuget.aiursoft.com/v3/index.json",
            ["SupplyChain:NpmSources:0"] = "https://npm.aiursoft.com"
        }).Build();

        Assert.IsTrue(AllowedPackageSources.Contains(configuration, "nuget",
            "https://nuget.aiursoft.com/v3/index.json"));
        Assert.IsTrue(AllowedPackageSources.Contains(configuration, "npm", "https://npm.aiursoft.com/"));
        Assert.IsFalse(AllowedPackageSources.Contains(configuration, "nuget", "https://npm.aiursoft.com"));
        Assert.IsFalse(AllowedPackageSources.Contains(configuration, "npm", "https://127.0.0.1"));
        Assert.IsFalse(AllowedPackageSources.Contains(configuration, "other", "https://nuget.aiursoft.com/v3/index.json"));
    }

    [TestMethod]
    public void ForEcosystemNormalizesDeduplicatesAndSkipsBlankEntries()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SupplyChain:NpmSources:0"] = "https://nopkg.aiursoft.com/npm/",
            ["SupplyChain:NpmSources:1"] = "https://nopkg.aiursoft.com/npm",
            ["SupplyChain:NpmSources:2"] = "   ",
            ["SupplyChain:NuGetSources:0"] = "https://nupkg.aiursoft.com/v3/index.json",
            ["SupplyChain:NuGetSources:1"] = ""
        }).Build();

        CollectionAssert.AreEqual(
            new[] { "https://nopkg.aiursoft.com/npm" },
            AllowedPackageSources.ForEcosystem(configuration, "npm"));
        CollectionAssert.AreEqual(
            new[] { "https://nupkg.aiursoft.com/v3/index.json" },
            AllowedPackageSources.ForEcosystem(configuration, "nuget"));
        Assert.IsEmpty(AllowedPackageSources.ForEcosystem(configuration, "unknown"));
    }

}
