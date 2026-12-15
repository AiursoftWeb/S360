using Aiursoft.S360.SDK;

namespace Aiursoft.S360.Services.Resolution;

public static class AllowedPackageSources
{
    public static List<string> ForEcosystem(IConfiguration configuration, string ecosystem)
    {
        var setting = ecosystem switch
        {
            "nuget" => "SupplyChain:NuGetSources",
            "npm" => "SupplyChain:NpmSources",
            _ => null
        };
        if (setting == null) return [];
        var configured = configuration.GetSection(setting).Get<string[]>() ?? [];
        return configured
            .Where(value => !string.IsNullOrWhiteSpace(value))
            .Select(TrustPattern.NormalizeSource)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool Contains(IConfiguration configuration, string ecosystem, string source)
    {
        var allowed = ForEcosystem(configuration, ecosystem);
        if (allowed.Count == 0) return false;
        var normalized = TrustPattern.NormalizeSource(source);
        return allowed.Any(value => string.Equals(value, normalized, StringComparison.OrdinalIgnoreCase));
    }
}
