using System.ComponentModel.DataAnnotations;

namespace Aiursoft.S360.Entities;

public static class PackageLicenseTypes
{
    public const string Expression = "expression";
    public const string File = "file";
    public const string Url = "url";
    public const string None = "none";
}

public class PackageVersion
{
    [Key]
    public int Id { get; init; }
    [MaxLength(10)] public string Ecosystem { get; set; } = string.Empty;
    [MaxLength(214)] public string Name { get; set; } = string.Empty;
    [MaxLength(128)] public string Version { get; set; } = string.Empty;
    [MaxLength(500)] public string Source { get; set; } = string.Empty;
    public DateTime FirstSeenAtUtc { get; init; } = DateTime.UtcNow;
    public DateTime? LastCheckedAtUtc { get; set; }

    /// <summary>
    /// Normalized metadata kind fetched from registry: "expression", "file", "url", "none", or null if not yet audited.
    /// </summary>
    [MaxLength(32)] public string? LicenseType { get; set; }

    /// <summary>
    /// Raw SPDX license expression (when LicenseType == "expression") or embedded license file reference (when LicenseType == "file").
    /// </summary>
    [MaxLength(500)] public string? LicenseExpression { get; set; }

    /// <summary>
    /// Optional license URL declared in registry metadata (.nuspec &lt;licenseUrl&gt; or npm license URL).
    /// </summary>
    [MaxLength(1000)] public string? LicenseUrl { get; set; }

    /// <summary>
    /// UTC timestamp when license metadata was last successfully fetched from a permitted package source.
    /// </summary>
    public DateTime? LicenseCheckedAtUtc { get; set; }
}
