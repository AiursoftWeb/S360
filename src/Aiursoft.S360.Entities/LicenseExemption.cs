using System.ComponentModel.DataAnnotations;

namespace Aiursoft.S360.Entities;

public enum LicenseExemptionType
{
    PaidCommercialLicense = 0,
    DualLicenseElection = 1,
    PermissiveFileVerified = 2,
    LegacyMigrationGrace = 3
}

public enum LicenseExemptionStatus
{
    Active = 0,
    Revoked = 1
}

/// <summary>
/// Structured, time-bounded, least-privilege license exemption for a single package and version range.
/// Never suppresses security incident blocks, missing approval rules, or active vulnerabilities.
/// </summary>
public class LicenseExemption
{
    public const int LegacyMigrationMaxDays = 90;
    public const int ExpiryWarningDays = 30;

    [Key] public int Id { get; init; }
    [MaxLength(64)] public string ExemptionCode { get; set; } = string.Empty;
    /// <summary>Normalized repository path (e.g. "aiursoft/rms") or "*" exclusively for legal-verified permissive_file_verified entries.</summary>
    [MaxLength(240)] public string Repository { get; set; } = string.Empty;
    [MaxLength(10)] public string Ecosystem { get; set; } = string.Empty;
    [MaxLength(214)] public string PackageName { get; set; } = string.Empty;
    [MaxLength(128)] public string VersionRange { get; set; } = string.Empty;
    public LicenseExemptionType ExemptionType { get; set; }
    [MaxLength(256)] public string ElectedLicense { get; set; } = string.Empty;
    [MaxLength(2000)] public string Reason { get; set; } = string.Empty;
    [MaxLength(500)] public string EvidenceRef { get; set; } = string.Empty;
    [MaxLength(450)] public string ApprovedBy { get; set; } = string.Empty;
    public DateTime ApprovedAtUtc { get; set; } = DateTime.UtcNow;
    public DateTime ExpiresAtUtc { get; set; }
    public LicenseExemptionStatus Status { get; set; } = LicenseExemptionStatus.Active;
    [MaxLength(450)] public string? RevokedByUserId { get; set; }
    public DateTime? RevokedAtUtc { get; set; }
    [MaxLength(2000)] public string? RevokeReason { get; set; }
    [MaxLength(160)] public string? ManagedPolicyKey { get; set; }

    public bool IsEffective(DateTime nowUtc) =>
        Status == LicenseExemptionStatus.Active && ExpiresAtUtc > nowUtc;

    public bool IsExpiringSoon(DateTime nowUtc, int withinDays = ExpiryWarningDays) =>
        Status == LicenseExemptionStatus.Active &&
        ExpiresAtUtc > nowUtc &&
        ExpiresAtUtc <= nowUtc.AddDays(withinDays);
}
