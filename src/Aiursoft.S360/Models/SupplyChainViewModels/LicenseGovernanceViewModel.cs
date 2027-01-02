using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.Licensing;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.S360.Models.SupplyChainViewModels;

public class LicenseGovernanceViewModel : UiStackLayoutViewModel
{
    public LicenseGovernanceViewModel() => PageTitle = "License governance";

    public string SpecVersion { get; set; } = string.Empty;
    public string VerifiedAt { get; set; } = string.Empty;
    public int ManagedBlockRuleCount { get; set; }
    public int AllowedSpdxCount { get; set; }
    public string Filter { get; set; } = "active";
    public bool CanManage { get; set; }
    public List<RepositoryPolicyProfile> Profiles { get; set; } = [];
    public List<LicenseExemption> Exemptions { get; set; } = [];
    public List<LicenseExemption> ExpiringSoon { get; set; } = [];
    public int ActiveExemptionCount { get; set; }
    public int ExpiringSoonCount { get; set; }
    public int InactiveExemptionCount { get; set; }
    public int TotalExemptionCount { get; set; }
    public LicenseAuditOverview AuditOverview { get; set; } = new(0, 0, [], []);
    public string? StatusMessage { get; set; }
    public string? ErrorMessage { get; set; }
}
