using Aiursoft.S360.Entities;
using Aiursoft.UiStack.Layout;

namespace Aiursoft.S360.Models.SupplyChainViewModels;

public class ReviewApplicationsViewModel : UiStackLayoutViewModel
{
    public ReviewApplicationsViewModel() => PageTitle = "Dependency approvals";
    public List<DependencyApplication> Applications { get; set; } = [];
    public HashSet<int> ApplicationsWithRemovedSources { get; set; } = [];
    public Dictionary<int, List<ReviewPackageLine>> PackagesByApplicationId { get; set; } = [];
    public string Filter { get; set; } = "pending";
    public int Page { get; set; } = 1;
    public int Total { get; set; }
    public int PendingCount { get; set; }
    public int ExpiringCount { get; set; }
    public int ExpiredCount { get; set; }
    public string? ReviewerUserId { get; set; }
    public string? ApprovalError { get; set; }
    public string? ApprovalExpiryError { get; set; }
    public string? ApprovalReasonError { get; set; }
    public string? SubmittedExpiry { get; set; }
    public string? SubmittedReason { get; set; }
    public string? SubmittedReportHash { get; set; }
}

public record ReviewPackageLine(PackageVersion Artifact, bool IsDirect, bool AlreadyAuthorized,
    bool SourcePermitted, bool AuditCurrent, bool HasBlockingVulnerability, bool CheckReady);
