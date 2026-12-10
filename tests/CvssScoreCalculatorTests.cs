using System.Text.Json;
using Aiursoft.S360.Entities;
using Aiursoft.S360.Services.AlertMonitoring;
using Aiursoft.S360.Services.Vulnerability;

namespace Aiursoft.S360.Tests;

[TestClass]
public class CvssScoreCalculatorTests
{
    [TestMethod]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H", 7.5, BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:L", 7.6, BaselineSeverityTier.High)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8, BaselineSeverityTier.High)]
    [DataRow("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H", 9.0, BaselineSeverityTier.Critical)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, BaselineSeverityTier.Critical)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, BaselineSeverityTier.Critical)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N", 5.4, BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, BaselineSeverityTier.Critical)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C", 9.8, BaselineSeverityTier.Critical)]
    public void CalculatesFirstOrgCvss3BaseScoresAndTiers(string vector, double expectedScore, BaselineSeverityTier expectedTier)
    {
        var score = CvssScoreCalculator.TryCalculateBaseScore(vector);
        Assert.IsNotNull(score);
        Assert.AreEqual(expectedScore, score.Value, 0.0001);

        var assessment = CvssScoreCalculator.Classify(vector);
        Assert.AreEqual(expectedTier, assessment.Tier);
        Assert.AreEqual(expectedScore, assessment.MaxCvssScore!.Value, 0.0001);
    }

    [TestMethod]
    [DataRow(null, BaselineSeverityTier.Standard)]
    [DataRow("", BaselineSeverityTier.Standard)]
    [DataRow("   ", BaselineSeverityTier.Standard)]
    [DataRow("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:N/AC:L/PR:N", BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", BaselineSeverityTier.Standard)]
    [DataRow("CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", BaselineSeverityTier.Standard)]
    [DataRow("HIGH", BaselineSeverityTier.Standard)]
    [DataRow("MODERATE", BaselineSeverityTier.Standard)]
    [DataRow("LOW", BaselineSeverityTier.Standard)]
    [DataRow("CRITICAL", BaselineSeverityTier.Critical)]
    [DataRow(" critical ", BaselineSeverityTier.Critical)]
    public void HandlesInvalidVectorsAndQualitativeFallbacks(string? severity, BaselineSeverityTier expectedTier)
    {
        Assert.IsNull(CvssScoreCalculator.TryCalculateBaseScore(severity));
        var assessment = CvssScoreCalculator.Classify(severity);
        Assert.AreEqual(expectedTier, assessment.Tier);
        Assert.IsNull(assessment.MaxCvssScore);
    }

    [TestMethod]
    public void AssessAggregatesHighestTierAndMaximumCvssScore()
    {
        var mixed = CvssScoreCalculator.Assess([
            new Vulnerability { SourceId = "V1", Ecosystem = "nuget", PackageName = "Pkg", Severity = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H" },
            new Vulnerability { SourceId = "V2", Ecosystem = "nuget", PackageName = "Pkg", Severity = "CRITICAL" }
        ]);
        Assert.AreEqual(BaselineSeverityTier.Critical, mixed.Tier);
        Assert.AreEqual(7.5, mixed.MaxCvssScore);

        var numeric = CvssScoreCalculator.Assess([
            new Vulnerability { SourceId = "V1", Ecosystem = "nuget", PackageName = "Pkg", Severity = "CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N" },
            new Vulnerability { SourceId = "V2", Ecosystem = "nuget", PackageName = "Pkg", Severity = "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" }
        ]);
        Assert.AreEqual(BaselineSeverityTier.High, numeric.Tier);
        Assert.AreEqual(8.8, numeric.MaxCvssScore);
    }

    [TestMethod]
    public void TargetSeverityFollowsThreeTierEscalationSchedule()
    {
        var start = new DateTimeOffset(2026, 12, 10, 0, 0, 0, TimeSpan.Zero);

        Assert.AreEqual("sev2", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Critical, start, start));
        Assert.AreEqual("sev2", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Critical, start, start.AddHours(1)));

        Assert.AreEqual("sev3", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.High, start, start));
        Assert.AreEqual("sev3", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.High, start, start.AddHours(23).AddMinutes(59)));
        Assert.AreEqual("sev2", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.High, start, start.AddHours(24)));

        Assert.AreEqual("sev4", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Standard, start, start));
        Assert.AreEqual("sev4", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Standard, start, start.AddHours(23).AddMinutes(59)));
        Assert.AreEqual("sev3", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Standard, start, start.AddHours(24)));
        Assert.AreEqual("sev3", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Standard, start, start.AddHours(71).AddMinutes(59)));
        Assert.AreEqual("sev2", BaselineMonitoringService.TargetSeverity(BaselineSeverityTier.Standard, start, start.AddDays(3)));
    }

    [TestMethod]
    public void OsvAdvisoryFromJsonPrefersCvssV3AndFallsBackToDatabaseSpecificSeverity()
    {
        using var multiSeverity = JsonDocument.Parse("""
        {
            "id": "GHSA-multi-1",
            "modified": "2026-12-10T00:00:00Z",
            "severity": [
                { "type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" },
                { "type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }
            ],
            "database_specific": { "severity": "CRITICAL" }
        }
        """);
        Assert.AreEqual("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", OsvAdvisory.FromJson(multiSeverity.RootElement).Severity);

        using var cvssV4Critical = JsonDocument.Parse("""
        {
            "id": "GHSA-v4-crit",
            "modified": "2026-12-10T00:00:00Z",
            "severity": [
                { "type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N" }
            ],
            "database_specific": { "severity": "CRITICAL" }
        }
        """);
        Assert.AreEqual("CRITICAL", OsvAdvisory.FromJson(cvssV4Critical.RootElement).Severity);

        using var cvssV4High = JsonDocument.Parse("""
        {
            "id": "GHSA-v4-high",
            "modified": "2026-12-10T00:00:00Z",
            "severity": [
                { "type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N" }
            ],
            "database_specific": { "severity": "HIGH" }
        }
        """);
        Assert.AreEqual("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
            OsvAdvisory.FromJson(cvssV4High.RootElement).Severity);

        using var databaseOnly = JsonDocument.Parse("""
        {
            "id": "GHSA-db-only",
            "modified": "2026-12-10T00:00:00Z",
            "severity": [{}],
            "database_specific": { "severity": "MODERATE" }
        }
        """);
        Assert.AreEqual("MODERATE", OsvAdvisory.FromJson(databaseOnly.RootElement).Severity);
    }
}
