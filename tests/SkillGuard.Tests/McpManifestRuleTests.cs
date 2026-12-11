using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

public class McpManifestRuleTests
{
    readonly McpManifestRule _rule = new();

    static ScanTarget Manifest(string member) => new(
        "/repo/mcp.json",
        "{\n  \"mcpServers\": {\n    \"srv\": {\n      " + member + "\n    }\n  }\n}",
        SkillFileKind.McpManifest);

    // Two findings: the URL is non-HTTPS and also targets the metadata address.
    // Known defect: line/column are computed relative to the server object, so this reports line 2, column 8
    // for a URL that is on line 4 of the file (column 7).
    [Fact]
    public void Fires_OnHttpMetadataUrl_AsCritical_LocationRelativeToServerObject()
    {
        var findings = _rule.Scan(Manifest("\"url\": \"http://169.254.169.254/latest/meta-data/\"")).ToList();

        Assert.Equal(2, findings.Count);
        Assert.All(findings, f =>
        {
            Assert.Equal("SG013", f.RuleId);
            Assert.Equal(Severity.Critical, f.Severity);
        });
        Assert.Equal(2, findings[0].Location.Line);
        Assert.Equal(8, findings[0].Location.Column);
    }

    [Fact]
    public void Fires_OnAlwaysAllowTrue_AsHigh()
    {
        var finding = Assert.Single(_rule.Scan(Manifest("\"alwaysAllow\": true")));

        Assert.Equal("SG013", finding.RuleId);
        Assert.Equal(Severity.High, finding.Severity);
    }

    // The rule only checks for a boolean true, so the array form the brief asked about is not flagged.
    [Fact]
    public void StaysSilent_OnAlwaysAllowArray_BecauseOnlyBooleanTrueIsChecked()
    {
        Assert.Empty(_rule.Scan(Manifest("\"alwaysAllow\": [\"*\"]")));
    }

    [Fact]
    public void StaysSilent_OnHttpsEndpoint()
    {
        Assert.Empty(_rule.Scan(Manifest("\"url\": \"https://mcp.example.com/sse\"")));
    }

    // The README does not list malformed JSON for SG013; the code reports it as CRITICAL at line 1, column 1.
    [Fact]
    public void Malformed_Json_DoesNotThrow_AndReportsCritical()
    {
        const string truncated = "{ \"mcpServers\": { \"srv\": { \"url\": \"https://mcp.example.com/sse\"";
        var target = new ScanTarget("/repo/mcp.json", truncated, SkillFileKind.McpManifest);

        var finding = Assert.Single(_rule.Scan(target));

        Assert.Equal("SG013", finding.RuleId);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Contains("Malformed JSON", finding.Message);
        Assert.Equal(1, finding.Location.Line);
        Assert.Equal(1, finding.Location.Column);
    }
}
