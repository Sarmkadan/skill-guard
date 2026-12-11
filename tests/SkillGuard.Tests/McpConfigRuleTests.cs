using System;
using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

public class McpConfigRuleTests
{
    // Column offset of the member on line 4 of the manifest built by Manifest().
    const int Indent = 6;

    readonly McpConfigRule _rule = new();

    static ScanTarget Manifest(string member) => new(
        "/repo/mcp.json",
        "{\n  \"mcpServers\": {\n    \"srv\": {\n      " + member + "\n    }\n  }\n}",
        SkillFileKind.McpManifest);

    [Theory]
    [InlineData("\"url\": \"http://169.254.169.254/latest/meta-data/\"", "http://", Severity.Critical)]
    [InlineData("\"alwaysAllow\": [\"*\"]", "\"alwaysAllow\"", Severity.High)]
    [InlineData("\"autoApprove\": true", "\"autoApprove\"", Severity.High)]
    public void Fires_OnRiskyManifestSetting_AtDocumentedSeverity(string member, string anchor, Severity severity)
    {
        var finding = Assert.Single(_rule.Scan(Manifest(member)));

        Assert.Equal("SG011", finding.RuleId);
        Assert.Equal(severity, finding.Severity);
        Assert.Equal(4, finding.Location.Line);
        Assert.Equal(Indent + member.IndexOf(anchor, StringComparison.Ordinal) + 1, finding.Location.Column);
    }

    [Theory]
    [InlineData("\"url\": \"https://mcp.example.com/sse\"")]
    [InlineData("\"alwaysAllow\": false")]
    public void StaysSilent_OnSafeManifestSetting(string member)
    {
        Assert.Empty(_rule.Scan(Manifest(member)));
    }
}
