using System;
using System.IO;
using System.Linq;
using System.Text.Json;
using SkillGuard.Core;
using Xunit;

namespace SkillGuard.Tests;

public class JsonReporterTests
{
    private static readonly string[] ExpectedFindingFields =
    {
        "ruleId", "severity", "message", "file", "line", "column", "endLine", "endColumn", "snippet"
    };

    private static string Render(ScanReport report)
    {
        using var output = new StringWriter();
        new JsonReporter().Write(report, output);
        return output.ToString();
    }

    [Fact]
    public void Write_EmptyReport_EmitsEmptyFindingsArrayAndStats()
    {
        var report = new ScanReport(Array.Empty<Finding>(), 3, 7, TimeSpan.FromMilliseconds(12.5));

        using var doc = JsonDocument.Parse(Render(report));
        var root = doc.RootElement;

        Assert.Equal(JsonValueKind.Array, root.GetProperty("findings").ValueKind);
        Assert.Empty(root.GetProperty("findings").EnumerateArray());
        Assert.Equal(3, root.GetProperty("fileCount").GetInt32());
        Assert.Equal(7, root.GetProperty("ruleCount").GetInt32());
        Assert.Equal(12.5, root.GetProperty("elapsed").GetDouble());
    }

    [Fact]
    public void Write_TwoFindings_EmitsExpectedFieldNamesAndValues()
    {
        var critical = new Finding(
            "SG001", "Prompt injection", Severity.Critical, FindingCategory.PromptInjection,
            "Ignore previous instructions", SourceLocation.At("/skills/a.md", 4, 2, 10), "ignore previous")
        {
            Remediation = "Delete the instruction.",
            Fix = new Fix("", SourceLocation.At("/skills/a.md", 4, 2, 10)) { Description = "Remove line" }
        };
        var low = new Finding(
            "SG002", "Network", Severity.Low, FindingCategory.NetworkEgress,
            "Outbound URL", new SourceLocation("/skills/a.md", 9, 1, 11, 20), "curl https://x");
        var report = new ScanReport(new[] { critical, low }, 1, 11, TimeSpan.Zero);

        using var doc = JsonDocument.Parse(Render(report));
        var findings = doc.RootElement.GetProperty("findings").EnumerateArray().ToArray();

        Assert.Equal(2, findings.Length);
        foreach (var finding in findings)
        {
            var names = finding.EnumerateObject().Select(p => p.Name).OrderBy(n => n, StringComparer.Ordinal);
            Assert.Equal(ExpectedFindingFields.OrderBy(n => n, StringComparer.Ordinal), names);
        }

        Assert.Equal("SG001", findings[0].GetProperty("ruleId").GetString());
        Assert.Equal("Critical", findings[0].GetProperty("severity").GetString());
        Assert.Equal("Ignore previous instructions", findings[0].GetProperty("message").GetString());
        Assert.Equal("/skills/a.md", findings[0].GetProperty("file").GetString());
        Assert.Equal(4, findings[0].GetProperty("line").GetInt32());
        Assert.Equal(2, findings[0].GetProperty("column").GetInt32());
        Assert.Equal(4, findings[0].GetProperty("endLine").GetInt32());
        Assert.Equal(12, findings[0].GetProperty("endColumn").GetInt32()); // At(..., column 2, length 10)
        Assert.Equal("ignore previous", findings[0].GetProperty("snippet").GetString());

        Assert.Equal("SG002", findings[1].GetProperty("ruleId").GetString());
        Assert.Equal("Low", findings[1].GetProperty("severity").GetString());
        Assert.Equal(9, findings[1].GetProperty("line").GetInt32());
        Assert.Equal(11, findings[1].GetProperty("endLine").GetInt32());
        Assert.Equal(20, findings[1].GetProperty("endColumn").GetInt32());
    }

    [Fact]
    public void Write_FindingWithFixAndRemediation_DoesNotEmitThemAsFields()
    {
        // Remediation and Fix are not part of the JSON contract; this pins that current behaviour.
        var finding = new Finding(
            "SG001", "Prompt injection", Severity.High, FindingCategory.PromptInjection,
            "m", SourceLocation.At("/a.md", 1, 1, 2), "s")
        {
            Remediation = "Fix it.",
            Fix = new Fix("x", SourceLocation.At("/a.md", 1, 1, 2)) { Description = "d" }
        };
        var report = new ScanReport(new[] { finding }, 1, 1, TimeSpan.Zero);

        using var doc = JsonDocument.Parse(Render(report));
        var json = doc.RootElement.GetProperty("findings")[0];

        Assert.False(json.TryGetProperty("remediation", out _));
        Assert.False(json.TryGetProperty("fix", out _));
    }

    [Fact]
    public void Write_FilePathWithBackslashesAndQuotes_IsEscapedAndRoundTrips()
    {
        const string path = "C:\\skills\\\"quoted\" dir\\SKILL.md";
        var finding = new Finding(
            "SG001", "Prompt injection", Severity.Medium, FindingCategory.PromptInjection,
            "m", SourceLocation.At(path, 1, 1, 2), "s");
        var report = new ScanReport(new[] { finding }, 1, 1, TimeSpan.Zero);

        var raw = Render(report);

        // Backslashes are doubled and quotes are written as \u0022 by the default JSON encoder.
        Assert.Contains(@"""file"": ""C:\\skills\\\u0022quoted\u0022 dir\\SKILL.md""", raw);

        using var doc = JsonDocument.Parse(raw);
        Assert.Equal(path, doc.RootElement.GetProperty("findings")[0].GetProperty("file").GetString());
    }
}
