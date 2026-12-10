using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

/// <summary>
/// Contains unit tests for the <see cref="RuleEngine"/> and <see cref="RuleCatalog"/> components.
/// Implements <see cref="IRuleEngineTests"/> and <see cref="IEquatable{RuleEngineTests}"/>.
/// </summary>
public class RuleEngineTests : IRuleEngineTests, IEquatable<RuleEngineTests>
{
    /// <summary>
    /// Verifies that the <see cref="RuleEngine.Scan"/> method orders findings by severity (descending) and then by location.
    /// </summary>
    [Fact]
    public void Scan_OrdersFindingsBySeverityThenLocation()
    {
        var engine = new RuleEngine(RuleCatalog.CreateDefaultRules());
        var target = Targets.Skill($$"""
            {{RuleEngineTestsConstants.SketchyUrlSnippet}}
            {{RuleEngineTestsConstants.CurlPipeBashSnippet}}
            """);
        var report = engine.Scan([target]);
        Assert.Equal(RuleEngineTestsConstants.ExpectedFilesScanned, report.FilesScanned);
        Assert.Equal(RuleCatalog.CreateDefaultRules().Count, report.RulesExecuted);
        Assert.True(report.HasFindings);
        Assert.Equal(Severity.Critical, report.MaxSeverity);
        Assert.Equal(Severity.Critical, report.Findings[0].Severity);
        Assert.True(report.Findings.Zip(report.Findings.Skip(1)).All(p => p.First.Severity >= p.Second.Severity));
    }

    /// <summary>
    /// Verifies that scanning a clean skill file produces no findings.
    /// </summary>
    [Fact]
    public void Scan_CleanSkillProducesNoFindings()
    {
        var engine = new RuleEngine(RuleCatalog.CreateDefaultRules());
        var report = engine.Scan([Targets.Skill(Targets.CleanSkill)]);
        Assert.False(report.HasFindings);
        Assert.Equal(RuleEngineTestsConstants.ExpectedNoFindings, report.CountAtOrAbove(Severity.Note));
    }

    /// <summary>
    /// Verifies that the <see cref="Report.CountAtOrAbove"/> method correctly filters findings based on severity thresholds.
    /// </summary>
    [Fact]
    public void CountAtOrAbove_FiltersBySeverity()
    {
        var engine = new RuleEngine(RuleCatalog.CreateDefaultRules());
        var report = engine.Scan([Targets.Skill(RuleEngineTestsConstants.SketchyUrlSnippet)]);
        Assert.Equal(RuleEngineTestsConstants.ExpectedLowSeverityFindings, report.CountAtOrAbove(Severity.Low));
        Assert.Equal(RuleEngineTestsConstants.ExpectedNoFindings, report.CountAtOrAbove(Severity.High));
    }

    /// <summary>
    /// Verifies that the default rule catalog contains the expected rule IDs from SG001 to SG011.
    /// </summary>
    [Fact]
    public void RuleCatalog_ExposesRulesSg001ThroughSg013()
    {
        var ids = RuleCatalog.CreateDefaultRules().Select(r => r.Id).Order().ToList();
        Assert.Equal(
            [
                RuleEngineTestsConstants.RuleIdSg001,
                RuleEngineTestsConstants.RuleIdSg002,
                RuleEngineTestsConstants.RuleIdSg003,
                RuleEngineTestsConstants.RuleIdSg004,
                RuleEngineTestsConstants.RuleIdSg005,
                RuleEngineTestsConstants.RuleIdSg006,
                RuleEngineTestsConstants.RuleIdSg007,
                RuleEngineTestsConstants.RuleIdSg008,
                RuleEngineTestsConstants.RuleIdSg009,
                RuleEngineTestsConstants.RuleIdSg010,
                RuleEngineTestsConstants.RuleIdSg011,
                RuleEngineTestsConstants.RuleIdSg012,
                RuleEngineTestsConstants.RuleIdSg013
            ],
            ids);
    }

    /// <summary>
    /// Verifies that all rule IDs in the default catalog are unique.
    /// </summary>
    [Fact]
    public void RuleCatalog_HasUniqueRuleIds()
    {
        var ids = RuleCatalog.CreateDefaultRules().Select(r => r.Id).ToList();
        Assert.Equal(ids.Count, ids.Distinct().Count());
    }

    /// <summary>
    /// Verifies that the <see cref="RuleCatalog.Filter"/> method correctly disables rules based on provided IDs, handling case insensitivity.
    /// </summary>
    [Fact]
    public void RuleCatalog_Filter_DisablesRulesCaseInsensitively()
    {
        var rules = RuleCatalog.Filter(RuleCatalog.CreateDefaultRules(), [RuleEngineTestsConstants.RuleIdSg001Lower, RuleEngineTestsConstants.RuleIdSg005]);
        Assert.DoesNotContain(rules, r => r.Id is RuleEngineTestsConstants.RuleIdSg001 or RuleEngineTestsConstants.RuleIdSg005);
        Assert.Contains(rules, r => r.Id == RuleEngineTestsConstants.RuleIdSg002);
    }

    /// <summary>
    /// Verifies that a target whose file cannot be read is reported as a finding and the other targets are still scanned.
    /// </summary>
    [Fact]
    public void Scan_UnreadableTarget_ReportsFindingAndContinues()
    {
        var missingPath = Path.Combine(Path.GetTempPath(), $"skill-guard-missing-{Guid.NewGuid():N}.md");
        var engine = new RuleEngine(RuleCatalog.CreateDefaultRules());
        var targets = new[]
        {
            ScanTarget.Load(missingPath, 1024),
            Targets.Skill(RuleEngineTestsConstants.CurlPipeBashSnippet)
        };

        var report = engine.Scan(targets);

        var loadFinding = Assert.Single(report.Findings, f => f.Category == FindingCategory.ScanError);
        Assert.Equal(Severity.Low, loadFinding.Severity);
        Assert.Equal(missingPath, loadFinding.Location.FilePath);
        Assert.Contains(missingPath, loadFinding.Message);
        Assert.Equal(2, report.FilesScanned);
        Assert.Contains(report.Findings, f => f.Category == FindingCategory.DangerousShell);
    }

    /// <summary>
    /// Verifies that a rule which throws is reported as a finding naming the file and rule, and the other rules still run.
    /// </summary>
    [Fact]
    public void Scan_ThrowingRule_ReportsFindingAndRunsOtherRules()
    {
        var engine = new RuleEngine([new ThrowingRule(), .. RuleCatalog.CreateDefaultRules()]);

        var report = engine.Scan([Targets.Skill(RuleEngineTestsConstants.CurlPipeBashSnippet)]);

        var ruleFailure = Assert.Single(report.Findings, f => f.Category == FindingCategory.ScanError);
        Assert.Equal(Severity.Low, ruleFailure.Severity);
        Assert.Contains(ThrowingRule.RuleId, ruleFailure.Message);
        Assert.Contains(Targets.SkillPath, ruleFailure.Message);
        Assert.Contains(report.Findings, f => f.Category == FindingCategory.DangerousShell);
    }

    /// <summary>
    /// Verifies that cancellation is not swallowed by the per-rule error isolation.
    /// </summary>
    [Fact]
    public void Scan_CancellationFromRule_IsNotReportedAsFinding()
    {
        var engine = new RuleEngine([new CancelingRule()]);

        Assert.Throws<OperationCanceledException>(() => engine.Scan([Targets.Skill(Targets.CleanSkill)]));
    }

    /// <summary>
    /// Verifies that a file larger than the size limit is not read, is reported as a Note, and is not run through the rules.
    /// </summary>
    [Fact]
    public void Scan_OversizeFile_IsSkippedWithNoteAndNotRead()
    {
        var path = Path.Combine(Path.GetTempPath(), $"skill-guard-oversize-{Guid.NewGuid():N}.md");
        try
        {
            File.WriteAllText(path, RuleEngineTestsConstants.CurlPipeBashSnippet);
            const long limit = 16;

            var target = ScanTarget.Load(path, limit);
            var report = new RuleEngine(RuleCatalog.CreateDefaultRules()).Scan([target]);

            Assert.Equal(string.Empty, target.Content);
            var finding = Assert.Single(report.Findings);
            Assert.Equal(Severity.Note, finding.Severity);
            Assert.Equal(FindingCategory.ScanError, finding.Category);
            Assert.Contains(path, finding.Message);
            Assert.Contains($"{limit} byte limit", finding.Message);
        }
        finally
        {
            File.Delete(path);
        }
    }

    /// <summary>
    /// Rule that always throws, to exercise the per-rule error isolation.
    /// </summary>
    private sealed class ThrowingRule : IScanRule
    {
        public const string RuleId = "SG999";

        public string Id => RuleId;
        public string Name => "Throwing";
        public string Description => "Always throws.";
        public Severity DefaultSeverity => Severity.Low;
        public FindingCategory Category => FindingCategory.DangerousShell;

        public IEnumerable<Finding> Scan(ScanTarget target, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException("boom");
    }

    /// <summary>
    /// Rule that throws <see cref="OperationCanceledException"/>, to verify cancellation propagates.
    /// </summary>
    private sealed class CancelingRule : IScanRule
    {
        public string Id => "SG998";
        public string Name => "Canceling";
        public string Description => "Always cancels.";
        public Severity DefaultSeverity => Severity.Low;
        public FindingCategory Category => FindingCategory.DangerousShell;

        public IEnumerable<Finding> Scan(ScanTarget target, CancellationToken cancellationToken = default) =>
            throw new OperationCanceledException();
    }

    /// <summary>
    /// Determines equality based on the type.
    /// </summary>
    /// <param name="other">The other object to compare.</param>
    /// <returns>True if the other object is not null and of the same type; otherwise, false.</returns>
    public bool Equals(RuleEngineTests? other) =>
        other is not null &&
        GetType() == other.GetType();

    /// <summary>
    /// Determines equality against an arbitrary object.
    /// </summary>
    /// <param name="obj">The object to compare.</param>
    /// <returns>True if the object is a <see cref="RuleEngineTests"/> and is equal; otherwise, false.</returns>
    public override bool Equals(object? obj) => Equals(obj as RuleEngineTests);

    /// <summary>
    /// Returns a hash code for the current object.
    /// </summary>
    /// <returns>A hash code based on the type.</returns>
    public override int GetHashCode() => HashCode.Combine(GetType());

    /// <summary>
    /// Determines if two <see cref="RuleEngineTests"/> instances are equal.
    /// </summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>True if the operands are equal; otherwise, false.</returns>
    public static bool operator ==(RuleEngineTests? left, RuleEngineTests? right) => Equals(left, right);

    /// <summary>
    /// Determines if two <see cref="RuleEngineTests"/> instances are not equal.
    /// </summary>
    /// <param name="left">The left operand.</param>
    /// <param name="right">The right operand.</param>
    /// <returns>True if the operands are not equal; otherwise, false.</returns>
    public static bool operator !=(RuleEngineTests? left, RuleEngineTests? right) => !Equals(left, right);
}
