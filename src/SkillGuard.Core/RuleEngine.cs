using System;
using System.Linq;
using System.Diagnostics;

namespace SkillGuard.Core;

public sealed class RuleEngine(IReadOnlyList<IScanRule> rules) : IScanner, IRuleEngine
{
    /// <summary>Rule id used for findings that report a scanner failure rather than a rule match.</summary>
    private const string ScanErrorRuleId = "SG000";
    private const string ScanErrorRuleName = "ScanError";

    public IReadOnlyList<IScanRule> Rules { get; } = rules ?? throw new ArgumentNullException(nameof(rules));

    /// <summary>
    /// Runs every rule against every target. A target that failed to load, or a rule that throws, is reported as a
    /// finding and the scan continues. <see cref="OperationCanceledException"/> is not caught.
    /// </summary>
    /// <param name="targets">The targets to scan. Null is rejected with <see cref="ArgumentNullException"/>.</param>
    /// <returns>A report with the findings ordered by severity, file and line.</returns>
    public ScanReport Scan(IEnumerable<ScanTarget> targets)
    {
        ArgumentNullException.ThrowIfNull(targets);
        var stopwatch = Stopwatch.StartNew();
        var findings = new List<Finding>();
        var errors = new List<ScanError>();
        var fileCount = 0;
        foreach (var target in targets)
        {
            fileCount++;
            if (target.LoadFailure is { } failure)
            {
                findings.Add(LoadFailureFinding(target, failure));
                // Note-level failures are policy skips (e.g. over the size limit), not scan errors.
                if (failure.Severity > Severity.Note)
                    errors.Add(new(target.FilePath, null, failure.Message));
                continue;
            }

            foreach (var rule in Rules)
            {
                try
                {
                    foreach (var finding in rule.Scan(target))
                        findings.Add(finding);
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    findings.Add(RuleFailureFinding(rule, target, ex));
                    errors.Add(new(target.FilePath, rule.Id, RuleFailureMessage(rule, target, ex)));
                }
            }
        }
        stopwatch.Stop();
        var ordered = findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.Location.FilePath, StringComparer.Ordinal)
            .ThenBy(f => f.Location.Line)
            .ToList();
        return new ScanReport(ordered, fileCount, Rules.Count, stopwatch.Elapsed) { Errors = errors };
    }

    private static Finding LoadFailureFinding(ScanTarget target, ScanTargetLoadFailure failure) =>
        new(ScanErrorRuleId, ScanErrorRuleName, failure.Severity, FindingCategory.ScanError, failure.Message,
            SourceLocation.At(target.FilePath, 1, 1, 1), string.Empty)
        {
            Remediation = "Make the file readable and under the size limit, then scan again. Files that were not scanned are not reported as clean."
        };

    private static Finding RuleFailureFinding(IScanRule rule, ScanTarget target, Exception ex) =>
        new(ScanErrorRuleId, ScanErrorRuleName, Severity.Low, FindingCategory.ScanError,
            RuleFailureMessage(rule, target, ex),
            SourceLocation.At(target.FilePath, 1, 1, 1), string.Empty)
        {
            Remediation = "This is a scanner fault, not a finding in the file. Report it with the rule id and file type."
        };

    private static string RuleFailureMessage(IScanRule rule, ScanTarget target, Exception ex) =>
        $"Rule {rule.Id} ({rule.Name}) failed on '{target.FilePath}' with {ex.GetType().Name}: {ex.Message}. Its results for this file are incomplete.";
}
