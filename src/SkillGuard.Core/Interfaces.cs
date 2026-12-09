namespace SkillGuard.Core;

public interface IScanRule : IEquatable<IScanRule>
{
    string Id { get; }
    string Name { get; }
    string Description { get; }
    Severity DefaultSeverity { get; }
    FindingCategory Category { get; }
    /// <summary>
    /// Scans a single target. Implementations check <paramref name="cancellationToken"/> between lines
    /// (or other work units) and throw <see cref="OperationCanceledException"/> once it is signalled.
    /// </summary>
    IEnumerable<Finding> Scan(ScanTarget target, CancellationToken cancellationToken = default);

    bool IEquatable<IScanRule>.Equals(IScanRule? other) =>
        other is not null &&
        Id == other.Id &&
        Name == other.Name &&
        Description == other.Description &&
        DefaultSeverity == other.DefaultSeverity &&
        Category == other.Category;
}

public interface IScanner
{
    ScanReport Scan(IEnumerable<ScanTarget> targets);
}

public interface IReporter
{
    void Write(ScanReport report, TextWriter output);

    /// <summary>
    /// Asynchronously writes the report. The default implementation falls back to the synchronous <see cref="Write"/>;
    /// reporters with a true async path override it.
    /// </summary>
    Task ReportAsync(ScanReport report, TextWriter output, CancellationToken cancellationToken = default)
    {
        Write(report, output);
        return Task.CompletedTask;
    }
}

public interface IFileDiscovery
{
    IEnumerable<string> Discover(string rootPath);
}

/// <summary>
/// Optional interface for rules that can provide automatic fix suggestions.
/// Rules implementing this interface can dynamically generate fixes based on the finding details.
/// </summary>
public interface ISuggestsFix
{
    /// <summary>
    /// Provides a fix for a specific finding.
    /// </summary>
    /// <param name="finding">The finding to provide a fix for</param>
    /// <returns>A Fix object if a fix can be suggested, null otherwise</returns>
    Fix? SuggestFix(Finding finding);
}

public interface IRuleWithFixes : IScanRule, ISuggestsFix
{
    // Marker interface combining both capabilities
}
