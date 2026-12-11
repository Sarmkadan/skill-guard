using System;
using System.Globalization;
using System.Text;

namespace SkillGuard.Core;

/// <summary>
/// Generates human-readable console output from scan reports.
/// This reporter provides a clear, colorized summary of findings suitable for terminal display.
/// </summary>
/// <remarks>
/// For empty reports (zero findings), this reporter outputs a summary line indicating no findings were found.
/// This ensures users always see confirmation that the scan completed successfully, even when no issues are detected.
/// </remarks>
public sealed class ConsoleReporter : IReporter, IConsoleReporter, IEquatable<ConsoleReporter>
{
    private readonly bool _useColor;
    private readonly TextWriter? _output;
    private readonly Severity _minimumSeverity;
    private readonly bool _verbose;
    private const string ControlCharsToRemove = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a";

    /// <summary>
    /// Initializes a reporter that shows every finding, without remediation text.
    /// The reporter is not bound to an output writer, so use the <c>output</c> overloads of <see cref="Write(ScanReport, TextWriter)"/> and <see cref="ReportAsync(ScanReport, TextWriter, CancellationToken)"/>.
    /// </summary>
    /// <param name="useColor">Whether severity labels are colorized with ANSI escape codes.</param>
    public ConsoleReporter(bool useColor = true)
        : this(useColor, null, Severity.Note, false)
    {
    }

    /// <summary>
    /// Initializes a reporter with the full set of options. Use <see cref="ConsoleReporterBuilder"/> to create instances.
    /// </summary>
    /// <param name="useColor">Whether severity labels are colorized with ANSI escape codes.</param>
    /// <param name="output">The writer used by the parameterless-output overloads, or <c>null</c> if the reporter is not bound to one.</param>
    /// <param name="minimumSeverity">Findings below this severity are hidden from the per-finding listing.</param>
    /// <param name="verbose">Whether remediation advice is printed beneath each finding.</param>
    internal ConsoleReporter(bool useColor, TextWriter? output, Severity minimumSeverity, bool verbose)
    {
        _useColor = useColor;
        _output = output;
        _minimumSeverity = minimumSeverity;
        _verbose = verbose;
    }

    /// <summary>
    /// Writes the scan report to the output writer this reporter was configured with.
    /// </summary>
    /// <param name="report">The scan report containing findings to report. Must not be null.</param>
    /// <exception cref="InvalidOperationException">Thrown if the reporter is not bound to an output writer (for example, when created with the parameterless-output constructor).</exception>
    public void Write(ScanReport report) => Write(report, BoundOutput());

    /// <summary>
    /// Asynchronously writes the scan report to the output writer this reporter was configured with, then flushes it.
    /// </summary>
    /// <param name="report">The scan report containing findings to report. Must not be null.</param>
    /// <param name="cancellationToken">Token that cancels the write before the next line is emitted.</param>
    /// <exception cref="InvalidOperationException">Thrown if the reporter is not bound to an output writer.</exception>
    public Task ReportAsync(ScanReport report, CancellationToken cancellationToken = default) =>
        ReportAsync(report, BoundOutput(), cancellationToken);

    private TextWriter BoundOutput() =>
        _output ?? throw new InvalidOperationException("This ConsoleReporter is not bound to an output writer. Pass one explicitly or create the reporter with ConsoleReporterBuilder.");

    /// <summary>
    /// Writes the scan report to the console in a human-readable format.
    /// </summary>
    /// <param name="report">The scan report containing findings to report. Must not be null.</param>
    /// <param name="output">The text writer to write the console output to. Must not be null.</param>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="report"/>, <paramref name="output"/>, or <paramref name="report.Findings"/> is null.</exception>
    /// <remarks>
    /// For empty reports (zero findings), this method outputs a summary line indicating no findings were found.
    /// This ensures users always see confirmation that the scan completed successfully.
    /// </remarks>
    public void Write(ScanReport report, TextWriter output)
    {
        ValidateArguments(report, output);

        foreach (var line in RenderLines(report))
        {
            output.WriteLine(line);
        }
    }

    /// <summary>
    /// Asynchronously writes the scan report to the console in a human-readable format and flushes the writer.
    /// </summary>
    /// <param name="report">The scan report containing findings to report. Must not be null.</param>
    /// <param name="output">The text writer to write the console output to. Must not be null.</param>
    /// <param name="cancellationToken">Token that cancels the write before the next line is emitted.</param>
    /// <returns>A task that completes once all lines have been written and the writer has been flushed.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="report"/> or <paramref name="output"/> is null.</exception>
    /// <exception cref="OperationCanceledException">Thrown if <paramref name="cancellationToken"/> is canceled while writing.</exception>
    public async Task ReportAsync(ScanReport report, TextWriter output, CancellationToken cancellationToken = default)
    {
        ValidateArguments(report, output);

        foreach (var line in RenderLines(report))
        {
            cancellationToken.ThrowIfCancellationRequested();
            await output.WriteLineAsync(line.AsMemory(), cancellationToken).ConfigureAwait(false);
        }

        await output.FlushAsync().ConfigureAwait(false);
    }

    private static void ValidateArguments(ScanReport report, TextWriter output)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(output);
        ArgumentNullException.ThrowIfNull(report.Findings);
    }

    /// <summary>
    /// Produces the output lines for a report. Shared by the synchronous and asynchronous writers so both emit identical text.
    /// </summary>
    private IEnumerable<string> RenderLines(ScanReport report)
    {
        // The risk grade and totals always describe the whole report; the minimum severity only hides listed lines.
        var shown = report.Findings.Where(f => f.Severity >= _minimumSeverity).ToList();

        foreach (var group in shown.GroupBy(f => f.Location.FilePath))
        {
            yield return SanitizeForTerminal(group.Key);
            foreach (var finding in group)
            {
                // Sanitize the untrusted text around the marker only; the ANSI codes come from Colorize and must survive.
                var label = SeverityLabel(finding.Severity);
                var marker = _useColor ? Colorize(finding.Severity, label) : label;
                var prefix = SanitizeForTerminal($" {finding.Location.PositionLabel} ");
                var suffix = SanitizeForTerminal($" {finding.RuleId} {finding.Message}");
                yield return prefix + marker + suffix;
                if (finding.Snippet.Length > 0)
                {
                    yield return SanitizeForTerminal($" > {finding.Snippet}");
                }
                if (_verbose && !string.IsNullOrWhiteSpace(finding.Remediation))
                {
                    yield return SanitizeForTerminal($"   remediation: {finding.Remediation}");
                }
            }
            yield return string.Empty;
        }

        var hidden = report.Findings.Count - shown.Count;
        if (hidden > 0)
        {
            yield return string.Create(CultureInfo.InvariantCulture, $"{hidden} finding(s) below {SeverityLabel(_minimumSeverity)} hidden");
        }

        if (report.HasErrors)
        {
            yield return string.Create(CultureInfo.InvariantCulture, $"{report.Errors.Count} scan error(s): these files were not fully scanned");
            foreach (var error in report.Errors)
            {
                yield return SanitizeForTerminal($" {error.FilePath}: {error.Message}");
            }
        }

        yield return string.Create(CultureInfo.InvariantCulture, $"{report.FilesScanned} file(s) scanned, {report.RulesExecuted} rule(s), {report.Findings.Count} finding(s) in {report.Elapsed.TotalMilliseconds:F0} ms");
        yield return SanitizeForTerminal(RiskScore.From(report).Summary());
    }

    /// <summary>
    /// Sanitizes a string for safe terminal output by removing control characters that could be used for
    /// terminal escape injection attacks (ANSI escape sequences, C0 control codes, OSC sequences, etc.).
    /// </summary>
    /// <param name="input">The input string to sanitize.</param>
    /// <returns>The sanitized string with control characters removed.</returns>
    /// <exception cref="ArgumentNullException">Thrown if <paramref name="input"/> is null.</exception>
    public static string SanitizeForTerminal(string input)
    {
        ArgumentNullException.ThrowIfNull(input);

        // Use StringBuilder for better performance with potentially large strings
        var sanitized = new StringBuilder(input.Length);

        foreach (char c in input)
        {
            // Keep safe whitespace characters and printable ASCII (32-126)
            // Exclude: C0 control codes (0x00-0x1F) except \t (0x09), \n (0x0A), \r (0x0D)
            // This preserves normal text while removing control characters that could be used for injection
            if (c >= ' ' || c == '\t' || c == '\n' || c == '\r')
            {
                sanitized.Append(c);
            }
            // Note: \x1b (ESC) is excluded here, which prevents ANSI escape sequences like \x1b[31m
            // The Colorize() method generates its own ANSI codes after sanitization, so we don't need to preserve ESC
        }

        return sanitized.ToString();
    }

    public static string SeverityLabel(Severity severity) => severity switch
    {
        Severity.Critical => "CRITICAL",
        Severity.High => "HIGH",
        Severity.Medium => "MEDIUM",
        Severity.Low => "LOW",
        _ => "NOTE"
    };

    private static string Colorize(Severity severity, string text) => severity switch
    {
        Severity.Critical or Severity.High => $"\x1b[31m{text}\x1b[0m",
        Severity.Medium => $"\x1b[33m{text}\x1b[0m",
        Severity.Low => $"\x1b[36m{text}\x1b[0m",
        _ => text
    };

    // Value equality implementation

    public bool Equals(ConsoleReporter? other)
    {
        if (ReferenceEquals(null, other)) return false;
        if (ReferenceEquals(this, other)) return true;
        // The output writer is compared by reference: two streams are only interchangeable if they are the same object.
        return _useColor == other._useColor
            && _minimumSeverity == other._minimumSeverity
            && _verbose == other._verbose
            && ReferenceEquals(_output, other._output);
    }

    public override bool Equals(object? obj) => obj is ConsoleReporter other && Equals(other);

    public override int GetHashCode() => HashCode.Combine(_useColor, _minimumSeverity, _verbose);

    public static bool operator ==(ConsoleReporter? left, ConsoleReporter? right) => Equals(left, right);

    public static bool operator !=(ConsoleReporter? left, ConsoleReporter? right) => !Equals(left, right);
}
