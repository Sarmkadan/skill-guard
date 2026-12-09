namespace SkillGuard.Core;

/// <summary>
/// Fluent builder for <see cref="ConsoleReporter"/> instances that are bound to an output writer and configured
/// with color, severity filtering and verbosity options.
/// </summary>
/// <remarks>
/// The output writer defaults to <see cref="Console.Out"/> when the builder is created.
/// Passing <c>null</c> to <see cref="WithOutput"/> clears it, and <see cref="Build"/> then throws.
/// </remarks>
public sealed class ConsoleReporterBuilder
{
    private TextWriter? _output = Console.Out;
    private bool _useColor = true;
    private Severity _minimumSeverity = Severity.Note;
    private bool _verbose;

    /// <summary>
    /// Sets the writer the built reporter writes to.
    /// </summary>
    /// <param name="output">The writer to write to, or <c>null</c> to clear the current writer. Must be set before <see cref="Build"/> is called.</param>
    /// <returns>This builder, for chaining.</returns>
    public ConsoleReporterBuilder WithOutput(TextWriter? output)
    {
        _output = output;
        return this;
    }

    /// <summary>
    /// Enables or disables ANSI color codes on severity labels. Colors are enabled by default.
    /// </summary>
    /// <param name="useColor"><c>true</c> to colorize severity labels; otherwise <c>false</c>.</param>
    /// <returns>This builder, for chaining.</returns>
    public ConsoleReporterBuilder WithColors(bool useColor)
    {
        _useColor = useColor;
        return this;
    }

    /// <summary>
    /// Hides findings below the given severity from the per-finding listing. The risk grade and totals still cover every finding.
    /// The default is <see cref="Severity.Note"/>, which shows everything.
    /// </summary>
    /// <param name="severity">The lowest severity to list.</param>
    /// <returns>This builder, for chaining.</returns>
    /// <exception cref="ArgumentOutOfRangeException">Thrown if <paramref name="severity"/> is not a defined <see cref="Severity"/> value.</exception>
    public ConsoleReporterBuilder WithMinimumSeverity(Severity severity)
    {
        if (!Enum.IsDefined(severity))
        {
            throw new ArgumentOutOfRangeException(nameof(severity), severity, "Value is not a defined Severity.");
        }

        _minimumSeverity = severity;
        return this;
    }

    /// <summary>
    /// Enables or disables verbose output. When enabled, each finding's remediation advice is printed beneath it.
    /// Verbose output is disabled by default.
    /// </summary>
    /// <param name="verbose"><c>true</c> to print remediation advice; otherwise <c>false</c>.</param>
    /// <returns>This builder, for chaining.</returns>
    public ConsoleReporterBuilder WithVerbose(bool verbose)
    {
        _verbose = verbose;
        return this;
    }

    /// <summary>
    /// Creates a <see cref="ConsoleReporter"/> from the current settings.
    /// </summary>
    /// <returns>A reporter bound to the configured output writer.</returns>
    /// <exception cref="InvalidOperationException">Thrown if no output writer is set.</exception>
    public ConsoleReporter Build()
    {
        if (_output is null)
        {
            throw new InvalidOperationException("An output TextWriter must be set before calling Build().");
        }

        return new ConsoleReporter(_useColor, _output, _minimumSeverity, _verbose);
    }
}
