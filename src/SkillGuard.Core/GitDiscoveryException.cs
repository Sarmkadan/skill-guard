namespace SkillGuard.Core;

/// <summary>
/// Thrown when git-based file discovery cannot enumerate changed files:
/// git is not installed, the directory is not a repository, git exits with a non-zero code,
/// or the git process does not finish within the configured timeout.
/// </summary>
public sealed class GitDiscoveryException : Exception
{
    /// <summary>
    /// Initializes a new instance of the <see cref="GitDiscoveryException"/> class.
    /// </summary>
    /// <param name="message">A human-readable description of the failure.</param>
    /// <param name="exitCode">The git exit code, or <c>null</c> when git did not run to completion.</param>
    /// <param name="standardError">Whatever git wrote to stderr (empty when none).</param>
    /// <param name="innerException">The underlying exception, if any.</param>
    public GitDiscoveryException(string message, int? exitCode, string standardError, Exception? innerException = null)
        : base(message, innerException)
    {
        ExitCode = exitCode;
        StandardError = standardError ?? string.Empty;
    }

    /// <summary>
    /// Gets the git process exit code, or <c>null</c> when git could not be started or timed out.
    /// </summary>
    public int? ExitCode { get; }

    /// <summary>
    /// Gets the text git wrote to stderr; empty when git produced none or never ran.
    /// </summary>
    public string StandardError { get; }
}
