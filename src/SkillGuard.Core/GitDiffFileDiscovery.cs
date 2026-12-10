using System.ComponentModel;
using System.Diagnostics;

namespace SkillGuard.Core;

/// <summary>
/// Provides file discovery based on git diff output.
/// Scans only files that have been changed in the specified git diff range.
/// </summary>
/// <remarks>
/// Any failure to enumerate changed files (git missing, not a repository, non-zero git exit,
/// or git timing out) is reported by throwing <see cref="GitDiscoveryException"/>.
/// </remarks>
public sealed class GitDiffFileDiscovery : IFileDiscovery
{
    private static readonly TimeSpan DefaultGitTimeout = TimeSpan.FromSeconds(30);

    private readonly string _diffRange;
    private readonly string _basePath;
    private readonly string _gitExecutable;
    private readonly TimeSpan _timeout;

    /// <summary>
    /// Gets or sets the optional sink for verbose git diff diagnostics.
    /// </summary>
    public static Action<string>? DiagnosticSink { get; set; }

    /// <summary>
    /// Initializes a new instance of the <see cref="GitDiffFileDiscovery"/> class.
    /// </summary>
    /// <param name="diffRange">The git diff range to scan (e.g., "origin/main...HEAD").</param>
    /// <param name="basePath">The base directory to run git commands from (defaults to current directory).</param>
    /// <exception cref="ArgumentNullException"><paramref name="diffRange"/> or <paramref name="basePath"/> is null.</exception>
    /// <exception cref="ArgumentException"><paramref name="diffRange"/> or <paramref name="basePath"/> is empty or whitespace,
    /// or a ref name in <paramref name="diffRange"/> is empty, starts with '-', or contains whitespace.</exception>
    /// <exception cref="DirectoryNotFoundException"><paramref name="basePath"/> does not exist.</exception>
    public GitDiffFileDiscovery(string diffRange, string basePath = ".")
        : this(diffRange, basePath, "git", DefaultGitTimeout)
    {
    }

    internal GitDiffFileDiscovery(string diffRange, string basePath, string gitExecutable, TimeSpan timeout)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(basePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(gitExecutable);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(timeout, TimeSpan.Zero);
        ValidateDiffRange(diffRange);

        if (!Directory.Exists(basePath))
        {
            throw new DirectoryNotFoundException($"Repository path '{basePath}' does not exist.");
        }

        _diffRange = diffRange;
        _basePath = basePath;
        _gitExecutable = gitExecutable;
        _timeout = timeout;
    }

    /// <summary>
    /// Discovers scannable files that have been changed in the specified git diff range.
    /// </summary>
    /// <param name="rootPath">Ignored in git diff mode; always uses the diff range.</param>
    /// <returns>An enumerable of file paths that are scannable and have been changed.</returns>
    /// <exception cref="GitDiscoveryException">git is unavailable, the directory is not a repository,
    /// git exits non-zero, or git does not finish within the timeout.</exception>
    public IEnumerable<string> Discover(string rootPath)
    {
        // rootPath is ignored in git diff mode - we always use the diff range.
        // Eager: failures are thrown from this call, not deferred to enumeration.
        return DiscoverGitDiffFiles();
    }

    /// <summary>
    /// Checks that <paramref name="diffRange"/> is a safe git range: a non-whitespace range whose
    /// base and target refs are non-empty, contain no whitespace, and do not start with '-'.
    /// The range is passed to git unquoted, so whitespace or a leading '-' would let a caller inject
    /// extra git options (for example <c>HEAD --output=...</c>).
    /// </summary>
    private static void ValidateDiffRange(string diffRange)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(diffRange);

        if (diffRange.Any(char.IsWhiteSpace))
        {
            throw new ArgumentException("Diff range must not contain whitespace.", nameof(diffRange));
        }

        var separator = diffRange.Contains("...", StringComparison.Ordinal) ? "..." : "..";
        var refs = diffRange.Contains(separator, StringComparison.Ordinal)
            ? diffRange.Split(separator)
            : [diffRange];

        foreach (var reference in refs)
        {
            if (reference.Length == 0)
            {
                throw new ArgumentException($"Diff range '{diffRange}' contains an empty ref name.", nameof(diffRange));
            }

            if (reference.StartsWith('-'))
            {
                throw new ArgumentException($"Ref name '{reference}' must not start with '-'; it would be parsed as a git option.", nameof(diffRange));
            }
        }
    }

    private List<string> DiscoverGitDiffFiles()
    {
        var results = new List<string>();
        EnsureGitRepository();

        var changedFiles = GetChangedFilesFromGitDiff();

        var scannableFileCount = 0;
        foreach (var file in changedFiles)
        {
            var fullPath = Path.Combine(_basePath, file);
            if (File.Exists(fullPath) && SkillFileClassifier.IsScannable(fullPath))
            {
                scannableFileCount++;
                results.Add(Path.GetFullPath(fullPath));
            }
        }

        DiagnosticSink?.Invoke($"skill-guard[git-diff]: scannable-files={scannableFileCount}");
        return results;
    }

    /// <summary>
    /// Verifies that <see cref="_basePath"/> is inside a git work tree.
    /// Asks git rather than checking for a <c>.git</c> entry, so subdirectories and worktrees are accepted.
    /// </summary>
    private void EnsureGitRepository()
    {
        var result = RunGit("rev-parse --is-inside-work-tree");
        if (result.ExitCode != 0 || !string.Equals(result.StandardOutput.Trim(), "true", StringComparison.Ordinal))
        {
            throw new GitDiscoveryException(
                $"'{_basePath}' is not inside a git work tree.",
                result.ExitCode,
                result.StandardError);
        }
    }

    /// <summary>
    /// Executes git diff to get the list of changed files.
    /// </summary>
    /// <returns>The file paths changed in the diff range, as reported by git.</returns>
    private string[] GetChangedFilesFromGitDiff()
    {
        // --relative: paths are relative to _basePath (git's cwd) and changes outside it are excluded.
        // -z: NUL-terminated, unquoted paths, so non-ASCII or special characters are not escaped.
        // --diff-filter=d: deleted files are not scan candidates.
        var arguments = $"diff --name-only -z --relative --diff-filter=d {_diffRange}";
        var result = RunGit(arguments);

        DiagnosticSink?.Invoke($"skill-guard[git-diff]: exit-code={result.ExitCode}");
        if (!string.IsNullOrWhiteSpace(result.StandardError))
        {
            DiagnosticSink?.Invoke($"skill-guard[git-diff]: stderr=\"{ToSingleLine(result.StandardError.Trim())}\"");
        }

        if (result.ExitCode != 0)
        {
            throw new GitDiscoveryException(
                $"git {arguments} failed with exit code {result.ExitCode}: {result.StandardError.Trim()}",
                result.ExitCode,
                result.StandardError);
        }

        if (string.IsNullOrWhiteSpace(result.StandardOutput))
        {
            DiagnosticSink?.Invoke("skill-guard[git-diff]: changed-files=0");
            return [];
        }

        var changedFiles = result.StandardOutput
            .Split('\0', StringSplitOptions.RemoveEmptyEntries);

        DiagnosticSink?.Invoke($"skill-guard[git-diff]: changed-files={changedFiles.Length}");
        return changedFiles;
    }

    /// <summary>
    /// Runs git with the given arguments in <see cref="_basePath"/>, always disposing the process.
    /// </summary>
    /// <returns>The exit code and captured output when git runs to completion.</returns>
    /// <exception cref="GitDiscoveryException">git could not be started, or it timed out (and was killed).</exception>
    private GitResult RunGit(string arguments)
    {
        var processStart = new ProcessStartInfo
        {
            FileName = _gitExecutable,
            Arguments = arguments,
            WorkingDirectory = _basePath,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        DiagnosticSink?.Invoke($"skill-guard[git-diff]: command=\"{_gitExecutable} {ToSingleLine(arguments)}\"");

        Process? process;
        try
        {
            process = Process.Start(processStart);
        }
        catch (Win32Exception ex)
        {
            // Typically: the git executable is not installed or not on PATH.
            throw new GitDiscoveryException(
                $"failed to start '{_gitExecutable}': {ex.Message}",
                exitCode: null,
                standardError: string.Empty,
                innerException: ex);
        }

        if (process is null)
        {
            throw new GitDiscoveryException($"failed to start '{_gitExecutable}'.", exitCode: null, standardError: string.Empty);
        }

        using (process)
        {
            // Drain both pipes concurrently so git cannot block on a full pipe buffer.
            var outputTask = process.StandardOutput.ReadToEndAsync();
            var errorTask = process.StandardError.ReadToEndAsync();

            if (!process.WaitForExit(_timeout))
            {
                KillProcessTree(process);
                var partialError = TryGetResult(errorTask, TimeSpan.FromSeconds(1));
                throw new GitDiscoveryException(
                    $"git {arguments} did not finish within {_timeout.TotalSeconds:0.##}s and was killed.",
                    exitCode: null,
                    standardError: partialError);
            }

            // Parameterless WaitForExit ensures redirected output has been fully flushed to the readers.
            process.WaitForExit();

            return new GitResult(
                process.ExitCode,
                outputTask.GetAwaiter().GetResult(),
                errorTask.GetAwaiter().GetResult());
        }
    }

    private static void KillProcessTree(Process process)
    {
        try
        {
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
            process.WaitForExit();
        }
        catch (InvalidOperationException)
        {
            // Process already exited between the timeout and the kill.
        }
        catch (Win32Exception)
        {
            // Could not kill; the process is disposed by the caller regardless.
        }
    }

    private static string TryGetResult(Task<string> task, TimeSpan wait)
    {
        try
        {
            return task.Wait(wait) ? task.Result : string.Empty;
        }
        catch (AggregateException)
        {
            return string.Empty;
        }
    }

    private static string ToSingleLine(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("\r", "\\r", StringComparison.Ordinal)
            .Replace("\n", "\\n", StringComparison.Ordinal);

    private readonly record struct GitResult(int ExitCode, string StandardOutput, string StandardError);
}
