using System.ComponentModel;
using System.Diagnostics;
using SkillGuard.Core;
using Xunit;

namespace SkillGuard.Tests;

/// <summary>
/// Verifies that git-based discovery reports failures via <see cref="GitDiscoveryException"/>.
/// </summary>
public class GitDiffFileDiscoveryTests
{
    private static readonly TimeSpan GenerousTimeout = TimeSpan.FromSeconds(30);
    private static readonly string TempRoot = Path.Combine(Path.GetTempPath(), "skill-guard-git-tests");

    static GitDiffFileDiscoveryTests()
    {
        // On some hosts the temp directory sits inside a git repository (e.g. /tmp is tracked),
        // so `git rev-parse` would succeed for a "non-repo" temp dir. Stop git's upward search
        // at the test root so these tests see a genuinely non-git directory.
        const string variable = "GIT_CEILING_DIRECTORIES";
        var existing = Environment.GetEnvironmentVariable(variable);
        var ceiling = string.IsNullOrEmpty(existing) ? TempRoot : $"{existing}{Path.PathSeparator}{TempRoot}";
        Environment.SetEnvironmentVariable(variable, ceiling);
    }

    [Fact]
    public void Discover_NonRepositoryDirectory_ThrowsGitDiscoveryException()
    {
        var directory = CreateTempDirectory();
        try
        {
            var discovery = new GitDiffFileDiscovery("origin/main...HEAD", directory);

            var exception = Assert.Throws<GitDiscoveryException>(() => discovery.Discover(directory).ToList());

            Assert.NotNull(exception.ExitCode);
            Assert.NotEqual(0, exception.ExitCode);
            Assert.Contains("not inside a git work tree", exception.Message);
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Fact]
    public void Discover_NonRepositoryDirectory_ThrowsEagerly()
    {
        // Discover itself must throw, not defer the failure to enumeration.
        var directory = CreateTempDirectory();
        try
        {
            var discovery = new GitDiffFileDiscovery("origin/main...HEAD", directory);

            Assert.Throws<GitDiscoveryException>(() => discovery.Discover(directory));
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Fact]
    public void Discover_GitExecutableMissing_ThrowsGitDiscoveryExceptionWithWin32Cause()
    {
        var directory = CreateTempDirectory();
        try
        {
            var missingGit = Path.Combine(directory, "definitely-not-a-git-binary");
            var discovery = new GitDiffFileDiscovery("HEAD", directory, missingGit, GenerousTimeout);

            var exception = Assert.Throws<GitDiscoveryException>(() => discovery.Discover(directory).ToList());

            Assert.Null(exception.ExitCode);
            Assert.IsType<Win32Exception>(exception.InnerException);
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Fact]
    public void Discover_NonZeroGitExit_ThrowsWithExitCodeAndStderr()
    {
        var directory = CreateTempDirectory();
        try
        {
            RunGitInit(directory);
            var discovery = new GitDiffFileDiscovery("no-such-ref-skill-guard...HEAD", directory);

            var exception = Assert.Throws<GitDiscoveryException>(() => discovery.Discover(directory).ToList());

            Assert.NotNull(exception.ExitCode);
            Assert.NotEqual(0, exception.ExitCode);
            Assert.False(string.IsNullOrWhiteSpace(exception.StandardError));
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Fact]
    public void Discover_GitHangs_ThrowsTimeoutAndKillsProcess()
    {
        if (OperatingSystem.IsWindows())
        {
            // The fake git below is a POSIX shell script; the timeout path is covered on Linux/macOS.
            return;
        }

        var directory = CreateTempDirectory();
        try
        {
            var fakeGit = Path.Combine(directory, "fake-git");
            File.WriteAllText(fakeGit, "#!/bin/sh\nexec sleep 30\n");
            File.SetUnixFileMode(fakeGit, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var discovery = new GitDiffFileDiscovery("HEAD", directory, fakeGit, TimeSpan.FromMilliseconds(300));
            var stopwatch = Stopwatch.StartNew();

            var exception = Assert.Throws<GitDiscoveryException>(() => discovery.Discover(directory).ToList());

            stopwatch.Stop();
            Assert.Null(exception.ExitCode);
            Assert.Contains("did not finish", exception.Message);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(20), $"Timeout did not stop the process promptly: {stopwatch.Elapsed}");
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    private static void RunGitInit(string directory)
    {
        using var process = Process.Start(new ProcessStartInfo
        {
            FileName = "git",
            Arguments = "init --quiet",
            WorkingDirectory = directory,
            UseShellExecute = false,
            CreateNoWindow = true
        }) ?? throw new InvalidOperationException("Failed to start git init.");

        process.WaitForExit();
        Assert.Equal(0, process.ExitCode);
    }

    private static string CreateTempDirectory()
    {
        var path = Path.Combine(TempRoot, Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(path);
        return path;
    }

    private static void DeleteDirectory(string path)
    {
        if (Directory.Exists(path))
        {
            Directory.Delete(path, recursive: true);
        }
    }
}
