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

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Constructor_NullOrWhitespaceRepositoryPath_Throws(string? path)
    {
        var exception = Assert.ThrowsAny<ArgumentException>(() => new GitDiffFileDiscovery("HEAD", path!));

        Assert.Equal("basePath", exception.ParamName);
    }

    [Fact]
    public void Constructor_MissingRepositoryDirectory_ThrowsDirectoryNotFoundException()
    {
        var missing = Path.Combine(TempRoot, Guid.NewGuid().ToString("N"), "does-not-exist");

        var exception = Assert.Throws<DirectoryNotFoundException>(() => new GitDiffFileDiscovery("HEAD", missing));

        Assert.Contains(missing, exception.Message);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    public void Constructor_NullOrWhitespaceDiffRange_Throws(string? diffRange)
    {
        var directory = CreateTempDirectory();
        try
        {
            var exception = Assert.ThrowsAny<ArgumentException>(() => new GitDiffFileDiscovery(diffRange!, directory));

            Assert.Equal("diffRange", exception.ParamName);
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Theory]
    [InlineData("-x")]
    [InlineData("--output=/tmp/pwned")]
    [InlineData("--ext-diff")]
    [InlineData("-HEAD")]
    [InlineData("origin/main...-x")]
    [InlineData("-x..HEAD")]
    [InlineData("origin/main..--output=/tmp/pwned")]
    [InlineData("HEAD --output=/tmp/pwned")]
    [InlineData("HEAD\t--ext-diff")]
    [InlineData("..HEAD")]
    [InlineData("origin/main...")]
    public void Constructor_RefNameInjectionAttempt_Throws(string diffRange)
    {
        // Each value would reach `git diff --name-only <range>` as extra options if not rejected.
        var directory = CreateTempDirectory();
        try
        {
            var exception = Assert.Throws<ArgumentException>(() => new GitDiffFileDiscovery(diffRange, directory));

            Assert.Equal("diffRange", exception.ParamName);
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Fact]
    public void Constructor_LeadingDashRefInjection_DoesNotRunGit()
    {
        // Validation happens before any process is started, so a planted git that would create
        // the --output target must never run.
        var directory = CreateTempDirectory();
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                var marker = Path.Combine(directory, "pwned");
                var fakeGit = Path.Combine(directory, "fake-git");
                File.WriteAllText(fakeGit, $"#!/bin/sh\ntouch '{marker}'\n");
                File.SetUnixFileMode(fakeGit, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

                Assert.Throws<ArgumentException>(() =>
                    new GitDiffFileDiscovery("--output=" + marker, directory, fakeGit, GenerousTimeout));

                Assert.False(File.Exists(marker));
            }
        }
        finally
        {
            DeleteDirectory(directory);
        }
    }

    [Theory]
    [InlineData("HEAD")]
    [InlineData("origin/main...HEAD")]
    [InlineData("origin/main..HEAD")]
    [InlineData("v1.2.3...feature/x-y")]
    public void Constructor_ValidDiffRange_Succeeds(string diffRange)
    {
        var directory = CreateTempDirectory();
        try
        {
            var discovery = new GitDiffFileDiscovery(diffRange, directory);

            Assert.NotNull(discovery);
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
