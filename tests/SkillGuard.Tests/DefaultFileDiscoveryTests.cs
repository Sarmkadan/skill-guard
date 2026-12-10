using SkillGuard.Core;
using Xunit;

namespace SkillGuard.Tests;

/// <summary>
/// Verifies root-relative skipping of build/vendor directories and symlink boundary enforcement in <see cref="DefaultFileDiscovery"/>.
/// </summary>
public class DefaultFileDiscoveryTests : IDisposable
{
    private readonly string _workspace = Path.Combine(Path.GetTempPath(), $"skill-guard-discovery-{Guid.NewGuid():N}");

    [Fact]
    public void Discovers_Files_When_Root_Is_Under_Directory_Named_Bin()
    {
        var root = Path.Combine(_workspace, "bin", "myrepo");
        Directory.CreateDirectory(root);
        var file = Path.Combine(root, "notes.md");
        File.WriteAllText(file, "# notes");

        var files = new DefaultFileDiscovery().Discover(root).ToList();

        Assert.Contains(file, files);
    }

    [Fact]
    public void Discovers_Files_When_Root_Is_Under_Directory_Named_Obj_Or_NodeModules()
    {
        var root = Path.Combine(_workspace, "builds", "obj", "node_modules", "repo");
        Directory.CreateDirectory(root);
        var file = Path.Combine(root, "README.md");
        File.WriteAllText(file, "# readme");

        var files = new DefaultFileDiscovery().Discover(root).ToList();

        Assert.Contains(file, files);
    }

    [Fact]
    public void Skips_Nested_NodeModules_And_Keeps_Regular_Files()
    {
        var root = Path.Combine(_workspace, "repo");
        var nested = Path.Combine(root, "packages", "app", "node_modules", "pkg");
        Directory.CreateDirectory(nested);
        Directory.CreateDirectory(Path.Combine(root, "docs"));
        var vendored = Path.Combine(nested, "SKILL.md");
        var kept = Path.Combine(root, "docs", "SKILL.md");
        File.WriteAllText(vendored, "# vendored");
        File.WriteAllText(kept, "# kept");

        var files = new DefaultFileDiscovery().Discover(root).ToList();

        Assert.Contains(kept, files);
        Assert.DoesNotContain(vendored, files);
    }

    [Fact]
    public void Skips_Files_In_Nested_Bin_Directory_Below_Root()
    {
        var root = Path.Combine(_workspace, "repo");
        var bin = Path.Combine(root, "tools", "bin");
        Directory.CreateDirectory(bin);
        var binned = Path.Combine(bin, "helper.md");
        File.WriteAllText(binned, "# helper");

        var files = new DefaultFileDiscovery().Discover(root).ToList();

        Assert.DoesNotContain(binned, files);
    }

    [Fact]
    public void Does_Not_Follow_Symlink_Escaping_Root_When_FollowSymlinks_Enabled()
    {
        var root = Path.Combine(_workspace, "repo");
        var outside = Path.Combine(_workspace, "outside");
        Directory.CreateDirectory(root);
        Directory.CreateDirectory(outside);
        var secret = Path.Combine(outside, "secret.md");
        File.WriteAllText(secret, "# outside");
        var link = Path.Combine(root, "link.md");
        if (!TryCreateSymlink(link, secret)) return;

        var files = new DefaultFileDiscovery { FollowSymlinks = true }.Discover(root).ToList();

        Assert.DoesNotContain(link, files);
        Assert.DoesNotContain(secret, files);
    }

    [Fact]
    public void Follows_Symlink_Whose_Target_Stays_Inside_Root()
    {
        var root = Path.Combine(_workspace, "repo");
        Directory.CreateDirectory(root);
        var target = Path.Combine(root, "real.md");
        File.WriteAllText(target, "# real");
        var link = Path.Combine(root, "alias.md");
        if (!TryCreateSymlink(link, target)) return;

        var files = new DefaultFileDiscovery { FollowSymlinks = true }.Discover(root).ToList();

        Assert.Contains(link, files);
    }

    /// <summary>
    /// Creates a file symlink, returning false when the platform or privileges do not allow it.
    /// </summary>
    private static bool TryCreateSymlink(string link, string target)
    {
        try
        {
            File.CreateSymbolicLink(link, target);
            return true;
        }
        catch (Exception ex) when (OperatingSystem.IsWindows() && ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            // Symlink creation requires elevated rights on Windows; the test is not applicable there
            return false;
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_workspace))
        {
            Directory.Delete(_workspace, recursive: true);
        }
    }
}
