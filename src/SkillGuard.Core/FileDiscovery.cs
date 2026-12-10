namespace SkillGuard.Core;

/// <summary>
/// Discovers scannable files under a given root path.
/// Implements security hardening against path traversal and symlink escape attacks.
/// </summary>
public sealed class DefaultFileDiscovery : IFileDiscovery
{
	private static readonly string[] SkippedDirectories =[".git", "node_modules", "bin", "obj", ".vs", ".idea"];

	/// <summary>
	/// Gets or sets whether to follow symbolic links during directory traversal.
	/// When false (default), symbolic links are not followed and are silently skipped.
	/// When true, symbolic links are followed but their targets are validated against the root boundary.
	/// </summary>
	public bool FollowSymlinks { get; set; } = false;

	/// <summary>
	/// Discovers scannable files under the specified root path.
	/// </summary>
	/// <param name="rootPath">The root directory to scan. Must be an absolute path.</param>
	/// <returns>An enumerable of scannable file paths relative to the root.</returns>
	/// <exception cref="ArgumentNullException"><paramref name="rootPath"/> is null.</exception>
	/// <exception cref="ArgumentException"><paramref name="rootPath"/> is empty or consists only of whitespace.</exception>
	public IEnumerable<string> Discover(string rootPath)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
		return DiscoverCore(rootPath);
	}

	private IEnumerable<string> DiscoverCore(string rootPath)
	{
		if (File.Exists(rootPath))
		{
			// Even for a single file, validate it's within the intended root
			if (TryGetCanonicalRoot(rootPath, out var canonicalRoot) &&
				IsPathWithinRoot(rootPath, canonicalRoot))
			{
				yield return rootPath;
			}
			yield break;
		}

		if (!Directory.Exists(rootPath))
		{
			yield break;
		}

		var canonicalRootPath = TryGetCanonicalRoot(rootPath, out var root)
			? root
			: Path.GetFullPath(rootPath);
		// Files under a symlinked root keep the link path, so accept targets inside either form of the root.
		var resolvedRootPath = TryResolveFinalPath(rootPath, out var finalRoot)
			? finalRoot
			: canonicalRootPath;

		var options = new EnumerationOptions
		{
			RecurseSubdirectories = true,
			IgnoreInaccessible = true,
			AttributesToSkip = FileAttributes.System
		};

		if (!FollowSymlinks)
		{
			// When not following symlinks, explicitly skip them
			options.AttributesToSkip |= FileAttributes.ReparsePoint;
		}

		foreach (var file in Directory.EnumerateFiles(rootPath, "*", options))
		{
			// Resolve symlink targets so the boundary check sees where the content actually lives
			if (!TryResolveFinalPath(file, out var resolvedFilePath) ||
				!TryGetCanonicalRoot(resolvedFilePath, out var canonicalFilePath))
			{
				// Failed to resolve or canonicalize this file, skip it
				continue;
			}

			// Security validation: ensure resolved path stays within root boundary
			if (!IsPathWithinRoot(canonicalFilePath, canonicalRootPath) &&
				!IsPathWithinRoot(canonicalFilePath, resolvedRootPath))
			{
				// Skip files that escape the root directory
				continue;
			}

			// Check skipped directories only below the root, so an ancestor named e.g. "bin" does not hide everything
			var relativeDir = Path.GetDirectoryName(Path.GetRelativePath(rootPath, file)) ?? string.Empty;
			var normalizedDir = $"/{relativeDir.Replace('\\', '/')}/";
			if (SkippedDirectories.Any(d => normalizedDir.Contains($"/{d}/"))) continue;
			if (SkillFileClassifier.IsScannable(file)) yield return file;
		}
	}

	/// <summary>
	/// Attempts to get the canonical (absolute, normalized) path for a file or directory.
	/// </summary>
	/// <param name="path">The path to canonicalize.</param>
	/// <param name="canonicalPath">Output parameter receiving the canonical path if successful.</param>
	/// <returns>True if canonicalization succeeded; false otherwise.</returns>
	private static bool TryGetCanonicalRoot(string path, out string canonicalPath)
	{
		canonicalPath = null!;
		try
		{
			// Get absolute path and normalize it
			var fullPath = Path.GetFullPath(path);

			// Normalize path separators and remove any trailing separators
			fullPath = fullPath.Replace('\\', '/').TrimEnd('/');

			// Resolve any relative segments and get the final absolute path
			// Path.GetFullPath already handles ".." segments, but we verify by checking existence
			if (File.Exists(fullPath) || Directory.Exists(fullPath))
			{
				canonicalPath = fullPath;
				return true;
			}
		}
		catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
		{
			// Invalid path format, too long, or other issues
			return false;
		}

		return false;
	}

	/// <summary>
	/// Resolves a path to its final symlink target, or to its absolute path when it is not a link.
	/// </summary>
	/// <param name="path">The file or directory path to resolve.</param>
	/// <param name="resolvedPath">Output parameter receiving the resolved absolute path if successful.</param>
	/// <returns>True if resolution succeeded; false if the link chain could not be read.</returns>
	private static bool TryResolveFinalPath(string path, out string resolvedPath)
	{
		resolvedPath = null!;
		try
		{
			FileSystemInfo info = Directory.Exists(path) ? new DirectoryInfo(path) : new FileInfo(path);
			var target = info.ResolveLinkTarget(returnFinalTarget: true);
			resolvedPath = target?.FullName ?? Path.GetFullPath(path);
			return true;
		}
		catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
		{
			return false;
		}
	}

	/// <summary>
	/// Determines whether a file path is within a root directory boundary.
	/// </summary>
	/// <param name="filePath">The absolute file path to check.</param>
	/// <param name="rootPath">The absolute root directory path.</param>
	/// <returns>True if the file path is within the root directory; false otherwise.</returns>
	private static bool IsPathWithinRoot(string filePath, string rootPath)
	{
		ArgumentException.ThrowIfNullOrWhiteSpace(filePath);
		ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);

		// Normalize paths with forward slashes for comparison
		var normalizedFile = filePath.Replace('\\', '/');
		var normalizedRoot = rootPath.Replace('\\', '/').TrimEnd('/');

		// If the file path starts with the root path, it's within bounds
		// Ensure proper path boundary by checking for path separator after root
		if (normalizedFile.StartsWith(normalizedRoot, StringComparison.Ordinal))
		{
			// Check if the match ends at a path boundary (either end of string or followed by separator)
			var boundaryIndex = normalizedRoot.Length;
			if (boundaryIndex >= normalizedFile.Length)
			{
				return true; // Exact match
			}

			var nextChar = normalizedFile[boundaryIndex];
			return nextChar == '/' || nextChar == '\\';
		}

	return false;
	}
}
