using System.Text;
using BenchmarkDotNet.Attributes;
using SkillGuard.Core;
using SkillGuard.Rules;

namespace SkillGuard.Benchmarks;

/// <summary>
/// Measures <see cref="CredentialExfiltrationRule"/> over three kinds of skill file content of varying size:
/// prose with no secrets, files full of token-shaped strings (AWS, GitHub, OpenAI style), and files of
/// base64 blobs that look like secrets but are not. Inputs are generated deterministically in
/// <see cref="Setup"/>, so only the scan itself is measured.
/// </summary>
/// <remarks>
/// The token and base64 inputs contain no credential-file reads and no exfiltration commands, so the rule is
/// expected to report zero findings for all three inputs. The benchmark therefore measures the no-match path,
/// which dominates the cost of scanning real skill files.
/// </remarks>
[MemoryDiagnoser]
public class CredentialExfiltrationRuleBenchmarks
{
    private const string FilePath = ".claude/skills/bench/SKILL.md";
    private const string Alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    private const string Base64Alphabet = Alphanumeric + "+/";

    private CredentialExfiltrationRule _rule = null!;
    private ScanTarget _cleanTarget = null!;
    private ScanTarget _tokenTarget = null!;
    private ScanTarget _base64Target = null!;

    /// <summary>Number of lines in the generated file.</summary>
    [Params(100, 1_000, 10_000)]
    public int LineCount { get; set; }

    [GlobalSetup]
    public void Setup()
    {
        _rule = new CredentialExfiltrationRule();

        var random = new Random(42);
        _cleanTarget = new ScanTarget(FilePath, BuildContent(LineCount, random, CleanLine), SkillFileKind.ClaudeSkill);
        _tokenTarget = new ScanTarget(FilePath, BuildContent(LineCount, random, TokenLine), SkillFileKind.ClaudeSkill);
        _base64Target = new ScanTarget(FilePath, BuildContent(LineCount, random, Base64Line), SkillFileKind.ClaudeSkill);
    }

    /// <summary>Baseline: ordinary skill instructions with no credential content.</summary>
    [Benchmark(Baseline = true)]
    public int NoSecrets() => CountFindings(_cleanTarget);

    /// <summary>Lines carrying AWS, GitHub and OpenAI style tokens in config-like assignments.</summary>
    [Benchmark]
    public int AwsGitHubOpenAiTokens() => CountFindings(_tokenTarget);

    /// <summary>Lines of long base64 blobs, which look like secrets but do not match any rule pattern.</summary>
    [Benchmark]
    public int Base64FalsePositives() => CountFindings(_base64Target);

    private int CountFindings(ScanTarget target) => _rule.Scan(target).Count();

    private static string BuildContent(int lineCount, Random random, Func<int, Random, string> lineFactory)
    {
        var builder = new StringBuilder(lineCount * 128);
        for (var i = 0; i < lineCount; i++)
        {
            builder.Append(lineFactory(i, random)).Append('\n');
        }

        return builder.ToString();
    }

    private static string CleanLine(int index, Random random) => (index % 10) switch
    {
        0 => $"## Step {index / 10 + 1}",
        1 => string.Empty,
        2 => "Review the staging deployment checklist before promoting a release candidate.",
        3 => "Run the unit test suite and confirm every project builds without warnings.",
        4 => $"- Update the changelog entry for item {random.Next(1, 500)}.",
        5 => "Prefer small, reviewable commits and describe the reason for each change.",
        6 => "```bash",
        7 => "dotnet test --configuration Release",
        8 => "```",
        _ => "Summarize the outcome in the pull request description.",
    };

    private static string TokenLine(int index, Random random) => (index % 4) switch
    {
        0 => $"AWS_ACCESS_KEY_ID={RandomText(random, "AKIA", 16, Alphanumeric.ToUpperInvariant())}",
        1 => $"GITHUB_TOKEN=ghp_{RandomText(random, string.Empty, 36, Alphanumeric)}",
        2 => $"OPENAI_API_KEY=sk-proj-{RandomText(random, string.Empty, 48, Alphanumeric)}",
        _ => $"# rotate the key for service {random.Next(1, 100)} every 90 days",
    };

    private static string Base64Line(int index, Random random) =>
        RandomText(random, string.Empty, 160, Base64Alphabet);

    private static string RandomText(Random random, string prefix, int length, string alphabet)
    {
        var builder = new StringBuilder(prefix, prefix.Length + length);
        for (var i = 0; i < length; i++)
        {
            builder.Append(alphabet[random.Next(alphabet.Length)]);
        }

        return builder.ToString();
    }
}
