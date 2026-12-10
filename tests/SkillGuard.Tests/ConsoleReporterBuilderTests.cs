using Xunit;
using System;
using System.IO;
using System.Linq;
using SkillGuard.Core;

namespace SkillGuard.Tests;

[Collection("Console redirection")]
public class ConsoleReporterBuilderTests
{
    private static Finding MakeFinding(string ruleId, Severity severity, string file, string? remediation = null) =>
        new(ruleId, $"Rule {ruleId}", severity, FindingCategory.DangerousShell,
            $"Message for {ruleId}", SourceLocation.At(file, 3, 1, 4), "curl x | sh")
        {
            Remediation = remediation
        };

    private static ScanReport MixedReport() => new(
        new[]
        {
            MakeFinding("SG002", Severity.High, "a.md", "Pin the script hash."),
            MakeFinding("SG005", Severity.Medium, "a.md"),
            MakeFinding("SG009", Severity.Low, "b.md")
        },
        FilesScanned: 2,
        RulesExecuted: 11,
        Elapsed: TimeSpan.Zero);

    [Fact]
    public void Build_WithOutput_WritesToConfiguredWriter()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        var text = output.ToString();
        Assert.Contains("SG002", text);
        Assert.Contains("SG009", text);
        Assert.Contains("3 finding(s) in", text);
    }

    [Fact]
    public async Task Build_WithOutput_ReportAsyncWritesToConfiguredWriter()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .Build();

        // Act
        await reporter.ReportAsync(MixedReport());

        // Assert
        Assert.Contains("SG005", output.ToString());
    }

    [Fact]
    public void Build_WithOutputCleared_ThrowsInvalidOperationException()
    {
        // Arrange
        var builder = new ConsoleReporterBuilder().WithOutput(null);

        // Act and Assert
        var ex = Assert.Throws<InvalidOperationException>(() => builder.Build());
        Assert.Contains("output", ex.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Build_WithoutOutputOverride_WritesToConsoleOut()
    {
        // Arrange
        using var console = new StringWriter();
        var originalOut = Console.Out;
        try
        {
            Console.SetOut(console);
            var reporter = new ConsoleReporterBuilder().WithColors(false).Build();

            // Act
            reporter.Write(MixedReport());

            // Assert
            Assert.Contains("SG002", console.ToString());
        }
        finally
        {
            Console.SetOut(originalOut);
        }
    }

    [Fact]
    public void WithColors_True_EmitsAnsiCodes()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder().WithOutput(output).WithColors(true).Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        Assert.True(output.ToString().Contains("\x1b[31m", StringComparison.Ordinal));
    }

    [Fact]
    public void WithColors_True_KeepsMarkerColorButStripsInjectedEscapes()
    {
        // Arrange
        using var output = new StringWriter();
        var report = new ScanReport(
            new[] { MakeFinding("SG001", Severity.High, "a.md") with { Message = "bad\x1b[2Jtext" } },
            1, 1, TimeSpan.Zero);
        var reporter = new ConsoleReporterBuilder().WithOutput(output).WithColors(true).Build();

        // Act
        reporter.Write(report);

        // Assert
        var text = output.ToString();
        Assert.True(text.Contains("\x1b[31mHIGH\x1b[0m", StringComparison.Ordinal));
        Assert.Contains("bad[2Jtext", text);
        Assert.Equal(2, text.Count(c => c == '\x1b'));
    }

    [Fact]
    public void WithColors_False_EmitsNoEscapeSequences()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder().WithOutput(output).WithColors(false).Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        Assert.DoesNotContain('\x1b', output.ToString());
    }

    [Fact]
    public void WithMinimumSeverity_High_HidesLowerSeverityFindings()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .WithMinimumSeverity(Severity.High)
            .Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        var text = output.ToString();
        Assert.Contains("SG002", text);
        Assert.DoesNotContain("SG005", text);
        Assert.DoesNotContain("SG009", text);
        Assert.Contains("2 finding(s) below HIGH hidden", text);
    }

    [Fact]
    public void WithMinimumSeverity_KeepsTotalsAndGradeFromFullReport()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .WithMinimumSeverity(Severity.Critical)
            .Build();
        var report = MixedReport();

        // Act
        reporter.Write(report);

        // Assert
        var text = output.ToString();
        Assert.Contains("3 finding(s) in", text);
        Assert.Contains(RiskScore.From(report).Summary(), text);
    }

    [Fact]
    public void WithMinimumSeverity_Default_ShowsAllFindingsWithoutHiddenLine()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder().WithOutput(output).WithColors(false).Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        var text = output.ToString();
        Assert.Contains("SG005", text);
        Assert.Contains("SG009", text);
        Assert.DoesNotContain("hidden", text);
    }

    [Fact]
    public void WithMinimumSeverity_UndefinedValue_ThrowsArgumentOutOfRangeException()
    {
        // Arrange
        var builder = new ConsoleReporterBuilder();

        // Act and Assert
        Assert.Throws<ArgumentOutOfRangeException>(() => builder.WithMinimumSeverity((Severity)99));
    }

    [Fact]
    public void WithVerbose_True_PrintsRemediation()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .WithVerbose(true)
            .Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        Assert.Contains("remediation: Pin the script hash.", output.ToString());
    }

    [Fact]
    public void WithVerbose_Default_OmitsRemediation()
    {
        // Arrange
        using var output = new StringWriter();
        var reporter = new ConsoleReporterBuilder().WithOutput(output).WithColors(false).Build();

        // Act
        reporter.Write(MixedReport());

        // Assert
        Assert.DoesNotContain("remediation:", output.ToString());
    }

    [Fact]
    public void WithVerbose_True_SanitizesRemediationText()
    {
        // Arrange
        using var output = new StringWriter();
        var report = new ScanReport(
            new[] { MakeFinding("SG001", Severity.High, "a.md", "Fix it\x1b[2J now") },
            1, 1, TimeSpan.Zero);
        var reporter = new ConsoleReporterBuilder()
            .WithOutput(output)
            .WithColors(false)
            .WithVerbose(true)
            .Build();

        // Act
        reporter.Write(report);

        // Assert
        Assert.DoesNotContain('\x1b', output.ToString());
        Assert.Contains("remediation: Fix it[2J now", output.ToString());
    }

    [Fact]
    public void Build_SameSettingsAndWriter_ProduceEqualReporters()
    {
        // Arrange
        using var output = new StringWriter();

        // Act
        var first = new ConsoleReporterBuilder().WithOutput(output).WithMinimumSeverity(Severity.Medium).Build();
        var second = new ConsoleReporterBuilder().WithOutput(output).WithMinimumSeverity(Severity.Medium).Build();
        var differentSeverity = new ConsoleReporterBuilder().WithOutput(output).WithMinimumSeverity(Severity.High).Build();

        // Assert
        Assert.Equal(first, second);
        Assert.NotEqual(first, differentSeverity);
    }

    [Fact]
    public void Constructor_Unbound_WriteWithoutOutputThrows()
    {
        // Arrange
        var reporter = new ConsoleReporter(useColor: false);

        // Act and Assert
        Assert.Throws<InvalidOperationException>(() => reporter.Write(MixedReport()));
    }

    [Fact]
    public void Methods_ReturnSameBuilderForChaining()
    {
        // Arrange
        var builder = new ConsoleReporterBuilder();

        // Act and Assert
        Assert.Same(builder, builder.WithOutput(TextWriter.Null));
        Assert.Same(builder, builder.WithColors(false));
        Assert.Same(builder, builder.WithMinimumSeverity(Severity.Low));
        Assert.Same(builder, builder.WithVerbose(true));
    }
}
