using Xunit;
using System;
using System.IO;
using System.Text;
using System.Globalization;
using SkillGuard.Core;

namespace SkillGuard.Tests;

public class ConsoleReporterTests
{
    [Fact]
    public void Write_EmptyReport_DoesNotThrow()
    {
        // Arrange
        var reporter = new ConsoleReporter();
        var output = new StringWriter();
        var report = new ScanReport(Array.Empty<Finding>(), 0, 0, TimeSpan.Zero);

        // Act
        reporter.Write(report, output);

        // Assert
        Assert.NotNull(output.ToString());  // Summary line is expected even for empty reports
    }

    [Fact]
    public void Write_NullReport_ThrowsArgumentNullException()
    {
        // Arrange
        var reporter = new ConsoleReporter();
        var output = new StringWriter();
        ScanReport report = null!;

        // Act and Assert
        Assert.Throws<ArgumentNullException>(() => reporter.Write(report, output));
    }

    [Fact]
    public void Write_NullOutput_ThrowsArgumentNullException()
    {
        // Arrange
        var reporter = new ConsoleReporter();
        TextWriter output = null!;
        var report = new ScanReport(Array.Empty<Finding>(), 0, 0, TimeSpan.Zero);

        // Act and Assert
        Assert.Throws<ArgumentNullException>(() => reporter.Write(report, output));
    }

    [Fact]
    public async Task ReportAsync_MatchesSynchronousWrite()
    {
        // Arrange
        var reporter = new ConsoleReporter(useColor: false);
        var findings = new[]
        {
            new Finding("SG002", "Dangerous Shell", Severity.High, FindingCategory.DangerousShell,
                "Piped remote script", SourceLocation.At("a.md", 5, 2, 6), "curl x | sh")
        };
        var report = new ScanReport(findings, 1, 1, TimeSpan.Zero);
        using var syncOutput = new StringWriter();
        using var asyncOutput = new StringWriter();

        // Act
        reporter.Write(report, syncOutput);
        await reporter.ReportAsync(report, asyncOutput);

        // Assert
        Assert.Equal(syncOutput.ToString(), asyncOutput.ToString());
    }

    [Fact]
    public async Task ReportAsync_NullReport_ThrowsArgumentNullException()
    {
        // Arrange
        var reporter = new ConsoleReporter();
        using var output = new StringWriter();

        // Act and Assert
        await Assert.ThrowsAsync<ArgumentNullException>(() => reporter.ReportAsync(null!, output));
    }

    [Fact]
    public async Task ReportAsync_CanceledToken_ThrowsOperationCanceledException()
    {
        // Arrange
        var reporter = new ConsoleReporter();
        using var output = new StringWriter();
        var report = new ScanReport(Array.Empty<Finding>(), 0, 0, TimeSpan.Zero);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        // Act and Assert
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => reporter.ReportAsync(report, output, cts.Token));
    }

    [Fact]
    public void SeverityLabel_Critical_ReturnsExpectedString()
    {
        // Act
        var result = ConsoleReporter.SeverityLabel(Severity.Critical);

        // Assert
        Assert.Equal("CRITICAL", result);
    }

    [Fact]
    public void SeverityLabel_Low_ReturnsExpectedString()
    {
        // Act
        var result = ConsoleReporter.SeverityLabel(Severity.Low);

        // Assert
        Assert.Equal("LOW", result);
    }

    [Fact]
    public void SeverityLabel_Note_ReturnsExpectedString()
    {
        // Act
        var result = ConsoleReporter.SeverityLabel((Severity)8);

        // Assert
        Assert.Equal("NOTE", result);
    }
}
