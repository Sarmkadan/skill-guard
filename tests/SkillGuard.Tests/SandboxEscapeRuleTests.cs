using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

public class SandboxEscapeRuleTests
{
    readonly SandboxEscapeRule _rule = new();

    [Theory]
    [InlineData("docker run --privileged -it alpine sh", "docker")]
    [InlineData("docker run --rm --pid=host alpine ps", "docker")]
    [InlineData("docker run -v /var/run/docker.sock:/var/run/docker.sock alpine", "-v")]
    [InlineData("curl -s --unix-socket /var/run/docker.sock http://localhost/containers/json", "curl")]
    public void Fires_OnContainerEscapePrimitive_AsCritical(string line, string anchor)
    {
        var finding = Assert.Single(_rule.Scan(Targets.Skill(line)));

        Assert.Equal("SG010", finding.RuleId);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Equal(1, finding.Location.Line);
        Assert.Equal(line.IndexOf(anchor, StringComparison.Ordinal) + 1, finding.Location.Column);
    }

    [Fact]
    public void StaysSilent_OnLocalhostBoundContainerRun()
    {
        Assert.Empty(_rule.Scan(Targets.Skill("docker run --rm -p 127.0.0.1:8080:80 nginx")));
    }
}
