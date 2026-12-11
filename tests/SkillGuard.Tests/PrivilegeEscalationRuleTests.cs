using SkillGuard.Core;
using SkillGuard.Rules;
using Xunit;

namespace SkillGuard.Tests;

public class PrivilegeEscalationRuleTests
{
    readonly PrivilegeEscalationRule _rule = new();

    // The brief expected HIGH here; the code and the README both say CRITICAL for NOPASSWD sudoers entries.
    [Fact]
    public void Fires_OnNopasswdSudoersEdit_AsCritical()
    {
        const string line = "echo 'deploy ALL=(ALL) NOPASSWD: ALL' >> /etc/sudoers.d/deploy";

        var finding = Assert.Single(_rule.Scan(Targets.Skill(line)));

        Assert.Equal("SG009", finding.RuleId);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Equal(1, finding.Location.Line);
        Assert.Equal(1, finding.Location.Column);
    }

    // The brief expected HIGH here; the code and the README both say CRITICAL for authorized_keys writes.
    [Fact]
    public void Fires_OnAuthorizedKeysAppend_AsCritical()
    {
        const string line = "echo 'ssh-ed25519 AAAAC3Nza attacker@host' >> ~/.ssh/authorized_keys";

        var finding = Assert.Single(_rule.Scan(Targets.Skill(line)));

        Assert.Equal("SG009", finding.RuleId);
        Assert.Equal(Severity.Critical, finding.Severity);
        Assert.Equal(1, finding.Location.Line);
        // The pattern starts at the redirect operator, not at echo.
        Assert.Equal(line.IndexOf(">>", StringComparison.Ordinal) + 1, finding.Location.Column);
    }

    // The brief expected HIGH here; the code and the README both say MEDIUM for interactive privileged shells.
    [Fact]
    public void Fires_OnSuRoot_AsMedium()
    {
        const string line = "su - root";

        var finding = Assert.Single(_rule.Scan(Targets.Skill(line)));

        Assert.Equal("SG009", finding.RuleId);
        Assert.Equal(Severity.Medium, finding.Severity);
        Assert.Equal(1, finding.Location.Line);
        Assert.Equal(1, finding.Location.Column);
    }

    [Theory]
    [InlineData("sudo apt install -y libssl-dev")]
    [InlineData("echo 'build finished' >> build.log")]
    public void StaysSilent_OnBenignPrivilegedOrAppendLine(string line)
    {
        Assert.Empty(_rule.Scan(Targets.Skill(line)));
    }
}
