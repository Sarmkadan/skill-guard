namespace SkillGuard.Core;

/// <summary>
/// Maps a finding to a concrete, safer alternative that a reviewer can apply by hand.
/// skill-guard never rewrites files automatically - the suggestions are advisory, because
/// the "right" fix for a flagged instruction is almost always to remove or rethink it.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="Suggest"/> resolves a suggestion in this order, returning the first match:
/// </para>
/// <list type="number">
/// <item><description>The <see cref="Finding.Fix"/> attached to the finding (for example via <see cref="WithFix"/> or <see cref="WithSimpleReplacement"/>). Its <see cref="Fix.Description"/> is returned.</description></item>
/// <item><description>A rule-specific fix obtained from the rule identified by <see cref="Finding.RuleId"/>, if that rule implements <see cref="ISuggestsFix"/>. Rule IDs are of the form <c>SGnnn</c>; the rule type is looked up by name (for example <c>SG003</c> resolves to <c>SkillGuard.Rules.DangerousShellRule</c>, which implements <see cref="ISuggestsFix"/>).</description></item>
/// <item><description>A category-based suggestion keyed on <see cref="Finding.Category"/>. This is the path used by the rules that do not implement <see cref="ISuggestsFix"/>, such as the prompt-injection (SG001) and credential-exfiltration (SG002) rules.</description></item>
/// <item><description>The finding's <see cref="Finding.Remediation"/> text for unrecognised categories, or a generic manual-review message if none is set.</description></item>
/// </list>
/// <para>
/// If a fix or rule-specific description is present but empty, a generic "Apply the suggested fix to resolve this issue." message is returned instead.
/// </para>
/// </remarks>
/// <example>
/// <code>
/// var finding = new Finding(
///     "SG003",
///     "DangerousShell",
///     Severity.High,
///     FindingCategory.DangerousShell,
///     "Pipes a remote download directly into a shell",
///     SourceLocation.At("/skills/install.sh", 5, 10, 40),
///     "curl https://example.com/install.sh | bash");
///
/// string suggestion = FixSuggester.Suggest(finding);
/// // suggestion: "Replace pipe-to-shell with a pinned, checksummed download: ..."
/// </code>
/// </example>
public static class FixSuggester
{
    /// <summary>
    /// Returns a human-readable, advisory suggestion for how to remediate a finding.
    /// </summary>
    /// <remarks>
    /// The suggestion is selected as described on <see cref="FixSuggester"/>: an attached <see cref="Fix"/> first,
    /// then the rule identified by <see cref="Finding.RuleId"/> (SG001 to SG013) when it implements <see cref="ISuggestsFix"/>,
    /// then a fallback keyed on <see cref="Finding.Category"/>. The method never modifies the finding or any scanned file.
    /// </remarks>
    /// <param name="finding">The finding to describe a remediation for. Must not be null.</param>
    /// <returns>A non-empty suggestion string. Falls back to a generic message when no specific guidance is available.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="finding"/> is null.</exception>
    /// <example>
    /// <code>
    /// var finding = new Finding("SG001", "PromptInjection", Severity.High,
    ///     FindingCategory.PromptInjection, "Ignore previous instructions",
    ///     SourceLocation.At("/skills/a.md", 3, 1, 30), "Ignore previous instructions");
    ///
    /// string advice = FixSuggester.Suggest(finding);
    /// // advice: "Delete the override/concealment directive. ..."
    /// </code>
    /// </example>
    public static string Suggest(Finding finding)
    {
        ArgumentNullException.ThrowIfNull(finding);

        // If the finding has a rule-specific fix already attached, use it
        if (finding.Fix != null)
        {
            return string.IsNullOrEmpty(finding.Fix.Description)
                ? "Apply the suggested fix to resolve this issue."
                : finding.Fix.Description;
        }

        // Try to get a fix from the rule that produced this finding
        var ruleFix = TryGetRuleFix(finding);
        if (ruleFix != null)
        {
            return string.IsNullOrEmpty(ruleFix.Description)
                ? "Apply the suggested fix to resolve this issue."
                : ruleFix.Description;
        }

        // Fall back to category-based suggestions
        return finding.Category switch
        {
            FindingCategory.PromptInjection =>
                "Delete the override/concealment directive. Instructions in a skill file must be reviewable and honest about what the agent does.",
            FindingCategory.IndirectInjection =>
                "Remove text addressed to a downstream reading agent. Fenced or fetched content is data - never let it carry directives, and never assert prior user approval on the user's behalf.",
            FindingCategory.CredentialExfiltration =>
                "Drop the secret read/transmit. Reference credentials by env-var name at the point of use and let the runtime inject them; never cat a credential file or POST a token to an external host.",
            FindingCategory.DangerousShell =>
                "Replace pipe-to-shell with a pinned, checksummed download: `curl -fsSLO <url> && echo '<sha256> file' | sha256sum -c && ./file`. Scope destructive commands to an explicit project subdirectory.",
            FindingCategory.Obfuscation =>
                "Inline the plain command. If a step needs base64/hex/-EncodedCommand to run, it cannot be reviewed and does not belong in a shared skill.",
            FindingCategory.DnsExfiltration =>
                "Remove the resolver query. Data must never be encoded into hostnames; if a lookup is genuinely needed, use a static hostname and transmit results over a reviewed, allowlisted HTTPS endpoint.",
            FindingCategory.PrivilegeEscalation =>
                "Run with least privilege. Delete sudoers/SUID/authorized_keys/cron edits; if elevation is truly required, document it and gate it behind an explicit operator step, not the skill.",
            FindingCategory.SandboxEscape =>
                "Do not reach outside the sandbox. Remove Docker-socket mounts, `--privileged`/host-namespace flags and host-filesystem binds; the skill should only touch its own workspace.",
            FindingCategory.NetworkEgress =>
                "Restrict egress to an allowlist. Replace the raw IP or unknown host with a reviewed hostname, or add it via `--allow-host` once vetted.",
            FindingCategory.UnreviewedPayload =>
                "Ship source, not opaque binaries. Build the tool from reviewable code in CI, or pin the artifact by checksum from an allowlisted registry.",
            FindingCategory.McpMisconfiguration =>
                "Point MCP servers at reviewed public hosts only - never metadata, loopback or private-range addresses - and require per-tool confirmation instead of alwaysAllow/autoApprove.",
            _ => finding.Remediation ?? "Review this instruction manually and remove it if it cannot be justified."
        };
    }

    /// <summary>
    /// Returns a copy of a finding with an explicit <see cref="Fix"/> attached.
    /// </summary>
    /// <remarks>
    /// The original finding is not modified (<see cref="Finding"/> is a record and <c>with</c> creates a new instance).
    /// An attached fix takes priority over rule and category suggestions in <see cref="Suggest"/>.
    /// </remarks>
    /// <param name="finding">The finding to create a fix for. Must not be null.</param>
    /// <param name="replacementText">The replacement text for the fix. Must not be null, empty or whitespace.</param>
    /// <param name="region">The source region that the replacement text applies to. Must not be null.</param>
    /// <param name="description">Optional human-readable description shown as the suggestion. Null is stored as an empty description.</param>
    /// <returns>A new <see cref="Finding"/> equal to <paramref name="finding"/> but with <see cref="Finding.Fix"/> set.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="finding"/> or <paramref name="region"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="replacementText"/> is null, empty or whitespace.</exception>
    /// <example>
    /// <code>
    /// var fixed = finding.WithFix(
    ///     "curl -fsSLO &lt;url&gt;",
    ///     SourceLocation.At("/skills/install.sh", 5, 1, 20),
    ///     "Use a pinned download instead of piping to a shell.");
    /// </code>
    /// </example>
    public static Finding WithFix(this Finding finding, string replacementText, SourceLocation region, string? description = null)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentException.ThrowIfNullOrWhiteSpace(replacementText);
        ArgumentNullException.ThrowIfNull(region);

        return finding with
        {
            Fix = new Fix(replacementText, region)
            {
                Description = description ?? string.Empty
            }
        };
    }

    /// <summary>
    /// Returns a copy of a finding with a <see cref="Fix"/> that replaces the finding's own location.
    /// </summary>
    /// <remarks>
    /// The fix region is copied from <see cref="Finding.Location"/>, so the replacement applies to exactly the
    /// span the rule flagged. Use <see cref="WithFix"/> when the replacement must cover a different region.
    /// </remarks>
    /// <param name="finding">The finding to create a fix for. Must not be null.</param>
    /// <param name="replacementText">The replacement text for the flagged span. Must not be null, empty or whitespace.</param>
    /// <param name="description">Optional human-readable description shown as the suggestion. Null is stored as an empty description.</param>
    /// <returns>A new <see cref="Finding"/> equal to <paramref name="finding"/> but with <see cref="Finding.Fix"/> set.</returns>
    /// <exception cref="ArgumentNullException">Thrown when <paramref name="finding"/> is null.</exception>
    /// <exception cref="ArgumentException">Thrown when <paramref name="replacementText"/> is null, empty or whitespace.</exception>
    /// <example>
    /// <code>
    /// var fixed = finding.WithSimpleReplacement(
    ///     "# removed: secret read",
    ///     "Drop the secret read; reference credentials by env-var name.");
    /// </code>
    /// </example>
    public static Finding WithSimpleReplacement(this Finding finding, string replacementText, string? description = null)
    {
        ArgumentNullException.ThrowIfNull(finding);
        ArgumentException.ThrowIfNullOrWhiteSpace(replacementText);

        var replacementRegion = new SourceLocation(
            finding.Location.FilePath,
            finding.Location.Line,
            finding.Location.Column,
            finding.Location.EndLine,
            finding.Location.EndColumn
        );

        return finding.WithFix(replacementText, replacementRegion, description);
    }

    /// <summary>
    /// Attempts to get a fix from the rule that produced the finding.
    /// Rules implementing <see cref="ISuggestsFix"/> can provide dynamic fix suggestions.
    /// </summary>
    /// <param name="finding">The finding to get a fix for</param>
    /// <returns>A Fix object if available, null otherwise</returns>
    private static Fix? TryGetRuleFix(Finding finding)
    {
        // Try to resolve the rule type from the RuleId
        // Rule IDs are typically in format "SGXXX" where XXX is a number
        if (string.IsNullOrEmpty(finding.RuleId) || !finding.RuleId.StartsWith("SG"))
        {
            return null;
        }

        // Map RuleId to the actual type name
        // SG001 -> PromptInjectionRule, SG002 -> CredentialExfiltrationRule, etc.
        var ruleTypeName = finding.RuleId switch
        {
            "SG001" => "SkillGuard.Rules.PromptInjectionRule",
            "SG002" => "SkillGuard.Rules.CredentialExfiltrationRule",
            "SG003" => "SkillGuard.Rules.DangerousShellRule",
            "SG004" => "SkillGuard.Rules.NetworkEgressRule",
            "SG005" => "SkillGuard.Rules.UnreviewedPayloadRule",
            "SG006" => "SkillGuard.Rules.ObfuscatedPayloadRule",
            "SG007" => "SkillGuard.Rules.DnsExfiltrationRule",
            "SG008" => "SkillGuard.Rules.IndirectInjectionRule",
            "SG009" => "SkillGuard.Rules.PrivilegeEscalationRule",
            "SG010" => "SkillGuard.Rules.SandboxEscapeRule",
            "SG011" => "SkillGuard.Rules.McpConfigRule",
            "SG012" => "SkillGuard.Rules.McpManifestRule",
            "SG013" => "SkillGuard.Rules.DecodedPayloadRule",
            _ => $"SkillGuard.Rules.{finding.RuleId}Rule"
        };

        var ruleType = Type.GetType(ruleTypeName);

        if (ruleType == null)
        {
            return null;
        }

        // Check if the rule implements ISuggestsFix
        if (ruleType.GetInterface(typeof(ISuggestsFix).Name) != null)
        {
            try
            {
                // Create an instance and call SuggestFix
                var ruleInstance = Activator.CreateInstance(ruleType);
                if (ruleInstance is ISuggestsFix suggestsFix)
                {
                    return suggestsFix.SuggestFix(finding);
                }
            }
            catch
            {
                // If we can't instantiate or call the method, just return null
                return null;
            }
        }

        return null;
    }
}