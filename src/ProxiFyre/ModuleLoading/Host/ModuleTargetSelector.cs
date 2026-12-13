namespace ProxiFyre;

/// <summary>
/// Chooses which process to inject. Selection is ranked by how likely a thread
/// is to pump messages, then by process id for determinism. Choosing a
/// higher-pid process over the lowest-pid one is allowed but always logged,
/// because a stale lower-pid instance is a common operator surprise.
/// </summary>
internal static class ModuleTargetSelector
{
    /// <summary>
    /// Returns the explicit target when one was supplied; otherwise resolves the
    /// configured process name to one candidate.
    /// </summary>
    public static ModuleTargetProcess Resolve(
        ModuleTargetProcess? explicitTarget,
        string configuredProcessName,
        IReadOnlyList<ModuleTargetProcess> candidates,
        Action<string>? warningLog = null)
    {
        if (explicitTarget is not null)
        {
            return explicitTarget;
        }

        if (candidates.Count == 0)
        {
            var processName = AppConfiguration.NormalizeCoreProcessName(configuredProcessName);
            throw new InvalidOperationException($"未找到模组目标进程：{processName}");
        }

        return SelectPreferred(candidates, ModuleTargetLocator.GetHookTargetSummary, warningLog);
    }

    /// <summary>
    /// Ranks candidates and returns the best one. Internal logic is separated
    /// from process discovery so a test can supply summaries directly.
    /// </summary>
    public static ModuleTargetProcess SelectPreferred(
        IReadOnlyList<ModuleTargetProcess> candidates,
        Func<int, HookTargetSummary> summaryProvider,
        Action<string>? warningLog = null)
    {
        ArgumentNullException.ThrowIfNull(candidates);
        ArgumentNullException.ThrowIfNull(summaryProvider);

        if (candidates.Count == 0)
        {
            throw new ArgumentException("At least one candidate is required.", nameof(candidates));
        }

        var ranked = candidates
            .Select(candidate => new ModuleTargetCandidate(candidate, summaryProvider(candidate.ProcessId)))
            .OrderBy(candidate => candidate.Summary.Rank)
            .ThenBy(candidate => candidate.Target.ProcessId)
            .ToArray();

        var selected = ranked[0];

        // The minimum pid is reported, not the first candidate, because the
        // caller's locator may return processes in any order.
        var minimumPid = candidates.Min(candidate => candidate.ProcessId);
        if (selected.Target.ProcessId != minimumPid)
        {
            var minimumSummary = ranked.First(candidate => candidate.Target.ProcessId == minimumPid).Summary;
            warningLog?.Invoke(
                $"Selected hookable module target instead of minimum pid: skipped pid={minimumPid} ({minimumSummary.Description}); " +
                $"selected pid={selected.Target.ProcessId} ({selected.Summary.Description}).");
        }

        return selected.Target;
    }

    private readonly record struct ModuleTargetCandidate(ModuleTargetProcess Target, HookTargetSummary Summary);
}
