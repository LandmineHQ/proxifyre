namespace ProxiFyre;

/// <summary>
/// How one captured packet was attributed to a process.
///
/// The three outcomes are operationally different and must not be conflated. A
/// <see cref="Matched"/> packet has an owner that may match a rule. A
/// <see cref="RelayProcess"/> packet belongs to this relay's own sockets and must
/// pass through silently: logging a warning for it would fill the log with the
/// relay's own traffic. <see cref="Unavailable"/> means the owner is genuinely
/// unknown, which is the only case worth a warning.
/// </summary>
internal enum ProcessAttributionKind
{
    Matched,

    RelayProcess,

    Unavailable
}

internal readonly record struct ProcessAttributionResult(
    ProcessAttributionKind Kind,
    uint ProcessId,
    ProcessInfo? Process)
{
    public static readonly ProcessAttributionResult Unavailable = new(ProcessAttributionKind.Unavailable, 0, null);
}

/// <summary>
/// Resolves which process sent a captured packet.
///
/// This is the single place that owns the two-tier lookup: the WinDivert FLOW cache
/// first, then the Windows owner table. The previous implementation had that logic
/// split between the packet router and the UDP relay, with each copy deciding
/// separately whether a self-owned packet deserved a warning. Centralizing it makes
/// the self-exclusion rule uniform and keeps the hot path to one call.
/// </summary>
internal sealed class FlowProcessAttributor
{
    private readonly WinDivertFlowTracker? _flowTracker;
    private readonly ProcessLookup _processLookup;
    private readonly DynamicAppConfiguration _configuration;
    private readonly uint _relayProcessId;

    public FlowProcessAttributor(
        WinDivertFlowTracker? flowTracker,
        ProcessLookup processLookup,
        DynamicAppConfiguration configuration)
    {
        _flowTracker = flowTracker;
        _processLookup = processLookup;
        _configuration = configuration;
        _relayProcessId = (uint)Environment.ProcessId;
    }

    public uint RelayProcessId => _relayProcessId;

    public ProcessAttributionResult Resolve(in CapturedPacketInfo packet)
    {
        if (_flowTracker is not null
            && _flowTracker.TryGetProcessId(packet.FlowKey, out var flowProcessId))
        {
            var flowResult = BuildResult(flowProcessId);
            if (flowResult.Kind != ProcessAttributionKind.Unavailable)
            {
                return flowResult;
            }
        }

        var found = packet.IsTcp
            ? _processLookup.TryGetTcpOwnerPid(
                new TcpSessionKey(
                    packet.SourceAddress,
                    packet.DestinationAddress,
                    packet.SourcePort,
                    packet.DestinationPort),
                forceRefresh: packet.IsInitialSyn,
                out var ownerPid)
            : _processLookup.TryGetUdpOwnerPid(
                packet.UdpEndpoint,
                forceRefresh: false,
                out ownerPid);
        if (!found || ownerPid <= 0)
        {
            return ProcessAttributionResult.Unavailable;
        }

        return BuildResult((uint)ownerPid);
    }

    /// <summary>
    /// Reports whether the process behind <paramref name="target"/> is still the same
    /// process, still alive, and still matched by the current rules.
    ///
    /// A relay connection and a relay UDP socket both outlive the check that created
    /// them, so this runs on every response. It is the only definition of "the owner
    /// is still valid": the packet router and the UDP relay used to carry separate
    /// copies that could disagree after a configuration reload.
    /// </summary>
    public bool IsOwnerCurrent(DirectRelayTarget target)
    {
        if (target.ProcessId <= 0)
        {
            return false;
        }

        var process = _processLookup.GetProcessInfo(target.ProcessId);
        if (process is null)
        {
            return false;
        }

        if (!string.IsNullOrEmpty(target.ProcessName)
            && !process.Name.Equals(target.ProcessName, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(target.ProcessPath)
            && !process.Path.Equals(target.ProcessPath, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (!_processLookup.ValidateProcessIdentity(target.ProcessId, target.ProcessStartTimeUtcTicks))
        {
            return false;
        }

        return _configuration.Current.TryGetMatchingPattern(process, out _, out _);
    }

    private ProcessAttributionResult BuildResult(uint processId)
    {
        if (processId == _relayProcessId)
        {
            return new ProcessAttributionResult(ProcessAttributionKind.RelayProcess, processId, null);
        }

        var process = _processLookup.GetProcessInfo((int)processId);
        return process is null
            ? ProcessAttributionResult.Unavailable
            : new ProcessAttributionResult(ProcessAttributionKind.Matched, processId, process);
    }
}
