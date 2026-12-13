using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;

namespace ProxiFyre;

internal readonly record struct WinDivertFlowKey(
    byte Protocol,
    IPAddress LocalAddress,
    ushort LocalPort,
    IPAddress RemoteAddress,
    ushort RemotePort)
{
    public static WinDivertFlowKey FromPacket(PacketView packet)
    {
        return new WinDivertFlowKey(
            packet.Protocol,
            NetworkAddress.Normalize(packet.SourceAddress),
            packet.SourcePort,
            NetworkAddress.Normalize(packet.DestinationAddress),
            packet.DestinationPort);
    }

    public static WinDivertFlowKey FromAddress(WinDivertAddress address)
    {
        return new WinDivertFlowKey(
            address.Protocol,
            NetworkAddress.Normalize(address.LocalAddress),
            address.LocalPort,
            NetworkAddress.Normalize(address.RemoteAddress),
            address.RemotePort);
    }
}

/// <summary>
/// Tracks which process owns each outbound flow, using the WinDivert FLOW layer.
///
/// A NETWORK-layer packet carries no process id; the FLOW layer supplies one when a
/// flow is established. This tracker is the accelerator on top of the Windows owner
/// table: it resolves the process at flow-creation time, which is the only moment
/// the mapping is unambiguous, and the owner table remains the fallback for flows
/// whose event was missed.
///
/// Two defects from the previous implementation are fixed here. A late DELETED event
/// used to remove whatever flow currently occupied the same 5-tuple, so a rapid
/// reconnect lost its owner; removal is now conditional on the endpoint id matching.
/// And every event used to force a full process-table refresh; the cache is consulted
/// first and only a miss escalates.
/// </summary>
internal sealed class WinDivertFlowTracker : IDisposable
{
    private const int MaxTrackedFlows = 32768;
    private const int MaxEvictionsPerSweep = 4096;
    private static readonly TimeSpan StaleFlowAge = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan FlowLimitWarningInterval = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<WinDivertFlowKey, FlowOwner> _flows = new();
    private readonly ProcessLookup _processLookup;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly bool _allowInProcessOpen;
    private readonly CancellationTokenSource _cts = new();
    private WinDivertHandle? _handle;
    private Task? _loopTask;
    private long _lastFlowLimitWarningTick;
    private bool _disposed;

    public WinDivertFlowTracker(
        ProcessLookup processLookup,
        Action<string> log,
        WinDivertHandle? handle = null,
        Action<string>? warningLog = null,
        bool allowInProcessOpen = true)
    {
        _processLookup = processLookup;
        _log = log;
        _warningLog = warningLog ?? log;
        _handle = handle;
        _allowInProcessOpen = allowInProcessOpen;
    }

    public bool IsAvailable => _handle is not null;

    /// <summary>The number of tracked flows; exposed for diagnostics.</summary>
    public int TrackedFlowCount => _flows.Count;

    public static WinDivertHandle OpenHandle(Action<string>? warningLog = null)
    {
        return WinDivertProfile.OpenFlowHandle(warningLog);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        if (_loopTask is not null)
        {
            return;
        }

        if (_handle is null && !_allowInProcessOpen)
        {
            // The module receives a brokered flow handle from the UI. Opening a second
            // one in-process would silently double the flow events and split the
            // ownership map in two, so a missing handle means "no FLOW acceleration"
            // and the owner table is used alone.
            _warningLog(
                "WinDivert flow tracker has no brokered handle and in-process opening is disabled; " +
                "process attribution will use the Windows owner table only.");
            return;
        }

        try
        {
            _handle ??= OpenHandle(_warningLog);
            _loopTask = Task.Factory.StartNew(
                () => ReceiveLoop(_cts.Token),
                _cts.Token,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
            _log("WinDivert flow tracker started.");
        }
        catch (Exception ex) when (ex is Win32Exception or FileNotFoundException or DllNotFoundException)
        {
            _handle?.Dispose();
            _handle = null;
            _warningLog(
                $"WinDivert flow tracker is unavailable; process-table fallback will be used: {ex.Message}");
        }
    }

    public bool TryGetProcessId(PacketView packet, out uint processId)
    {
        return TryGetProcessId(WinDivertFlowKey.FromPacket(packet), out processId);
    }

    public bool TryGetProcessId(WinDivertFlowKey key, out uint processId)
    {
        processId = 0;
        if (!_flows.TryGetValue(key, out var owner))
        {
            return false;
        }

        if (owner.Ambiguous)
        {
            return false;
        }

        if (owner.ProcessId == (uint)Environment.ProcessId)
        {
            processId = owner.ProcessId;
            return true;
        }

        var process = _processLookup.GetProcessInfo((int)owner.ProcessId);
        if (process is null
            || (owner.ProcessStartTimeUtcTicks != 0
                && process.StartTimeUtcTicks != owner.ProcessStartTimeUtcTicks))
        {
            _flows.TryRemove(new KeyValuePair<WinDivertFlowKey, FlowOwner>(key, owner));
            return false;
        }

        processId = (uint)owner.ProcessId;
        return true;
    }

    /// <summary>
    /// Applies one FLOW-layer event.
    ///
    /// Kept separate from the receive loop so a test can drive the lifecycle directly
    /// from a constructed <see cref="WinDivertAddress"/> without a driver handle.
    /// </summary>
    internal void HandleFlowEvent(in WinDivertAddress address)
    {
        if (address.Layer != WinDivertLayer.Flow
            || !address.IsOutbound
            || address.Protocol is not (PacketView.ProtocolTcp or PacketView.ProtocolUdp))
        {
            return;
        }

        var key = WinDivertFlowKey.FromAddress(address);
        switch (address.Event)
        {
            case WinDivertEvent.FlowEstablished:
                TrackFlow(key, address.ProcessId, address.EndpointId, address.Timestamp);
                break;

            case WinDivertEvent.FlowDeleted:
                RemoveFlow(key, address.EndpointId);
                break;
        }
    }

    private void ReceiveLoop(CancellationToken cancellationToken)
    {
        var handle = _handle!;
        var buffer = new byte[64];
        var consecutiveReceiveFailures = 0;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (!WinDivertNative.TryReceive(
                        handle,
                        buffer,
                        out _,
                        out var address,
                        out var error))
                {
                    if (cancellationToken.IsCancellationRequested
                        || error is WinDivertNative.ErrorNoData or WinDivertNative.ErrorOperationAborted)
                    {
                        return;
                    }

                    consecutiveReceiveFailures++;
                    _warningLog(
                        $"WinDivert flow receive failed ({consecutiveReceiveFailures}): " +
                        $"{WinDivertErrorCatalog.SymbolFor(error)}: {new Win32Exception(error).Message}");
                    if (consecutiveReceiveFailures >= 50)
                    {
                        throw new IOException(
                            $"WinDivert flow capture failed {consecutiveReceiveFailures} consecutive times; " +
                            "process attribution falls back to the Windows owner table from now on. " +
                            $"Last error: {WinDivertErrorCatalog.SymbolFor(error)} ({new Win32Exception(error).Message}).");
                    }

                    Thread.Sleep(10);
                    continue;
                }

                consecutiveReceiveFailures = 0;
                HandleFlowEvent(address);
            }
        }
        finally
        {
            // Flow capture is a best-effort attribution source. Report that it
            // is gone; the router's IP Helper fallback remains valid.
            if (!cancellationToken.IsCancellationRequested)
            {
                _warningLog(
                    "WinDivert flow tracker loop ended without a cancellation request; " +
                    "process attribution now relies on the Windows owner table.");
            }
        }
    }

    private void TrackFlow(
        WinDivertFlowKey key,
        uint processId,
        ulong endpointId,
        long eventTimestamp)
    {
        if (processId == 0)
        {
            return;
        }

        if (_flows.Count >= MaxTrackedFlows && !_flows.ContainsKey(key))
        {
            EvictStaleFlows();
            if (_flows.Count >= MaxTrackedFlows)
            {
                LogFlowLimitWarning();
                return;
            }
        }

        if (processId == (uint)Environment.ProcessId)
        {
            MergeOwner(key, processId, processStartTimeUtcTicks: 0, endpointId);
            return;
        }

        // The process cache is consulted first: FLOW events arrive in bursts at
        // connection time, and a forced table refresh per event was both slow and
        // pointless when the process was resolved a moment earlier.
        var process = _processLookup.GetProcessInfo((int)processId);
        if (process is null || process.StartTimeUtcTicks == 0)
        {
            process = _processLookup.GetProcessInfo((int)processId, forceRefresh: true);
        }

        if (process is null || process.StartTimeUtcTicks == 0)
        {
            return;
        }

        if (eventTimestamp > 0)
        {
            var eventTime = GetEventTimeUtc(eventTimestamp);
            if (eventTime is null)
            {
                return;
            }

            // A process that started well after the flow was created cannot own it: the
            // pid was recycled between the event and this lookup.
            if (process.StartTimeUtcTicks > eventTime.Value.AddSeconds(2).Ticks)
            {
                return;
            }
        }

        MergeOwner(key, processId, process.StartTimeUtcTicks, endpointId);
    }

    private void MergeOwner(
        WinDivertFlowKey key,
        uint processId,
        long processStartTimeUtcTicks,
        ulong endpointId)
    {
        var now = Environment.TickCount64;
        while (true)
        {
            if (_flows.TryGetValue(key, out var existing))
            {
                if (existing.Ambiguous)
                {
                    return;
                }

                var sameProcess = existing.ProcessId == processId;
                var sameStartTime = existing.ProcessStartTimeUtcTicks == 0
                    || processStartTimeUtcTicks == 0
                    || existing.ProcessStartTimeUtcTicks == processStartTimeUtcTicks;
                var sameEndpoint = endpointId != 0
                    && existing.EndpointId != 0
                    && existing.EndpointId == endpointId;

                if (sameProcess && (sameStartTime || sameEndpoint))
                {
                    // Same owner: refresh the endpoint id and the last-seen tick without
                    // replacing the start time, which is the value the pid-reuse check
                    // depends on.
                    var refreshed = existing with
                    {
                        EndpointId = endpointId != 0 ? endpointId : existing.EndpointId,
                        LastUpdatedTick = now
                    };
                    if (_flows.TryUpdate(key, refreshed, existing))
                    {
                        return;
                    }

                    continue;
                }

                if (sameEndpoint)
                {
                    return;
                }

                var updated = existing with { Ambiguous = true, LastUpdatedTick = now };
                if (_flows.TryUpdate(key, updated, existing))
                {
                    _warningLog(
                        $"WinDivert flow ownership is ambiguous for {key}: pid={existing.ProcessId} " +
                        $"versus pid={processId}; falling back to the Windows owner table for this flow.");
                    return;
                }

                continue;
            }

            var owner = new FlowOwner(
                processId,
                processStartTimeUtcTicks,
                endpointId,
                now,
                Ambiguous: false);
            if (_flows.TryAdd(key, owner))
            {
                return;
            }
        }
    }

    /// <summary>
    /// Removes a flow on a DELETED event, but only when the event belongs to the same
    /// endpoint instance that is currently tracked.
    ///
    /// Without the endpoint-id check, a DELETED for an earlier connection on the same
    /// 5-tuple would evict the owner of a newer connection that reused the tuple,
    /// which is exactly what a rapid reconnect produces.
    /// </summary>
    private void RemoveFlow(WinDivertFlowKey key, ulong endpointId)
    {
        if (!_flows.TryGetValue(key, out var existing))
        {
            return;
        }

        if (endpointId != 0 && existing.EndpointId != 0 && existing.EndpointId != endpointId)
        {
            return;
        }

        _flows.TryRemove(new KeyValuePair<WinDivertFlowKey, FlowOwner>(key, existing));
    }

    /// <summary>
    /// Drops flows that are old enough to be stale or whose owner process is gone.
    ///
    /// Reaching the cap used to make every new association fail forever; a sweep makes
    /// the cap recoverable instead of terminal.
    /// </summary>
    private void EvictStaleFlows()
    {
        var now = Environment.TickCount64;
        var staleAgeMilliseconds = (long)StaleFlowAge.TotalMilliseconds;
        var evicted = 0;
        foreach (var pair in _flows)
        {
            if (evicted >= MaxEvictionsPerSweep)
            {
                return;
            }

            var owner = pair.Value;
            var stale = now - owner.LastUpdatedTick > staleAgeMilliseconds;
            if (!stale && owner.ProcessId != 0 && owner.ProcessId != (uint)Environment.ProcessId)
            {
                stale = _processLookup.GetProcessInfo((int)owner.ProcessId) is null;
            }

            if (!stale)
            {
                continue;
            }

            if (_flows.TryRemove(new KeyValuePair<WinDivertFlowKey, FlowOwner>(pair.Key, owner)))
            {
                evicted++;
            }
        }

        if (evicted > 0)
        {
            _log($"WinDivert flow tracker evicted {evicted} stale flow entries.");
        }
    }

    private void LogFlowLimitWarning()
    {
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastFlowLimitWarningTick);
        if (now - last < (long)FlowLimitWarningInterval.TotalMilliseconds)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastFlowLimitWarningTick, now, last) != last)
        {
            return;
        }

        _warningLog(
            $"WinDivert flow tracker limit reached ({MaxTrackedFlows}) after a stale-entry sweep; " +
            "new process associations are ignored and attribution falls back to the Windows owner table.");
    }

    private static DateTimeOffset? GetEventTimeUtc(long eventTimestamp)
    {
        if (eventTimestamp <= 0 || Stopwatch.Frequency <= 0)
        {
            return null;
        }

        var elapsedSeconds =
            (eventTimestamp - Stopwatch.GetTimestamp()) / (double)Stopwatch.Frequency;
        return DateTimeOffset.UtcNow.AddSeconds(elapsedSeconds);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        if (_handle is not null)
        {
            WinDivertNative.ShutdownReceive(_handle);
        }

        try
        {
            _loopTask?.Wait(TimeSpan.FromSeconds(2));
        }
        catch (AggregateException ex)
        {
            _warningLog(
                $"WinDivert flow tracker task ended with an error during dispose: " +
                $"{ex.GetBaseException().GetType().Name}: {ex.GetBaseException().Message}");
        }

        _handle?.Dispose();
        _handle = null;
        _cts.Dispose();
        _flows.Clear();
    }

    /// <summary>
    /// One tracked flow owner.
    ///
    /// <paramref name="EndpointId"/> is the driver's per-flow instance identity;
    /// <paramref name="LastUpdatedTick"/> is an <see cref="Environment.TickCount64"/>
    /// value used only for staleness.
    /// </summary>
    private sealed record FlowOwner(
        uint ProcessId,
        long ProcessStartTimeUtcTicks,
        ulong EndpointId,
        long LastUpdatedTick,
        bool Ambiguous);
}
