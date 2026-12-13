using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

/// <summary>
/// Thinnest possible adapter between the packet router and <see cref="UdpDirectRelay"/>.
///
/// This type used to carry its own active-flow map, its own target factory and its
/// own owner-validity check, all three of which duplicated state that already lived
/// in the relay or in <see cref="FlowProcessAttributor"/>. They could disagree after
/// a configuration reload: the relay would evict a target while this map still
/// reported the flow as active. Nothing here owns state now; every call forwards to
/// the relay, and the two remaining responsibilities are the ones that genuinely
/// belong to the adapter: log throttling and the new-flow log line.
/// </summary>
internal sealed class WinDivertUdpRelay : IDisposable
{
    private readonly UdpDirectRelay _relay;
    private readonly WinDivertPacketInjector _injector;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly DetailedLoggingState _detailedLogging;
    private readonly ConcurrentDictionary<string, long> _throttledLogTimes = new();
    private bool _disposed;

    public WinDivertUdpRelay(
        FlowProcessAttributor attributor,
        WinDivertPacketInjector injector,
        Action<string> log,
        TrafficCounter trafficCounter,
        PacketWakeSignal packetWakeSignal,
        TimeProvider timeProvider,
        bool detailedLogging,
        DetailedLoggingState? detailedLoggingState = null,
        Action<string>? warningLog = null,
        ConnectionRegistry? connectionRegistry = null)
    {
        _injector = injector;
        _log = log;
        _warningLog = warningLog ?? log;
        _detailedLogging = detailedLoggingState ?? new DetailedLoggingState(detailedLogging);
        _relay = new UdpDirectRelay(
            log,
            detailedLogging,
            trafficCounter,
            packetWakeSignal,
            timeProvider,
            _detailedLogging,
            _warningLog,
            connectionRegistry);
        _relay.SetResponseInjector(InjectResponse);
        _relay.SetErrorInjector(InjectError);
        _relay.SetResponseValidator(attributor.IsOwnerCurrent);
        _relay.SetOutboundBypass(static _ => { }, static _ => { });
    }

    public void Start(CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        _relay.Start(cancellationToken);
    }

    public bool TryHandlePacket(
        in CapturedPacketInfo packet,
        UdpRelayKey key,
        DirectRelayTarget target,
        ReadOnlySpan<byte> payload,
        ProcessInfo process,
        string? matchedPattern,
        long captureTimestamp,
        long processResolvedTimestamp,
        long targetReadyTimestamp,
        out bool createdFlow)
    {
        createdFlow = false;
        if (packet.InterfaceIndex == 0)
        {
            LogThrottled(
                "unresolved-interface",
                $"WinDivert UDP relay dropped unresolved-interface flow for " +
                $"{packet.SourceAddress}:{packet.SourcePort} -> {packet.DestinationAddress}:{packet.DestinationPort}.");
            return false;
        }

        if (!_relay.TrySubmit(
                key,
                target,
                payload.ToArray(),
                packet.DestinationAddress,
                packet.DestinationPort,
                out var failureReason,
                out var retryable,
                out createdFlow))
        {
            // The relay already dropped the target record on a non-retryable
            // failure. A retryable one is a saturated send queue: keep the flow on
            // exactly one path by marking it bypassed so later datagrams are never
            // split between relayed and direct delivery.
            _relay.Remove(key);
            if (retryable)
            {
                _relay.MarkBypassedFlow(key);
            }

            LogThrottled(
                "submit-failure",
                $"WinDivert UDP relay rejected packet for " +
                $"{packet.SourceAddress}:{packet.SourcePort} -> {packet.DestinationAddress}:{packet.DestinationPort}: " +
                $"{failureReason}");
            return false;
        }

        // Timestamp the moment the relay accepted the datagram, so submitMs is the
        // real submission cost rather than a constant zero measured before the call.
        var submittedTimestamp = Stopwatch.GetTimestamp();
        if (createdFlow)
        {
            _log(
                $"APP UDP CONNECT pid={process.ProcessId} local={packet.SourceAddress}:{packet.SourcePort} " +
                $"target={packet.DestinationAddress}:{packet.DestinationPort} payloadBytes={payload.Length} " +
                $"pattern={matchedPattern}");
            if (_detailedLogging.Enabled)
            {
                _log(
                    $"UDP relay timing resolveMs={Stopwatch.GetElapsedTime(captureTimestamp, processResolvedTimestamp).TotalMilliseconds:F2} " +
                    $"targetMs={Stopwatch.GetElapsedTime(processResolvedTimestamp, targetReadyTimestamp).TotalMilliseconds:F2} " +
                    $"submitMs={Stopwatch.GetElapsedTime(targetReadyTimestamp, submittedTimestamp).TotalMilliseconds:F2} " +
                    $"totalMs={Stopwatch.GetElapsedTime(captureTimestamp, submittedTimestamp).TotalMilliseconds:F2}");
            }
        }

        return true;
    }

    public bool HasTarget(UdpRelayKey key)
    {
        return _relay.TryGetTarget(key, out _);
    }

    public bool IsRelayOutboundFlow(UdpRelayKey key)
    {
        return _relay.IsRelayOutboundFlow(key);
    }

    public bool IsRelayOutboundLocalEndpoint(IPAddress localAddress, ushort localPort)
    {
        return _relay.IsRelayOutboundLocalEndpoint(localAddress, localPort);
    }

    public bool IsBypassedFlow(UdpRelayKey key)
    {
        return _relay.IsBypassedFlow(key);
    }

    public void ApplyConfiguration(AppConfiguration configuration)
    {
        _relay.ApplyConfiguration(configuration);
    }

    public void Remove(UdpRelayKey key)
    {
        _relay.Remove(key);
    }

    private bool InjectResponse(
        DirectRelayTarget target,
        IPEndPoint remoteEndPoint,
        ReadOnlyMemory<byte> payload)
    {
        return _injector.InjectUdpResponse(target, remoteEndPoint, payload);
    }

    private void InjectError(
        DirectRelayTarget target,
        IPEndPoint remoteEndPoint,
        ReadOnlyMemory<byte> originalPayload,
        SocketError socketError)
    {
        _injector.InjectUdpError(target, remoteEndPoint, originalPayload, socketError);
    }

    private void LogThrottled(string category, string message)
    {
        var now = Environment.TickCount64;
        if (_throttledLogTimes.TryGetValue(category, out var last) && now - last < 5000)
        {
            return;
        }

        _throttledLogTimes[category] = now;
        _warningLog(message);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _relay.Dispose();
    }
}
