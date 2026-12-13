using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ProxiFyre;

internal readonly record struct TcpSegment(
    uint SequenceNumber,
    uint AcknowledgmentNumber,
    byte Flags,
    ushort Window,
    ushort UrgentPointer,
    ReadOnlyMemory<byte> Payload,
    ReadOnlyMemory<byte> Options)
{
    public int SequenceLength => Payload.Length
        + (((Flags & PacketView.TcpFlagSyn) != 0) ? 1 : 0)
        + (((Flags & PacketView.TcpFlagFin) != 0) ? 1 : 0);
}

internal sealed partial class TcpDirectRelay : IDisposable
{
    private const int MaxTcpPayload = 1400;
    private const int MaxBufferedClientBytes = ushort.MaxValue;
    private const int MaxOutOfOrderBytes = ushort.MaxValue;
    private static readonly TimeSpan InitialRetransmissionTimeout = TimeSpan.FromMilliseconds(600);
    private static readonly TimeSpan MaxRetransmissionTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
    private static readonly TimeSpan IdleTimeout = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan MaintenanceInterval = TimeSpan.FromMilliseconds(200);
    private static readonly TimeSpan BypassFlowTtl = TimeSpan.FromSeconds(30);

    private readonly ConcurrentDictionary<TcpRelayKey, TcpRelayConnection> _connections = new();
    private readonly ConcurrentDictionary<TcpRelayKey, byte> _relayOutboundFlows = new();
    private readonly ConcurrentDictionary<RelayOwnedTcpEndpoint, int> _relayOutboundLocalEndpoints = new();
    private readonly ConcurrentDictionary<TcpRelayKey, DateTimeOffset> _bypassedFlows = new();
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly DetailedLoggingState _detailedLogging;
    private readonly TrafficCounter _trafficCounter;
    private readonly PacketWakeSignal? _packetWakeSignal;
    private readonly TimeProvider _timeProvider;
    private ConnectionRegistry? _connectionRegistry;
    private CancellationToken _cancellationToken;
    private Task? _maintenanceTask;
    private Func<DirectRelayTarget, TcpSegment, bool>? _packetInjector;
    private Action<RelayOutboundFlow>? _outboundBypassRegister;
    private Action<RelayOutboundFlow>? _outboundBypassUnregister;

    public TcpDirectRelay(
        Action<string>? log = null,
        bool detailedLogging = false,
        TrafficCounter? trafficCounter = null,
        PacketWakeSignal? packetWakeSignal = null,
        TimeProvider? timeProvider = null,
        DetailedLoggingState? detailedLoggingState = null,
        Action<string>? warningLog = null,
        ConnectionRegistry? connectionRegistry = null)
    {
        _log = log ?? Console.WriteLine;
        _warningLog = warningLog ?? _log;
        _detailedLogging = detailedLoggingState ?? new DetailedLoggingState(detailedLogging);
        _trafficCounter = trafficCounter ?? new TrafficCounter();
        _packetWakeSignal = packetWakeSignal;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _connectionRegistry = connectionRegistry;
    }

    /// <summary>
    /// Optional connection registry. When absent the relay behaves exactly as
    /// before and no per-connection telemetry is produced.
    /// </summary>
    public ConnectionRegistry? ConnectionRegistry
    {
        get => _connectionRegistry;
        set => _connectionRegistry = value;
    }

    public void SetPacketInjector(Func<DirectRelayTarget, TcpSegment, bool> packetInjector)
    {
        _packetInjector = packetInjector;
    }

    public void SetOutboundBypass(
        Action<RelayOutboundFlow> register,
        Action<RelayOutboundFlow> unregister)
    {
        _outboundBypassRegister = register;
        _outboundBypassUnregister = unregister;
    }

    public void Start(CancellationToken cancellationToken)
    {
        _cancellationToken = cancellationToken;
        _maintenanceTask = Task.Run(() => MaintenanceLoopAsync(cancellationToken), cancellationToken);
        LogDetail("Local direct TCP relay uses packet injection; no local TCP listener is opened.");
    }

    public TcpRelayConnection RegisterSyn(
        TcpRelayKey flowKey,
        TcpClientKey clientKey,
        DirectRelayTarget target,
        uint clientSequenceNumber,
        ushort clientWindow,
        CancellationToken cancellationToken,
        ushort clientMss = 536,
        uint? remoteInitialSequenceOverride = null)
    {
        if (_connections.TryGetValue(flowKey, out var existingConnection))
        {
            existingConnection.MarkSynRetransmitted();
            return existingConnection;
        }

        var connection = new TcpRelayConnection(
            flowKey,
            clientKey,
            target,
            clientSequenceNumber,
            clientWindow,
            clientMss,
            remoteInitialSequenceOverride ?? CreateInitialSequence(),
            _trafficCounter,
            _packetWakeSignal,
            _packetInjector,
            RegisterOutboundFlow,
            UnregisterOutboundFlow,
            _remove: Remove,
            LogDetail,
            _warningLog,
            _log,
            _timeProvider,
            cancellationToken,
            _connectionRegistry);

        if (!_connections.TryAdd(flowKey, connection))
        {
            connection.DisposeWithoutRemoving();
            if (_connections.TryGetValue(flowKey, out var existing))
            {
                existing.MarkSynRetransmitted();
                return existing;
            }
        }

        _ = connection.StartAsync();
        return connection;
    }

    public bool TryGetConnection(TcpRelayKey flowKey, out TcpRelayConnection connection)
    {
        return _connections.TryGetValue(flowKey, out connection!);
    }

    public bool IsRelayOutboundFlow(TcpRelayKey flowKey)
    {
        if (_relayOutboundFlows.ContainsKey(flowKey))
        {
            return true;
        }

        // A socket bound to a wildcard local address produces one registered flow per
        // concrete local address. The captured packet always has a concrete address,
        // so the wildcard variant has to be probed as well.
        var wildcardAddress = flowKey.ClientAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any
            : IPAddress.IPv6Any;
        return _relayOutboundFlows.ContainsKey(new TcpRelayKey(
            flowKey.InterfaceIndex,
            flowKey.SubInterfaceIndex,
            wildcardAddress,
            flowKey.RemoteAddress,
            flowKey.ClientPort,
            flowKey.RemotePort));
    }

    public bool IsRelayOutboundLocalEndpoint(IPAddress localAddress, ushort localPort)
    {
        localAddress = NetworkAddress.Normalize(localAddress);
        if (_relayOutboundLocalEndpoints.ContainsKey(
                new RelayOwnedTcpEndpoint(localAddress, localPort)))
        {
            return true;
        }

        var wildcard = localAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any
            : IPAddress.IPv6Any;
        return _relayOutboundLocalEndpoints.ContainsKey(
            new RelayOwnedTcpEndpoint(wildcard, localPort));
    }

    public int ConnectionCount => _connections.Count;

    public void MarkBypassedFlow(TcpRelayKey flowKey)
    {
        _bypassedFlows[flowKey] = _timeProvider.GetUtcNow();
    }

    public bool IsBypassedFlow(TcpRelayKey flowKey)
    {
        if (!_bypassedFlows.TryGetValue(flowKey, out var markedAt))
        {
            return false;
        }

        if (_timeProvider.GetUtcNow() - markedAt <= BypassFlowTtl)
        {
            return true;
        }

        _bypassedFlows.TryRemove(flowKey, out _);
        return false;
    }

    public void ApplyConfiguration(AppConfiguration configuration)
    {
        foreach (var connection in _connections.Values.ToArray())
        {
            var process = new ProcessInfo(
                connection.Target.ProcessId,
                connection.Target.ProcessName,
                connection.Target.ProcessPath,
                connection.Target.ProcessStartTimeUtcTicks);
            if (!configuration.TryGetMatchingPattern(process, out _, out _))
            {
                Remove(connection);
            }
        }
    }

    public void Remove(TcpRelayConnection connection)
    {
        if (_connections.TryGetValue(connection.FlowKey, out var current)
            && ReferenceEquals(current, connection)
            && _connections.TryRemove(
                new KeyValuePair<TcpRelayKey, TcpRelayConnection>(connection.FlowKey, connection)))
        {
            connection.Dispose();
        }
    }

    private void RegisterOutboundFlow(RelayOutboundFlow flow)
    {
        if (flow.LocalPort != 0)
        {
            _relayOutboundLocalEndpoints.AddOrUpdate(
                new RelayOwnedTcpEndpoint(flow.LocalAddress, flow.LocalPort),
                1,
                static (_, count) => count + 1);
        }

        _relayOutboundFlows[new TcpRelayKey(
            flow.InterfaceIndex,
            flow.SubInterfaceIndex,
            flow.LocalAddress,
            flow.RemoteAddress,
            flow.LocalPort,
            flow.RemotePort)] = 0;
        _outboundBypassRegister?.Invoke(flow);
    }

    private void UnregisterOutboundFlow(RelayOutboundFlow flow)
    {
        var endpoint = new RelayOwnedTcpEndpoint(flow.LocalAddress, flow.LocalPort);
        if (flow.LocalPort != 0
            && _relayOutboundLocalEndpoints.AddOrUpdate(
                endpoint,
                0,
                static (_, count) => Math.Max(0, count - 1)) == 0)
        {
            _relayOutboundLocalEndpoints.TryRemove(endpoint, out _);
        }

        _relayOutboundFlows.TryRemove(
            new TcpRelayKey(
                flow.InterfaceIndex,
                flow.SubInterfaceIndex,
                flow.LocalAddress,
                flow.RemoteAddress,
                flow.LocalPort,
                flow.RemotePort),
            out _);
        _outboundBypassUnregister?.Invoke(flow);
    }

    private static uint CreateInitialSequence()
    {
        Span<byte> bytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(bytes);
        return BinaryPrimitives.ReadUInt32BigEndian(bytes);
    }

    private readonly record struct RelayOwnedTcpEndpoint(IPAddress Address, ushort Port);

    private void LogDetail(string message)
    {
        if (_detailedLogging.Enabled)
        {
            _log(message);
        }
    }

    private async Task MaintenanceLoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(MaintenanceInterval, _timeProvider);
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var connection in _connections.Values)
            {
                connection.Maintain(now);
                if (connection.CanBeRemoved)
                {
                    Remove(connection);
                }
            }

            foreach (var bypass in _bypassedFlows)
            {
                if (now - bypass.Value > BypassFlowTtl)
                {
                    _bypassedFlows.TryRemove(bypass.Key, out _);
                }
            }
        }
    }

    public void Dispose()
    {
        foreach (var connection in _connections.Values)
        {
            connection.Dispose();
        }

        _connections.Clear();
        _relayOutboundFlows.Clear();
        _relayOutboundLocalEndpoints.Clear();
        _bypassedFlows.Clear();
    }
}
