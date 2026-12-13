using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

internal sealed partial class UdpDirectRelay : IDisposable
{
    private static readonly TimeSpan TargetTtl = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan CleanupInterval = TimeSpan.FromSeconds(30);
    private static readonly TimeSpan BypassFlowTtl = TimeSpan.FromSeconds(30);
    private const int MaxSessions = 4096;
    private const int MaxTargets = 16384;
    private const int MaxQueuedSendsPerSession = 2048;
    private const long MaxQueuedBytesPerSession = 32L * 1024 * 1024;

    private readonly ConcurrentDictionary<UdpRelayKey, DirectRelayTarget> _targets = new();
    private readonly ConcurrentDictionary<UdpRelaySessionKey, UdpRelaySocket> _sockets = new();
    private readonly ConcurrentDictionary<UdpRelayKey, long> _targetGenerations = new();
    private readonly ConcurrentDictionary<UdpRelayKey, byte> _relayOutboundFlows = new();
    private readonly ConcurrentDictionary<RelayOwnedUdpEndpoint, int> _relayOutboundLocalEndpoints = new();
    private readonly ConcurrentDictionary<UdpRelayKey, DateTimeOffset> _bypassedFlows = new();
    private readonly object _socketCreationSync = new();
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly DetailedLoggingState _detailedLogging;
    private readonly TrafficCounter _trafficCounter;
    private readonly PacketWakeSignal? _packetWakeSignal;
    private readonly TimeProvider _timeProvider;
    private readonly ConnectionRegistry? _connectionRegistry;
    private Func<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, bool>? _responseInjector;
    private Func<DirectRelayTarget, bool>? _responseValidator;
    private Action<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, SocketError>? _errorInjector;
    private Action<RelayOutboundFlow>? _outboundBypassRegister;
    private Action<RelayOutboundFlow>? _outboundBypassUnregister;
    private CancellationToken _cancellationToken;
    private bool _disposed;
    private long _nextGeneration;

    public UdpDirectRelay(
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

    public void SetResponseInjector(
        Func<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, bool> responseInjector)
    {
        _responseInjector = responseInjector;
    }

    public void SetErrorInjector(
        Action<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, SocketError> errorInjector)
    {
        _errorInjector = errorInjector;
    }

    public void SetResponseValidator(Func<DirectRelayTarget, bool> responseValidator)
    {
        _responseValidator = responseValidator;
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
        _ = Task.Run(() => CleanupLoopAsync(cancellationToken), cancellationToken);
        LogDetail(
            "Local direct UDP relay uses one stable outbound socket per local endpoint and packet injection; no local UDP listener is opened.");
    }

    public long Register(UdpRelayKey key, DirectRelayTarget target)
    {
        lock (_socketCreationSync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_targets.ContainsKey(key) && _targets.Count >= MaxTargets)
            {
                throw new InvalidOperationException("UDP relay target limit reached.");
            }

            if (!_targets.TryGetValue(key, out var current)
                || !TargetMatches(current, target))
            {
                var generation = Interlocked.Increment(ref _nextGeneration);
                _targetGenerations[key] = generation;
                _targets[key] = target;
                RegisterLeaseTelemetry(key, target, generation);
                return generation;
            }

            _targets[key] = current with { CreatedAt = _timeProvider.GetUtcNow() };
            RefreshLeaseTelemetry(key, target);
            return _targetGenerations.TryGetValue(key, out var existingGeneration)
                ? existingGeneration
                : 0;
        }
    }

    /// <summary>
    /// Creates or refreshes the UDP lease record. UDP relay sockets are shared
    /// per client endpoint, so byte counters are reported as shared aggregate
    /// and a changed generation becomes a new record.
    /// </summary>
    private void RegisterLeaseTelemetry(UdpRelayKey key, DirectRelayTarget target, long generation)
    {
        _connectionRegistry?.RegisterUdpLease(
            CreateConnectionFlowKey(key),
            generation,
            processName: target.ProcessName,
            processPath: target.ProcessPath,
            processId: target.ProcessId,
            processStartTimeUtcTicks: target.ProcessStartTimeUtcTicks,
            matchedPattern: target.MatchedPattern,
            lastRemotePeer: target.RemoteEndpoint,
            createdAt: target.CreatedAt);
    }

    private void RefreshLeaseTelemetry(UdpRelayKey key, DirectRelayTarget target)
    {
        if (_connectionRegistry is null
            || !_targetGenerations.TryGetValue(key, out var generation))
        {
            return;
        }

        RegisterLeaseTelemetry(key, target, generation);
    }

    private void CloseLeaseTelemetry(UdpRelayKey key, string reason)
    {
        _connectionRegistry?.CloseByKey(CreateConnectionFlowKey(key), reason);
    }

    internal static ConnectionFlowKey CreateConnectionFlowKey(UdpRelayKey key)
    {
        return ConnectionFlowKey.ForUdp(
            key.ClientAddress,
            key.ClientPort,
            key.RemoteAddress,
            key.RemotePort,
            key.InterfaceIndex,
            key.SubInterfaceIndex);
    }

    public bool Refresh(UdpRelayKey key)
    {
        if (!_targets.TryGetValue(key, out var target))
        {
            return false;
        }

        return _targets.TryUpdate(
            key,
            target with { CreatedAt = _timeProvider.GetUtcNow() },
            target);
    }

    public bool TryGetTarget(UdpRelayKey key, out DirectRelayTarget target)
    {
        return _targets.TryGetValue(key, out target!);
    }

    public bool IsRelayOutboundFlow(UdpRelayKey key)
    {
        if (_relayOutboundFlows.ContainsKey(key))
        {
            return true;
        }

        var wildcardAddress = key.ClientAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any
            : IPAddress.IPv6Any;
        return _relayOutboundFlows.ContainsKey(new UdpRelayKey(
            key.InterfaceIndex,
            key.SubInterfaceIndex,
            wildcardAddress,
            key.ClientPort,
            key.RemoteAddress,
            key.RemotePort,
            key.ProcessId));
    }

    /// <summary>
    /// Reports whether <paramref name="localAddress"/>:<paramref name="localPort"/> is a
    /// relay-owned UDP socket. Such a datagram must pass through without attribution:
    /// the relay's own traffic can never match a target rule, and treating it as
    /// unattributable would log a warning on every packet.
    /// </summary>
    public bool IsRelayOutboundLocalEndpoint(IPAddress localAddress, ushort localPort)
    {
        localAddress = NetworkAddress.Normalize(localAddress);
        if (_relayOutboundLocalEndpoints.ContainsKey(
                new RelayOwnedUdpEndpoint(localAddress, localPort)))
        {
            return true;
        }

        var wildcard = localAddress.AddressFamily == AddressFamily.InterNetwork
            ? IPAddress.Any
            : IPAddress.IPv6Any;
        return _relayOutboundLocalEndpoints.ContainsKey(
            new RelayOwnedUdpEndpoint(wildcard, localPort));
    }

    public void MarkBypassedFlow(UdpRelayKey key)
    {
        _bypassedFlows[key] = _timeProvider.GetUtcNow();
    }

    public bool IsBypassedFlow(UdpRelayKey key)
    {
        if (!_bypassedFlows.TryGetValue(key, out var markedAt))
        {
            return false;
        }

        if (_timeProvider.GetUtcNow() - markedAt <= BypassFlowTtl)
        {
            _bypassedFlows[key] = _timeProvider.GetUtcNow();
            return true;
        }

        _bypassedFlows.TryRemove(key, out _);
        return false;
    }

    public bool TrySubmit(
        UdpRelayKey key,
        DirectRelayTarget target,
        ReadOnlyMemory<byte> payload,
        IPAddress remoteAddress,
        ushort remotePort,
        out string? failureReason)
    {
        return TrySubmit(key, target, payload, remoteAddress, remotePort, out failureReason, out _, out _);
    }

    public bool TrySubmit(
        UdpRelayKey key,
        DirectRelayTarget target,
        ReadOnlyMemory<byte> payload,
        IPAddress remoteAddress,
        ushort remotePort,
        out string? failureReason,
        out bool retryable)
    {
        return TrySubmit(key, target, payload, remoteAddress, remotePort, out failureReason, out retryable, out _);
    }

    /// <summary>
    /// Submits one datagram and reports whether a target record was created or
    /// replaced, so the caller can log a new flow exactly once.
    /// </summary>
    public bool TrySubmit(
        UdpRelayKey key,
        DirectRelayTarget target,
        ReadOnlyMemory<byte> payload,
        IPAddress remoteAddress,
        ushort remotePort,
        out string? failureReason,
        out bool retryable,
        out bool createdTarget)
    {
        // Reuse the socket and external port for every destination reached by
        // the same captured local UDP endpoint.
        failureReason = null;
        retryable = false;
        createdTarget = false;
        var payloadCopy = payload.ToArray();
        var submittedTimestamp = Stopwatch.GetTimestamp();
        var targetRegistered = false;
        try
        {
            lock (_socketCreationSync)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (!_targets.ContainsKey(key) && _targets.Count >= MaxTargets)
                {
                    failureReason = "UDP relay target limit reached.";
                    return false;
                }

                var replaced = !_targets.TryGetValue(key, out var existingTarget)
                    || !TargetMatches(existingTarget, target);
                var generation = Register(key, target);
                targetRegistered = true;
                createdTarget = replaced;

                var sessionKey = UdpRelaySessionKey.FromRelayKey(key);
                var relaySocket = GetOrCreateSocketLocked(sessionKey, target);
                var remoteEndPoint = NetworkEndpointResolver.CreateRemoteEndPoint(
                    target,
                    remoteAddress,
                    remotePort);
                if (relaySocket.TargetCount == 0)
                {
                    relaySocket.SendInitial(
                        key,
                        target,
                        generation,
                        payloadCopy,
                        remoteEndPoint,
                        submittedTimestamp);
                }
                else
                {
                    relaySocket.Enqueue(
                        key,
                        target,
                        generation,
                        payloadCopy,
                        remoteEndPoint,
                        submittedTimestamp);
                }
            }

            return true;
        }
        catch (Exception ex)
        {
            failureReason = ex.Message;
            retryable = ex is UdpQueueFullException;
            createdTarget = false;
            if (targetRegistered)
            {
                if (!retryable)
                {
                    Remove(key);
                }
            }

            return false;
        }
    }

    public async Task SendToRemoteAsync(
        UdpRelayKey key,
        DirectRelayTarget target,
        ReadOnlyMemory<byte> payload,
        IPAddress remoteAddress,
        ushort remotePort)
    {
        if (!TrySubmit(key, target, payload, remoteAddress, remotePort, out var failureReason))
        {
            throw new IOException(failureReason ?? "UDP relay submission failed.");
        }

        await Task.Yield();
    }

    public void ApplyConfiguration(AppConfiguration configuration)
    {
        foreach (var pair in _targets.ToArray())
        {
            var process = new ProcessInfo(
                pair.Value.ProcessId,
                pair.Value.ProcessName,
                pair.Value.ProcessPath,
                pair.Value.ProcessStartTimeUtcTicks);
            if (!configuration.TryGetMatchingPattern(process, out _, out _))
            {
                Remove(pair.Key);
            }
        }

        _bypassedFlows.Clear();
    }

    public void Remove(UdpRelayKey key)
    {
        UdpRelaySocket? emptySocket = null;
        var removed = false;
        lock (_socketCreationSync)
        {
            if (_targets.TryRemove(key, out _))
            {
                _targetGenerations.TryRemove(key, out _);
                removed = true;
            }

            var sessionKey = UdpRelaySessionKey.FromRelayKey(key);
            if (_sockets.TryGetValue(sessionKey, out var socket))
            {
                socket.RemoveTarget(key);
                if (socket.TargetCount == 0)
                {
                    _sockets.TryRemove(sessionKey, out _);
                    emptySocket = socket;
                }
            }
        }

        emptySocket?.Dispose();
        if (removed)
        {
            CloseLeaseTelemetry(key, "removed");
        }
    }

    private UdpRelaySocket GetOrCreateSocketLocked(
        UdpRelaySessionKey sessionKey,
        DirectRelayTarget target)
    {
        if (_sockets.TryGetValue(sessionKey, out var existing))
        {
            if (existing.MatchesSession(target))
            {
                return existing;
            }

            RemoveSession(sessionKey, existing);
        }

        if (_sockets.Count >= MaxSessions)
        {
            throw new InvalidOperationException("UDP relay session limit reached.");
        }

        var socket = CreateSocket(sessionKey, target);
        try
        {
            _sockets[sessionKey] = socket;
            socket.Start(_cancellationToken);
            return socket;
        }
        catch
        {
            _sockets.TryRemove(sessionKey, out _);
            socket.Dispose();
            throw;
        }
    }

    private UdpRelaySocket CreateSocket(
        UdpRelaySessionKey sessionKey,
        DirectRelayTarget target)
    {
        var remoteEndPoint = NetworkEndpointResolver.CreateRemoteEndPoint(target);
        var socket = CreateUdpSocket(remoteEndPoint.AddressFamily);
        var bindEndPoint = NetworkEndpointResolver.CreateBindEndPoint(target);
        RelayOwnedUdpEndpoint? registeredLocalEndpoint = null;
        try
        {
            ApplyOutboundInterface(socket, target, remoteEndPoint.AddressFamily);
            socket.Bind(
                bindEndPoint is not null && bindEndPoint.AddressFamily == remoteEndPoint.AddressFamily
                    ? bindEndPoint
                    : NetworkEndpointResolver.CreateAnyEndPoint(remoteEndPoint.AddressFamily));

            // Register the bound endpoint before the first datagram is sent: the
            // relay's own outbound traffic is captured by WinDivert too, and the
            // router must be able to recognize it without waiting for a send.
            if (socket.LocalEndPoint is IPEndPoint { Port: > 0 } localEndPoint)
            {
                registeredLocalEndpoint = new RelayOwnedUdpEndpoint(
                    NetworkAddress.Normalize(localEndPoint.Address),
                    (ushort)localEndPoint.Port);
                RegisterOutboundLocalEndpoint(registeredLocalEndpoint.Value);
            }

            UdpRelaySocket? relaySocket = null;
            try
            {
                relaySocket = new UdpRelaySocket(
                    socket,
                    sessionKey,
                    target,
                    _socketCreationSync,
                    _relayOutboundFlows,
                    key => _targets.TryGetValue(key, out var currentTarget) ? currentTarget : null,
                    key => _targetGenerations.TryGetValue(key, out var generation) ? generation : null,
                    key => _ = Refresh(key),
                    Remove,
                    RemoveSession,
                    _outboundBypassRegister,
                    _outboundBypassUnregister,
                    _trafficCounter,
                    _packetWakeSignal,
                    _responseInjector,
                    _responseValidator,
                    _errorInjector,
                    LogDetail,
                    _warningLog,
                    _log,
                    _timeProvider,
                    MaxQueuedSendsPerSession,
                    _connectionRegistry,
                    registeredLocalEndpoint is { } ownedEndpoint
                        ? () => UnregisterOutboundLocalEndpoint(ownedEndpoint)
                        : null);
                registeredLocalEndpoint = null;
                return relaySocket;
            }
            catch
            {
                relaySocket?.Dispose();
                throw;
            }
        }
        catch
        {
            socket.Dispose();
            if (registeredLocalEndpoint is { } rollbackEndpoint)
            {
                UnregisterOutboundLocalEndpoint(rollbackEndpoint);
            }

            throw;
        }
    }

    private void RegisterOutboundLocalEndpoint(RelayOwnedUdpEndpoint endpoint)
    {
        _relayOutboundLocalEndpoints.AddOrUpdate(endpoint, 1, static (_, count) => count + 1);
    }

    /// <summary>
    /// Releases one reference to a relay-owned local endpoint.
    ///
    /// A decrement to zero removes the entry in the same operation that reads it,
    /// so a late release after <see cref="Dispose"/> cleared the map cannot leave
    /// a zero-count record behind.
    /// </summary>
    private void UnregisterOutboundLocalEndpoint(RelayOwnedUdpEndpoint endpoint)
    {
        while (_relayOutboundLocalEndpoints.TryGetValue(endpoint, out var count))
        {
            if (count <= 1)
            {
                // A concurrent release that reached zero is already gone; a
                // concurrent acquire that raised the count would make this removal
                // fail, and the loop retries with the new value instead of
                // leaking the reference.
                if (_relayOutboundLocalEndpoints.TryRemove(
                        new KeyValuePair<RelayOwnedUdpEndpoint, int>(endpoint, count)))
                {
                    return;
                }
            }
            else if (_relayOutboundLocalEndpoints.TryUpdate(endpoint, count - 1, count))
            {
                return;
            }
        }
    }

    private void RemoveSession(UdpRelaySessionKey sessionKey, UdpRelaySocket socket)
    {
        List<UdpRelayKey> removedTargets = [];
        lock (_socketCreationSync)
        {
            if (!_sockets.TryGetValue(sessionKey, out var current)
                || !ReferenceEquals(current, socket))
            {
                return;
            }

            _sockets.TryRemove(sessionKey, out _);
            foreach (var pair in _targets)
            {
                if (UdpRelaySessionKey.FromRelayKey(pair.Key) == sessionKey)
                {
                    removedTargets.Add(pair.Key);
                }
            }

            foreach (var key in removedTargets)
            {
                _targets.TryRemove(key, out _);
                _targetGenerations.TryRemove(key, out _);
            }
        }

        socket.Dispose();
        foreach (var key in removedTargets)
        {
            CloseLeaseTelemetry(key, "sessionClosed");
        }
    }

    private void ApplyOutboundInterface(
        Socket socket,
        DirectRelayTarget target,
        AddressFamily remoteFamily)
    {
        if (target.InterfaceIndex <= 0)
        {
            if (!target.RequireInterfacePinning)
            {
                // Only loopback self tests reach this: they have no meaningful
                // captured adapter, so there is nothing to pin.
                return;
            }

            throw new InvalidOperationException(
                $"UDP relay cannot pin interface for {target.ClientEndpoint} -> {target.RemoteEndpoint}: the interface index is unavailable.");
        }

        try
        {
            SocketInterfacePinning.PinOutboundInterface(socket, target.InterfaceIndex, remoteFamily);
        }
        catch (Exception ex) when (ex is SocketException
            or PlatformNotSupportedException
            or ArgumentException
            or NotSupportedException)
        {
            throw new InvalidOperationException(
                $"UDP relay could not pin interfaceIndex={target.InterfaceIndex} for {target.ClientEndpoint} -> {target.RemoteEndpoint}: {ex.Message}",
                ex);
        }
    }

    private void LogDetail(string message)
    {
        if (_detailedLogging.Enabled)
        {
            _log(message);
        }
    }

    private Socket CreateUdpSocket(AddressFamily addressFamily)
    {
        var socket = new Socket(addressFamily, SocketType.Dgram, ProtocolType.Udp);
        if (addressFamily == AddressFamily.InterNetworkV6)
        {
            // The relay socket is created for one captured family and one captured
            // interface. Dual mode would let the OS silently reach an IPv4
            // destination over an IPv6 socket, bypassing the pinned interface, so
            // the family is kept exactly as captured.
            socket.DualMode = false;
        }

        return socket;
    }

    private async Task CleanupLoopAsync(CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(CleanupInterval, _timeProvider);
        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            var now = _timeProvider.GetUtcNow();
            foreach (var pair in _targets)
            {
                if (now - pair.Value.CreatedAt > TargetTtl)
                {
                    Remove(pair.Key);
                }
            }

            foreach (var pair in _bypassedFlows)
            {
                if (now - pair.Value > BypassFlowTtl)
                {
                    _bypassedFlows.TryRemove(pair.Key, out _);
                }
            }
        }
    }

    public void Dispose()
    {
        UdpRelaySocket[] sockets;
        KeyValuePair<UdpRelayKey, DirectRelayTarget>[] targets;
        lock (_socketCreationSync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            sockets = _sockets.Values.ToArray();
            targets = _targets.ToArray();
            _sockets.Clear();
            _targets.Clear();
            _targetGenerations.Clear();
            _relayOutboundFlows.Clear();
            _bypassedFlows.Clear();
        }

        foreach (var socket in sockets)
        {
            socket.Dispose();
        }

        foreach (var pair in targets)
        {
            CloseLeaseTelemetry(pair.Key, "relayDisposed");
        }

        _relayOutboundLocalEndpoints.Clear();
    }

    private sealed class UdpQueueFullException : InvalidOperationException
    {
        public UdpQueueFullException(string message)
            : base(message)
        {
        }
    }

    private static bool TargetMatches(DirectRelayTarget left, DirectRelayTarget right)
    {
        return left.ProcessId == right.ProcessId
            && left.ProcessName.Equals(right.ProcessName, StringComparison.OrdinalIgnoreCase)
            && left.ProcessPath.Equals(right.ProcessPath, StringComparison.OrdinalIgnoreCase)
            && left.InterfaceIndex == right.InterfaceIndex
            && left.SubInterfaceIndex == right.SubInterfaceIndex
            && Equals(left.ClientAddress, right.ClientAddress)
            && left.ClientPort == right.ClientPort
            && Equals(left.RemoteAddress, right.RemoteAddress)
            && left.RemotePort == right.RemotePort
            && left.ProcessStartTimeUtcTicks == right.ProcessStartTimeUtcTicks;
    }

    private readonly record struct RelayOwnedUdpEndpoint(IPAddress Address, ushort Port);
}
