using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

internal sealed partial class UdpDirectRelay
{
    internal sealed class UdpRelaySocket : IDisposable
    {
        private readonly Socket _socket;
        private readonly UdpRelaySessionKey _sessionKey;
        private readonly object _targetLifecycleSync;
        private readonly Func<UdpRelayKey, DirectRelayTarget?> _getTarget;
        private readonly Func<UdpRelayKey, long?> _getGeneration;
        private readonly Action<UdpRelayKey> _refreshTarget;
        private readonly Action<UdpRelayKey> _removeTarget;
        private readonly Action<UdpRelaySessionKey, UdpRelaySocket> _removeSession;
        private readonly ConcurrentDictionary<UdpRelayKey, byte> _relayOutboundFlows;
        private readonly Action<RelayOutboundFlow>? _outboundBypassRegister;
        private readonly Action<RelayOutboundFlow>? _outboundBypassUnregister;
        private readonly TrafficCounter _trafficCounter;
        private readonly PacketWakeSignal? _packetWakeSignal;
        private readonly Func<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, bool>? _responseInjector;
        private readonly Func<DirectRelayTarget, bool>? _responseValidator;
        private readonly Action<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, SocketError>? _errorInjector;
        private readonly Action<string>? _detailLog;
        private readonly Action<string> _warningLog;
        private readonly Action<string> _errorLog;
        private readonly TimeProvider _timeProvider;
        private readonly ConnectionRegistry? _connectionRegistry;
        private CancellationTokenSource? _runCts;
        private readonly object _sync = new();
        private readonly Queue<UdpSendItem> _sendQueue = [];
        private readonly SemaphoreSlim _sendSignal = new(0);
        private readonly Dictionary<UdpRelayKey, RelayOutboundFlow[]> _outboundFlows = [];
        private readonly int _maxQueuedSends;
        private long _queuedBytes;
        private DirectRelayTarget _sessionTarget;
        private DateTimeOffset _lastSendStatsLog;
        private DateTimeOffset _lastReceiveStatsLog;
        private DateTimeOffset _lastUnregisteredResponseLog;
        private long _upBytes;
        private long _downBytes;
        private long _firstSendTimestamp;
        private long _firstResponseTimestamp;
        private bool _sniProbeFinished;
        private int _disposed;

        /// <summary>
        /// Releases the relay-owned local endpoint this socket was created for. It
        /// runs once from <see cref="Dispose"/>, after the socket is closed.
        /// </summary>
        private readonly Action? _unregisterLocalEndpoint;

        public UdpRelaySocket(
            Socket socket,
            UdpRelaySessionKey sessionKey,
            DirectRelayTarget target,
            object targetLifecycleSync,
            ConcurrentDictionary<UdpRelayKey, byte> relayOutboundFlows,
            Func<UdpRelayKey, DirectRelayTarget?> getTarget,
            Func<UdpRelayKey, long?> getGeneration,
            Action<UdpRelayKey> refreshTarget,
            Action<UdpRelayKey> removeTarget,
            Action<UdpRelaySessionKey, UdpRelaySocket> removeSession,
            Action<RelayOutboundFlow>? outboundBypassRegister,
            Action<RelayOutboundFlow>? outboundBypassUnregister,
            TrafficCounter trafficCounter,
            PacketWakeSignal? packetWakeSignal,
            Func<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, bool>? responseInjector,
            Func<DirectRelayTarget, bool>? responseValidator,
            Action<DirectRelayTarget, IPEndPoint, ReadOnlyMemory<byte>, SocketError>? errorInjector,
            Action<string>? detailLog,
            Action<string> warningLog,
            Action<string> errorLog,
            TimeProvider timeProvider,
            int maxQueuedSends,
            ConnectionRegistry? connectionRegistry = null,
            Action? unregisterLocalEndpoint = null)
        {
            _socket = socket;
            _sessionKey = sessionKey;
            _sessionTarget = target;
            _targetLifecycleSync = targetLifecycleSync;
            _getTarget = getTarget;
            _getGeneration = getGeneration;
            _refreshTarget = refreshTarget;
            _removeTarget = removeTarget;
            _removeSession = removeSession;
            _relayOutboundFlows = relayOutboundFlows;
            _outboundBypassRegister = outboundBypassRegister;
            _outboundBypassUnregister = outboundBypassUnregister;
            _trafficCounter = trafficCounter;
            _packetWakeSignal = packetWakeSignal;
            _responseInjector = responseInjector;
            _responseValidator = responseValidator;
            _errorInjector = errorInjector;
            _detailLog = detailLog;
            _warningLog = warningLog;
            _errorLog = errorLog;
            _timeProvider = timeProvider;
            _maxQueuedSends = maxQueuedSends;
            _connectionRegistry = connectionRegistry;
            _unregisterLocalEndpoint = unregisterLocalEndpoint;
        }

        public int TargetCount
        {
            get
            {
                lock (_sync)
                {
                    return _outboundFlows.Count;
                }
            }
        }

        public bool MatchesSession(DirectRelayTarget target)
        {
            return target.InterfaceIndex == (int)_sessionKey.InterfaceIndex
                && target.SubInterfaceIndex == _sessionKey.SubInterfaceIndex
                && (target.ProcessId == 0
                    || _sessionKey.ProcessId == 0
                    || (uint)target.ProcessId == _sessionKey.ProcessId)
                && target.ClientAddress is not null
                && NetworkAddress.Normalize(target.ClientAddress).Equals(_sessionKey.ClientAddress)
                && target.ClientPort == _sessionKey.ClientPort
                && NetworkAddress.Normalize(target.RemoteAddress).AddressFamily == _socket.AddressFamily;
        }

        public void Start(CancellationToken cancellationToken)
        {
            if (_runCts is not null)
            {
                throw new InvalidOperationException("UDP relay socket is already running.");
            }

            var runCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _runCts = runCts;
            var token = runCts.Token;
            _ = Task.Run(() => SendLoopAsync(token), CancellationToken.None);
            _ = Task.Run(() => ReceiveRemoteLoopAsync(token), CancellationToken.None);
        }

        public void Enqueue(
            UdpRelayKey key,
            DirectRelayTarget target,
            long generation,
            byte[] payload,
            IPEndPoint remoteEndPoint,
            long submittedTimestamp)
        {
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                if (_sendQueue.Count >= _maxQueuedSends
                    || payload.Length > MaxQueuedBytesPerSession - _queuedBytes)
                {
                    throw new UdpQueueFullException(
                        $"UDP relay send queue is full for {_sessionKey}.");
                }

                _sessionTarget = target;
                RegisterOutboundFlowsLocked(key, remoteEndPoint);
                _sendQueue.Enqueue(new UdpSendItem(
                    key,
                    target,
                    generation,
                    payload,
                    remoteEndPoint,
                    submittedTimestamp));
                _queuedBytes += payload.Length;
            }

            Pulse(_sendSignal);
        }

        public void SendInitial(
            UdpRelayKey key,
            DirectRelayTarget target,
            long generation,
            byte[] payload,
            IPEndPoint remoteEndPoint,
            long submittedTimestamp)
        {
            var item = new UdpSendItem(
                key,
                target,
                generation,
                payload,
                remoteEndPoint,
                submittedTimestamp);
            lock (_sync)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                _sessionTarget = target;
                RegisterOutboundFlowsLocked(key, remoteEndPoint);
            }

            try
            {
                SendItemCore(item, CancellationToken.None);
            }
            catch
            {
                RemoveTarget(key);
                throw;
            }
        }

        public void RemoveTarget(UdpRelayKey key)
        {
            RelayOutboundFlow[]? flows;
            List<UdpSendItem>? kept = null;
            lock (_sync)
            {
                if (!_outboundFlows.Remove(key, out flows))
                {
                    return;
                }

                if (_sendQueue.Count > 0)
                {
                    kept = [];
                    while (_sendQueue.Count > 0)
                    {
                        var item = _sendQueue.Dequeue();
                        if (item.Key.Equals(key))
                        {
                            _queuedBytes -= item.Payload.Length;
                        }
                        else
                        {
                            kept.Add(item);
                        }
                    }

                    foreach (var item in kept)
                    {
                        _sendQueue.Enqueue(item);
                    }
                }
            }

            UnregisterOutboundFlows(flows);
        }

        private void RegisterOutboundFlowsLocked(UdpRelayKey key, IPEndPoint remoteEndPoint)
        {
            if (_outboundFlows.ContainsKey(key))
            {
                return;
            }

            if (_socket.LocalEndPoint is not IPEndPoint localEndPoint)
            {
                throw new InvalidOperationException("UDP relay socket has no local endpoint.");
            }

            var localAddress = NetworkAddress.Normalize(localEndPoint.Address);
            var wildcardAddress = localAddress.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Any
                : IPAddress.IPv6Any;
            List<RelayOutboundFlow> flows =
            [
                new RelayOutboundFlow(
                    key.InterfaceIndex,
                    key.SubInterfaceIndex,
                    PacketView.ProtocolUdp,
                    localAddress,
                    remoteEndPoint.Address,
                    (ushort)localEndPoint.Port,
                    (ushort)remoteEndPoint.Port,
                    key.ProcessId)
            ];

            if (!localAddress.Equals(wildcardAddress))
            {
                flows.Add(new RelayOutboundFlow(
                    key.InterfaceIndex,
                    key.SubInterfaceIndex,
                    PacketView.ProtocolUdp,
                    wildcardAddress,
                    remoteEndPoint.Address,
                    (ushort)localEndPoint.Port,
                    (ushort)remoteEndPoint.Port,
                    key.ProcessId));
            }

            _outboundFlows[key] = flows.ToArray();
            foreach (var flow in _outboundFlows[key])
            {
                _relayOutboundFlows[new UdpRelayKey(
                    flow.InterfaceIndex,
                    flow.SubInterfaceIndex,
                    flow.LocalAddress,
                    flow.LocalPort,
                    flow.RemoteAddress,
                    flow.RemotePort,
                    flow.ProcessId)] = 0;
                _outboundBypassRegister?.Invoke(flow);
            }
        }

        private void UnregisterOutboundFlows(IReadOnlyList<RelayOutboundFlow> flows)
        {
            foreach (var flow in flows)
            {
                _relayOutboundFlows.TryRemove(
                    new UdpRelayKey(
                        flow.InterfaceIndex,
                        flow.SubInterfaceIndex,
                        flow.LocalAddress,
                        flow.LocalPort,
                        flow.RemoteAddress,
                        flow.RemotePort,
                        flow.ProcessId),
                    out _);
                try
                {
                    _outboundBypassUnregister?.Invoke(flow);
                }
                catch (Exception ex)
                {
                    _errorLog($"UDP relay outbound bypass cleanup failed flow={flow}: {ex.Message}");
                }
            }
        }

        private async Task SendLoopAsync(CancellationToken cancellationToken)
        {
            try
            {
                while (!cancellationToken.IsCancellationRequested)
                {
                    await _sendSignal.WaitAsync(cancellationToken).ConfigureAwait(false);
                    UdpSendItem? item;
                    lock (_sync)
                    {
                        if (Volatile.Read(ref _disposed) != 0)
                        {
                            return;
                        }

                        item = _sendQueue.Count > 0 ? _sendQueue.Dequeue() : null;
                        if (item is not null)
                        {
                            _queuedBytes -= item.Payload.Length;
                        }
                    }

                    if (item is null)
                    {
                        continue;
                    }

                    Exception? failure = null;
                    lock (_targetLifecycleSync)
                    {
                        lock (_sync)
                        {
                            if (Volatile.Read(ref _disposed) != 0
                                || _getGeneration(item.Key) != item.Generation
                                || !_outboundFlows.ContainsKey(item.Key))
                            {
                                continue;
                            }

                            try
                            {
                                SendItemCore(item, cancellationToken);
                            }
                            catch (OperationCanceledException)
                            {
                                throw;
                            }
                            catch (Exception ex)
                            {
                                failure = ex;
                            }
                        }
                    }

                    if (failure is null)
                    {
                        continue;
                    }

                    if (failure is SocketException socketException)
                    {
                        _errorInjector?.Invoke(
                            item.Target,
                            item.RemoteEndPoint,
                            item.Payload,
                            socketException.SocketErrorCode);
                    }

                    _errorLog(
                        $"UDP relay send failed for {item.Key.ClientAddress}:{item.Key.ClientPort} -> {item.Key.RemoteAddress}:{item.Key.RemotePort}: {failure.Message}");
                    if (_getGeneration(item.Key) == item.Generation)
                    {
                        _removeTarget(item.Key);
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private int SendItemCore(UdpSendItem item, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            ProbeClientSni(item.Target, item.Payload);
            var sent = _socket.SendTo(
                item.Payload,
                SocketFlags.None,
                item.RemoteEndPoint);
            if (sent != item.Payload.Length)
            {
                throw new IOException($"UDP relay sent {sent} of {item.Payload.Length} bytes.");
            }

            try
            {
                Interlocked.Add(ref _upBytes, sent);
                Interlocked.CompareExchange(ref _firstSendTimestamp, Stopwatch.GetTimestamp(), 0);
                _trafficCounter.AddUdpUpload(sent);
                _connectionRegistry?.AddPacketByKey(CreateConnectionFlowKey(item.Key), upload: true);
                _packetWakeSignal?.Pulse();
                LogStats(
                    "SEND",
                    item.Target,
                    Stopwatch.GetElapsedTime(item.EnqueuedTimestamp).TotalMilliseconds);
            }
            catch (Exception ex)
            {
                try
                {
                    _errorLog($"UDP relay post-send accounting failed: {ex.Message}");
                }
                catch
                {
                }
            }

            return sent;
        }

        private void ProbeClientSni(DirectRelayTarget target, ReadOnlySpan<byte> payload)
        {
            if (_sniProbeFinished || payload.IsEmpty)
            {
                return;
            }

            _sniProbeFinished = true;
            if (TlsSniParser.TryGetDtlsServerName(payload, out var serverName))
            {
                _errorLog(
                    $"APP UDP SNI app={target.AppLabel} appLocal={target.ClientEndpoint} client={_sessionKey.ClientAddress}:{_sessionKey.ClientPort} target={target.RemoteEndpoint} domain={serverName}");
            }
        }

        private async Task ReceiveRemoteLoopAsync(CancellationToken cancellationToken)
        {
            var buffer = new byte[65535];
            EndPoint sourceEndPoint = new IPEndPoint(
                _socket.AddressFamily == AddressFamily.InterNetwork
                    ? IPAddress.Any
                    : IPAddress.IPv6Any,
                0);

            while (!cancellationToken.IsCancellationRequested)
            {
                SocketReceiveFromResult result;
                try
                {
                    result = await _socket.ReceiveFromAsync(
                        buffer,
                        SocketFlags.None,
                        sourceEndPoint,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (SocketException ex)
                {
                    if (Volatile.Read(ref _disposed) != 0)
                    {
                        return;
                    }

                    _errorLog(
                        $"UDP relay remote receive failed for {_sessionKey.ClientAddress}:{_sessionKey.ClientPort}: {ex.Message}");
                    _removeSession(_sessionKey, this);
                    return;
                }
                catch (Exception ex)
                {
                    if (Volatile.Read(ref _disposed) != 0)
                    {
                        return;
                    }

                    _errorLog(
                        $"UDP relay remote receive failed for {_sessionKey.ClientAddress}:{_sessionKey.ClientPort}: {ex.Message}");
                    _removeSession(_sessionKey, this);
                    return;
                }

                if (result.RemoteEndPoint is not IPEndPoint remoteEndPoint
                    || remoteEndPoint.Port == 0
                    || remoteEndPoint.AddressFamily != _socket.AddressFamily)
                {
                    continue;
                }

                var responseKey = new UdpRelayKey(
                    _sessionKey.InterfaceIndex,
                    _sessionKey.SubInterfaceIndex,
                    _sessionKey.ClientAddress,
                    _sessionKey.ClientPort,
                    remoteEndPoint.Address,
                    (ushort)remoteEndPoint.Port,
                    _sessionKey.ProcessId);
                var knownTarget = _getTarget(responseKey);
                var responseTarget = knownTarget;
                UdpRelayKey? alternateSourceKey = null;
                var responseOwnerKey = responseKey;
                var responseGeneration = knownTarget is null
                    ? null
                    : _getGeneration(responseKey);
                if (knownTarget is null)
                {
                    var normalizedRemoteAddress = NetworkAddress.Normalize(remoteEndPoint.Address);
                    lock (_sync)
                    {
                        // Prefer a same-address alternate source port, then fall
                        // back to any active target in this client session. This
                        // is intentionally public-network-like: the remote
                        // address and port are not used as a whitelist.
                        foreach (var key in _outboundFlows.Keys)
                        {
                            if (!key.RemoteAddress.Equals(normalizedRemoteAddress))
                            {
                                continue;
                            }

                            var sameAddressTarget = _getTarget(key);
                            if (sameAddressTarget is null)
                            {
                                continue;
                            }

                            responseTarget = sameAddressTarget with
                            {
                                RemoteAddress = normalizedRemoteAddress,
                                RemotePort = (ushort)remoteEndPoint.Port,
                                CreatedAt = _timeProvider.GetUtcNow()
                            };
                            alternateSourceKey = key;
                            responseOwnerKey = key;
                            responseGeneration = _getGeneration(key);
                            break;
                        }

                        if (responseTarget is null)
                        {
                            foreach (var key in _outboundFlows.Keys)
                            {
                                var openTarget = _getTarget(key);
                                if (openTarget is null)
                                {
                                    continue;
                                }

                                responseTarget = openTarget with
                                {
                                    RemoteAddress = normalizedRemoteAddress,
                                    RemotePort = (ushort)remoteEndPoint.Port,
                                    CreatedAt = _timeProvider.GetUtcNow()
                                };
                                alternateSourceKey = key;
                                responseOwnerKey = key;
                                responseGeneration = _getGeneration(key);
                                break;
                            }
                        }
                    }
                }

                if (responseTarget is null)
                {
                    var now = _timeProvider.GetUtcNow();
                    if (now - _lastUnregisteredResponseLog >= TimeSpan.FromSeconds(5))
                    {
                        _lastUnregisteredResponseLog = now;
                        _warningLog(
                            $"UDP relay dropped response from unregistered endpoint {remoteEndPoint} for {_sessionKey}.");
                    }
                    continue;
                }

                if (responseGeneration is null
                    || _getGeneration(responseOwnerKey) != responseGeneration)
                {
                    continue;
                }

                responseTarget = responseTarget with { CreatedAt = _timeProvider.GetUtcNow() };
                if (knownTarget is not null)
                {
                    _refreshTarget(responseKey);
                }
                else if (alternateSourceKey is { } alternativeKey)
                {
                    _refreshTarget(alternativeKey);
                    if (knownTarget is null
                        && !alternativeKey.RemoteAddress.Equals(
                            NetworkAddress.Normalize(remoteEndPoint.Address)))
                    {
                        _detailLog?.Invoke(
                            $"UDP relay accepted open-policy response {remoteEndPoint} for {_sessionKey}.");
                    }
                }

                Interlocked.Add(ref _downBytes, result.ReceivedBytes);
                _trafficCounter.AddUdpDownload(result.ReceivedBytes);
                _connectionRegistry?.AddPacketByKey(
                    CreateConnectionFlowKey(responseOwnerKey),
                    upload: false);

                if (_responseInjector is null)
                {
                    _errorLog(
                        $"UDP relay has no response injector for app={responseTarget.AppLabel} appLocal={responseTarget.ClientEndpoint} from={remoteEndPoint}.");
                    _removeSession(_sessionKey, this);
                    return;
                }

                try
                {
                    if (_responseValidator is not null && !_responseValidator(responseTarget))
                    {
                        _warningLog(
                            $"UDP relay response owner is no longer valid for app={responseTarget.AppLabel} appLocal={responseTarget.ClientEndpoint} from={remoteEndPoint}.");
                        _removeSession(_sessionKey, this);
                        return;
                    }

                    var payload = buffer.AsMemory(0, result.ReceivedBytes).ToArray();
                    if (!_responseInjector(responseTarget, remoteEndPoint, payload))
                    {
                        _errorLog(
                            $"UDP relay response injection failed for app={responseTarget.AppLabel} appLocal={responseTarget.ClientEndpoint} from={remoteEndPoint}.");
                        if (knownTarget is not null
                            && _getGeneration(responseKey) == responseGeneration)
                        {
                            _removeTarget(responseKey);
                        }

                        continue;
                    }
                }
                catch (Exception ex)
                {
                    _errorLog(
                        $"UDP relay response handling failed for app={responseTarget.AppLabel} appLocal={responseTarget.ClientEndpoint} from={remoteEndPoint}: {ex.Message}");
                    if (knownTarget is not null
                        && _getGeneration(responseKey) == responseGeneration)
                    {
                        _removeTarget(responseKey);
                    }

                    continue;
                }

                _packetWakeSignal?.Pulse();
                var receivedAt = Stopwatch.GetTimestamp();
                Interlocked.CompareExchange(ref _firstResponseTimestamp, receivedAt, 0);
                var firstSendAt = Interlocked.Read(ref _firstSendTimestamp);
                var responseLatencyMs = firstSendAt == 0
                    ? 0
                    : Stopwatch.GetElapsedTime(firstSendAt, receivedAt).TotalMilliseconds;
                LogStats("RECV", responseTarget, responseLatencyMs);
            }
        }

        private void LogStats(string direction, DirectRelayTarget target, double latencyMs)
        {
            var now = _timeProvider.GetUtcNow();
            if (_detailLog is null)
            {
                return;
            }

            ref var lastStatsLog = ref (direction == "RECV" ? ref _lastReceiveStatsLog : ref _lastSendStatsLog);
            if (lastStatsLog != default && now - lastStatsLog < TimeSpan.FromSeconds(5))
            {
                return;
            }

            lastStatsLog = now;
            _detailLog(
                $"DIRECT UDP {direction} app={target.AppLabel} appLocal={target.ClientEndpoint} client={_sessionKey.ClientAddress}:{_sessionKey.ClientPort} target={target.RemoteEndpoint} relayProcess={Environment.ProcessId} latencyMs={latencyMs:F2} up={Interlocked.Read(ref _upBytes)} down={Interlocked.Read(ref _downBytes)}");
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
            {
                return;
            }

            RelayOutboundFlow[] flows;
            lock (_sync)
            {
                _sendQueue.Clear();
                _queuedBytes = 0;
                flows = _outboundFlows.Values.SelectMany(static item => item).ToArray();
                _outboundFlows.Clear();
            }

            var runCts = Interlocked.Exchange(ref _runCts, null);
            runCts?.Cancel();
            runCts?.Dispose();
            _socket.Dispose();
            Pulse(_sendSignal);
            UnregisterOutboundFlows(flows);
            _unregisterLocalEndpoint?.Invoke();
        }

        private static void Pulse(SemaphoreSlim semaphore)
        {
            try
            {
                semaphore.Release();
            }
            catch (SemaphoreFullException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }

        private sealed record UdpSendItem(
            UdpRelayKey Key,
            DirectRelayTarget Target,
            long Generation,
            byte[] Payload,
            IPEndPoint RemoteEndPoint,
            long EnqueuedTimestamp);
    }
}
