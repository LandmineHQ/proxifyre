using System.IO;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

internal sealed partial class TcpDirectRelay
{
    internal sealed class TcpRelayConnection : IDisposable
    {
        private static readonly TimeSpan InitialRemoteFinLifetime = TimeSpan.FromMinutes(5);
        private const int MaxRetransmissionAttempts = 10;

        internal readonly record struct RelayConnectAttempt(IPEndPoint BindEndPoint, bool PinInterface);

        private readonly object _sync = new();
        private readonly object _outboundFlowSync = new();
        private readonly TcpRelayKey _flowKey;
        private readonly TcpClientKey _clientKey;
        private readonly DirectRelayTarget _target;
        private readonly TrafficCounter _trafficCounter;
        private readonly PacketWakeSignal? _packetWakeSignal;
        private readonly Func<DirectRelayTarget, TcpSegment, bool>? _packetInjector;
        private readonly Action<RelayOutboundFlow> _registerOutboundFlow;
        private readonly Action<RelayOutboundFlow> _unregisterOutboundFlow;
        private readonly Action<TcpRelayConnection> _remove;
        private readonly Action<string>? _detailLog;
        private readonly Action<string> _warningLog;
        private readonly Action<string> _errorLog;
        private readonly TimeProvider _timeProvider;
        private readonly ConnectionRegistry? _connectionRegistry;
        private readonly ConnectionFlowKey _connectionKey;
        private long _connectionTelemetryId;
        private readonly CancellationTokenSource _cts;
        private readonly TaskCompletionSource<bool> _connected =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource<bool> _handshakeAcknowledged =
            new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly SemaphoreSlim _writeSignal = new(0);
        private readonly SemaphoreSlim _windowChanged = new(0, 1);
        private readonly SortedDictionary<long, PendingClientData> _outOfOrder = [];
        private readonly SortedDictionary<long, OutboundSegment> _outboundToClient = [];
        private readonly Queue<PendingClientWrite> _writeQueue = new();
        private readonly List<RelayOutboundFlow> _outboundFlows = [];
        private Socket? _socket;
        private Task? _writerTask;
        private Task? _receiverTask;
        private long _clientReceiveNext;
        private readonly uint _clientInitialSequence;
        private readonly ushort _clientMss;
        private long _clientAcknowledged;
        private long _clientFinSequence = -1;
        private long? _pendingFinSequence;
        private long _remoteInitialSequence;
        private long _remoteSendNext;
        private long _remoteSentNext;
        private long _remoteSendUna;
        private long _clientAckSequence;
        private long _remoteFinSequence = -1;
        private DateTimeOffset _remoteFinQueuedAt;
        private long _outOfOrderBytes;
        private ushort _clientWindow;
        private int _duplicateAckCount;
        private bool _connectedFlag;
        private bool _handshakeAcknowledgedFlag;
        private bool _remoteFinQueued;
        private bool _remoteFinAcknowledged;
        private bool _clientFinReceived;
        private bool _closed;
        private bool _resourcesDisposed;
        private bool _failureScheduled;
        private DateTimeOffset _createdAt;
        private DateTimeOffset _lastActivity;
        private TimeSpan _retransmissionTimeout = InitialRetransmissionTimeout;
        private string _telemetryCloseReason = string.Empty;
        private bool _telemetryFailed;

        public TcpRelayConnection(
            TcpRelayKey flowKey,
            TcpClientKey clientKey,
            DirectRelayTarget target,
            uint clientSequenceNumber,
            ushort clientWindow,
            ushort clientMss,
            uint remoteInitialSequence,
            TrafficCounter trafficCounter,
            PacketWakeSignal? packetWakeSignal,
            Func<DirectRelayTarget, TcpSegment, bool>? packetInjector,
            Action<RelayOutboundFlow> registerOutboundFlow,
            Action<RelayOutboundFlow> unregisterOutboundFlow,
            Action<TcpRelayConnection> _remove,
            Action<string>? detailLog,
            Action<string> warningLog,
            Action<string> errorLog,
            TimeProvider timeProvider,
            CancellationToken externalCancellationToken,
            ConnectionRegistry? connectionRegistry = null)
        {
            _flowKey = flowKey;
            _clientKey = clientKey;
            _target = target;
            _trafficCounter = trafficCounter;
            _packetWakeSignal = packetWakeSignal;
            _packetInjector = packetInjector;
            _registerOutboundFlow = registerOutboundFlow;
            _unregisterOutboundFlow = unregisterOutboundFlow;
            this._remove = _remove;
            _detailLog = detailLog;
            _warningLog = warningLog;
            _errorLog = errorLog;
            _timeProvider = timeProvider;
            _connectionRegistry = connectionRegistry;
            _connectionKey = ConnectionFlowKey.ForTcp(
                flowKey.ClientAddress,
                flowKey.ClientPort,
                flowKey.RemoteAddress,
                flowKey.RemotePort,
                (uint)Math.Max(0, target.InterfaceIndex),
                target.SubInterfaceIndex);
            _cts = CancellationTokenSource.CreateLinkedTokenSource(externalCancellationToken);
            _createdAt = _timeProvider.GetUtcNow();
            _lastActivity = _createdAt;
            _connectionTelemetryId = RegisterTelemetry(ConnectionState.Handshaking);

            _clientReceiveNext = (long)clientSequenceNumber + 1;
            _clientInitialSequence = clientSequenceNumber;
            _clientMss = (ushort)Math.Clamp(
                (int)clientMss,
                target.RemoteAddress.AddressFamily == AddressFamily.InterNetwork
                    ? PacketView.DefaultIpv4TcpMss
                    : PacketView.DefaultIpv6TcpMss,
                1460);
            _clientAcknowledged = _clientReceiveNext;
            _clientWindow = clientWindow;
            _remoteInitialSequence = remoteInitialSequence;
            _remoteSendNext = _remoteInitialSequence;
            _remoteSentNext = _remoteInitialSequence;
            _remoteSendUna = _remoteInitialSequence;
            _clientAckSequence = _remoteInitialSequence;
        }

        public TcpRelayKey FlowKey => _flowKey;

        public TcpClientKey ClientKey => _clientKey;

        public uint ClientInitialSequence => _clientInitialSequence;

        public DirectRelayTarget Target => _target;

        public bool IsClosed
        {
            get
            {
                lock (_sync)
                {
                    return _closed;
                }
            }
        }

        public bool CanBeRemoved
        {
            get
            {
                lock (_sync)
                {
                    return _closed && !_failureScheduled;
                }
            }
        }

        public async Task StartAsync()
        {
            Socket? socket = null;
            try
            {
                var remoteEndPoint = NetworkEndpointResolver.CreateRemoteEndPoint(_target);
                socket = await ConnectRelaySocketAsync(remoteEndPoint).ConfigureAwait(false);

                lock (_sync)
                {
                    if (_closed)
                    {
                        socket.Dispose();
                        ClearOutboundFlows();
                        return;
                    }

                    _socket = socket;
                    socket = null;
                    _connectedFlag = true;
                    RegisterOutboundFlow(remoteEndPoint, _socket);
                }

                MarkTelemetryState(ConnectionState.Handshaking);

                if (!_connected.TrySetResult(true))
                {
                    CloseClient(injectReset: false);
                    return;
                }

                QueueSynAck();

                _writerTask = WriterLoopAsync();
                _receiverTask = ReceiveRemoteLoopAsync();
            }
            catch (OperationCanceledException)
            {
                CloseClient(injectReset: false);
            }
            catch (Exception ex)
            {
                FailClient($"DIRECT TCP connect failed app={_target.AppLabel} appLocal={_target.ClientEndpoint} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}: {ex.Message}");
            }
            finally
            {
                socket?.Dispose();
            }
        }

        private async Task<Socket> ConnectRelaySocketAsync(IPEndPoint remoteEndPoint)
        {
            var attempts = CreateConnectAttempts(_target, remoteEndPoint.AddressFamily);
            for (var index = 0; index < attempts.Count; index++)
            {
                var attempt = attempts[index];
                var hasFallback = index + 1 < attempts.Count;
                try
                {
                    return await ConnectRelaySocketAttemptAsync(
                        remoteEndPoint,
                        attempt.BindEndPoint,
                        attempt.PinInterface).ConfigureAwait(false);
                }
                catch (SocketException ex) when (
                    hasFallback
                    && IsRetryableOutboundAddressError(ex.SocketErrorCode))
                {
                    _warningLog(
                        $"DIRECT TCP retrying outbound setup app={_target.AppLabel} attempt={index + 1}/{attempts.Count} bind={attempt.BindEndPoint} interfaceIndex={_target.InterfaceIndex} pinInterface={attempt.PinInterface}: {ex.Message}");
                }
                catch (PlatformNotSupportedException ex) when (hasFallback)
                {
                    _warningLog(
                        $"DIRECT TCP retrying outbound setup app={_target.AppLabel} attempt={index + 1}/{attempts.Count} bind={attempt.BindEndPoint} interfaceIndex={_target.InterfaceIndex} pinInterface={attempt.PinInterface}: {ex.Message}");
                }
            }

            throw new InvalidOperationException("TCP relay outbound connection attempts were empty.");
        }

        internal static IReadOnlyList<RelayConnectAttempt> CreateConnectAttempts(
            DirectRelayTarget target,
            AddressFamily addressFamily)
        {
            var preferredBindEndPoint = NetworkEndpointResolver.CreateBindEndPoint(target)
                ?? NetworkEndpointResolver.CreateAnyEndPoint(addressFamily);
            if (IsAnyAddress(preferredBindEndPoint.Address))
            {
                return target.InterfaceIndex > 0
                    ?
                    [
                        new RelayConnectAttempt(preferredBindEndPoint, PinInterface: true),
                        new RelayConnectAttempt(preferredBindEndPoint, PinInterface: false)
                    ]
                    : [new RelayConnectAttempt(preferredBindEndPoint, PinInterface: false)];
            }

            var attempts = new List<RelayConnectAttempt>(3);
            if (target.InterfaceIndex > 0)
            {
                attempts.Add(new RelayConnectAttempt(preferredBindEndPoint, PinInterface: true));
            }

            attempts.Add(new RelayConnectAttempt(preferredBindEndPoint, PinInterface: false));
            attempts.Add(new RelayConnectAttempt(
                NetworkEndpointResolver.CreateAnyEndPoint(addressFamily),
                PinInterface: false));
            return attempts;
        }

        internal static bool IsRetryableOutboundAddressError(SocketError socketError)
        {
            return socketError is
                SocketError.AddressNotAvailable
                or SocketError.InvalidArgument
                or SocketError.NetworkDown
                or SocketError.NetworkUnreachable
                or SocketError.HostUnreachable;
        }

        private async Task<Socket> ConnectRelaySocketAttemptAsync(
            IPEndPoint remoteEndPoint,
            IPEndPoint bindEndPoint,
            bool pinInterface)
        {
            var socket = CreateRelaySocket(remoteEndPoint.AddressFamily);
            try
            {
                if (pinInterface)
                {
                    TrySetOutboundInterface(socket);
                }

                socket.Bind(bindEndPoint);
                RegisterOutboundFlow(remoteEndPoint, socket);
                await socket.ConnectAsync(remoteEndPoint, _cts.Token).ConfigureAwait(false);
                return socket;
            }
            catch
            {
                try
                {
                    ClearOutboundFlows();
                }
                catch (Exception ex)
                {
                    _warningLog(
                        $"DIRECT TCP outbound flow cleanup failed app={_target.AppLabel}: {ex.Message}");
                }

                socket.Dispose();
                throw;
            }
        }

        private void TrySetOutboundInterface(Socket socket)
        {
            if (_target.InterfaceIndex <= 0)
            {
                return;
            }

            try
            {
                SocketInterfacePinning.PinOutboundInterface(
                    socket,
                    _target.InterfaceIndex,
                    _target.RemoteAddress.AddressFamily);
            }
            catch (SocketException ex)
            {
                _warningLog(
                    $"DIRECT TCP could not pin interfaceIndex={_target.InterfaceIndex} app={_target.AppLabel}: {ex.Message}");
                throw;
            }
            catch (PlatformNotSupportedException ex)
            {
                _warningLog(
                    $"DIRECT TCP interface pinning is unavailable app={_target.AppLabel}: {ex.Message}");
                throw;
            }
        }

        private static bool IsAnyAddress(IPAddress address)
        {
            return address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any);
        }

        public void MarkSynRetransmitted()
        {
            bool send;
            lock (_sync)
            {
                send = _connectedFlag && !_closed;
                if (send)
                {
                    RetransmitEarliestLocked(force: true);
                }
            }
        }

        public void SendClientSegment(TcpSegment segment)
        {
            bool closeWithoutReset = false;
            bool sendAck = false;
            bool signalWindow = false;
            bool closeAfterAck = false;

            lock (_sync)
            {
                if (_closed)
                {
                    return;
                }

                _lastActivity = _timeProvider.GetUtcNow();

                if ((segment.Flags & PacketView.TcpFlagRst) != 0)
                {
                    var resetSequence = UnwrapNear(segment.SequenceNumber, _clientReceiveNext);
                    var receiveWindow = GetClientFacingWindowLocked();
                    var windowEnd = _clientReceiveNext + Math.Max(1, (int)receiveWindow);
                    if (resetSequence >= _clientReceiveNext
                        && resetSequence < windowEnd)
                    {
                        closeWithoutReset = true;
                    }
                    else
                    {
                        return;
                    }
                }
                else
                {
                    if ((segment.Flags & PacketView.TcpFlagSyn) != 0
                        && (segment.Flags & PacketView.TcpFlagAck) == 0)
                    {
                        RetransmitEarliestLocked(force: true);
                        return;
                    }

                    if ((segment.Flags & PacketView.TcpFlagAck) != 0
                        && !IsClientSequenceRelevant(segment.SequenceNumber))
                    {
                        return;
                    }

                    if (!ProcessAckLocked(segment))
                    {
                        _detailLog?.Invoke(
                            $"DIRECT TCP relay ignored an unacceptable acknowledgement seq={segment.SequenceNumber} ack={segment.AcknowledgmentNumber} expected<= {_remoteSentNext}.");
                        sendAck = true;
                    }
                    else
                    {
                        _clientWindow = segment.Window;
                        signalWindow = true;

                        var hasPayload = segment.Payload.Length > 0;
                        var hasFin = (segment.Flags & PacketView.TcpFlagFin) != 0;

                        if (hasPayload)
                        {
                            AcceptClientPayloadLocked(segment);
                        }

                        if (hasFin)
                        {
                            HandleClientFinLocked(segment);
                        }

                        TryConsumePendingFinLocked();
                        TrySendQueuedToClientLocked();
                        closeAfterAck = TryCompleteCloseLocked();

                        // A pure ACK that carried no new data and advanced nothing needs
                        // no answer: acknowledging every client ACK doubled the packet
                        // count in each direction. Only new payload, a FIN, or a
                        // keep-alive probe (a repeat of the last acknowledged byte)
                        // requires an injected ACK. A completed close is excluded too:
                        // TryCompleteCloseLocked only succeeds once the client's FIN sits
                        // below _clientAcknowledged, so the peer already has the only
                        // acknowledgement it still needs.
                        var isKeepAliveProbe = (segment.Flags & PacketView.TcpFlagAck) != 0
                            && !hasPayload
                            && UnwrapNear(segment.SequenceNumber, _clientReceiveNext) < _clientReceiveNext;
                        sendAck = hasPayload || hasFin || isKeepAliveProbe;
                    }
                }
            }

            if (closeWithoutReset)
            {
                CloseClient(injectReset: false, abortRemote: true);
                return;
            }

            if (signalWindow)
            {
                Pulse(_windowChanged);
            }

            if (sendAck)
            {
                InjectClientAcknowledgement();
            }

            if (closeAfterAck)
            {
                CloseClient(injectReset: false);
            }
        }

        private bool ProcessAckLocked(TcpSegment segment)
        {
            if ((segment.Flags & PacketView.TcpFlagAck) == 0)
            {
                return true;
            }

            var ack = UnwrapNear(segment.AcknowledgmentNumber, _remoteSentNext);
            if (ack > _remoteSentNext)
            {
                return false;
            }

            if (ack < _remoteSendUna)
            {
                return true;
            }

            if (ack >= _remoteInitialSequence + 1 && !_handshakeAcknowledgedFlag)
            {
                _handshakeAcknowledgedFlag = true;
                _handshakeAcknowledged.TrySetResult(true);
                MarkTelemetryState(ConnectionState.Established);
            }

            if (ack > _clientAckSequence)
            {
                _clientAckSequence = ack;
                _remoteSendUna = ack;
                _duplicateAckCount = 0;
                _retransmissionTimeout = InitialRetransmissionTimeout;
                RemoveAcknowledgedSegmentsLocked(ack);
            }
            else if (ack == _clientAckSequence && _outboundToClient.Count > 0)
            {
                _duplicateAckCount++;
                if (_duplicateAckCount >= 3)
                {
                    _duplicateAckCount = 0;
                    RetransmitEarliestLocked(force: true);
                }
            }

            if (_remoteFinQueued && ack >= _remoteFinSequence + 1)
            {
                _remoteFinAcknowledged = true;
            }

            return true;
        }

        private void RemoveAcknowledgedSegmentsLocked(long ack)
        {
            while (_outboundToClient.Count > 0)
            {
                using var enumerator = _outboundToClient.GetEnumerator();
                if (!enumerator.MoveNext())
                {
                    return;
                }

                var pair = enumerator.Current;
                if (pair.Value.End <= ack)
                {
                    _outboundToClient.Remove(pair.Key);
                    continue;
                }

                if (pair.Value.Start < ack && pair.Value.End > ack)
                {
                    var trim = (int)(ack - pair.Value.Start);
                    var trimmedPayload = pair.Value.Segment.Payload[trim..];
                    var flags = (byte)(pair.Value.Segment.Flags & ~PacketView.TcpFlagSyn);
                    var trimmed = new TcpSegment(
                        (uint)ack,
                        pair.Value.Segment.AcknowledgmentNumber,
                        flags,
                        pair.Value.Segment.Window,
                        pair.Value.Segment.UrgentPointer,
                        trimmedPayload,
                        pair.Value.Segment.Options);

                    _outboundToClient.Remove(pair.Key);
                    _outboundToClient[ack] = OutboundSegment.Create(ack, trimmed);
                }

                return;
            }
        }

        private void AcceptClientPayloadLocked(TcpSegment segment)
        {
            var sequence = UnwrapNear(segment.SequenceNumber, _clientReceiveNext);
            var payload = segment.Payload;
            if (payload.Length == 0)
            {
                return;
            }

            var end = sequence + payload.Length;
            if (end <= _clientAcknowledged)
            {
                return;
            }

            var bufferedEnd = Math.Max(_clientReceiveNext, end);
            if (bufferedEnd - _clientAcknowledged > MaxBufferedClientBytes)
            {
                return;
            }

            if (sequence > _clientReceiveNext)
            {
                StoreOutOfOrder(sequence, payload, segment.UrgentPointer, (segment.Flags & PacketView.TcpFlagUrg) != 0);
                return;
            }

            var start = Math.Max(sequence, _clientReceiveNext);
            var offset = checked((int)(start - sequence));
            if (offset >= payload.Length)
            {
                return;
            }

            var accepted = payload[offset..].ToArray();
            var urgent = (segment.Flags & PacketView.TcpFlagUrg) != 0
                && segment.UrgentPointer > offset;
            var urgentPointer = urgent
                ? (ushort)(segment.UrgentPointer - offset)
                : (ushort)0;
            EnqueueClientWrite(start, accepted, urgentPointer, urgent);
            _clientReceiveNext = start + accepted.Length;
            FlushOutOfOrderLocked();
        }

        private void StoreOutOfOrder(
            long sequence,
            ReadOnlyMemory<byte> payload,
            ushort urgentPointer,
            bool urgent)
        {
            _outOfOrder.TryGetValue(sequence, out var existing);
            if (existing is not null && existing.Payload.Length >= payload.Length)
            {
                return;
            }

            var existingLength = existing?.Payload.Length ?? 0;
            if (_outOfOrderBytes - existingLength + payload.Length > MaxOutOfOrderBytes)
            {
                return;
            }

            var copy = payload.ToArray();
            if (existing is not null)
            {
                _outOfOrderBytes -= existingLength;
            }

            _outOfOrder[sequence] = new PendingClientData(sequence, copy, urgentPointer, urgent);
            _outOfOrderBytes += copy.Length;
        }

        private void FlushOutOfOrderLocked()
        {
            while (_outOfOrder.Count > 0)
            {
                using var enumerator = _outOfOrder.GetEnumerator();
                if (!enumerator.MoveNext())
                {
                    return;
                }

                var pair = enumerator.Current;
                if (pair.Key > _clientReceiveNext)
                {
                    return;
                }

                _outOfOrder.Remove(pair.Key);
                _outOfOrderBytes -= pair.Value.Payload.Length;

                var end = pair.Key + pair.Value.Payload.Length;
                if (end <= _clientReceiveNext)
                {
                    continue;
                }

                var offset = checked((int)Math.Max(0, _clientReceiveNext - pair.Key));
                var payload = pair.Value.Payload[offset..];
                if (payload.Length == 0)
                {
                    continue;
                }

                EnqueueClientWrite(
                    _clientReceiveNext,
                    payload,
                    0,
                    urgent: false);
                _clientReceiveNext += payload.Length;
            }
        }

        private void HandleClientFinLocked(TcpSegment segment)
        {
            var finSequence = UnwrapNear(segment.SequenceNumber, _clientReceiveNext) + segment.Payload.Length;
            if (finSequence < _clientAcknowledged)
            {
                return;
            }

            if (finSequence == _clientReceiveNext)
            {
                ConsumePendingFinLocked(finSequence);
            }
            else if (finSequence > _clientReceiveNext)
            {
                _pendingFinSequence = finSequence;
            }
        }

        private void TryConsumePendingFinLocked()
        {
            if (_pendingFinSequence is not { } pending || pending != _clientReceiveNext)
            {
                return;
            }

            ConsumePendingFinLocked(pending);
        }

        private void ConsumePendingFinLocked(long finSequence)
        {
            if (_clientFinReceived && _clientFinSequence == finSequence)
            {
                return;
            }

            _pendingFinSequence = null;
            _clientFinReceived = true;
            _clientFinSequence = finSequence;
            _clientReceiveNext = finSequence + 1;
            _writeQueue.Enqueue(new PendingClientWrite(finSequence, [], Fin: true, Urgent: false, UrgentPointer: 0));
            _writeSignal.Release();
        }

        private void EnqueueClientWrite(
            long sequence,
            byte[] payload,
            ushort urgentPointer,
            bool urgent)
        {
            _writeQueue.Enqueue(new PendingClientWrite(sequence, payload, Fin: false, Urgent: urgent, UrgentPointer: urgentPointer));
            _writeSignal.Release();
        }

        private async Task WriterLoopAsync()
        {
            try
            {
                await _connected.Task.WaitAsync(_cts.Token).ConfigureAwait(false);

                while (!_cts.IsCancellationRequested)
                {
                    await _writeSignal.WaitAsync(_cts.Token).ConfigureAwait(false);

                    PendingClientWrite? item;
                    lock (_sync)
                    {
                        if (_closed)
                        {
                            return;
                        }

                        item = _writeQueue.Count > 0 ? _writeQueue.Dequeue() : null;
                    }

                    if (item is null)
                    {
                        continue;
                    }

                    Socket? socket;
                    lock (_sync)
                    {
                        socket = _socket;
                    }

                    if (socket is null)
                    {
                        return;
                    }

                    if (item.Payload.Length > 0)
                    {
                        await SendClientPayloadAsync(socket, item).ConfigureAwait(false);
                        _trafficCounter.AddTcpUpload(item.Payload.Length);
                        AddTelemetryUpload(item.Payload.Length);
                        _packetWakeSignal?.Pulse();
                    }

                    if (item.Fin)
                    {
                        try
                        {
                            socket.Shutdown(SocketShutdown.Send);
                        }
                        catch (SocketException ex)
                        {
                            FailClient($"DIRECT TCP shutdown failed app={_target.AppLabel}: {ex.Message}");
                            return;
                        }
                    }

                    bool closeAfter;
                    lock (_sync)
                    {
                        _clientAcknowledged = Math.Max(
                            _clientAcknowledged,
                            item.Sequence + item.Payload.Length + (item.Fin ? 1 : 0));
                        closeAfter = TryCompleteCloseLocked();
                    }

                    InjectClientAcknowledgement();
                    if (closeAfter)
                    {
                        CloseClient(injectReset: false);
                        return;
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                FailClient($"DIRECT TCP send failed app={_target.AppLabel} appLocal={_target.ClientEndpoint} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}: {ex.Message}");
            }
        }

        private async Task SendClientPayloadAsync(Socket socket, PendingClientWrite item)
        {
            if (!item.Urgent || item.Payload.Length == 0)
            {
                await SendAllAsync(socket, item.Payload, SocketFlags.None, _cts.Token).ConfigureAwait(false);
                return;
            }

            var urgentIndex = Math.Clamp(item.UrgentPointer, 1, item.Payload.Length);
            if (urgentIndex > 1)
            {
                await SendAllAsync(socket, item.Payload.AsMemory(0, urgentIndex - 1), SocketFlags.None, _cts.Token).ConfigureAwait(false);
            }

            try
            {
                await SendAllAsync(socket, item.Payload.AsMemory(urgentIndex - 1, 1), SocketFlags.OutOfBand, _cts.Token).ConfigureAwait(false);
            }
            catch (SocketException)
            {
                await SendAllAsync(socket, item.Payload.AsMemory(urgentIndex - 1, 1), SocketFlags.None, _cts.Token).ConfigureAwait(false);
            }

            if (urgentIndex < item.Payload.Length)
            {
                await SendAllAsync(socket, item.Payload.AsMemory(urgentIndex), SocketFlags.None, _cts.Token).ConfigureAwait(false);
            }
        }

        private async Task ReceiveRemoteLoopAsync()
        {
            var maxPayload = GetMaxTcpPayload();
            var buffer = new byte[maxPayload];
            try
            {
                await _connected.Task.WaitAsync(_cts.Token).ConfigureAwait(false);
                await _handshakeAcknowledged.Task.WaitAsync(_cts.Token).ConfigureAwait(false);

                while (!_cts.IsCancellationRequested)
                {
                    int readSize;
                    var waitForWindow = false;
                    lock (_sync)
                    {
                        if (_closed || _remoteFinQueued)
                        {
                            return;
                        }

                        var windowEnd = _clientAckSequence + _clientWindow;
                        var available = windowEnd - _remoteSendNext;
                        if (available <= 0)
                        {
                            waitForWindow = true;
                            readSize = 0;
                        }
                        else
                        {
                            readSize = (int)Math.Min(maxPayload, available);
                        }
                    }

                    if (waitForWindow)
                    {
                        await _windowChanged.WaitAsync(_cts.Token).ConfigureAwait(false);
                        continue;
                    }

                    Socket? socket;
                    lock (_sync)
                    {
                        socket = _socket;
                    }

                    if (socket is null)
                    {
                        return;
                    }

                    var read = await socket.ReceiveAsync(
                        buffer.AsMemory(0, readSize),
                        SocketFlags.None,
                        _cts.Token).ConfigureAwait(false);

                    if (read == 0)
                    {
                        _detailLog?.Invoke($"DIRECT TCP remote EOF app={_target.AppLabel} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}");
                        QueueRemoteFin();
                        return;
                    }

                    var payload = buffer.AsMemory(0, read).ToArray();
                    lock (_sync)
                    {
                        if (_closed)
                        {
                            return;
                        }

                        _lastActivity = _timeProvider.GetUtcNow();
                        var sequence = _remoteSendNext;
                        var segment = new TcpSegment(
                            (uint)sequence,
                            (uint)_clientAcknowledged,
                            PacketView.TcpFlagPsh | PacketView.TcpFlagAck,
                            GetClientFacingWindowLocked(),
                            0,
                            payload,
                            ReadOnlyMemory<byte>.Empty);
                        AddOutboundSegmentLocked(segment);
                        TrySendQueuedToClientLocked();
                    }

                    _trafficCounter.AddTcpDownload(read);
                    AddTelemetryDownload(read);
                    _packetWakeSignal?.Pulse();
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                var socketError = ex is SocketException socketException
                    ? $" socketError={socketException.SocketErrorCode}"
                    : string.Empty;
                FailClient($"DIRECT TCP remote receive failed for {_clientKey.ClientAddress}:{_clientKey.ClientPort} -> {_target.RemoteAddress}:{_target.RemotePort}:{socketError} {ex.Message}");
            }
        }

        private void QueueRemoteFin()
        {
            bool signalConnection = false;
            lock (_sync)
            {
                if (_closed || _remoteFinQueued)
                {
                    return;
                }

                _remoteFinQueued = true;
                _remoteFinSequence = _remoteSendNext;
                _remoteFinQueuedAt = _timeProvider.GetUtcNow();
                var segment = new TcpSegment(
                    (uint)_remoteFinSequence,
                    (uint)_clientAcknowledged,
                    PacketView.TcpFlagFin | PacketView.TcpFlagAck,
                    GetClientFacingWindowLocked(),
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    ReadOnlyMemory<byte>.Empty);
                AddOutboundSegmentLocked(segment);
                TrySendQueuedToClientLocked();
                signalConnection = TryCompleteCloseLocked();
            }

            if (signalConnection)
            {
                CloseClient(injectReset: false);
            }
        }

        private void AddOutboundSegmentLocked(TcpSegment segment)
        {
            var start = _remoteSendNext;
            if (segment.SequenceNumber != (uint)start)
            {
                segment = segment with { SequenceNumber = (uint)start };
            }

            var outbound = OutboundSegment.Create(start, segment);
            _outboundToClient[start] = outbound;
            _remoteSendNext = outbound.End;
        }

        private void TrySendQueuedToClientLocked()
        {
            var windowEnd = _clientAckSequence + _clientWindow;
            foreach (var outbound in _outboundToClient.Values)
            {
                if (outbound.Sent)
                {
                    continue;
                }

                if ((outbound.Segment.Flags & PacketView.TcpFlagSyn) == 0
                    && outbound.End > windowEnd)
                {
                    return;
                }

                SendOutboundSegmentLocked(outbound, force: false);
            }
        }

        private void RetransmitEarliestLocked(bool force)
        {
            foreach (var outbound in _outboundToClient.Values)
            {
                if (!outbound.Sent || force)
                {
                    if ((outbound.Segment.Flags & PacketView.TcpFlagSyn) == 0
                        && outbound.End > _clientAckSequence + _clientWindow)
                    {
                        return;
                    }

                    SendOutboundSegmentLocked(outbound, force);
                    return;
                }
            }
        }

        private void SendOutboundSegmentLocked(OutboundSegment outbound, bool force)
        {
            if (_packetInjector is null)
            {
                FailLocked("DIRECT TCP relay has no packet injector.");
                return;
            }

            try
            {
                var injected = _packetInjector(
                    _target,
                    outbound.Segment with
                    {
                        SequenceNumber = (uint)outbound.Start,
                        AcknowledgmentNumber = (uint)_clientAcknowledged,
                        Window = GetClientFacingWindowLocked()
                    });
                if (!injected)
                {
                    FailLocked("DIRECT TCP packet injection was rejected.");
                    return;
                }

                outbound.Sent = true;
                _remoteSentNext = Math.Max(_remoteSentNext, outbound.End);
                outbound.Attempts++;
                outbound.LastSent = _timeProvider.GetUtcNow();
                if (outbound.Attempts > MaxRetransmissionAttempts)
                {
                    FailLocked("DIRECT TCP relay exceeded the retransmission limit.");
                }
            }
            catch (Exception ex)
            {
                _errorLog($"DIRECT TCP inject failed app={_target.AppLabel} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}: {ex.Message}");
                FailLocked($"DIRECT TCP inject failed: {ex.Message}");
            }
        }

        private void InjectClientAcknowledgement()
        {
            lock (_sync)
            {
                if (_closed || _packetInjector is null)
                {
                    return;
                }

                var segment = new TcpSegment(
                    (uint)_remoteSentNext,
                    (uint)_clientAcknowledged,
                    PacketView.TcpFlagAck,
                    GetClientFacingWindowLocked(),
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    ReadOnlyMemory<byte>.Empty);
                try
                {
                    if (!_packetInjector(_target, segment))
                    {
                        FailLocked("DIRECT TCP acknowledgement injection was rejected.");
                    }
                }
                catch (Exception ex)
                {
                    _errorLog($"DIRECT TCP acknowledgement inject failed app={_target.AppLabel}: {ex.Message}");
                    FailLocked($"DIRECT TCP acknowledgement inject failed: {ex.Message}");
                }
            }
        }

        private ushort GetClientFacingWindowLocked()
        {
            var buffered = Math.Max(0, _clientReceiveNext - _clientAcknowledged);
            return (ushort)Math.Clamp(MaxBufferedClientBytes - buffered, 0, ushort.MaxValue);
        }

        private bool IsClientSequenceRelevant(uint sequenceNumber)
        {
            var sequence = UnwrapNear(sequenceNumber, _clientReceiveNext);
            return sequence >= _clientAcknowledged - MaxBufferedClientBytes
                && sequence <= _clientReceiveNext + MaxBufferedClientBytes;
        }

        private bool TryCompleteCloseLocked()
        {
            if (!_clientFinReceived || !_remoteFinAcknowledged)
            {
                return false;
            }

            if (_writeQueue.Count > 0 || _outboundToClient.Count > 0)
            {
                return false;
            }

            return _clientAcknowledged >= _clientFinSequence + 1;
        }

        private void QueueSynAck()
        {
            lock (_sync)
            {
                if (_closed || _remoteSendNext != _remoteInitialSequence)
                {
                    return;
                }

                var mss = (ushort)Math.Clamp(GetMaxTcpPayload(), 536, ushort.MaxValue);
                var options = new byte[]
                {
                    2,
                    4,
                    (byte)(mss >> 8),
                    (byte)mss
                };
                var segment = new TcpSegment(
                    (uint)_remoteInitialSequence,
                    (uint)_clientReceiveNext,
                    PacketView.TcpFlagSyn | PacketView.TcpFlagAck,
                    GetClientFacingWindowLocked(),
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    options);
                AddOutboundSegmentLocked(segment);
                TrySendQueuedToClientLocked();
            }

            _detailLog?.Invoke($"DIRECT TCP CONNECT app={_target.AppLabel} appLocal={_target.ClientEndpoint} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint} relayProcess={Environment.ProcessId}");
        }

        private void RegisterOutboundFlow(IPEndPoint remoteEndPoint, Socket socket)
        {
            if (socket.LocalEndPoint is not IPEndPoint localEndPoint || localEndPoint.Port == 0)
            {
                return;
            }

            var localAddress = localEndPoint.Address.AddressFamily == AddressFamily.InterNetwork
                ? (localEndPoint.Address.Equals(IPAddress.Any) ? IPAddress.Any : localEndPoint.Address)
                : (localEndPoint.Address.Equals(IPAddress.IPv6Any) ? IPAddress.IPv6Any : localEndPoint.Address);
            var flow = new RelayOutboundFlow(
                (uint)Math.Max(0, _target.InterfaceIndex),
                _target.SubInterfaceIndex,
                PacketView.ProtocolTcp,
                localAddress,
                remoteEndPoint.Address,
                (ushort)localEndPoint.Port,
                (ushort)remoteEndPoint.Port);

            lock (_outboundFlowSync)
            {
                if (_resourcesDisposed)
                {
                    return;
                }

                if (_outboundFlows.Contains(flow))
                {
                    return;
                }

                _outboundFlows.Add(flow);
                _registerOutboundFlow(flow);
            }

            if (localAddress.Equals(IPAddress.Any) || localAddress.Equals(IPAddress.IPv6Any))
            {
                return;
            }

            var wildcardAddress = localAddress.AddressFamily == AddressFamily.InterNetwork
                ? IPAddress.Any
                : IPAddress.IPv6Any;
            RelayOutboundFlow wildcardFlow;
            lock (_outboundFlowSync)
            {
                wildcardFlow = _outboundFlows.FirstOrDefault(candidate =>
                    candidate.InterfaceIndex == flow.InterfaceIndex
                    && candidate.SubInterfaceIndex == flow.SubInterfaceIndex
                    && candidate.LocalAddress.Equals(wildcardAddress)
                    && candidate.LocalPort == flow.LocalPort
                    && candidate.RemoteAddress.Equals(flow.RemoteAddress)
                    && candidate.RemotePort == flow.RemotePort);
                if (wildcardFlow != default)
                {
                    _outboundFlows.Remove(wildcardFlow);
                }
            }

            if (wildcardFlow != default)
            {
                _unregisterOutboundFlow(wildcardFlow);
            }
        }

        private void ClearOutboundFlows()
        {
            RelayOutboundFlow[] flows;
            lock (_outboundFlowSync)
            {
                if (_outboundFlows.Count == 0)
                {
                    return;
                }

                flows = _outboundFlows.ToArray();
                _outboundFlows.Clear();
            }

            foreach (var flow in flows)
            {
                try
                {
                    _unregisterOutboundFlow(flow);
                }
                catch (Exception ex)
                {
                    _detailLog?.Invoke(
                        $"DIRECT TCP outbound flow unregister failed flow={flow}: {ex.Message}");
                }
            }
        }

        internal void Maintain(DateTimeOffset now)
        {
            string? failureMessage = null;
            lock (_sync)
            {
                if (_closed)
                {
                    return;
                }

                if (!_connectedFlag && now - _createdAt > ConnectTimeout)
                {
                    failureMessage = "DIRECT TCP relay timed out while connecting.";
                }
                else if (now - _lastActivity > IdleTimeout)
                {
                    failureMessage = "DIRECT TCP relay timed out while idle.";
                }
                else if (_outboundToClient.Count > 0)
                {
                    using var enumerator = _outboundToClient.GetEnumerator();
                    if (enumerator.MoveNext())
                    {
                        var outbound = enumerator.Current.Value;
                        if (outbound.Sent
                            && now - outbound.LastSent >= _retransmissionTimeout
                            && ((outbound.Segment.Flags & PacketView.TcpFlagSyn) != 0
                                || outbound.End <= _clientAckSequence + _clientWindow))
                        {
                            SendOutboundSegmentLocked(outbound, force: true);
                            _retransmissionTimeout = TimeSpan.FromMilliseconds(
                                Math.Min(
                                    MaxRetransmissionTimeout.TotalMilliseconds,
                                    _retransmissionTimeout.TotalMilliseconds * 2));
                        }
                    }
                }

                if (_remoteFinQueued
                    && !_remoteFinAcknowledged
                    && now - _remoteFinQueuedAt > InitialRemoteFinLifetime)
                {
                    failureMessage = "DIRECT TCP relay timed out waiting for the remote FIN acknowledgement.";
                }
            }

            if (failureMessage is not null)
            {
                FailClient(failureMessage);
            }
        }

        private void FailClient(string message)
        {
            _errorLog(message);
            bool injectReset;
            TcpSegment segment = default;
            lock (_sync)
            {
                if (_resourcesDisposed)
                {
                    return;
                }

                _closed = true;
                injectReset = true;
                if (_telemetryCloseReason.Length == 0)
                {
                    _telemetryCloseReason = message;
                }

                _telemetryFailed = true;

                segment = new TcpSegment(
                    (uint)_remoteSentNext,
                    (uint)_clientReceiveNext,
                    PacketView.TcpFlagRst | PacketView.TcpFlagAck,
                    0,
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    ReadOnlyMemory<byte>.Empty);
            }

            if (injectReset && _packetInjector is not null)
            {
                try
                {
                    if (!_packetInjector(_target, segment))
                    {
                        _errorLog($"DIRECT TCP reset injection was rejected app={_target.AppLabel} client={_clientKey.ClientAddress}:{_clientKey.ClientPort}");
                    }
                }
                catch (Exception ex)
                {
                    _warningLog(
                        $"DIRECT TCP reset injection threw app={_target.AppLabel} client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}: " +
                        $"{ex.GetType().Name}: {ex.Message}");
                }
            }

            AbortRemoteSocket();
            DisposeResources();
        }

        private void AbortRemoteSocket()
        {
            lock (_sync)
            {
                if (_socket is null)
                {
                    return;
                }

                try
                {
                    _socket.LingerState = new LingerOption(true, 0);
                }
                catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
                {
                    _warningLog(
                        $"DIRECT TCP could not set an abortive linger for {_target.RemoteEndpoint} app={_target.AppLabel}: " +
                        $"{ex.GetType().Name}: {ex.Message}");
                }
            }
        }

        private void FailLocked(string message)
        {
            _closed = true;
            if (_failureScheduled)
            {
                return;
            }

            _failureScheduled = true;
            _ = Task.Run(() => FailClient(message));
        }

        private void CloseClient(bool injectReset, bool abortRemote = false)
        {
            TcpSegment reset = default;
            lock (_sync)
            {
                if (_resourcesDisposed)
                {
                    return;
                }

                _closed = true;
                if (_telemetryCloseReason.Length == 0)
                {
                    _telemetryCloseReason = injectReset ? "resetInjected" : "closedByClient";
                }

                if (abortRemote && _socket is not null)
                {
                    try
                    {
                        _socket.LingerState = new LingerOption(true, 0);
                    }
                    catch (Exception ex) when (ex is SocketException or ObjectDisposedException or InvalidOperationException)
                    {
                        _warningLog(
                            $"DIRECT TCP could not set an abortive linger while closing {_target.RemoteEndpoint}: " +
                            $"{ex.GetType().Name}: {ex.Message}");
                    }
                }

                if (injectReset)
                {
                    reset = new TcpSegment(
                        (uint)_remoteSendNext,
                        (uint)_clientReceiveNext,
                        PacketView.TcpFlagRst | PacketView.TcpFlagAck,
                        0,
                        0,
                        ReadOnlyMemory<byte>.Empty,
                        ReadOnlyMemory<byte>.Empty);
                }
            }

            if (injectReset && _packetInjector is not null)
            {
                try
                {
                    _ = _packetInjector(_target, reset);
                }
                catch (Exception ex)
                {
                    _warningLog(
                        $"DIRECT TCP close reset injection threw client={_clientKey.ClientAddress}:{_clientKey.ClientPort} target={_target.RemoteEndpoint}: " +
                        $"{ex.GetType().Name}: {ex.Message}");
                }
            }

            DisposeResources();
        }

        private void DisposeResources(bool removeConnection = true)
        {
            lock (_sync)
            {
                if (_resourcesDisposed)
                {
                    return;
                }

                _resourcesDisposed = true;
            }

            CloseTelemetry();
            ClearOutboundFlows();
            _connected.TrySetCanceled();
            _handshakeAcknowledged.TrySetCanceled();
            _cts.Cancel();
            _socket?.Dispose();
            _socket = null;
            Pulse(_writeSignal);
            Pulse(_windowChanged);
            if (removeConnection)
            {
                _remove(this);
            }
        }

        public void Dispose()
        {
            CloseClient(injectReset: false);
            _cts.Dispose();
            _writeSignal.Dispose();
            _windowChanged.Dispose();
        }

        internal void DisposeWithoutRemoving()
        {
            lock (_sync)
            {
                if (_resourcesDisposed)
                {
                    return;
                }

                _closed = true;
            }

            DisposeResources(removeConnection: false);
            _cts.Dispose();
            _writeSignal.Dispose();
            _windowChanged.Dispose();
        }

        /// <summary>Registers the connection record and returns its id, or 0 without a registry.</summary>
        private long RegisterTelemetry(ConnectionState state)
        {
            if (_connectionRegistry is null)
            {
                return 0;
            }

            return _connectionRegistry.RegisterTcp(
                _connectionKey,
                processName: _target.ProcessName,
                processPath: _target.ProcessPath,
                processId: _target.ProcessId,
                processStartTimeUtcTicks: _target.ProcessStartTimeUtcTicks,
                matchedPattern: _target.MatchedPattern,
                state: state,
                lastRemotePeer: _target.RemoteEndpoint,
                createdAt: _createdAt);
        }

        private void MarkTelemetryState(ConnectionState state)
        {
            var id = Interlocked.Read(ref _connectionTelemetryId);
            var registry = _connectionRegistry;
            if (id <= 0 || registry is null)
            {
                return;
            }

            registry.Update(id, state);
        }

        private void AddTelemetryUpload(long bytes)
        {
            var id = Interlocked.Read(ref _connectionTelemetryId);
            var registry = _connectionRegistry;
            if (id <= 0 || bytes <= 0 || registry is null)
            {
                return;
            }

            registry.AddUpload(id, bytes);
        }

        private void AddTelemetryDownload(long bytes)
        {
            var id = Interlocked.Read(ref _connectionTelemetryId);
            var registry = _connectionRegistry;
            if (id <= 0 || bytes <= 0 || registry is null)
            {
                return;
            }

            registry.AddDownload(id, bytes);
        }

        /// <summary>
        /// Retires the connection record exactly once. The close reason is the
        /// same text this relay logs, so the UI shows the real cause instead of
        /// a generic state change.
        /// </summary>
        private void CloseTelemetry()
        {
            var id = Interlocked.Exchange(ref _connectionTelemetryId, 0);
            var registry = _connectionRegistry;
            if (id <= 0 || registry is null)
            {
                return;
            }

            string reason;
            bool failed;
            lock (_sync)
            {
                failed = _telemetryFailed;
                reason = _telemetryCloseReason;
            }

            if (string.IsNullOrEmpty(reason))
            {
                reason = failed ? "relayFailure" : "closed";
            }

            registry.Close(
                id,
                reason,
                failed ? ConnectionState.Failed : ConnectionState.Closed);
        }

        private static Socket CreateRelaySocket(AddressFamily addressFamily)
        {
            return new Socket(addressFamily, SocketType.Stream, ProtocolType.Tcp)
            {
                NoDelay = true
            };
        }

        private static async Task SendAllAsync(
            Socket socket,
            ReadOnlyMemory<byte> payload,
            SocketFlags flags,
            CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < payload.Length)
            {
                var sent = await socket.SendAsync(payload[offset..], flags, cancellationToken).ConfigureAwait(false);
                if (sent <= 0)
                {
                    throw new IOException("The relay socket sent zero bytes.");
                }

                offset += sent;
            }
        }

        private static long UnwrapNear(uint sequence, long reference)
        {
            var delta = (int)(sequence - (uint)reference);
            return reference + delta;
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

        private int GetMaxTcpPayload()
        {
            var ipHeaderLength = _target.RemoteAddress.AddressFamily == AddressFamily.InterNetwork ? 20 : 40;
            var familyMinimum = _target.RemoteAddress.AddressFamily == AddressFamily.InterNetwork
                ? PacketView.DefaultIpv4TcpMss
                : PacketView.DefaultIpv6TcpMss;
            return Math.Clamp(
                Math.Min(_target.AdapterMtu - ipHeaderLength - 20, _clientMss),
                familyMinimum,
                MaxTcpPayload);
        }

        private sealed class PendingClientData(
            long sequence,
            byte[] payload,
            ushort urgentPointer,
            bool urgent)
        {
            public long Sequence { get; } = sequence;
            public byte[] Payload { get; } = payload;
            public ushort UrgentPointer { get; } = urgentPointer;
            public bool Urgent { get; } = urgent;
        }

        private sealed record PendingClientWrite(
            long Sequence,
            byte[] Payload,
            bool Fin,
            bool Urgent,
            ushort UrgentPointer);

        private sealed class OutboundSegment
        {
            private OutboundSegment(long start, TcpSegment segment)
            {
                Start = start;
                Segment = segment;
            }

            public long Start { get; }
            public long End => Start + Segment.SequenceLength;
            public TcpSegment Segment { get; }
            public bool Sent { get; set; }
            public int Attempts { get; set; }
            public DateTimeOffset LastSent { get; set; }

            public static OutboundSegment Create(long start, TcpSegment segment)
            {
                // The start is the 64-bit unwrapped sequence. Deriving it from
                // segment.SequenceNumber truncates to 32 bits, so a connection whose
                // initial sequence is near uint.MaxValue would wrap its send cursor
                // back by 4 GiB on the first segment and stall permanently.
                return new OutboundSegment(start, segment);
            }
        }
    }
}
