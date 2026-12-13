using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading.Channels;

namespace ProxiFyre;

/// <summary>
/// Owns the WinDivert NETWORK capture/inject loop and the packet-processing pipeline.
///
/// Two threads and one bounded queue: <see cref="CaptureLoop"/> does nothing but
/// receive a packet and hand it over; <see cref="ProcessCapturedPackets"/> owns every
/// decision, every process-table query, every socket write and every injection. The
/// split is a hard architectural invariant — anything expensive moved back onto the
/// receive thread stalls the driver queue and turns a busy interface into packet loss.
///
/// Per-packet facts are extracted exactly once, into a <see cref="CapturedPacketInfo"/>,
/// so the two protocol paths and the attribution layer cannot disagree about an
/// address, a scope id, a normalized key or an MSS.
/// </summary>
internal sealed class WinDivertPacketRouter : IAsyncDisposable
{
    private const int MaxTcpRelayConnections = 4096;
    private const int MaxPacketLength = 131072;
    private const int MaxQueuedPackets = 4096;
    private const int MaxUdpPassThroughEntries = 65536;
    private static readonly TimeSpan UdpPassThroughTtl = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan UdpProcessMissPassThroughTtl = TimeSpan.FromMilliseconds(250);

    private readonly DynamicAppConfiguration _configuration;
    private readonly ProcessLookup _processLookup;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly ConcurrentDictionary<string, long> _warningTimes = new();
    private readonly DetailedLoggingState _detailedLogging;
    private readonly TrafficCounter _trafficCounter;
    private readonly PacketWakeSignal _packetWakeSignal;
    private readonly TimeProvider _timeProvider;
    private readonly ConnectionRegistry? _connections;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<UdpPassThroughKey, long> _udpPassThroughUntil = new();
    private long _packetsReceived;
    private long _packetsPassed;
    private long _packetsRelayed;
    private long _packetErrors;
    private long _packetQueueFull;
    private long _lastHealthLogTick;
    private long _lastPacketQueueFullLogTick;
    private readonly Channel<CapturedPacket> _packetQueue = Channel.CreateBounded<CapturedPacket>(
        new BoundedChannelOptions(MaxQueuedPackets)
        {
            SingleReader = true,
            SingleWriter = true,
            FullMode = BoundedChannelFullMode.Wait
        });
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private WinDivertHandle? _networkHandle;
    private WinDivertFlowTracker? _flowTracker;
    private FlowProcessAttributor? _attributor;
    private WinDivertPacketInjector? _injector;
    private TcpDirectRelay? _tcpRelay;
    private WinDivertUdpRelay? _udpRelay;
    private Task? _captureTask;
    private Task? _packetProcessingTask;
    private Task? _completion;
    private Exception? _fault;
    private CancellationTokenRegistration _stopRegistration;
    private bool _hasStopRegistration;
    private bool _disposed;

    public WinDivertPacketRouter(
        DynamicAppConfiguration configuration,
        ProcessLookup processLookup,
        Action<string> log,
        TrafficCounter trafficCounter,
        PacketWakeSignal packetWakeSignal,
        TimeProvider timeProvider,
        bool detailedLogging,
        DetailedLoggingState? detailedLoggingState = null,
        Action<string>? warningLog = null,
        ConnectionRegistry? connectionRegistry = null)
    {
        _configuration = configuration;
        _processLookup = processLookup;
        _log = log;
        _warningLog = warningLog ?? log;
        _trafficCounter = trafficCounter;
        _packetWakeSignal = packetWakeSignal;
        _timeProvider = timeProvider;
        _detailedLogging = detailedLoggingState ?? new DetailedLoggingState(detailedLogging);
        _connections = connectionRegistry;
    }

    public Task Completion => _completion ?? _captureTask ?? Task.CompletedTask;

    /// <summary>
    /// First unexpected data-plane failure, or null when the router stopped
    /// normally. Callers use this to distinguish a user-requested stop from a
    /// fault that must surface as an error instead of a clean shutdown.
    /// </summary>
    public Exception? Fault => Volatile.Read(ref _fault);

    public bool IsFaulted => Fault is not null;

    public WinDivertPacketInjector Injector =>
        _injector ?? throw new InvalidOperationException("WinDivert packet router is not started.");

    internal static WinDivertHandle OpenNetworkHandle(Action<string>? warningLog = null)
    {
        return WinDivertProfile.OpenNetworkHandle(warningLog);
    }

    public void Start(
        string? nativeDirectory,
        CancellationToken cancellationToken,
        WinDivertHandle? networkHandle = null,
        WinDivertHandle? flowHandle = null)
    {
        _lifecycleGate.Wait();
        try
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (_captureTask is not null)
            {
                return;
            }

            WinDivertNative.Configure(nativeDirectory);
            NetworkInterfaceIndexResolver.PrimeMtuCache();
            _networkHandle = networkHandle ?? OpenNetworkHandle(_warningLog);

            // The module receives brokered handles from the elevated UI. Opening a
            // second FLOW handle in-process would double the events and split the
            // ownership map, so in-process opening is allowed only when this process
            // opened its own NETWORK handle.
            _flowTracker = new WinDivertFlowTracker(
                _processLookup,
                _log,
                flowHandle,
                _warningLog,
                allowInProcessOpen: networkHandle is null);
            _flowTracker.Start();
            _attributor = new FlowProcessAttributor(_flowTracker, _processLookup, _configuration);
            _injector = new WinDivertPacketInjector(
                _networkHandle,
                _log,
                _detailedLogging.Enabled,
                _detailedLogging,
                _warningLog);

            _tcpRelay = new TcpDirectRelay(
                _log,
                _detailedLogging.Enabled,
                _trafficCounter,
                _packetWakeSignal,
                _timeProvider,
                detailedLoggingState: _detailedLogging,
                warningLog: _warningLog,
                connectionRegistry: _connections);
            _tcpRelay.SetPacketInjector(_injector.InjectTcpSegment);
            _tcpRelay.SetOutboundBypass(static _ => { }, static _ => { });
            _tcpRelay.Start(_cts.Token);

            _udpRelay = new WinDivertUdpRelay(
                _attributor,
                _injector,
                _log,
                _trafficCounter,
                _packetWakeSignal,
                _timeProvider,
                _detailedLogging.Enabled,
                _detailedLogging,
                _warningLog,
                _connections);
            _udpRelay.Start(_cts.Token);

            _packetProcessingTask = Task.Factory.StartNew(
                () => ProcessCapturedPackets(_cts.Token),
                _cts.Token,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
            _captureTask = Task.Factory.StartNew(
                () => CaptureLoop(_cts.Token),
                _cts.Token,
                TaskCreationOptions.LongRunning,
                TaskScheduler.Default);
            _completion = Task.WhenAll(_captureTask, _packetProcessingTask);

            _stopRegistration = cancellationToken.Register(
                static state => ((WinDivertPacketRouter)state!).RequestStop(),
                this);
            _hasStopRegistration = true;
            _log("WinDivert packet router started.");
        }
        catch
        {
            CleanupAfterStartFailure();
            throw;
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    public void ApplyConfiguration()
    {
        _udpPassThroughUntil.Clear();
        _tcpRelay?.ApplyConfiguration(_configuration.Current);
        _udpRelay?.ApplyConfiguration(_configuration.Current);
    }

    private void CaptureLoop(CancellationToken cancellationToken)
    {
        var handle = _networkHandle!;
        var buffer = new byte[MaxPacketLength];
        var consecutiveReceiveFailures = 0;
        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                if (!WinDivertNative.TryReceive(
                        handle,
                        buffer,
                        out var packetLength,
                        out var address,
                        out var error))
                {
                    if (cancellationToken.IsCancellationRequested
                        || error is WinDivertNative.ErrorNoData or WinDivertNative.ErrorOperationAborted)
                    {
                        break;
                    }

                    _log(
                        $"WinDivert receive failed: {new Win32Exception(error).Message}");
                    consecutiveReceiveFailures++;
                    if (consecutiveReceiveFailures >= 50)
                    {
                        throw new IOException(
                            $"WinDivert receive failed {consecutiveReceiveFailures} consecutive times; the capture handle is no longer usable. " +
                            $"Last error: {WinDivertErrorCatalog.SymbolFor(error)} " +
                            $"({new Win32Exception(error).Message}). " +
                            $"Handle: 0x{handle.DangerousGetHandle().ToInt64():X}.");
                    }

                    Thread.Sleep(10);
                    continue;
                }

                consecutiveReceiveFailures = 0;

                Interlocked.Increment(ref _packetsReceived);
                var packet = ArrayPool<byte>.Shared.Rent(packetLength);
                Buffer.BlockCopy(buffer, 0, packet, 0, packetLength);
                if (!_packetQueue.Writer.TryWrite(
                        new CapturedPacket(packet, packetLength, address)))
                {
                    ArrayPool<byte>.Shared.Return(packet);
                    LogPacketQueueFull();
                    try
                    {
                        PassPacket(buffer.AsSpan(0, packetLength), address);
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref _packetErrors);
                        _warningLog(
                            $"WinDivert packet queue-full pass-through failed; the captured packet was dropped: " +
                            $"{ex.GetType().Name}: {ex.Message}");
                    }
                }
            }

            _packetQueue.Writer.TryComplete();
        }
        catch (Exception ex)
        {
            RecordFault(ex, "capture");
            _packetQueue.Writer.TryComplete(ex);
        }
    }

    private void RecordFault(Exception exception, string stage)
    {
        if (Interlocked.CompareExchange(ref _fault, exception, null) is not null)
        {
            // Keep the first fault; subsequent failures are usually consequences.
            return;
        }

        _log(
            $"WinDivert {stage} stage entered the faulted state: {exception.GetType().Name}: {exception.Message}");
        _log(exception.ToString());
        try
        {
            _cts.Cancel();
            if (_networkHandle is not null)
            {
                WinDivertNative.ShutdownReceive(_networkHandle);
            }
        }
        catch (Exception shutdownException)
        {
            _log(
                $"WinDivert fault cleanup could not shut down the capture handle: {shutdownException.GetType().Name}: {shutdownException.Message}");
        }
    }

    private void ProcessCapturedPackets(CancellationToken cancellationToken)
    {
        try
        {
            while (_packetQueue.Reader.WaitToReadAsync(CancellationToken.None)
                .AsTask()
                .GetAwaiter()
                .GetResult())
            {
                while (_packetQueue.Reader.TryRead(out var captured))
                {
                    try
                    {
                        ProcessPacket(
                            captured.Buffer.AsSpan(0, captured.Length),
                            captured.Address);
                        LogHealthIfDue();
                    }
                    catch (Exception ex)
                    {
                        Interlocked.Increment(ref _packetErrors);
                        _warningLog(
                            $"WinDivert packet handling failed; falling back to direct pass-through: {ex}");
                        try
                        {
                            PassPacket(
                                captured.Buffer.AsSpan(0, captured.Length),
                                captured.Address);
                        }
                        catch (Exception passException)
                        {
                            _log(
                                $"WinDivert packet recovery pass-through failed: {passException.Message}");
                        }
                    }
                    finally
                    {
                        ArrayPool<byte>.Shared.Return(captured.Buffer);
                    }
                }
            }
        }
        catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
        {
            RecordFault(ex, "packet processing");
            _log($"WinDivert packet processing stopped unexpectedly: {ex}");
            RequestStop();
        }
    }

    private void ProcessPacket(Span<byte> packetBytes, WinDivertAddress address)
    {
        if (!PacketView.TryParseIp(
                packetBytes,
                packetBytes.Length,
                out var packet,
                out var parseStatus))
        {
            if (parseStatus == PacketParseStatus.Malformed)
            {
                LogWarningThrottled(
                    "packet-parse-malformed",
                    "WinDivert packet parsing failed on a malformed datagram; passing the captured packet directly.");
            }

            // Fragmented datagrams and non-TCP/UDP protocols are expected traffic,
            // not defects: the relay only ever rewrites whole TCP segments and UDP
            // datagrams, so these pass through without a warning per packet.
            PassPacket(packetBytes, address);
            return;
        }

        var interfaceIndex = ResolveInterfaceIndex(packet, address);
        var info = CapturedPacketInfo.Create(
            packet,
            interfaceIndex,
            address.NetworkSubInterfaceIndex);

        if (info.IsTcp)
        {
            ProcessTcpPacket(in info, packet, packetBytes, address);
            return;
        }

        if (info.IsUdp)
        {
            ProcessUdpPacket(in info, packet, packetBytes, address);
            return;
        }

        PassPacket(packetBytes, address);
    }

    private uint ResolveInterfaceIndex(PacketView packet, WinDivertAddress address)
    {
        if (address.NetworkInterfaceIndex != 0)
        {
            return address.NetworkInterfaceIndex;
        }

        var resolved = NetworkInterfaceIndexResolver.FindInterfaceIndexForLocalAddress(
            packet.SourceAddress);
        if (resolved <= 0)
        {
            resolved = NetworkInterfaceIndexResolver.FindBestInterfaceIndex(
                packet.DestinationAddress);
        }

        if (resolved > 0)
        {
            LogWarningThrottled(
                "interface-resolution-fallback",
                $"WinDivert packet did not include an interface index; resolved fallback interfaceIndex={resolved} for {packet.SourceAddress}.");
            return (uint)resolved;
        }

        return address.NetworkInterfaceIndex;
    }

    private void ProcessTcpPacket(
        in CapturedPacketInfo info,
        PacketView packet,
        Span<byte> packetBytes,
        WinDivertAddress address)
    {
        // A relayed connection's own outbound segments are captured by this same
        // handle. They are recognized by endpoint or by flow tuple and returned to
        // the stack untouched; attributing them would log a warning per packet for
        // traffic the relay itself generated.
        if (_tcpRelay!.IsRelayOutboundLocalEndpoint(info.SourceAddress, info.SourcePort))
        {
            PassPacket(packetBytes, address);
            return;
        }

        var relayKey = info.TcpSession;
        if (_tcpRelay.IsRelayOutboundFlow(relayKey))
        {
            PassPacket(packetBytes, address);
            return;
        }

        if (_tcpRelay.TryGetConnection(relayKey, out var existingConnection))
        {
            if (!_attributor!.IsOwnerCurrent(existingConnection.Target))
            {
                _tcpRelay.Remove(existingConnection);
            }
            else if (existingConnection.CanBeRemoved)
            {
                _tcpRelay.Remove(existingConnection);
            }
            else if (info.IsInitialSyn
                && info.TcpPayloadLength == 0
                && existingConnection.ClientInitialSequence != info.TcpSequenceNumber)
            {
                _tcpRelay.Remove(existingConnection);
            }
            else
            {
                if (_detailedLogging.Enabled)
                {
                    _log(
                        $"TCP relay client segment flags=0x{info.TcpFlags:X2} seq={info.TcpSequenceNumber} ack={info.TcpAcknowledgmentNumber} payload={info.TcpPayloadLength} client={info.SourceAddress}:{info.SourcePort} remote={info.DestinationAddress}:{info.DestinationPort}");
                }

                existingConnection.SendClientSegment(CreateTcpSegment(in info, packet));
                return;
            }
        }

        if (!info.IsInitialSyn || info.TcpPayloadLength > 0)
        {
            RecordPassTelemetry(in info, PassReason.NonInitialTcp);
            PassPacket(packetBytes, address);
            return;
        }

        if (_tcpRelay.IsBypassedFlow(relayKey))
        {
            PassPacket(packetBytes, address);
            return;
        }

        if (_tcpRelay.ConnectionCount >= MaxTcpRelayConnections)
        {
            LogWarningThrottled(
                "tcp-connection-limit-fallback",
                $"WinDivert TCP relay connection limit reached ({MaxTcpRelayConnections}); passing new target flows directly.");
            _tcpRelay.MarkBypassedFlow(relayKey);
            RecordPassTelemetry(in info, PassReason.RelayCapacity);
            PassPacket(packetBytes, address);
            return;
        }

        var attribution = _attributor!.Resolve(in info);
        if (attribution.Kind == ProcessAttributionKind.RelayProcess)
        {
            _tcpRelay.MarkBypassedFlow(relayKey);
            RecordPassTelemetry(in info, PassReason.RelayProcessExcluded);
            PassPacket(packetBytes, address);
            return;
        }

        if (attribution.Kind == ProcessAttributionKind.Unavailable
            || attribution.Process is not { } process)
        {
            LogWarningThrottled(
                "tcp-owner-fallback",
                $"WinDivert TCP owner lookup failed for {info.SourceAddress}:{info.SourcePort} -> " +
                $"{info.DestinationAddress}:{info.DestinationPort}; passing the flow directly.");
            _tcpRelay.MarkBypassedFlow(relayKey);
            RecordPassTelemetry(in info, PassReason.OwnerUnavailable);
            PassPacket(packetBytes, address);
            return;
        }

        if (!_configuration.Current.TryGetMatchingPattern(process, out var matchedPattern, out _))
        {
            _tcpRelay.MarkBypassedFlow(relayKey);
            RecordPassTelemetry(in info, PassReason.RuleNotMatched, process);
            PassPacket(packetBytes, address);
            return;
        }

        if (info.InterfaceIndex == 0)
        {
            LogWarningThrottled(
                "tcp-interface-fallback",
                $"WinDivert TCP relay could not resolve the outbound interface for " +
                $"{info.SourceAddress}:{info.SourcePort} -> {info.DestinationAddress}:{info.DestinationPort}; passing directly.");
            _tcpRelay.MarkBypassedFlow(relayKey);
            RecordPassTelemetry(in info, PassReason.InterfaceUnavailable, process, matchedPattern);
            PassPacket(packetBytes, address);
            return;
        }

        _log(
            $"APP TCP CONNECT app={process.Name} pid={attribution.ProcessId} local={info.SourceAddress}:{info.SourcePort} " +
            $"target={info.DestinationAddress}:{info.DestinationPort} seq={info.TcpSequenceNumber} " +
            $"window={info.TcpWindow} pattern={matchedPattern}");
        var target = CreateTarget(in info, process, matchedPattern);
        _tcpRelay.RegisterSyn(
            relayKey,
            new TcpClientKey(info.SourceAddress, info.SourcePort),
            target,
            info.TcpSequenceNumber,
            info.TcpWindow,
            _cts.Token,
            info.ClientTcpMss);
        Interlocked.Increment(ref _packetsRelayed);
    }

    private void ProcessUdpPacket(
        in CapturedPacketInfo info,
        PacketView packet,
        Span<byte> packetBytes,
        WinDivertAddress address)
    {
        var captureTimestamp = Stopwatch.GetTimestamp();
        if (info.IsBroadcastOrMulticast)
        {
            RecordPassTelemetry(in info, PassReason.BroadcastMulticast);
            PassPacket(packetBytes, address);
            return;
        }

        // Self-exclusion must come first. A datagram from one of the relay's own
        // sockets can never match a rule, and running the owner lookup on it both
        // wastes a table refresh and produces a misleading warning on every packet.
        if (_udpRelay!.IsRelayOutboundLocalEndpoint(info.SourceAddress, info.SourcePort))
        {
            PassPacket(packetBytes, address);
            return;
        }

        var passKey = new UdpPassThroughKey(
            info.FlowKey,
            info.InterfaceIndex,
            info.SubInterfaceIndex);
        if (_udpPassThroughUntil.TryGetValue(passKey, out var passUntil)
            && Environment.TickCount64 < passUntil)
        {
            PassPacket(packetBytes, address);
            return;
        }

        var attribution = _attributor!.Resolve(in info);
        if (attribution.Kind == ProcessAttributionKind.RelayProcess)
        {
            // Silence, and no pass-through cache entry: caching here would make the
            // next datagram of a legitimate flow skip attribution for its whole TTL.
            RecordPassTelemetry(in info, PassReason.RelayProcessExcluded);
            PassPacket(packetBytes, address);
            return;
        }

        if (attribution.Kind == ProcessAttributionKind.Unavailable
            || attribution.Process is not { } process)
        {
            LogWarningThrottled(
                "udp-owner-fallback",
                $"WinDivert UDP owner lookup failed for {info.SourceAddress}:{info.SourcePort}; " +
                $"passing the flow directly.");
            MarkUdpPassThrough(passKey, UdpProcessMissPassThroughTtl);
            RecordPassTelemetry(in info, PassReason.OwnerUnavailable);
            PassPacket(packetBytes, address);
            return;
        }

        var processResolvedTimestamp = Stopwatch.GetTimestamp();
        if (!_configuration.Current.TryGetMatchingPattern(process, out var matchedPattern, out _))
        {
            MarkUdpPassThrough(passKey, UdpPassThroughTtl);
            RecordPassTelemetry(in info, PassReason.RuleNotMatched, process);
            PassPacket(packetBytes, address);
            return;
        }

        if (info.InterfaceIndex == 0)
        {
            LogWarningThrottled(
                "udp-interface-fallback",
                $"WinDivert UDP relay could not resolve the outbound interface for " +
                $"{info.SourceAddress}:{info.SourcePort} -> {info.DestinationAddress}:{info.DestinationPort}; passing directly.");
            RecordPassTelemetry(in info, PassReason.InterfaceUnavailable, process, matchedPattern);
            PassPacket(packetBytes, address);
            return;
        }

        var relayKey = new UdpRelayKey(
            info.InterfaceIndex,
            info.SubInterfaceIndex,
            info.SourceAddress,
            info.SourcePort,
            info.DestinationAddress,
            info.DestinationPort,
            attribution.ProcessId);
        if (_udpRelay.IsBypassedFlow(relayKey))
        {
            PassPacket(packetBytes, address);
            return;
        }

        if (_udpRelay.IsRelayOutboundFlow(relayKey))
        {
            _udpPassThroughUntil.TryRemove(passKey, out _);
            PassPacket(packetBytes, address);
            return;
        }

        if (_configuration.Current.EnableFakeIpWhitelist
            && WinDivertDnsSpoofHandler.TryHandle(
                in info,
                packet.UdpPayload,
                process,
                _injector!,
                _log))
        {
            Interlocked.Increment(ref _packetsRelayed);
            return;
        }

        _udpPassThroughUntil.TryRemove(passKey, out _);
        var target = CreateTarget(in info, process, matchedPattern);
        var targetReadyTimestamp = Stopwatch.GetTimestamp();
        if (!_udpRelay.TryHandlePacket(
                in info,
                relayKey,
                target,
                packet.UdpPayload,
                process,
                matchedPattern,
                captureTimestamp,
                processResolvedTimestamp,
                targetReadyTimestamp,
                out _))
        {
            PassPacket(packetBytes, address);
            return;
        }

        Interlocked.Increment(ref _packetsRelayed);
    }

    private void MarkUdpPassThrough(UdpPassThroughKey key, TimeSpan ttl)
    {
        if (_udpPassThroughUntil.Count >= MaxUdpPassThroughEntries
            && !_udpPassThroughUntil.ContainsKey(key))
        {
            _udpPassThroughUntil.Clear();
        }

        _udpPassThroughUntil[key] = Environment.TickCount64 + (long)ttl.TotalMilliseconds;
    }

    private DirectRelayTarget CreateTarget(
        in CapturedPacketInfo info,
        ProcessInfo process,
        string? matchedPattern)
    {
        var hasResolvedMtu = NetworkInterfaceIndexResolver.TryGetMtu(
            (int)info.InterfaceIndex,
            info.AddressFamily,
            out var resolvedMtu);
        if (!hasResolvedMtu)
        {
            LogWarningThrottled(
                "mtu-fallback",
                $"WinDivert MTU lookup failed for interfaceIndex={info.InterfaceIndex}; using 1500.");
        }

        return new DirectRelayTarget(
            info.DestinationAddress,
            info.DestinationPort,
            _timeProvider.GetUtcNow(),
            process.ProcessId,
            process.Name,
            process.Path,
            matchedPattern ?? string.Empty,
            info.SourceAddress,
            info.SourcePort,
            AdapterMtu: hasResolvedMtu ? resolvedMtu : 1500,
            InterfaceIndex: (int)info.InterfaceIndex,
            SubInterfaceIndex: info.SubInterfaceIndex,
            ProcessStartTimeUtcTicks: process.StartTimeUtcTicks);
    }

    private static TcpSegment CreateTcpSegment(in CapturedPacketInfo info, PacketView packet)
    {
        return new TcpSegment(
            info.TcpSequenceNumber,
            info.TcpAcknowledgmentNumber,
            info.TcpFlags,
            info.TcpWindow,
            info.TcpUrgentPointer,
            packet.TcpPayload.ToArray(),
            packet.TcpOptions.ToArray());
    }

    /// <summary>
    /// Records a passed-through flow in the connection registry. Repeated
    /// passes of the same five-tuple merge into one record, so a busy
    /// non-matching flow does not create a record per packet.
    /// </summary>
    private void RecordPassTelemetry(
        in CapturedPacketInfo info,
        PassReason reason,
        ProcessInfo? process = null,
        string? matchedPattern = null)
    {
        var connections = _connections;
        if (connections is null)
        {
            return;
        }

        var key = info.IsUdp
            ? ConnectionFlowKey.ForUdp(
                info.SourceAddress,
                info.SourcePort,
                info.DestinationAddress,
                info.DestinationPort,
                info.InterfaceIndex,
                info.SubInterfaceIndex)
            : ConnectionFlowKey.ForTcp(
                info.SourceAddress,
                info.SourcePort,
                info.DestinationAddress,
                info.DestinationPort,
                info.InterfaceIndex,
                info.SubInterfaceIndex);

        try
        {
            connections.RegisterPass(
                key,
                reason,
                processName: process?.Name ?? string.Empty,
                processPath: process?.Path ?? string.Empty,
                processId: process?.ProcessId ?? 0,
                processStartTimeUtcTicks: process?.StartTimeUtcTicks ?? 0,
                matchedPattern: matchedPattern ?? string.Empty,
                lastRemotePeer: $"{info.DestinationAddress}:{info.DestinationPort}");
        }
        catch (Exception ex)
        {
            LogWarningThrottled(
                "pass-telemetry-failure",
                $"WinDivert pass-through telemetry failed for " +
                $"{info.SourceAddress}:{info.SourcePort} -> {info.DestinationAddress}:{info.DestinationPort}: {ex.Message}");
        }
    }

    private void PassPacket(ReadOnlySpan<byte> packet, WinDivertAddress address)
    {
        Interlocked.Increment(ref _packetsPassed);
        if (!WinDivertNative.TrySend(_networkHandle!, packet, address, out var error))
        {
            throw new IOException(
                $"WinDivert could not return a captured packet to the network stack: {new Win32Exception(error).Message}");
        }
    }

    private void LogHealthIfDue()
    {
        if (!_detailedLogging.Enabled)
        {
            return;
        }

        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastHealthLogTick);
        if (last != 0 && now - last < 5000)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastHealthLogTick, now, last) != last)
        {
            return;
        }

        _log(
            $"WinDivert health: received={Interlocked.Read(ref _packetsReceived)} passed={Interlocked.Read(ref _packetsPassed)} relayed={Interlocked.Read(ref _packetsRelayed)} errors={Interlocked.Read(ref _packetErrors)}.");
    }

    private void LogPacketQueueFull()
    {
        Interlocked.Increment(ref _packetQueueFull);
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastPacketQueueFullLogTick);
        if (last != 0 && now - last < 5000)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _lastPacketQueueFullLogTick, now, last) != last)
        {
            return;
        }

        _warningLog(
            $"WinDivert packet processing queue is full; passing captured packets directly. queued_full={Interlocked.Read(ref _packetQueueFull)}.");
    }

    private void LogWarningThrottled(string category, string message, int intervalMs = 5000)
    {
        var now = Environment.TickCount64;
        if (_warningTimes.TryGetValue(category, out var last) && now - last < intervalMs)
        {
            return;
        }

        _warningTimes[category] = now;
        _warningLog(message);
    }

    private void RequestStop()
    {
        if (_cts.IsCancellationRequested)
        {
            return;
        }

        _cts.Cancel();
        if (_networkHandle is not null)
        {
            WinDivertNative.ShutdownReceive(_networkHandle);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _lifecycleGate.WaitAsync().ConfigureAwait(false);
        var gateReleased = false;
        try
        {
            if (_disposed)
            {
                return;
            }

            RequestStop();
            var stopped = await WaitForPacketTasksAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            if (!stopped)
            {
                _warningLog(
                    "WinDivert packet router shutdown timed out; forcing the local network handle closed.");
                _networkHandle?.Dispose();
                _networkHandle = null;
                stopped = await WaitForPacketTasksAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            }

            if (!stopped)
            {
                throw new TimeoutException(
                    "WinDivert capture or packet processing did not stop; relay resources were retained.");
            }

            _packetQueue.Writer.TryComplete();
            _udpRelay?.Dispose();
            _tcpRelay?.Dispose();
            _flowTracker?.Dispose();
            _networkHandle?.Dispose();
            _udpRelay = null;
            _tcpRelay = null;
            _flowTracker = null;
            _attributor = null;
            _injector = null;
            _networkHandle = null;
            _captureTask = null;
            _packetProcessingTask = null;
            _completion = null;
            if (_hasStopRegistration)
            {
                _stopRegistration.Dispose();
                _stopRegistration = default;
                _hasStopRegistration = false;
            }

            _disposed = true;
            _cts.Dispose();
            _lifecycleGate.Release();
            gateReleased = true;
            _lifecycleGate.Dispose();
            GC.SuppressFinalize(this);
        }
        finally
        {
            if (!gateReleased)
            {
                _lifecycleGate.Release();
            }
        }
    }

    private void CleanupAfterStartFailure()
    {
        _cts.Cancel();
        _packetQueue.Writer.TryComplete();
        if (_networkHandle is not null)
        {
            WinDivertNative.ShutdownReceive(_networkHandle);
        }

        _udpRelay?.Dispose();
        _tcpRelay?.Dispose();
        _flowTracker?.Dispose();
        _networkHandle?.Dispose();
        _udpRelay = null;
        _tcpRelay = null;
        _flowTracker = null;
        _attributor = null;
        _injector = null;
        _networkHandle = null;
        _captureTask = null;
        _packetProcessingTask = null;
        _completion = null;
        if (_hasStopRegistration)
        {
            _stopRegistration.Dispose();
            _stopRegistration = default;
            _hasStopRegistration = false;
        }
    }

    private async Task<bool> WaitForPacketTasksAsync(TimeSpan timeout)
    {
        var tasks = new List<Task>();
        if (_completion is not null)
        {
            tasks.Add(_completion);
        }
        else if (_captureTask is not null)
        {
            tasks.Add(_captureTask);
        }

        if (_packetProcessingTask is not null && !tasks.Contains(_packetProcessingTask))
        {
            tasks.Add(_packetProcessingTask);
        }

        if (tasks.Count == 0)
        {
            return true;
        }

        try
        {
            await Task.WhenAll(tasks).WaitAsync(timeout).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            _warningLog(
                $"WinDivert data-plane shutdown timed out after {timeout.TotalSeconds:F1}s; " +
                $"completed={tasks.Count(static task => task.IsCompleted)}/{tasks.Count}.");
            return false;
        }
        catch (Exception ex)
        {
            // A data-plane fault is not a shutdown timeout: record why the tasks
            // ended so cleanup does not mask the original failure.
            _warningLog(
                $"WinDivert data-plane task ended with an error during shutdown: " +
                $"{ex.GetType().Name}: {ex.Message}");
            return tasks.All(task => task.IsCompleted);
        }
    }

    private readonly record struct UdpPassThroughKey(
        WinDivertFlowKey Flow,
        uint InterfaceIndex,
        uint SubInterfaceIndex);

    private readonly record struct CapturedPacket(
        byte[] Buffer,
        int Length,
        WinDivertAddress Address);
}
