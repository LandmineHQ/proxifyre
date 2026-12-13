using System.IO.Pipes;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Relay-side telemetry pipe client. It connects to the UI telemetry pipe,
/// publishes a full connection snapshot immediately after connecting, then
/// streams summaries and incremental registry deltas.
/// </summary>
/// <remarks>
/// Producers never perform socket I/O on the calling thread. Frames enter a
/// bounded FIFO guarded by a short lock and are drained by a single writer
/// task. Summaries are state: a summary still waiting behind connection frames
/// is replaced by the newest sample instead of accumulating a backlog. When the
/// queue is full the oldest delta is discarded and counted, and a discarded
/// delta forces the next write to be a full snapshot. Relay operation never
/// depends on telemetry being available, and no publish member throws at the
/// caller.
/// </remarks>
internal sealed class TrafficTelemetryClient : IDisposable
{
    /// <summary>Bounded queue depth between producers and the single writer.</summary>
    public const int DefaultQueueCapacity = 2048;

    private const int ConnectTimeoutMilliseconds = 3000;
    private static readonly TimeSpan ReconnectDelay = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan DisposeTimeout = TimeSpan.FromSeconds(2);

    private readonly string _pipeName;
    private readonly Action<string>? _log;
    private readonly Func<ConnectionRegistry?>? _registryProvider;
    private readonly int _queueCapacity;
    private readonly TimeProvider _timeProvider;
    private readonly CancellationTokenSource _cts = new();
    private readonly SemaphoreSlim _queueSignal = new(0);
    private readonly object _queueSync = new();
    private readonly Queue<OutboundFrame> _queue;
    private long _sequence;
    private int _disposed;
    private int _started;
    private long _droppedFrames;
    private long _rejectedFrames;
    private long _connectionFailures;

    /// <summary>
    /// Set when a delta was discarded, which means the reader's connection set
    /// is no longer derivable from the queued frames. The writer answers with a
    /// fresh full snapshot instead of replaying deltas over a gap.
    /// </summary>
    private int _needsFull;

    /// <summary>
    /// Epoch used when the owning relay exposes no registry. Frames still carry
    /// a positive epoch so the server never has to accept an epoch=0 frame.
    /// </summary>
    private long _fallbackEpoch;

    private ConnectionRegistry? _lastRegistry;
    private TrafficSnapshot _latestSnapshot = TrafficSnapshot.Empty;
    private Task? _runTask;

    public TrafficTelemetryClient(
        string pipeName,
        Action<string>? log = null,
        ConnectionRegistry? registry = null,
        int queueCapacity = DefaultQueueCapacity,
        TimeProvider? timeProvider = null)
        : this(pipeName, log, registry is null ? null! : () => registry, queueCapacity, timeProvider)
    {
    }

    public TrafficTelemetryClient(
        string pipeName,
        Action<string>? log,
        Func<ConnectionRegistry?>? registryProvider,
        int queueCapacity = DefaultQueueCapacity,
        TimeProvider? timeProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        _pipeName = pipeName;
        _log = log;
        _registryProvider = registryProvider;
        _queueCapacity = Math.Clamp(queueCapacity, 16, 65536);
        _queue = new Queue<OutboundFrame>(_queueCapacity);
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public string PipeName => _pipeName;

    /// <summary>Frames discarded because the outbound queue was full.</summary>
    public long DroppedFrames => Interlocked.Read(ref _droppedFrames);

    /// <summary>Publish attempts rejected because the client was disposed.</summary>
    public long RejectedFrames => Interlocked.Read(ref _rejectedFrames);

    public long ConnectionFailures => Interlocked.Read(ref _connectionFailures);

    public int QueuedFrames
    {
        get
        {
            lock (_queueSync)
            {
                return _queue.Count;
            }
        }
    }

    /// <summary>
    /// Newest totals retained for the next full snapshot and for a summary that
    /// can be merged into the outbound queue. Reading a 96-byte struct is done
    /// under the queue lock so a sample cannot be observed half-written.
    /// </summary>
    internal TrafficSnapshot LatestSummary
    {
        get
        {
            lock (_queueSync)
            {
                return _latestSnapshot;
            }
        }
    }

    internal TrafficSnapshot? PendingSummary
    {
        get
        {
            lock (_queueSync)
            {
                foreach (var frame in _queue)
                {
                    if (frame.Priority == FramePriority.Summary)
                    {
                        return frame.Snapshot;
                    }
                }

                return null;
            }
        }
    }

    /// <summary>Starts the background connect/publish loop. Idempotent.</summary>
    public void Start()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            return;
        }

        _runTask = Task.Run(() => RunAsync(_cts.Token), CancellationToken.None);
    }

    /// <summary>
    /// Queues a summary as overwriteable state, not as an event. If an earlier
    /// summary is still waiting behind connection frames it is replaced, so an
    /// unavailable or slow reader sees the newest totals instead of replaying a
    /// backlog. Never blocks on socket I/O and never throws.
    /// </summary>
    public void PublishSummary(TrafficSnapshot snapshot)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Increment(ref _rejectedFrames);
            return;
        }

        var released = false;
        lock (_queueSync)
        {
            _latestSnapshot = snapshot;
            var items = _queue.ToArray();
            var pending = Array.FindIndex(
                items,
                static item => item.Priority == FramePriority.Summary);
            if (pending >= 0)
            {
                items[pending] = OutboundFrame.ForSummary(snapshot);
                ReplaceQueueLocked(items);

                // The replaced frame already owns one queue signal. Releasing
                // again would leave a surplus permit and a future empty wakeup.
                return;
            }

            if (_queue.Count >= _queueCapacity)
            {
                // A queued full snapshot serializes LatestSummary when it is
                // written, so there is no need to evict connection state for a
                // newer sample. If a delta is present it is replaced instead.
                var delta = Array.FindIndex(
                    items,
                    static item => item.Priority == FramePriority.Delta);
                if (delta >= 0)
                {
                    items[delta] = OutboundFrame.ForSummary(snapshot);
                    Volatile.Write(ref _needsFull, 1);
                    ReplaceQueueLocked(items);
                    return;
                }

                Interlocked.Increment(ref _droppedFrames);
                return;
            }

            _queue.Enqueue(OutboundFrame.ForSummary(snapshot));
            released = true;
        }

        if (released)
        {
            SignalWriter();
        }
    }

    /// <summary>
    /// Queues the current full connection snapshot. The writer also sends one
    /// automatically on every successful connection.
    /// </summary>
    public void PublishFullSnapshot()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Increment(ref _rejectedFrames);
            return;
        }

        if (TryCaptureFullSnapshot(out var connections, out var relayEpoch))
        {
            Enqueue(OutboundFrame.ForFull(connections, relayEpoch));
            return;
        }

        Enqueue(OutboundFrame.ForFull([], ResolveEpoch(0)));
    }

    /// <summary>
    /// Takes the registry's pending delta and queues it. Returns false when
    /// there was nothing to publish or the client is disposed.
    /// </summary>
    public bool PublishChanges(ConnectionRegistry registry)
    {
        ArgumentNullException.ThrowIfNull(registry);
        if (Volatile.Read(ref _disposed) != 0)
        {
            Interlocked.Increment(ref _rejectedFrames);
            return false;
        }

        ConnectionRegistryDelta delta;
        try
        {
            _lastRegistry = registry;
            delta = registry.DrainChanges();
        }
        catch (Exception ex)
        {
            _log?.Invoke($"Traffic telemetry delta drain failed: {ex.Message}");
            return false;
        }

        if (delta.IsEmpty)
        {
            return false;
        }

        Enqueue(OutboundFrame.ForDelta(delta));
        return true;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        var task = _runTask;
        if (task is not null)
        {
            try
            {
                _ = task.Wait(DisposeTimeout);
            }
            catch (AggregateException)
            {
            }
        }

        lock (_queueSync)
        {
            _queue.Clear();
        }

        try
        {
            _queueSignal.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            _cts.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }
    }

    private async Task RunAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeClientStream? stream = null;
            try
            {
                stream = new NamedPipeClientStream(
                    ".",
                    _pipeName,
                    PipeDirection.Out,
                    PipeOptions.Asynchronous);
                await stream.ConnectAsync(ConnectTimeoutMilliseconds, cancellationToken)
                    .ConfigureAwait(false);
                await WriteLoopAsync(stream, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                var failures = Interlocked.Increment(ref _connectionFailures);
                if (failures == 1)
                {
                    _log?.Invoke($"Traffic telemetry connection failed: {ex.Message}");
                }
            }
            finally
            {
                if (stream is not null)
                {
                    try
                    {
                        stream.Dispose();
                    }
                    catch
                    {
                    }
                }
            }

            try
            {
                await Task.Delay(ReconnectDelay, _timeProvider, cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    private async Task WriteLoopAsync(NamedPipeClientStream stream, CancellationToken cancellationToken)
    {
        // Every fresh session starts with a full snapshot so a restarted server
        // never renders stale or partial connection state.
        await WriteFullSnapshotAsync(stream, cancellationToken).ConfigureAwait(false);

        while (!cancellationToken.IsCancellationRequested)
        {
            OutboundFrame frame;
            try
            {
                await _queueSignal.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (ObjectDisposedException)
            {
                return;
            }

            lock (_queueSync)
            {
                if (_queue.Count == 0)
                {
                    continue;
                }

                frame = _queue.Dequeue();
            }

            // A discarded delta leaves the reader's connection set
            // indeterminate, so a single full snapshot replaces the frame that
            // would otherwise be applied over a gap.
            if (Interlocked.Exchange(ref _needsFull, 0) != 0)
            {
                // The full snapshot rebuilds both connection state and the
                // latest totals, so the frame dequeued above is superseded
                // whether it was a delta or a summary.
                await WriteFullSnapshotAsync(stream, cancellationToken).ConfigureAwait(false);
                continue;
            }

            await WriteFrameAsync(stream, frame, cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task WriteFullSnapshotAsync(NamedPipeClientStream stream, CancellationToken cancellationToken)
    {
        if (!TryCaptureFullSnapshot(out var connections, out var relayEpoch))
        {
            relayEpoch = ResolveEpoch(0);
            connections = [];
        }

        // A full batch never exceeds MaxConnectionsPerFrame, so a registry at
        // its own MaxConnections limit fits one batch. The loop keeps the
        // guarantee if a future caller registers beyond it.
        var offset = 0;
        do
        {
            var take = Math.Min(
                TrafficTelemetryProtocol.MaxConnectionsPerFrame,
                connections.Count - offset);
            var lines = new List<string>(take + 2)
            {
                TrafficTelemetryProtocol.SerializeSummary(
                    LatestSummary,
                    relayEpoch,
                    NextSequence(),
                    connections.Count),
                TrafficTelemetryProtocol.SerializeBatchHeader(
                    TrafficTelemetryFrameKind.Full,
                    relayEpoch,
                    NextSequence(),
                    take)
            };

            for (var index = 0; index < take; index++)
            {
                lines.Add(TrafficTelemetryProtocol.SerializeConnection(
                    connections[offset + index],
                    relayEpoch,
                    NextSequence()));
            }

            await WriteLinesAsync(stream, lines, cancellationToken).ConfigureAwait(false);
            offset += take;
        }
        while (offset < connections.Count);
    }

    private async Task WriteFrameAsync(
        NamedPipeClientStream stream,
        OutboundFrame frame,
        CancellationToken cancellationToken)
    {
        var lines = BuildFrames(frame);
        await WriteLinesAsync(stream, lines, cancellationToken).ConfigureAwait(false);
    }

    private IReadOnlyList<string> BuildFrames(OutboundFrame frame)
    {
        var epoch = ResolveEpoch(frame.RelayEpoch);
        if (frame.Priority == FramePriority.Full)
        {
            var lines = new List<string>(frame.Connections.Count + 2)
            {
                TrafficTelemetryProtocol.SerializeSummary(
                    _latestSnapshot,
                    epoch,
                    NextSequence(),
                    frame.Connections.Count),
                TrafficTelemetryProtocol.SerializeBatchHeader(
                    TrafficTelemetryFrameKind.Full,
                    epoch,
                    NextSequence(),
                    Math.Min(frame.Connections.Count, TrafficTelemetryProtocol.MaxConnectionsPerFrame))
            };

            var take = Math.Min(frame.Connections.Count, TrafficTelemetryProtocol.MaxConnectionsPerFrame);
            for (var index = 0; index < take; index++)
            {
                lines.Add(TrafficTelemetryProtocol.SerializeConnection(
                    frame.Connections[index],
                    epoch,
                    NextSequence()));
            }

            return lines;
        }

        if (frame.Priority == FramePriority.Summary)
        {
            return
            [
                TrafficTelemetryProtocol.SerializeSummary(
                    frame.Snapshot,
                    epoch,
                    NextSequence(),
                    ReadLiveConnectionCount())
            ];
        }

        var delta = frame.Delta;
        if (delta.IsEmpty)
        {
            return [];
        }

        var deltaEpoch = ResolveEpoch(delta.RelayEpoch > 0 ? delta.RelayEpoch : epoch);
        var frames = new List<string>(delta.Upserts.Count + (delta.Removed.Count / 64) + 2);
        if (delta.Upserts.Count > 0)
        {
            frames.Add(TrafficTelemetryProtocol.SerializeBatchHeader(
                TrafficTelemetryFrameKind.Upsert,
                deltaEpoch,
                NextSequence(),
                delta.Upserts.Count));
            foreach (var connection in delta.Upserts)
            {
                frames.Add(TrafficTelemetryProtocol.SerializeConnection(connection, deltaEpoch, NextSequence()));
            }
        }

        for (var offset = 0; offset < delta.Removed.Count; offset += TrafficTelemetryProtocol.MaxRemovedIdsPerFrame)
        {
            frames.Add(TrafficTelemetryProtocol.SerializeRemoved(
                deltaEpoch,
                NextSequence(),
                delta.Removed,
                startIndex: offset,
                count: Math.Min(TrafficTelemetryProtocol.MaxRemovedIdsPerFrame, delta.Removed.Count - offset)));
        }

        return frames;
    }

    private static async Task WriteLinesAsync(
        NamedPipeClientStream stream,
        IReadOnlyList<string> lines,
        CancellationToken cancellationToken)
    {
        if (lines.Count == 0)
        {
            return;
        }

        var builder = new StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line).Append('\n');
        }

        var payload = Encoding.UTF8.GetBytes(builder.ToString());
        await stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private bool TryCaptureFullSnapshot(
        out IReadOnlyList<ConnectionSnapshot> connections,
        out long relayEpoch)
    {
        connections = [];
        relayEpoch = 0;
        ConnectionRegistry? registry;
        try
        {
            registry = _registryProvider?.Invoke() ?? _lastRegistry;
        }
        catch (Exception ex)
        {
            _log?.Invoke($"Traffic telemetry registry lookup failed: {ex.Message}");
            registry = _lastRegistry;
        }

        if (registry is null)
        {
            return false;
        }

        try
        {
            connections = registry.Snapshot();
            relayEpoch = registry.RelayEpoch;
            return true;
        }
        catch (Exception ex)
        {
            _log?.Invoke($"Traffic telemetry registry snapshot failed: {ex.Message}");
            return false;
        }
    }

    private int ReadLiveConnectionCount()
    {
        try
        {
            var registry = _registryProvider?.Invoke() ?? _lastRegistry;
            return registry?.Count ?? 0;
        }
        catch
        {
            return _lastRegistry?.Count ?? 0;
        }
    }

    private long RelayEpochOrZero()
    {
        try
        {
            return _registryProvider?.Invoke()?.RelayEpoch
                ?? _lastRegistry?.RelayEpoch
                ?? 0;
        }
        catch
        {
            return _lastRegistry?.RelayEpoch ?? 0;
        }
    }

    /// <summary>
    /// Returns a strictly positive epoch for every outbound frame. The server
    /// rejects epoch=0 connection frames, so a client without a registry
    /// synthesises one from construction time rather than emitting protocol
    /// violations.
    /// </summary>
    private long ResolveEpoch(long preferred)
    {
        if (preferred > 0)
        {
            return preferred;
        }

        var epoch = RelayEpochOrZero();
        if (epoch > 0)
        {
            return epoch;
        }

        var local = Interlocked.Read(ref _fallbackEpoch);
        if (local > 0)
        {
            return local;
        }

        local = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        Interlocked.CompareExchange(ref _fallbackEpoch, local, 0);
        return Math.Max(1, Interlocked.Read(ref _fallbackEpoch));
    }

    private long NextSequence()
    {
        return Interlocked.Increment(ref _sequence);
    }

    /// <summary>
    /// Enqueues without blocking on socket I/O. On overflow the oldest
    /// non-critical frame is discarded; if the queue already holds only full
    /// snapshots, the incoming frame is discarded instead.
    /// </summary>
    private void Enqueue(OutboundFrame frame)
    {
        var released = false;
        lock (_queueSync)
        {
            if (_queue.Count >= _queueCapacity)
            {
                if (!TryDropOldestNonCriticalLocked())
                {
                    Interlocked.Increment(ref _droppedFrames);
                    return;
                }

                Interlocked.Increment(ref _droppedFrames);
            }

            _queue.Enqueue(frame);
            released = true;
        }

        if (!released)
        {
            return;
        }

        SignalWriter();
    }

    /// <summary>Replaces the FIFO contents after a summary merge.</summary>
    private void ReplaceQueueLocked(OutboundFrame[] items)
    {
        _queue.Clear();
        foreach (var item in items)
        {
            _queue.Enqueue(item);
        }
    }

    private void SignalWriter()
    {
        try
        {
            _queueSignal.Release();
        }
        catch (ObjectDisposedException)
        {
            Interlocked.Increment(ref _rejectedFrames);
        }
        catch (SemaphoreFullException)
        {
        }
    }

    private bool TryDropOldestNonCriticalLocked()
    {
        if (_queue.Count == 0)
        {
            return false;
        }

        // Prefer discarding a delta, then a summary. Full snapshots are the
        // only frames that can rebuild reader state, so they are dropped last.
        var items = _queue.ToArray();
        var dropIndex = Array.FindIndex(items, static item => item.Priority == FramePriority.Delta);
        if (dropIndex < 0)
        {
            dropIndex = Array.FindIndex(items, static item => item.Priority == FramePriority.Summary);
        }

        if (dropIndex < 0)
        {
            dropIndex = Array.FindIndex(items, static item => item.Priority == FramePriority.Full);
        }

        if (dropIndex < 0)
        {
            return false;
        }

        if (items[dropIndex].Priority == FramePriority.Delta)
        {
            // The reader will be missing a change application, so the next
            // write must be a full snapshot rather than more deltas.
            Volatile.Write(ref _needsFull, 1);
        }

        ReplaceQueueLocked(items.Where((_, index) => index != dropIndex).ToArray());
        return true;
    }

    private enum FramePriority
    {
        Delta = 0,
        Summary = 1,
        Full = 2
    }

    private readonly record struct OutboundFrame(
        FramePriority Priority,
        TrafficSnapshot Snapshot,
        ConnectionRegistryDelta Delta,
        IReadOnlyList<ConnectionSnapshot> Connections,
        long RelayEpoch)
    {
        public static OutboundFrame ForSummary(TrafficSnapshot snapshot)
        {
            return new OutboundFrame(
                FramePriority.Summary,
                snapshot,
                ConnectionRegistryDelta.Empty(0),
                [],
                0);
        }

        public static OutboundFrame ForDelta(ConnectionRegistryDelta delta)
        {
            return new OutboundFrame(
                FramePriority.Delta,
                TrafficSnapshot.Empty,
                delta,
                [],
                delta.RelayEpoch);
        }

        public static OutboundFrame ForFull(IReadOnlyList<ConnectionSnapshot> connections, long relayEpoch)
        {
            return new OutboundFrame(
                FramePriority.Full,
                TrafficSnapshot.Empty,
                ConnectionRegistryDelta.Empty(relayEpoch),
                connections,
                relayEpoch);
        }
    }
}
