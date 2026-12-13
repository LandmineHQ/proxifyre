using System.Collections.Concurrent;
using System.Globalization;
using System.Net;

namespace ProxiFyre;

/// <summary>
/// Merge key for a captured flow. Direct pass-through entries are merged on
/// this key so a per-packet pass decision does not create a record per packet.
/// </summary>
internal readonly record struct ConnectionFlowKey(
    ConnectionTransport Transport,
    byte Protocol,
    string ClientAddress,
    ushort ClientPort,
    string RemoteAddress,
    ushort RemotePort,
    uint InterfaceIndex = 0,
    uint SubInterfaceIndex = 0)
{
    public static ConnectionFlowKey ForTcp(
        IPAddress? clientAddress,
        ushort clientPort,
        IPAddress? remoteAddress,
        ushort remotePort,
        uint interfaceIndex = 0,
        uint subInterfaceIndex = 0)
    {
        return new ConnectionFlowKey(
            ConnectionTransport.Tcp,
            PacketView.ProtocolTcp,
            FormatAddress(clientAddress),
            clientPort,
            FormatAddress(remoteAddress),
            remotePort,
            interfaceIndex,
            subInterfaceIndex);
    }

    public static ConnectionFlowKey ForUdp(
        IPAddress? clientAddress,
        ushort clientPort,
        IPAddress? remoteAddress,
        ushort remotePort,
        uint interfaceIndex = 0,
        uint subInterfaceIndex = 0)
    {
        return new ConnectionFlowKey(
            ConnectionTransport.Udp,
            PacketView.ProtocolUdp,
            FormatAddress(clientAddress),
            clientPort,
            FormatAddress(remoteAddress),
            remotePort,
            interfaceIndex,
            subInterfaceIndex);
    }

    public string ClientEndpoint => ClientPort == 0 ? ClientAddress : $"{ClientAddress}:{ClientPort}";

    public string RemoteEndpoint => RemotePort == 0 ? RemoteAddress : $"{RemoteAddress}:{RemotePort}";

    public override string ToString()
    {
        return $"{Transport}/{Protocol} {ClientEndpoint} -> {RemoteEndpoint} if={InterfaceIndex}/{SubInterfaceIndex}";
    }

    internal static string FormatAddress(IPAddress? address)
    {
        return address is null ? string.Empty : NetworkAddress.Normalize(address).ToString();
    }
}

/// <summary>Tuning knobs for <see cref="ConnectionRegistry"/>.</summary>
internal readonly record struct ConnectionRegistryOptions(
    int MaxConnections,
    TimeSpan LiveIdleTtl,
    TimeSpan PassEntryTtl,
    TimeSpan ClosedRetention,
    long RelayEpoch,
    long SequenceSeed)
{
    public static ConnectionRegistryOptions Default => new(
        ConnectionRegistry.DefaultMaxConnections,
        ConnectionRegistry.DefaultLiveIdleTtl,
        ConnectionRegistry.DefaultPassEntryTtl,
        ConnectionRegistry.DefaultClosedRetention,
        RelayEpoch: 0,
        SequenceSeed: 0);

    public ConnectionRegistryOptions Normalize()
    {
        var max = MaxConnections <= 0 ? ConnectionRegistry.DefaultMaxConnections : MaxConnections;
        var live = LiveIdleTtl <= TimeSpan.Zero ? ConnectionRegistry.DefaultLiveIdleTtl : LiveIdleTtl;
        var pass = PassEntryTtl <= TimeSpan.Zero ? ConnectionRegistry.DefaultPassEntryTtl : PassEntryTtl;
        var closed = ClosedRetention <= TimeSpan.Zero ? ConnectionRegistry.DefaultClosedRetention : ClosedRetention;
        return this with
        {
            MaxConnections = max,
            LiveIdleTtl = live,
            PassEntryTtl = pass,
            ClosedRetention = closed
        };
    }
}

/// <summary>
/// Thread-safe table of connection records shared by the TCP/UDP relays and
/// the telemetry client.
/// </summary>
/// <remarks>
/// <para>
/// Registration never blocks packet handling on I/O and never throws. When the
/// registry is at <see cref="ConnectionRegistryOptions.MaxConnections"/> or a
/// duplicate/unknown id is supplied, the call returns <c>0</c> or <c>false</c>
/// and increments a rejection counter instead of raising.
/// </para>
/// <para>
/// Ids are monotonic and never reused. Reusing a client five-tuple after close
/// produces a new id; a changed UDP generation also produces a new id, and the
/// superseded record is closed with an explicit reason so the UI can retire it.
/// </para>
/// <para>
/// Bytes are exact only for relayed TCP. UDP relay sessions multiplex remote
/// targets on one outbound socket, and passed-through flows are not counted at
/// all, so both report
/// <see cref="ConnectionStatsScope.SharedSocketAggregateUnknown"/>.
/// </para>
/// </remarks>
internal sealed class ConnectionRegistry : IDisposable
{
    public const int DefaultMaxConnections = 8192;
    public static readonly TimeSpan DefaultLiveIdleTtl = TimeSpan.FromMinutes(10);
    public static readonly TimeSpan DefaultPassEntryTtl = TimeSpan.FromSeconds(10);
    public static readonly TimeSpan DefaultClosedRetention = TimeSpan.FromSeconds(30);

    private static long _lastEpoch;

    private readonly ConcurrentDictionary<long, Entry> _entries = new();
    private readonly ConcurrentDictionary<ConnectionFlowKey, long> _tcpByKey = new();
    private readonly ConcurrentDictionary<ConnectionFlowKey, long> _udpByKey = new();
    private readonly ConcurrentDictionary<ConnectionFlowKey, long> _passByKey = new();
    private readonly object _changeSync = new();
    private readonly ConnectionRegistryOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly Action<string>? _log;
    private Dictionary<long, byte> _dirty = new();
    private HashSet<long> _removed = [];
    private long _nextId;
    private long _rejected;
    private int _disposed;

    public ConnectionRegistry(
        ConnectionRegistryOptions? options = null,
        TimeProvider? timeProvider = null,
        Action<string>? log = null)
    {
        _options = (options ?? ConnectionRegistryOptions.Default).Normalize();
        _timeProvider = timeProvider ?? TimeProvider.System;
        _log = log;
        RelayEpoch = _options.RelayEpoch > 0 ? _options.RelayEpoch : NextRelayEpoch();
        _nextId = Math.Max(0, _options.SequenceSeed);
    }

    public long RelayEpoch { get; }

    public int MaxConnections => _options.MaxConnections;

    public int Count => _entries.Count;

    public long RejectedRegistrations => Interlocked.Read(ref _rejected);

    /// <summary>
    /// Monotonic epoch for a relay session. Values never repeat inside one
    /// process even if two registries start in the same millisecond.
    /// </summary>
    public static long NextRelayEpoch()
    {
        var candidate = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        while (true)
        {
            var previous = Interlocked.Read(ref _lastEpoch);
            var next = Math.Max(candidate, previous + 1);
            if (Interlocked.CompareExchange(ref _lastEpoch, next, previous) == previous)
            {
                return next;
            }
        }
    }

    /// <summary>
    /// Registers a relayed TCP flow. Always allocates a new id; a still-live
    /// record for the same five-tuple is superseded, which is what a client
    /// port reuse looks like to the relay.
    /// </summary>
    public long RegisterTcp(
        ConnectionFlowKey key,
        string processName = "",
        string processPath = "",
        int processId = 0,
        long processStartTimeUtcTicks = 0,
        string matchedPattern = "",
        ConnectionState state = ConnectionState.Handshaking,
        string lastRemotePeer = "",
        DateTimeOffset? createdAt = null)
    {
        return Register(
            key,
            ConnectionDisposition.Relayed,
            _tcpByKey,
            state,
            ConnectionStatsScope.ExactPerConnection,
            isLease: false,
            udpGeneration: 0,
            processName,
            processPath,
            processId,
            processStartTimeUtcTicks,
            matchedPattern,
            passReason: null,
            closeReason: string.Empty,
            lastRemotePeer,
            createdAt);
    }

    /// <summary>
    /// Registers or refreshes a relayed UDP lease. A changed generation retires
    /// the previous lease with reason <c>generationChanged</c> and returns a new
    /// id; an unchanged generation returns the existing id after a touch.
    /// </summary>
    public long RegisterUdpLease(
        ConnectionFlowKey key,
        long udpGeneration,
        string processName = "",
        string processPath = "",
        int processId = 0,
        long processStartTimeUtcTicks = 0,
        string matchedPattern = "",
        string lastRemotePeer = "",
        DateTimeOffset? createdAt = null)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return 0;
        }

        if (!_udpByKey.TryGetValue(key, out var existingId)
            || !_entries.TryGetValue(existingId, out var existing))
        {
            return Register(
                key,
                ConnectionDisposition.Relayed,
                _udpByKey,
                ConnectionState.Active,
                ConnectionStatsScope.SharedSocketAggregateUnknown,
                isLease: true,
                udpGeneration,
                processName,
                processPath,
                processId,
                processStartTimeUtcTicks,
                matchedPattern,
                passReason: null,
                closeReason: string.Empty,
                lastRemotePeer,
                createdAt);
        }

        if (existing.UdpGeneration == udpGeneration)
        {
            Touch(existingId, lastRemotePeer);
            return existingId;
        }

        Close(existingId, "generationChanged");
        return Register(
            key,
            ConnectionDisposition.Relayed,
            _udpByKey,
            ConnectionState.Active,
            ConnectionStatsScope.SharedSocketAggregateUnknown,
            isLease: true,
            udpGeneration,
            processName,
            processPath,
            processId,
            processStartTimeUtcTicks,
            matchedPattern,
            passReason: null,
            closeReason: string.Empty,
            lastRemotePeer,
            createdAt);
    }

    /// <summary>
    /// Records a passed-through flow, merging on the flow key. Repeated passes
    /// for the same key only touch the existing record.
    /// </summary>
    public long RegisterPass(
        ConnectionFlowKey key,
        PassReason passReason,
        string processName = "",
        string processPath = "",
        int processId = 0,
        long processStartTimeUtcTicks = 0,
        string matchedPattern = "",
        string lastRemotePeer = "")
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return 0;
        }

        if (_passByKey.TryGetValue(key, out var existingId)
            && _entries.TryGetValue(existingId, out var existing)
            && existing.IsLive)
        {
            if (existing.PassReason != passReason)
            {
                existing.SetPassReason(passReason);
                MarkDirty(existingId);
            }

            Touch(existingId, lastRemotePeer);
            return existingId;
        }

        return Register(
            key,
            ConnectionDisposition.Passed,
            _passByKey,
            ConnectionState.Active,
            ConnectionStatsScope.SharedSocketAggregateUnknown,
            isLease: false,
            udpGeneration: 0,
            processName,
            processPath,
            processId,
            processStartTimeUtcTicks,
            matchedPattern,
            passReason,
            closeReason: string.Empty,
            lastRemotePeer,
            createdAt: null);
    }

    public bool Update(long id, ConnectionState state, string? closeReason = null)
    {
        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.SetState(state, closeReason);
        if (state is ConnectionState.Closed or ConnectionState.Failed)
        {
            RetireFromKey(entry);
        }

        MarkDirty(id);
        return true;
    }

    public bool UpdateMetadata(
        long id,
        string? processName = null,
        string? processPath = null,
        int? processId = null,
        long? processStartTimeUtcTicks = null,
        string? matchedPattern = null,
        string? lastRemotePeer = null,
        uint? interfaceIndex = null,
        uint? subInterfaceIndex = null)
    {
        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.UpdateMetadata(
            processName,
            processPath,
            processId,
            processStartTimeUtcTicks,
            matchedPattern,
            lastRemotePeer,
            interfaceIndex,
            subInterfaceIndex);
        MarkDirty(id);
        return true;
    }

    public bool AddUpload(long id, long bytes, int packets = 1)
    {
        if (bytes < 0)
        {
            return false;
        }

        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.AddUpload(bytes, packets);
        MarkDirty(id);
        return true;
    }

    public bool AddDownload(long id, long bytes, int packets = 1)
    {
        if (bytes < 0)
        {
            return false;
        }

        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.AddDownload(bytes, packets);
        MarkDirty(id);
        return true;
    }

    public bool AddPacket(long id, bool upload)
    {
        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.AddPacket(upload);
        MarkDirty(id);
        return true;
    }

    public bool Touch(long id, string? lastRemotePeer = null)
    {
        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.Touch(_timeProvider.GetUtcNow(), lastRemotePeer);
        if (entry.IsLive)
        {
            MarkDirty(id);
        }

        return true;
    }

    public bool Close(long id, string reason, ConnectionState terminalState = ConnectionState.Closed)
    {
        if (terminalState is not (ConnectionState.Closed or ConnectionState.Failed))
        {
            terminalState = ConnectionState.Closed;
        }

        if (!TryGetEntry(id, out var entry))
        {
            return false;
        }

        entry.SetState(terminalState, reason);
        RetireFromKey(entry);
        MarkDirty(id);
        return true;
    }

    public bool Remove(long id)
    {
        if (!_entries.TryRemove(id, out var entry))
        {
            return false;
        }

        RetireFromKey(entry);
        lock (_changeSync)
        {
            _dirty.Remove(id);
            _removed.Add(id);
        }

        return true;
    }

    /// <summary>
    /// Resolves the record id currently tracked for a flow key, if any.
    /// </summary>
    public bool TryGetId(ConnectionFlowKey key, out long id)
    {
        return _tcpByKey.TryGetValue(key, out id)
            || _udpByKey.TryGetValue(key, out id)
            || _passByKey.TryGetValue(key, out id);
    }

    /// <summary>
    /// Closes the record tracked for a flow key, if one exists. Used by the UDP
    /// relay, which owns flow lifetime but only keeps generation state.
    /// </summary>
    public bool CloseByKey(
        ConnectionFlowKey key,
        string reason,
        ConnectionState terminalState = ConnectionState.Closed)
    {
        return TryGetId(key, out var id) && Close(id, reason, terminalState);
    }

    /// <summary>
    /// Adds upload bytes to the record tracked for a flow key. Each call also
    /// counts one packet unless <paramref name="packets"/> overrides it.
    /// </summary>
    public bool AddUploadByKey(ConnectionFlowKey key, long bytes, int packets = 1)
    {
        return TryGetId(key, out var id) && AddUpload(id, bytes, packets);
    }

    /// <summary>Adds download bytes to the record tracked for a flow key.</summary>
    public bool AddDownloadByKey(ConnectionFlowKey key, long bytes, int packets = 1)
    {
        return TryGetId(key, out var id) && AddDownload(id, bytes, packets);
    }

    /// <summary>
    /// Counts one bridged request or response packet for a flow key. UDP byte
    /// totals stay unset because the relay socket is shared across targets.
    /// </summary>
    public bool AddPacketByKey(ConnectionFlowKey key, bool upload)
    {
        return TryGetId(key, out var id) && AddPacket(id, upload);
    }

    /// <summary>Refreshes activity and the last observed remote peer for a flow key.</summary>
    public bool TouchByKey(ConnectionFlowKey key, string? lastRemotePeer = null)
    {
        return TryGetId(key, out var id) && Touch(id, lastRemotePeer);
    }

    public bool TryGetSnapshot(long id, out ConnectionSnapshot snapshot)
    {
        if (_entries.TryGetValue(id, out var entry))
        {
            snapshot = entry.ToSnapshot(this);
            return true;
        }

        snapshot = default;
        return false;
    }

    /// <summary>
    /// Materializes every record. Safe to call from any thread; the returned
    /// list is ordered by id.
    /// </summary>
    public IReadOnlyList<ConnectionSnapshot> Snapshot()
    {
        var entries = _entries.Values.ToArray();
        if (entries.Length == 0)
        {
            return [];
        }

        Array.Sort(entries, static (left, right) => left.Id.CompareTo(right.Id));
        var snapshots = new ConnectionSnapshot[entries.Length];
        for (var index = 0; index < entries.Length; index++)
        {
            snapshots[index] = entries[index].ToSnapshot(this);
        }

        return snapshots;
    }

    /// <summary>
    /// Takes the pending upserts and removals. Removal wins over a pending
    /// upsert for the same id.
    /// </summary>
    public ConnectionRegistryDelta DrainChanges()
    {
        Dictionary<long, byte> dirty;
        HashSet<long> removed;
        lock (_changeSync)
        {
            dirty = _dirty;
            removed = _removed;
            _dirty = new Dictionary<long, byte>();
            _removed = [];
        }

        List<ConnectionSnapshot> upserts = new(dirty.Count);
        List<long> upsertIds = new(dirty.Count);
        foreach (var id in dirty.Keys)
        {
            if (removed.Contains(id))
            {
                continue;
            }

            if (_entries.TryGetValue(id, out var entry))
            {
                upsertIds.Add(id);
                upserts.Add(entry.ToSnapshot(this));
            }
        }

        if (upserts.Count > 1)
        {
            var order = upsertIds.ToArray();
            var items = upserts.ToArray();
            Array.Sort(order, items);
            upserts = [.. items];
        }

        var removals = removed.Count == 0 ? [] : removed.ToArray();
        if (removals.Length > 1)
        {
            Array.Sort(removals);
        }

        return new ConnectionRegistryDelta(RelayEpoch, upserts, removals);
    }

    /// <summary>
    /// Drops expired records. Terminal records are retained briefly so a
    /// connected client can still observe the final state, idle live records
    /// expire on the live TTL, and pass entries expire on the pass TTL.
    /// </summary>
    public int CleanupExpired()
    {
        if (_entries.IsEmpty)
        {
            return 0;
        }

        var now = _timeProvider.GetUtcNow();
        var nowMs = now.ToUnixTimeMilliseconds();
        var removed = 0;
        foreach (var entry in _entries.Values)
        {
            var closedAtMs = entry.ClosedAtUnixMilliseconds;
            if (closedAtMs >= 0)
            {
                if (nowMs - closedAtMs >= _options.ClosedRetention.TotalMilliseconds)
                {
                    removed += Remove(entry.Id) ? 1 : 0;
                }

                continue;
            }

            var ttl = entry.Disposition == ConnectionDisposition.Passed
                ? _options.PassEntryTtl
                : _options.LiveIdleTtl;
            if (nowMs - entry.LastActivityUnixMilliseconds >= ttl.TotalMilliseconds)
            {
                removed += Remove(entry.Id) ? 1 : 0;
            }
        }

        return removed;
    }

    public void Clear()
    {
        var ids = _entries.Keys.ToArray();
        foreach (var id in ids)
        {
            Remove(id);
        }

        _tcpByKey.Clear();
        _udpByKey.Clear();
        _passByKey.Clear();
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Clear();
        lock (_changeSync)
        {
            _dirty.Clear();
            _removed.Clear();
        }
    }

    private long Register(
        ConnectionFlowKey key,
        ConnectionDisposition disposition,
        ConcurrentDictionary<ConnectionFlowKey, long> index,
        ConnectionState state,
        ConnectionStatsScope statsScope,
        bool isLease,
        long udpGeneration,
        string processName,
        string processPath,
        int processId,
        long processStartTimeUtcTicks,
        string matchedPattern,
        PassReason? passReason,
        string closeReason,
        string lastRemotePeer,
        DateTimeOffset? createdAt)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return 0;
        }

        if (_entries.Count >= _options.MaxConnections)
        {
            Interlocked.Increment(ref _rejected);
            return 0;
        }

        var now = _timeProvider.GetUtcNow();
        var created = createdAt ?? now;
        var id = Interlocked.Increment(ref _nextId);
        var entry = new Entry(
            id,
            RelayEpoch,
            disposition,
            key.Transport,
            state,
            statsScope,
            isLease,
            udpGeneration,
            key.ClientAddress,
            key.ClientPort,
            key.RemoteAddress,
            key.RemotePort,
            lastRemotePeer ?? string.Empty,
            key.InterfaceIndex,
            key.SubInterfaceIndex,
            processId,
            processName ?? string.Empty,
            processPath ?? string.Empty,
            processStartTimeUtcTicks,
            matchedPattern ?? string.Empty,
            passReason,
            closeReason ?? string.Empty,
            created,
            now);

        if (!_entries.TryAdd(id, entry))
        {
            Interlocked.Increment(ref _rejected);
            return 0;
        }

        index[key] = id;
        MarkDirty(id);
        return id;
    }

    private void RetireFromKey(Entry entry)
    {
        var index = entry.Disposition switch
        {
            ConnectionDisposition.Passed => _passByKey,
            _ => entry.Transport == ConnectionTransport.Udp ? _udpByKey : _tcpByKey
        };

        var key = entry.FlowKey;
        if (index.TryGetValue(key, out var mapped) && mapped == entry.Id)
        {
            index.TryRemove(new KeyValuePair<ConnectionFlowKey, long>(key, mapped));
        }
    }

    private bool TryGetEntry(long id, out Entry entry)
    {
        if (id <= 0 || Volatile.Read(ref _disposed) != 0)
        {
            entry = null!;
            return false;
        }

        return _entries.TryGetValue(id, out entry!);
    }

    private void MarkDirty(long id)
    {
        lock (_changeSync)
        {
            if (_removed.Contains(id))
            {
                return;
            }

            _dirty[id] = 0;
        }
    }

    private sealed class Entry
    {
        private readonly object _sync = new();
        private ConnectionState _state;
        private string _closeReason;
        private string _lastRemotePeer;
        private string _processName;
        private string _processPath;
        private string _matchedPattern;
        private int _processId;
        private long _processStartTimeUtcTicks;
        private uint _interfaceIndex;
        private uint _subInterfaceIndex;
        private PassReason? _passReason;
        private long _lastActivityUnixMilliseconds;
        private long _closedAtUnixMilliseconds = -1;
        private long _uploadBytes;
        private long _downloadBytes;
        private long _uploadPackets;
        private long _downloadPackets;

        public Entry(
            long id,
            long relayEpoch,
            ConnectionDisposition disposition,
            ConnectionTransport transport,
            ConnectionState state,
            ConnectionStatsScope statsScope,
            bool isLease,
            long udpGeneration,
            string clientAddress,
            ushort clientPort,
            string remoteAddress,
            ushort remotePort,
            string lastRemotePeer,
            uint interfaceIndex,
            uint subInterfaceIndex,
            int processId,
            string processName,
            string processPath,
            long processStartTimeUtcTicks,
            string matchedPattern,
            PassReason? passReason,
            string closeReason,
            DateTimeOffset createdAt,
            DateTimeOffset lastActivity)
        {
            Id = id;
            RelayEpoch = relayEpoch;
            Disposition = disposition;
            Transport = transport;
            StatsScope = statsScope;
            IsLease = isLease;
            UdpGeneration = udpGeneration;
            ClientAddress = clientAddress;
            ClientPort = clientPort;
            RemoteAddress = remoteAddress;
            RemotePort = remotePort;
            _lastRemotePeer = lastRemotePeer;
            _interfaceIndex = interfaceIndex;
            _subInterfaceIndex = subInterfaceIndex;
            _processId = processId;
            _processName = processName;
            _processPath = processPath;
            _processStartTimeUtcTicks = processStartTimeUtcTicks;
            _matchedPattern = matchedPattern;
            _passReason = passReason;
            _closeReason = closeReason;
            _state = state;
            CreatedAt = createdAt;
            _lastActivityUnixMilliseconds = lastActivity.ToUnixTimeMilliseconds();
            ClosedAtUnixMilliseconds = state is ConnectionState.Closed or ConnectionState.Failed
                ? _lastActivityUnixMilliseconds
                : -1;
        }

        public long Id { get; }

        public long RelayEpoch { get; }

        public ConnectionDisposition Disposition { get; }

        public ConnectionTransport Transport { get; }

        public ConnectionStatsScope StatsScope { get; }

        public bool IsLease { get; }

        public long UdpGeneration { get; }

        public string ClientAddress { get; }

        public ushort ClientPort { get; }

        public string RemoteAddress { get; }

        public ushort RemotePort { get; }

        public DateTimeOffset CreatedAt { get; }

        public long ClosedAtUnixMilliseconds
        {
            get => Interlocked.Read(ref _closedAtUnixMilliseconds);
            private set => Interlocked.Exchange(ref _closedAtUnixMilliseconds, value);
        }

        public long LastActivityUnixMilliseconds => Interlocked.Read(ref _lastActivityUnixMilliseconds);

        public ConnectionState State
        {
            get
            {
                lock (_sync)
                {
                    return _state;
                }
            }
        }

        public bool IsLive => State is not (ConnectionState.Closed or ConnectionState.Failed);

        public PassReason? PassReason
        {
            get
            {
                lock (_sync)
                {
                    return _passReason;
                }
            }
        }

        public ConnectionFlowKey FlowKey => new(
            Transport,
            Transport == ConnectionTransport.Tcp ? PacketView.ProtocolTcp : PacketView.ProtocolUdp,
            ClientAddress,
            ClientPort,
            RemoteAddress,
            RemotePort,
            _interfaceIndex,
            _subInterfaceIndex);

        public void SetState(ConnectionState state, string? closeReason)
        {
            long? closedAtMs = null;
            lock (_sync)
            {
                _state = state;
                if (!string.IsNullOrEmpty(closeReason))
                {
                    _closeReason = closeReason;
                }

                if (state is ConnectionState.Closed or ConnectionState.Failed
                    && Interlocked.Read(ref _closedAtUnixMilliseconds) < 0)
                {
                    closedAtMs = Interlocked.Read(ref _lastActivityUnixMilliseconds);
                }
            }

            if (closedAtMs is { } value)
            {
                ClosedAtUnixMilliseconds = value;
            }
        }

        public void SetPassReason(PassReason passReason)
        {
            lock (_sync)
            {
                _passReason = passReason;
            }
        }

        public void UpdateMetadata(
            string? processName,
            string? processPath,
            int? processId,
            long? processStartTimeUtcTicks,
            string? matchedPattern,
            string? lastRemotePeer,
            uint? interfaceIndex,
            uint? subInterfaceIndex)
        {
            lock (_sync)
            {
                if (processName is not null)
                {
                    _processName = processName;
                }

                if (processPath is not null)
                {
                    _processPath = processPath;
                }

                if (processId is { } pid)
                {
                    _processId = pid;
                }

                if (processStartTimeUtcTicks is { } start)
                {
                    _processStartTimeUtcTicks = start;
                }

                if (matchedPattern is not null)
                {
                    _matchedPattern = matchedPattern;
                }

                if (lastRemotePeer is not null)
                {
                    _lastRemotePeer = lastRemotePeer;
                }

                if (interfaceIndex is { } primary)
                {
                    _interfaceIndex = primary;
                }

                if (subInterfaceIndex is { } secondary)
                {
                    _subInterfaceIndex = secondary;
                }
            }
        }

        public void Touch(DateTimeOffset now, string? lastRemotePeer)
        {
            Interlocked.Exchange(ref _lastActivityUnixMilliseconds, now.ToUnixTimeMilliseconds());
            if (lastRemotePeer is not null)
            {
                lock (_sync)
                {
                    _lastRemotePeer = lastRemotePeer;
                }
            }
        }

        public void AddUpload(long bytes, int packets)
        {
            if (bytes > 0)
            {
                Interlocked.Add(ref _uploadBytes, bytes);
            }

            if (packets > 0)
            {
                Interlocked.Add(ref _uploadPackets, packets);
            }
        }

        public void AddDownload(long bytes, int packets)
        {
            if (bytes > 0)
            {
                Interlocked.Add(ref _downloadBytes, bytes);
            }

            if (packets > 0)
            {
                Interlocked.Add(ref _downloadPackets, packets);
            }
        }

        public void AddPacket(bool upload)
        {
            if (upload)
            {
                Interlocked.Increment(ref _uploadPackets);
            }
            else
            {
                Interlocked.Increment(ref _downloadPackets);
            }
        }

        public ConnectionSnapshot ToSnapshot(ConnectionRegistry owner)
        {
            ConnectionState state;
            string closeReason;
            string lastPeer;
            string processName;
            string processPath;
            string matchedPattern;
            int processId;
            long processStart;
            uint interfaceIndex;
            uint subInterfaceIndex;
            PassReason? passReason;
            lock (_sync)
            {
                state = _state;
                closeReason = _closeReason;
                lastPeer = _lastRemotePeer;
                processName = _processName;
                processPath = _processPath;
                matchedPattern = _matchedPattern;
                processId = _processId;
                processStart = _processStartTimeUtcTicks;
                interfaceIndex = _interfaceIndex;
                subInterfaceIndex = _subInterfaceIndex;
                passReason = _passReason;
            }

            var lastActivityMs = Interlocked.Read(ref _lastActivityUnixMilliseconds);
            var closedAtMs = Interlocked.Read(ref _closedAtUnixMilliseconds);
            return new ConnectionSnapshot(
                Id,
                RelayEpoch,
                Transport,
                Disposition,
                state,
                passReason,
                closeReason,
                processId,
                processName,
                processPath,
                processStart,
                matchedPattern,
                ClientAddress,
                ClientPort,
                RemoteAddress,
                RemotePort,
                lastPeer,
                interfaceIndex,
                subInterfaceIndex,
                UdpGeneration,
                TrafficTelemetryProtocol.FromUnixMilliseconds(CreatedAt.ToUnixTimeMilliseconds()),
                TrafficTelemetryProtocol.FromUnixMilliseconds(lastActivityMs),
                closedAtMs < 0 ? null : TrafficTelemetryProtocol.FromUnixMilliseconds(closedAtMs),
                Interlocked.Read(ref _uploadBytes),
                Interlocked.Read(ref _downloadBytes),
                Interlocked.Read(ref _uploadPackets),
                Interlocked.Read(ref _downloadPackets),
                StatsScope,
                IsLease);
        }

        public override string ToString()
        {
            return string.Create(
                CultureInfo.InvariantCulture,
                $"{Transport} id={Id} state={State} client={ClientAddress}:{ClientPort} remote={RemoteAddress}:{RemotePort}");
        }
    }
}
