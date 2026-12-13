using System.Collections.ObjectModel;

namespace ProxiFyre;

/// <summary>
/// One displayed flow. The row wraps the shared <see cref="ConnectionSnapshot"/>
/// and owns only presentation: the relay-side enums, ids, byte counters and
/// epochs stay exactly as the registry published them.
///
/// Rows are long-lived and mutable on purpose. An upsert updates the existing
/// instance, so DataGrid sorting, the selected row and keyboard focus survive a
/// refresh instead of being reset by a rebuild.
/// </summary>
internal sealed class ConnectionRow : ObservableObject
{
    private ConnectionSnapshot _snapshot;

    public ConnectionRow(ConnectionSnapshot snapshot)
    {
        _snapshot = snapshot;
    }

    public ConnectionSnapshot Snapshot => _snapshot;

    public long Id => _snapshot.Id;

    public long RelayEpoch => _snapshot.RelayEpoch;

    public ConnectionTransport Transport => _snapshot.Transport;

    public ConnectionDisposition Disposition => _snapshot.Disposition;

    public ConnectionState State => _snapshot.State;

    public bool IsTerminal => _snapshot.IsTerminal;

    public bool IsLive => _snapshot.IsLive;

    public bool IsLease => _snapshot.IsLease;

    public string ProtocolText => _snapshot.Transport == ConnectionTransport.Udp ? "UDP" : "TCP";

    /// <summary>
    /// Relay decision plus, for a passed flow, the exact reason the router
    /// reported. Nothing is inferred when <see cref="ConnectionSnapshot.PassReason"/>
    /// is null.
    /// </summary>
    public string DispositionText => _snapshot.Disposition switch
    {
        ConnectionDisposition.Relayed => "已中继",
        _ => _snapshot.PassReason is { } reason
            ? $"直接放行 · {DescribePassReason(reason)}"
            : "直接放行"
    };

    /// <summary>Compact variant used inside the table cell.</summary>
    public string DispositionShortText => _snapshot.Disposition switch
    {
        ConnectionDisposition.Relayed => "已中继",
        _ => _snapshot.PassReason is { } reason
            ? $"放行:{DescribePassReason(reason)}"
            : "直接放行"
    };

    /// <summary>
    /// TCP shows the relay state machine; UDP shows a lease because the relay
    /// keeps one socket per local endpoint rather than a byte stream.
    /// </summary>
    public string StateText
    {
        get
        {
            if (_snapshot.Transport == ConnectionTransport.Udp)
            {
                return _snapshot.State switch
                {
                    ConnectionState.Closed => "UDP lease 已释放",
                    ConnectionState.Failed => "UDP lease 失败",
                    _ => "UDP lease"
                };
            }

            return _snapshot.State switch
            {
                ConnectionState.Connecting => "Connecting",
                ConnectionState.Handshaking => "Handshaking",
                ConnectionState.Established => "Established",
                ConnectionState.Active => "Active",
                ConnectionState.Closing => "Closing",
                ConnectionState.Closed => "Closed",
                _ => "Failed"
            };
        }
    }

    public string StateTone => _snapshot.State switch
    {
        ConnectionState.Failed => "error",
        ConnectionState.Closed => "neutral",
        ConnectionState.Connecting or ConnectionState.Handshaking or ConnectionState.Closing => "busy",
        _ => _snapshot.Disposition == ConnectionDisposition.Relayed ? "running" : "neutral"
    };

    public string ProcessText => _snapshot.ProcessId > 0
        ? $"{_snapshot.ProcessName} ({_snapshot.ProcessId})"
        : string.IsNullOrEmpty(_snapshot.ProcessName) ? "—" : _snapshot.ProcessName;

    public string ClientEndpoint => _snapshot.ClientEndpoint;

    public string RemoteEndpoint => _snapshot.RemoteEndpoint;

    public string RemoteEndpointOrLastPeer => string.IsNullOrEmpty(_snapshot.RemoteEndpoint)
        && !string.IsNullOrEmpty(_snapshot.LastRemotePeer)
        ? _snapshot.LastRemotePeer
        : _snapshot.RemoteEndpoint;

    /// <summary>
    /// Interface as reported by the capture path. The sub-interface index is
    /// only shown when the relay actually reported one.
    /// </summary>
    public string InterfaceText
    {
        get
        {
            if (_snapshot.InterfaceIndex == 0)
            {
                return _snapshot.SubInterfaceIndex == 0 ? "—" : $"subif #{_snapshot.SubInterfaceIndex}";
            }

            return _snapshot.SubInterfaceIndex == 0
                ? $"#{_snapshot.InterfaceIndex}"
                : $"#{_snapshot.InterfaceIndex}/{_snapshot.SubInterfaceIndex}";
        }
    }

    public string TransferText =>
        $"↑ {ByteFormat.Format(_snapshot.UploadBytes)} · ↓ {ByteFormat.Format(_snapshot.DownloadBytes)}";

    public string PacketText =>
        $"↑ {_snapshot.UploadPackets} · ↓ {_snapshot.DownloadPackets} packets";

    public string LastActivityText => _snapshot.LastActivityAt == default
        ? "—"
        : _snapshot.LastActivityAt.ToLocalTime().ToString("HH:mm:ss");

    public string CreatedAtText => _snapshot.CreatedAt == default
        ? "—"
        : _snapshot.CreatedAt.ToLocalTime().ToString("HH:mm:ss");

    public string ClosedAtText => _snapshot.ClosedAt is { } closed
        ? closed.ToLocalTime().ToString("HH:mm:ss")
        : "—";

    public string MatchedPattern => _snapshot.MatchedPattern;

    public string MatchedPatternText => string.IsNullOrWhiteSpace(_snapshot.MatchedPattern)
        ? "未记录匹配规则"
        : _snapshot.MatchedPattern;

    public string CloseReasonText => string.IsNullOrWhiteSpace(_snapshot.CloseReason)
        ? "—"
        : _snapshot.CloseReason;

    public string UdpGenerationText => _snapshot.Transport == ConnectionTransport.Udp
        ? $"generation {_snapshot.UdpGeneration}"
        : "—";

    public string UdpLastPeerText => _snapshot.Transport != ConnectionTransport.Udp
        ? "仅 UDP 会话使用 lease / generation。"
        : string.IsNullOrEmpty(_snapshot.LastRemotePeer)
            ? $"generation {_snapshot.UdpGeneration} · last peer 未记录"
            : $"generation {_snapshot.UdpGeneration} · last peer {_snapshot.LastRemotePeer}";

    /// <summary>
    /// Byte counters are only exact per connection for TCP. A UDP lease shares
    /// one outbound socket across remote targets, so the relay reports
    /// aggregate-unknown scope and the UI says so instead of implying precision.
    /// </summary>
    public string StatsScopeText => _snapshot.StatsScope switch
    {
        ConnectionStatsScope.SharedSocketAggregateUnknown =>
            "UDP 共享 socket：字节计数为会话聚合值，无法精确归属到单个远端。",
        _ => "字节计数按连接精确统计。"
    };

    public bool IsStatsScopeApproximate => _snapshot.StatsScope == ConnectionStatsScope.SharedSocketAggregateUnknown;

    public string DetailsEndpointText =>
        $"客户端  {_snapshot.ClientEndpoint}{Environment.NewLine}远端    {RemoteEndpointOrLastPeer}";

    public string DetailsProcessText
    {
        get
        {
            var path = string.IsNullOrEmpty(_snapshot.ProcessPath) ? "路径未知" : _snapshot.ProcessPath;
            var started = _snapshot.ProcessStartTimeUtcTicks == 0
                ? string.Empty
                : $"{Environment.NewLine}start(UTC ticks) {_snapshot.ProcessStartTimeUtcTicks}";
            return $"{_snapshot.ProcessName}  pid={_snapshot.ProcessId}{Environment.NewLine}{path}{started}";
        }
    }

    public string DetailsIdentityText =>
        $"id={_snapshot.Id} · epoch={_snapshot.RelayEpoch} · {DescribeTransport()} · {_snapshot.State}";

    public string RowTooltip =>
        $"{ProcessText} · {ProtocolText} · {DispositionText} · {_snapshot.ClientEndpoint} -> {RemoteEndpointOrLastPeer}";

    /// <summary>True when the snapshot carries no change worth notifying.</summary>
    public bool Matches(ConnectionSnapshot snapshot) => _snapshot.Equals(snapshot);

    public void Apply(ConnectionSnapshot snapshot)
    {
        if (_snapshot.Equals(snapshot))
        {
            return;
        }

        var transportChanged = _snapshot.Transport != snapshot.Transport;
        var stateChanged = _snapshot.State != snapshot.State;
        var dispositionChanged = _snapshot.Disposition != snapshot.Disposition
            || _snapshot.PassReason != snapshot.PassReason;
        var processChanged = _snapshot.ProcessId != snapshot.ProcessId
            || !string.Equals(_snapshot.ProcessName, snapshot.ProcessName, StringComparison.Ordinal)
            || !string.Equals(_snapshot.ProcessPath, snapshot.ProcessPath, StringComparison.Ordinal);
        var scopeChanged = _snapshot.StatsScope != snapshot.StatsScope;

        _snapshot = snapshot;

        OnPropertyChanged(nameof(Snapshot));
        OnPropertyChanged(nameof(Id));
        OnPropertyChanged(nameof(RelayEpoch));
        OnPropertyChanged(nameof(IsTerminal));
        OnPropertyChanged(nameof(IsLive));
        OnPropertyChanged(nameof(IsLease));
        OnPropertyChanged(nameof(ClientEndpoint));
        OnPropertyChanged(nameof(RemoteEndpoint));
        OnPropertyChanged(nameof(RemoteEndpointOrLastPeer));
        OnPropertyChanged(nameof(InterfaceText));
        OnPropertyChanged(nameof(TransferText));
        OnPropertyChanged(nameof(PacketText));
        OnPropertyChanged(nameof(LastActivityText));
        OnPropertyChanged(nameof(CreatedAtText));
        OnPropertyChanged(nameof(ClosedAtText));
        OnPropertyChanged(nameof(MatchedPattern));
        OnPropertyChanged(nameof(MatchedPatternText));
        OnPropertyChanged(nameof(CloseReasonText));
        OnPropertyChanged(nameof(UdpGenerationText));
        OnPropertyChanged(nameof(UdpLastPeerText));
        OnPropertyChanged(nameof(DetailsEndpointText));
        OnPropertyChanged(nameof(DetailsIdentityText));
        OnPropertyChanged(nameof(RowTooltip));

        if (processChanged)
        {
            OnPropertyChanged(nameof(ProcessText));
            OnPropertyChanged(nameof(DetailsProcessText));
        }

        if (scopeChanged)
        {
            OnPropertyChanged(nameof(StatsScopeText));
            OnPropertyChanged(nameof(IsStatsScopeApproximate));
        }

        if (transportChanged)
        {
            OnPropertyChanged(nameof(Transport));
            OnPropertyChanged(nameof(ProtocolText));
            OnPropertyChanged(nameof(UdpGenerationText));
            OnPropertyChanged(nameof(UdpLastPeerText));
        }

        if (stateChanged)
        {
            OnPropertyChanged(nameof(State));
            OnPropertyChanged(nameof(StateText));
            OnPropertyChanged(nameof(StateTone));
        }

        if (dispositionChanged)
        {
            OnPropertyChanged(nameof(Disposition));
            OnPropertyChanged(nameof(DispositionText));
            OnPropertyChanged(nameof(DispositionShortText));
        }

        if (stateChanged || dispositionChanged)
        {
            OnPropertyChanged(nameof(StateTone));
            OnPropertyChanged(nameof(RowTooltip));
        }
    }

    private string DescribeTransport() => _snapshot.Transport == ConnectionTransport.Udp ? "udp" : "tcp";

    /// <summary>
    /// User-facing text for each pass site the packet router reports. The list
    /// mirrors <see cref="PassReason"/> exactly; an unmapped value is rendered
    /// as its own name rather than a vague "unknown".
    /// </summary>
    public static string DescribePassReason(PassReason reason) => reason switch
    {
        PassReason.RuleNotMatched => "规则未匹配",
        PassReason.RelayProcessExcluded => "中继进程自身 socket",
        PassReason.BroadcastMulticast => "广播/组播",
        PassReason.NonInitialTcp => "非初始 TCP 包",
        PassReason.OwnerUnavailable => "无法确定所属进程",
        PassReason.ProcessIdentityUnavailable => "进程身份不可用",
        PassReason.InterfaceUnavailable => "接口索引不可用",
        PassReason.RelayCapacity => "中继容量已满",
        PassReason.QueueSaturated => "发送队列已满",
        PassReason.SendFailed => "转发失败，原包放行",
        _ => "未说明原因"
    };
}

/// <summary>
/// Row store behind the connections page. It ingests the shared telemetry
/// protocol types directly (<see cref="ConnectionSnapshot"/>,
/// <see cref="ConnectionRegistryDelta"/>-shaped upserts, <see cref="TrafficSnapshot"/>
/// aggregates) so there is exactly one connection model in the product.
///
/// Nothing here invents a connection: an empty store stays empty and the page
/// shows a real empty state. Rows older than <see cref="StaleAfter"/> are
/// reported as stale rather than kept as silently live, and a snapshot from an
/// older relay epoch is ignored instead of resurrecting a dead registry.
/// </summary>
internal sealed class ConnectionTelemetryStore
{
    public static readonly TimeSpan StaleAfter = TimeSpan.FromSeconds(6);

    private readonly object _gate = new();
    private readonly Action<Action> _dispatch;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Dictionary<long, ConnectionRow> _byId = [];
    private TrafficSnapshot _summary = TrafficSnapshot.Empty;
    private DateTimeOffset? _lastUpdateAt;
    private bool _isStale;
    private bool _hasSummary;
    private long _epoch;
    private long _summarySequence;

    /// <param name="dispatch">
    /// Marshals a mutation onto the UI thread. The self test passes null, which
    /// means "call directly"; the WPF host passes <c>Dispatcher.InvokeAsync</c>.
    /// </param>
    /// <param name="clock">
    /// Time source for freshness. Injectable so staleness can be tested without
    /// sleeping for <see cref="StaleAfter"/>.
    /// </param>
    public ConnectionTelemetryStore(Action<Action>? dispatch = null, Func<DateTimeOffset>? clock = null)
    {
        _dispatch = dispatch ?? (action => action());
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    /// <summary>Live rows; existing instances are updated in place on upsert.</summary>
    public ObservableCollection<ConnectionRow> Rows { get; } = [];

    public TrafficSnapshot Summary
    {
        get
        {
            lock (_gate)
            {
                return _summary;
            }
        }
    }

    /// <summary>
    /// True once any summary, full batch or upsert has been accepted. It
    /// distinguishes "no telemetry yet" from "a relay session reported zero
    /// traffic or zero connections".
    /// </summary>
    public bool HasSummary
    {
        get
        {
            lock (_gate)
            {
                return _hasSummary;
            }
        }
    }

    /// <summary>Relay epoch of the rows currently displayed; 0 before the first batch.</summary>
    public long Epoch
    {
        get
        {
            lock (_gate)
            {
                return _epoch;
            }
        }
    }

    public DateTimeOffset? LastUpdateAt
    {
        get
        {
            lock (_gate)
            {
                return _lastUpdateAt;
            }
        }
    }

    /// <summary>
    /// True when no summary or batch arrived within <see cref="StaleAfter"/>. A
    /// summary alone keeps the store fresh, so a relay with zero rows is not
    /// reported as stale while its aggregate telemetry is still arriving.
    /// </summary>
    public bool IsStale
    {
        get
        {
            lock (_gate)
            {
                return _isStale;
            }
        }
    }

    public int Count
    {
        get
        {
            lock (_gate)
            {
                return _byId.Count;
            }
        }
    }

    /// <summary>Number of rows the relay last reported as live.</summary>
    public int LiveCount => Rows.Count(row => row.IsLive);

    /// <summary>Number of rows that reached a terminal state.</summary>
    public int ClosedCount => Rows.Count(row => row.IsTerminal);

    /// <summary>Raised after any mutation, on the dispatch thread.</summary>
    public event EventHandler? Changed;

    /// <summary>
    /// Replaces the full row set with a <c>kind=full</c> batch. Rows present in
    /// both the old and new sets are updated in place so selection and sort
    /// order survive. A batch from an older epoch is ignored.
    /// </summary>
    public void ApplyFull(IReadOnlyList<ConnectionSnapshot> connections, long epoch)
    {
        ArgumentNullException.ThrowIfNull(connections);

        _dispatch(() =>
        {
            if (!AdoptEpoch(epoch))
            {
                return;
            }

            var seen = new HashSet<long>();
            foreach (var snapshot in connections)
            {
                if (!seen.Add(snapshot.Id))
                {
                    continue;
                }

                UpsertCore(snapshot);
            }

            foreach (var id in _byId.Keys.Where(id => !seen.Contains(id)).ToArray())
            {
                RemoveCore(id);
            }

            TouchCore();
        });
    }

    /// <summary>
    /// Applies an incremental delta: upserts plus the ids the registry dropped.
    /// This is the <c>kind=upsert</c> + <c>kind=remove</c> pair as one call, and
    /// also accepts a registry delta that carries only removals.
    /// </summary>
    public void ApplyUpsert(
        IReadOnlyList<ConnectionSnapshot> connections,
        IReadOnlyList<long> removedIds,
        long epoch)
    {
        ArgumentNullException.ThrowIfNull(connections);
        ArgumentNullException.ThrowIfNull(removedIds);

        _dispatch(() =>
        {
            if (!AdoptEpoch(epoch))
            {
                return;
            }

            foreach (var snapshot in connections)
            {
                UpsertCore(snapshot);
            }

            foreach (var id in removedIds)
            {
                RemoveCore(id);
            }

            TouchCore();
        });
    }

    /// <summary>Convenience overload for the shared registry delta type.</summary>
    public void ApplyDelta(ConnectionRegistryDelta delta)
    {
        ApplyUpsert(delta.Upserts, delta.Removed, delta.RelayEpoch);
    }

    public void ApplyRemove(IReadOnlyList<long> removedIds, long epoch)
    {
        ArgumentNullException.ThrowIfNull(removedIds);

        _dispatch(() =>
        {
            if (!AdoptEpoch(epoch))
            {
                return;
            }

            foreach (var id in removedIds)
            {
                RemoveCore(id);
            }

            TouchCore();
        });
    }

    public void ApplySummary(TrafficSummaryMessage message)
    {
        ApplySummary(message.Snapshot, message.RelayEpoch, message.Sequence);
    }

    /// <summary>
    /// Applies the <c>kind=summary</c> aggregate (traffic totals, rates and the
    /// relay's own live connection count). Row counts stay derived from the row
    /// set, so the two can be compared instead of one overwriting the other.
    /// </summary>
    public void ApplySummary(TrafficSnapshot snapshot, long epoch = -1, long sequence = -1)
    {
        _dispatch(() =>
        {
            if (epoch >= 0 && !AdoptEpoch(epoch))
            {
                return;
            }

            lock (_gate)
            {
                // A v2 summary carries its own sequence. Same-epoch summaries
                // older than the accepted one are late frames, not new state.
                if (epoch > 0 && sequence > 0)
                {
                    if (sequence <= _summarySequence)
                    {
                        return;
                    }

                    _summarySequence = sequence;
                }

                _summary = snapshot;
                _hasSummary = true;
            }

            TouchCore();
        });
    }

    /// <summary>Drops every row. Used when the relay stops; never to fake data.</summary>
    public void Clear()
    {
        _dispatch(() =>
        {
            lock (_gate)
            {
                _byId.Clear();
                _summary = TrafficSnapshot.Empty;
                _hasSummary = false;
                _summarySequence = 0;
                _lastUpdateAt = null;
                _isStale = false;
                _epoch = 0;
            }

            Rows.Clear();
            Changed?.Invoke(this, EventArgs.Empty);
        });
    }

    /// <summary>
    /// Re-evaluates staleness against the wall clock. The page calls this from
    /// its refresh timer; the store runs no timer of its own, so an unattached
    /// store costs nothing.
    /// </summary>
    public bool RefreshStaleness()
    {
        bool stale;
        lock (_gate)
        {
            stale = _hasSummary
                && _lastUpdateAt is { } last
                && _clock() - last > StaleAfter;
            if (stale == _isStale)
            {
                return stale;
            }

            _isStale = stale;
        }

        _dispatch(() => Changed?.Invoke(this, EventArgs.Empty));
        return stale;
    }

    /// <summary>
    /// Adopts <paramref name="epoch"/> or rejects it. A newer epoch means the
    /// relay restarted, so the previous rows belong to a dead registry and are
    /// dropped; an older epoch is a late frame and is ignored.
    /// </summary>
    private bool AdoptEpoch(long epoch)
    {
        lock (_gate)
        {
            if (epoch <= 0 || epoch == _epoch)
            {
                return true;
            }

            if (epoch < _epoch)
            {
                return false;
            }

            _epoch = epoch;
            _byId.Clear();
            Rows.Clear();
            _summary = TrafficSnapshot.Empty;
            _hasSummary = false;
            _summarySequence = 0;
            return true;
        }
    }

    private void UpsertCore(ConnectionSnapshot snapshot)
    {
        if (_byId.TryGetValue(snapshot.Id, out var existing))
        {
            if (!existing.Matches(snapshot))
            {
                existing.Apply(snapshot);
            }

            return;
        }

        var row = new ConnectionRow(snapshot);
        _byId[snapshot.Id] = row;
        Rows.Add(row);
    }

    private void RemoveCore(long id)
    {
        if (!_byId.Remove(id, out var row))
        {
            return;
        }

        Rows.Remove(row);
    }

    private void TouchCore()
    {
        lock (_gate)
        {
            _lastUpdateAt = _clock();
            _isStale = false;
            _hasSummary = true;
        }

        Changed?.Invoke(this, EventArgs.Empty);
    }
}
