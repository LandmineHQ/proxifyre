using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows.Data;

namespace ProxiFyre;

internal enum ConnectionFilter
{
    All = 0,
    Relayed = 1,
    Passed = 2,
    Tcp = 3,
    Udp = 4,
    Live = 5
}

/// <summary>
/// Presentation state for the connections page: filtering, search, selection
/// and the detail pane. Row data lives in <see cref="ConnectionTelemetryStore"/>;
/// this view model only projects a filtered view of it and never mutates rows.
/// </summary>
internal sealed class ConnectionsViewModel : ObservableObject
{
    private readonly ConnectionTelemetryStore _store;
    private readonly ICollectionView _view;
    private ConnectionFilter _filter = ConnectionFilter.All;
    private string _searchText = string.Empty;
    private ConnectionRow? _selectedRow;
    private bool _isPaused;
    private bool _showClosed = true;
    private string _statusText = "尚未收到连接遥测。";

    public ConnectionsViewModel(ConnectionTelemetryStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _view = CollectionViewSource.GetDefaultView(_store.Rows);
        _view.Filter = FilterRow;
        _view.SortDescriptions.Add(new SortDescription(nameof(ConnectionRow.IsTerminal), ListSortDirection.Ascending));
        _view.SortDescriptions.Add(new SortDescription(nameof(ConnectionRow.LastActivityText), ListSortDirection.Descending));

        _store.Changed += (_, _) => OnStoreChanged();
    }

    public ICollectionView View => _view;

    public ConnectionTelemetryStore Store => _store;

    public ConnectionFilter Filter
    {
        get => _filter;
        set
        {
            if (!SetProperty(ref _filter, value))
            {
                return;
            }

            OnPropertyChanged(nameof(IsFilterAll));
            OnPropertyChanged(nameof(IsFilterRelayed));
            OnPropertyChanged(nameof(IsFilterPassed));
            OnPropertyChanged(nameof(IsFilterTcp));
            OnPropertyChanged(nameof(IsFilterUdp));
            OnPropertyChanged(nameof(IsFilterLive));
            OnPropertyChanged(nameof(FilterSummary));
            RefreshView();
        }
    }

    // Radio-style properties so segmented filter buttons bind without converters.
    public bool IsFilterAll
    {
        get => _filter == ConnectionFilter.All;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.All;
            }
        }
    }

    public bool IsFilterRelayed
    {
        get => _filter == ConnectionFilter.Relayed;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.Relayed;
            }
        }
    }

    public bool IsFilterPassed
    {
        get => _filter == ConnectionFilter.Passed;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.Passed;
            }
        }
    }

    public bool IsFilterTcp
    {
        get => _filter == ConnectionFilter.Tcp;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.Tcp;
            }
        }
    }

    public bool IsFilterUdp
    {
        get => _filter == ConnectionFilter.Udp;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.Udp;
            }
        }
    }

    public bool IsFilterLive
    {
        get => _filter == ConnectionFilter.Live;
        set
        {
            if (value)
            {
                Filter = ConnectionFilter.Live;
            }
        }
    }

    public string FilterSummary => _filter switch
    {
        ConnectionFilter.Relayed => "仅已中继",
        ConnectionFilter.Passed => "仅直接放行",
        ConnectionFilter.Tcp => "仅 TCP",
        ConnectionFilter.Udp => "仅 UDP",
        ConnectionFilter.Live => "仅进行中",
        _ => "全部协议与处置"
    };

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (!SetProperty(ref _searchText, value ?? string.Empty))
            {
                return;
            }

            OnPropertyChanged(nameof(HasSearchText));
            RefreshView();
        }
    }

    public bool HasSearchText => _searchText.Length > 0;

    /// <summary>
    /// Pausing freezes the projected view without stopping the store from
    /// ingesting batches, so resuming immediately shows the current truth.
    /// </summary>
    public bool IsPaused
    {
        get => _isPaused;
        set
        {
            if (!SetProperty(ref _isPaused, value))
            {
                return;
            }

            OnPropertyChanged(nameof(PauseLabel));
            RefreshStatus();
        }
    }

    public string PauseLabel => _isPaused ? "刷新已暂停" : "刷新中";

    public bool ShowClosed
    {
        get => _showClosed;
        set
        {
            if (!SetProperty(ref _showClosed, value))
            {
                return;
            }

            RefreshView();
        }
    }

    /// <summary>
    /// Selected row. Assigning a row resolves to the live instance with the same
    /// id so a refresh cannot leave the detail pane pointing at a detached object.
    /// </summary>
    public ConnectionRow? SelectedRow
    {
        get => _selectedRow;
        set
        {
            var resolved = ResolveSelection(value);
            if (ReferenceEquals(_selectedRow, resolved))
            {
                return;
            }

            _selectedRow = resolved;
            OnPropertyChanged(nameof(SelectedRow));
            RaiseSelectionProperties();
        }
    }

    public bool HasSelection => _selectedRow is not null;

    public string SelectionTitle => _selectedRow is null
        ? "未选择连接"
        : $"{_selectedRow.ProtocolText} · {_selectedRow.ProcessText}";

    public string SelectionStateText => _selectedRow?.StateText ?? "—";

    public string SelectionStateTone => _selectedRow?.StateTone ?? "neutral";

    public string SelectionDispositionText => _selectedRow?.DispositionText ?? "—";

    public string SelectionEndpointText => _selectedRow?.DetailsEndpointText ?? string.Empty;

    public string SelectionProcessText => _selectedRow?.DetailsProcessText ?? string.Empty;

    public string SelectionIdentityText => _selectedRow?.DetailsIdentityText ?? string.Empty;

    public string SelectionMatchedPatternText => _selectedRow?.MatchedPatternText ?? "—";

    public string SelectionUdpText => _selectedRow?.UdpLastPeerText ?? string.Empty;

    public string SelectionStatsScopeText => _selectedRow?.StatsScopeText ?? string.Empty;

    public bool SelectionStatsApproximate => _selectedRow?.IsStatsScopeApproximate ?? false;

    public string SelectionInterfaceText => _selectedRow?.InterfaceText ?? "—";

    public string SelectionCloseReasonText => _selectedRow?.CloseReasonText ?? "—";

    public string SelectionTransferText => _selectedRow?.TransferText ?? string.Empty;

    public string SelectionPacketText => _selectedRow?.PacketText ?? string.Empty;

    public string SelectionCreatedAtText => _selectedRow?.CreatedAtText ?? "—";

    public string SelectionLastActivityText => _selectedRow?.LastActivityText ?? "—";

    public string SelectionClosedAtText => _selectedRow?.ClosedAtText ?? "—";

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public bool IsEmpty => _view.IsEmpty;

    // Counts are computed from the real row set, never from placeholders.
    public int RelayedCount => _store.Rows.Count(row => row.IsLive
        && row.Disposition == ConnectionDisposition.Relayed);

    public int PassedCount => _store.Rows.Count(row => row.IsLive
        && row.Disposition == ConnectionDisposition.Passed);

    public int TcpCount => _store.Rows.Count(row => row.IsLive
        && row.Transport == ConnectionTransport.Tcp);

    public int UdpCount => _store.Rows.Count(row => row.IsLive
        && row.Transport == ConnectionTransport.Udp);

    public int ClosedCount => _store.ClosedCount;

    public int LiveCount => _store.LiveCount;

    public string SummaryText
    {
        get
        {
            var summary = _store.Summary;
            if (!_store.HasSummary)
            {
                return "尚未收到连接遥测。";
            }

            var counts = _store.Count == 0
                ? "当前无连接记录"
                : $"进行中 {LiveCount} · 已关闭 {ClosedCount}";
            return $"{counts} · ↑ {ByteFormat.FormatRate(summary.UploadBytesPerSecond)} · ↓ {ByteFormat.FormatRate(summary.DownloadBytesPerSecond)}";
        }
    }

    public string EpochText => _store.Epoch == 0
        ? "relay epoch 未知"
        : $"relay epoch {_store.Epoch}";

    public bool IsStale => _store.IsStale;

    public string StaleBannerText => _store.IsStale
        ? $"遥测已超过 {ConnectionTelemetryStore.StaleAfter.TotalSeconds:0} 秒未更新；下表为最后一次收到的快照。"
        : string.Empty;

    /// <summary>Called by the page timer to age the stale indicator.</summary>
    public void Ticker()
    {
        if (_store.RefreshStaleness())
        {
            OnPropertyChanged(nameof(IsStale));
            OnPropertyChanged(nameof(StaleBannerText));
        }

        RefreshStatus();
    }

    public bool CanClearClosed => ClosedCount > 0;

    /// <summary>
    /// Drops terminal rows from the display. This is a display-only action: it
    /// never tells the relay to forget a connection, so a later full batch still
    /// reports the authoritative set.
    /// </summary>
    public void ClearClosed()
    {
        var closed = _store.Rows.Where(row => row.IsTerminal).Select(row => row.Id).ToArray();
        if (closed.Length == 0)
        {
            return;
        }

        if (ReferenceEquals(_selectedRow, null) || _selectedRow.IsTerminal)
        {
            SelectedRow = null;
        }

        _store.ApplyRemove(closed, _store.Epoch);
    }

    /// <summary>Focuses the search box (Ctrl+F).</summary>
    public event EventHandler? SearchFocusRequested;

    public void RequestSearchFocus() => SearchFocusRequested?.Invoke(this, EventArgs.Empty);

    private ConnectionRow? ResolveSelection(ConnectionRow? candidate)
    {
        if (candidate is null)
        {
            return null;
        }

        return _store.Rows.FirstOrDefault(row => row.Id == candidate.Id) ?? candidate;
    }

    private bool FilterRow(object item)
    {
        if (item is not ConnectionRow row)
        {
            return false;
        }

        if (!_showClosed && row.IsTerminal)
        {
            return false;
        }

        var matchesFilter = _filter switch
        {
            ConnectionFilter.Relayed => row.Disposition == ConnectionDisposition.Relayed,
            ConnectionFilter.Passed => row.Disposition == ConnectionDisposition.Passed,
            ConnectionFilter.Tcp => row.Transport == ConnectionTransport.Tcp,
            ConnectionFilter.Udp => row.Transport == ConnectionTransport.Udp,
            ConnectionFilter.Live => row.IsLive,
            _ => true
        };

        if (!matchesFilter)
        {
            return false;
        }

        if (_searchText.Length == 0)
        {
            return true;
        }

        return Contains(row.Snapshot.ProcessName, _searchText)
            || Contains(row.Snapshot.ProcessPath, _searchText)
            || Contains(row.ClientEndpoint, _searchText)
            || Contains(row.RemoteEndpoint, _searchText)
            || Contains(row.Snapshot.LastRemotePeer, _searchText)
            || Contains(row.Snapshot.MatchedPattern, _searchText)
            || Contains(row.Snapshot.CloseReason, _searchText)
            || Contains(row.Snapshot.ProcessId.ToString(System.Globalization.CultureInfo.InvariantCulture), _searchText);
    }

    private static bool Contains(string? value, string searchText)
    {
        return !string.IsNullOrEmpty(value)
            && value.Contains(searchText, StringComparison.OrdinalIgnoreCase);
    }

    private void RefreshView()
    {
        _view.Refresh();
        RefreshStatus();
    }

    private void OnStoreChanged()
    {
        // A row can disappear while it is selected (removal or relay restart);
        // drop the detail pane instead of showing a detached snapshot.
        if (_selectedRow is not null
            && !_store.Rows.Any(row => row.Id == _selectedRow.Id))
        {
            _selectedRow = null;
            OnPropertyChanged(nameof(SelectedRow));
            RaiseSelectionProperties();
        }

        if (!_isPaused)
        {
            _view.Refresh();
        }

        RefreshStatus();
    }

    private void RaiseSelectionProperties()
    {
        OnPropertyChanged(nameof(HasSelection));
        OnPropertyChanged(nameof(SelectionTitle));
        OnPropertyChanged(nameof(SelectionStateText));
        OnPropertyChanged(nameof(SelectionStateTone));
        OnPropertyChanged(nameof(SelectionDispositionText));
        OnPropertyChanged(nameof(SelectionEndpointText));
        OnPropertyChanged(nameof(SelectionProcessText));
        OnPropertyChanged(nameof(SelectionIdentityText));
        OnPropertyChanged(nameof(SelectionMatchedPatternText));
        OnPropertyChanged(nameof(SelectionUdpText));
        OnPropertyChanged(nameof(SelectionStatsScopeText));
        OnPropertyChanged(nameof(SelectionStatsApproximate));
        OnPropertyChanged(nameof(SelectionInterfaceText));
        OnPropertyChanged(nameof(SelectionCloseReasonText));
        OnPropertyChanged(nameof(SelectionTransferText));
        OnPropertyChanged(nameof(SelectionPacketText));
        OnPropertyChanged(nameof(SelectionCreatedAtText));
        OnPropertyChanged(nameof(SelectionLastActivityText));
        OnPropertyChanged(nameof(SelectionClosedAtText));
    }

    private void RefreshStatus()
    {
        OnPropertyChanged(nameof(IsEmpty));
        OnPropertyChanged(nameof(RelayedCount));
        OnPropertyChanged(nameof(PassedCount));
        OnPropertyChanged(nameof(TcpCount));
        OnPropertyChanged(nameof(UdpCount));
        OnPropertyChanged(nameof(ClosedCount));
        OnPropertyChanged(nameof(LiveCount));
        OnPropertyChanged(nameof(CanClearClosed));
        OnPropertyChanged(nameof(SummaryText));
        OnPropertyChanged(nameof(EpochText));
        OnPropertyChanged(nameof(IsStale));
        OnPropertyChanged(nameof(StaleBannerText));

        var total = _store.Count;
        if (total == 0)
        {
            StatusText = _store.HasSummary ? "遥测正常，当前没有连接记录。" : "尚未收到连接遥测。";
            return;
        }

        var visible = _view.Cast<object>().Count();
        var paused = _isPaused ? " · 刷新已暂停" : string.Empty;
        StatusText = $"显示 {visible} / {total} 条连接{paused}";
    }
}
