namespace ProxiFyre;

/// <summary>
/// Read-only projection of the aggregate traffic state for the console status
/// bar. It observes <see cref="ConnectionTelemetryStore"/>, the same state the
/// overview and connection pages read, so no display path owns its own copy of
/// the rates.
/// </summary>
internal sealed class TrafficSummaryViewModel : ObservableObject
{
    private readonly ConnectionTelemetryStore _store;

    public TrafficSummaryViewModel(ConnectionTelemetryStore store)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _store.Changed += (_, _) => RaiseAll();
    }

    public bool HasSummary => _store.HasSummary;

    public bool IsStale => _store.IsStale;

    public string UploadText => _store.HasSummary
        ? $"↑ {ByteFormat.FormatRate(_store.Summary.UploadBytesPerSecond)} · {ByteFormat.Format(_store.Summary.UploadBytes)}"
        : "↑ 等待遥测";

    public string DownloadText => _store.HasSummary
        ? $"↓ {ByteFormat.FormatRate(_store.Summary.DownloadBytesPerSecond)} · {ByteFormat.Format(_store.Summary.DownloadBytes)}"
        : "↓ 等待遥测";

    public string TooltipText
    {
        get
        {
            if (!_store.HasSummary)
            {
                return "尚未收到 relay 的流量统计。";
            }

            var summary = _store.Summary;
            var stale = _store.IsStale
                ? $"\n遥测已超过 {ConnectionTelemetryStore.StaleAfter.TotalSeconds:0} 秒未更新。"
                : string.Empty;
            return
                $"relay socket payload 字节，不含直接放行流量。\n" +
                $"TCP  ↑ {ByteFormat.FormatRate(summary.TcpUploadBytesPerSecond)} · {ByteFormat.Format(summary.TcpUploadBytes)}\n" +
                $"TCP  ↓ {ByteFormat.FormatRate(summary.TcpDownloadBytesPerSecond)} · {ByteFormat.Format(summary.TcpDownloadBytes)}\n" +
                $"UDP  ↑ {ByteFormat.FormatRate(summary.UdpUploadBytesPerSecond)} · {ByteFormat.Format(summary.UdpUploadBytes)}\n" +
                $"UDP  ↓ {ByteFormat.FormatRate(summary.UdpDownloadBytesPerSecond)} · {ByteFormat.Format(summary.UdpDownloadBytes)}" +
                stale;
        }
    }

    public string FreshnessText => !_store.HasSummary
        ? "无遥测"
        : _store.IsStale ? "遥测陈旧" : "遥测正常";

    public void Refresh() => RaiseAll();

    private void RaiseAll()
    {
        OnPropertyChanged(nameof(HasSummary));
        OnPropertyChanged(nameof(IsStale));
        OnPropertyChanged(nameof(UploadText));
        OnPropertyChanged(nameof(DownloadText));
        OnPropertyChanged(nameof(TooltipText));
        OnPropertyChanged(nameof(FreshnessText));
    }
}
