using System.Collections.ObjectModel;

namespace ProxiFyre;

/// <summary>
/// One warning/error line surfaced on the overview page. It is derived from the
/// log pane, so the overview never claims a problem that is not in the log.
/// </summary>
internal sealed record OverviewAlert(DateTimeOffset Timestamp, LogLevel Level, string Message)
{
    public string LevelText => Level == LogLevel.Error ? "ERROR" : "WARN";

    public string Tone => Level == LogLevel.Error ? "error" : "warning";

    public string TimestampText => Timestamp.ToLocalTime().ToString("HH:mm:ss");

    public override string ToString() => $"{TimestampText}  {LevelText}  {Message}";
}

/// <summary>
/// Read-only composition of the facts the overview page shows. Every value is
/// supplied by the host: nothing here polls the relay, invents a driver state or
/// infers a running relay from the presence of rows.
/// </summary>
internal sealed class SessionOverviewViewModel : ObservableObject
{
    private const int MaxAlerts = 5;

    private readonly RelayControlViewModel _relay;
    private readonly ConnectionTelemetryStore _connections;
    private string _coreProcessText = "尚未载入";
    private string _coreProcessHint = "点击载入模组后将从同名进程中选择可注入的 GUI 进程。";
    private string _configPath = "—";
    private string _licenseKey = "—";
    private int _ruleCount;
    private int _enabledRuleCount;

    public SessionOverviewViewModel(RelayControlViewModel relay, ConnectionTelemetryStore connections)
    {
        _relay = relay ?? throw new ArgumentNullException(nameof(relay));
        _connections = connections ?? throw new ArgumentNullException(nameof(connections));
        _relay.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName is nameof(RelayControlViewModel.State)
                or nameof(RelayControlViewModel.StateText)
                or nameof(RelayControlViewModel.StateTone)
                or nameof(RelayControlViewModel.ErrorSummary)
                or nameof(RelayControlViewModel.CanStart)
                or nameof(RelayControlViewModel.CanStop)
                or nameof(RelayControlViewModel.CanCancel)
                or nameof(RelayControlViewModel.IsBusy))
            {
                RaiseRelayProperties();
            }
        };
        _connections.Changed += (_, _) => RaiseConnectionProperties();

        StartCommand = new AsyncRelayCommand(
            () => _relay.StartRegisteredAsync(),
            () => _relay.CanStart) { ErrorHandler = ex => RelayLog?.Invoke(ex.Message) };
        StopCommand = new AsyncRelayCommand(
            () => _relay.StopRegisteredAsync(),
            () => _relay.CanStop) { ErrorHandler = ex => RelayLog?.Invoke(ex.Message) };
        CancelCommand = new RelayCommand(
            () => _relay.RequestCancellation(),
            () => _relay.CanCancel);
        ReloadCommand = new RelayCommand(() => ReloadRequested?.Invoke(this, EventArgs.Empty));
    }

    /// <summary>
    /// Raised by the overview reload button. The page does not reload anything
    /// itself: it asks the host, which owns the configuration store and the
    /// module reload command.
    /// </summary>
    public event EventHandler? ReloadRequested;

    public RelayCommand ReloadCommand { get; }

    /// <summary>Host log sink used only for command failures; may be null.</summary>
    public Action<string>? RelayLog { get; set; }

    public RelayControlViewModel Relay => _relay;

    /// <summary>
    /// Starts the relay through the delegate the host registered with
    /// <see cref="RelayControlViewModel.SetHandlers"/>. The command stays disabled
    /// until that delegate exists, so the page cannot claim to have started
    /// anything on its own.
    /// </summary>
    public AsyncRelayCommand StartCommand { get; }

    public AsyncRelayCommand StopCommand { get; }

    public RelayCommand CancelCommand { get; }

    public ObservableCollection<OverviewAlert> Alerts { get; } = [];

    public string CoreProcessText
    {
        get => _coreProcessText;
        private set => SetProperty(ref _coreProcessText, value);
    }

    public string CoreProcessHint
    {
        get => _coreProcessHint;
        private set => SetProperty(ref _coreProcessHint, value);
    }

    public string ConfigPath
    {
        get => _configPath;
        private set => SetProperty(ref _configPath, value);
    }

    public string LicenseKey
    {
        get => _licenseKey;
        private set
        {
            if (!SetProperty(ref _licenseKey, value))
            {
                return;
            }

            OnPropertyChanged(nameof(LicenseKeyDisplay));
        }
    }

    /// <summary>
    /// The licence key is shown in a masked form unless the host decides
    /// otherwise; this keeps the overview from printing a secret in a screenshot.
    /// </summary>
    public string LicenseKeyDisplay
    {
        get
        {
            if (string.IsNullOrWhiteSpace(_licenseKey) || _licenseKey == "—")
            {
                return "未配置";
            }

            return _licenseKey.Length <= 8
                ? new string('•', _licenseKey.Length)
                : $"{_licenseKey[..4]}…{_licenseKey[^4..]}";
        }
    }

    public int RuleCount
    {
        get => _ruleCount;
        private set
        {
            if (SetProperty(ref _ruleCount, value))
            {
                OnPropertyChanged(nameof(RuleText));
            }
        }
    }

    public int EnabledRuleCount
    {
        get => _enabledRuleCount;
        private set
        {
            if (SetProperty(ref _enabledRuleCount, value))
            {
                OnPropertyChanged(nameof(RuleText));
            }
        }
    }

    public string RuleText => RuleCount == 0
        ? "尚未配置应用规则"
        : $"{EnabledRuleCount} 启用 / {RuleCount} 总计";

    public int ActiveConnectionCount => _connections.LiveCount;

    public int ClosedConnectionCount => _connections.ClosedCount;

    public string ConnectionText => !_connections.HasSummary
        ? "尚未收到连接遥测"
        : _connections.Count == 0
            ? "已收到遥测 · 当前无连接记录"
            : $"进行中 {ActiveConnectionCount} · 已关闭 {ClosedConnectionCount}";

    public string UploadText => _connections.HasSummary
        ? $"{ByteFormat.FormatRate(_connections.Summary.UploadBytesPerSecond)} · {ByteFormat.Format(_connections.Summary.UploadBytes)}"
        : "等待遥测";

    public string DownloadText => _connections.HasSummary
        ? $"{ByteFormat.FormatRate(_connections.Summary.DownloadBytesPerSecond)} · {ByteFormat.Format(_connections.Summary.DownloadBytes)}"
        : "等待遥测";

    public string StateText => _relay.StateText;

    public string StateTone => _relay.StateTone;

    public bool HasError => _relay.HasError;

    public string ErrorSummary => _relay.ErrorSummary;

    public string ErrorDetail => _relay.ErrorDetail;

    public bool HasErrorDetail => _relay.HasErrorDetail;

    public bool IsRelayBusy => _relay.IsBusy;

    public bool CanCancel => _relay.CanCancel;

    /// <summary>
    /// Explains why the start button is disabled. The text distinguishes
    /// "not wired by the host" from "operation in progress" instead of leaving
    /// a dead button without a reason.
    /// </summary>
    public string StartHint
    {
        get
        {
            if (!_relay.HasStartHandler)
            {
                return "宿主尚未接入启动委托。";
            }

            return _relay.IsBusy ? "操作进行中。" : string.Empty;
        }
    }

    public int WarnCount => Alerts.Count(alert => alert.Level == LogLevel.Warn);

    public int ErrorCount => Alerts.Count(alert => alert.Level == LogLevel.Error);

    public string AlertSummary => Alerts.Count == 0
        ? "最近没有警告或错误。"
        : $"{WarnCount} 条 WARN · {ErrorCount} 条 ERROR";

    public bool HasAlerts => Alerts.Count > 0;

    public void SetCoreProcessInfo(string text, string networkOwnerHint)
    {
        CoreProcessText = string.IsNullOrWhiteSpace(text) ? "尚未载入" : text;
        CoreProcessHint = string.IsNullOrWhiteSpace(networkOwnerHint)
            ? string.Empty
            : networkOwnerHint;
    }

    public void SetConfigPath(string? configPath)
    {
        ConfigPath = string.IsNullOrWhiteSpace(configPath) ? "—" : configPath;
    }

    public void SetLicenseKey(string? licenseKey)
    {
        LicenseKey = string.IsNullOrWhiteSpace(licenseKey) ? "—" : licenseKey;
    }

    public void SetRuleCounts(int enabledCount, int totalCount)
    {
        EnabledRuleCount = Math.Max(0, enabledCount);
        RuleCount = Math.Max(0, totalCount);
    }

    /// <summary>
    /// Rebuilds the alert list from the newest WARN/ERROR lines. The caller
    /// passes the already-filtered log projection; the overview keeps the last
    /// few entries so the page stays a summary.
    /// </summary>
    public void SetAlerts(IEnumerable<OverviewAlert> alerts)
    {
        var newest = alerts
            .OrderByDescending(alert => alert.Timestamp)
            .Take(MaxAlerts)
            .ToArray();

        Alerts.Clear();
        foreach (var alert in newest)
        {
            Alerts.Add(alert);
        }

        OnPropertyChanged(nameof(HasAlerts));
        OnPropertyChanged(nameof(WarnCount));
        OnPropertyChanged(nameof(ErrorCount));
        OnPropertyChanged(nameof(AlertSummary));
    }

    private void RaiseRelayProperties()
    {
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(StateTone));
        OnPropertyChanged(nameof(HasError));
        OnPropertyChanged(nameof(ErrorSummary));
        OnPropertyChanged(nameof(IsRelayBusy));
        OnPropertyChanged(nameof(CanCancel));
        OnPropertyChanged(nameof(StartHint));
        StartCommand.RaiseCanExecuteChanged();
        StopCommand.RaiseCanExecuteChanged();
        CancelCommand.RaiseCanExecuteChanged();
    }

    private void RaiseConnectionProperties()
    {
        OnPropertyChanged(nameof(ActiveConnectionCount));
        OnPropertyChanged(nameof(ClosedConnectionCount));
        OnPropertyChanged(nameof(ConnectionText));
        OnPropertyChanged(nameof(UploadText));
        OnPropertyChanged(nameof(DownloadText));
    }
}
