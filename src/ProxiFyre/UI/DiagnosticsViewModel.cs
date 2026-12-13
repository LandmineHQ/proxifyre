using System.Collections.ObjectModel;

namespace ProxiFyre;

/// <summary>
/// One row of the diagnostics table. It wraps the shared
/// <see cref="DiagnosticCheck"/> so the table, the clipboard report and the
/// exported JSON all describe the exact same check.
/// </summary>
internal sealed class DiagnosticRow(DiagnosticCheck check)
{
    public DiagnosticCheck Check { get; } = check;

    public string Code => Check.Code;

    public string Stage => Check.Stage;

    public string StatusText => Check.StatusText;

    public string StatusTone => Check.Status switch
    {
        DiagnosticStatus.Pass => "running",
        DiagnosticStatus.Warn => "warning",
        DiagnosticStatus.Fail => "error",
        _ => "neutral"
    };

    public string Summary => Check.Summary;

    public string Detail => Check.Detail ?? string.Empty;

    public bool HasDetail => !string.IsNullOrWhiteSpace(Check.Detail);

    public string Remediation => Check.Remediation ?? string.Empty;

    public bool HasRemediation => !string.IsNullOrWhiteSpace(Check.Remediation);

    public string Win32Text => Check.Win32Error is { } code
        ? $"{code} {Check.Win32Symbol ?? string.Empty}".Trim()
        : "—";

    public string Tooltip => string.Join(
        Environment.NewLine,
        new[] { Summary, Detail, Remediation }.Where(value => !string.IsNullOrWhiteSpace(value)));
}

/// <summary>
/// Drives the diagnostics page. The actual probe is
/// <see cref="WinDivertNative.Inspect"/>; it is a blocking P/Invoke sequence, so
/// every run is marshalled onto a background thread and the page stays
/// responsive. The view model never installs a service, changes a registry
/// value or opens a real driver handle on its own: <c>probeOpen</c> stays false
/// unless the host explicitly asks for the elevated probe.
/// </summary>
internal sealed class DiagnosticsViewModel : ObservableObject
{
    private readonly Func<string?, bool, WinDivertDiagnosticReport> _inspect;
    private readonly Action<Action> _dispatch;
    private WinDivertDiagnosticReport? _report;
    private bool _isRunning;
    private string _statusText = "尚未运行检测。";
    private string _lastRunText = "—";
    private string? _lastError;

    /// <param name="inspect">
    /// The probe. Defaults to <see cref="WinDivertNative.Inspect"/>; the self
    /// test injects a delegate instead.
    /// </param>
    /// <param name="dispatch">
    /// Marshals results back onto the UI thread. Null means "call directly".
    /// </param>
    public DiagnosticsViewModel(
        Func<string?, bool, WinDivertDiagnosticReport>? inspect = null,
        Action<Action>? dispatch = null)
    {
        _inspect = inspect ?? WinDivertNative.Inspect;
        _dispatch = dispatch ?? (action => action());
    }

    public ObservableCollection<DiagnosticRow> Checks { get; } = [];

    public WinDivertDiagnosticReport? Report => _report;

    public bool IsRunning
    {
        get => _isRunning;
        private set
        {
            if (!SetProperty(ref _isRunning, value))
            {
                return;
            }

            OnPropertyChanged(nameof(CanRun));
        }
    }

    public bool CanRun => !_isRunning;

    public string StatusText
    {
        get => _statusText;
        private set => SetProperty(ref _statusText, value);
    }

    public string LastRunText
    {
        get => _lastRunText;
        private set => SetProperty(ref _lastRunText, value);
    }

    public string? LastError
    {
        get => _lastError;
        private set
        {
            if (!SetProperty(ref _lastError, value))
            {
                return;
            }

            OnPropertyChanged(nameof(HasError));
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(_lastError);

    public bool HasReport => _report is not null;

    public bool HasFailure => _report?.HasFailure ?? false;

    public string OverallTone
    {
        get
        {
            if (_report is null)
            {
                return "neutral";
            }

            if (_report.HasFailure)
            {
                return "error";
            }

            return _report.Checks.Any(check => check.Status == DiagnosticStatus.Warn)
                ? "warning"
                : "running";
        }
    }

    public string PassCountText => _report is null
        ? "—"
        : $"{_report.Checks.Count(check => check.Status == DiagnosticStatus.Pass)} pass · "
          + $"{_report.Checks.Count(check => check.Status == DiagnosticStatus.Warn)} warn · "
          + $"{_report.Checks.Count(check => check.Status == DiagnosticStatus.Fail)} fail · "
          + $"{_report.Checks.Count(check => check.Status == DiagnosticStatus.Skipped)} skip";

    public string EnvironmentText
    {
        get
        {
            if (_report is null)
            {
                return "尚未采集环境信息。";
            }

            var elevated = DiagnosticEnvironment.IsElevated ? "已提权" : "未提权";
            var architecture = Environment.Is64BitProcess ? "x64" : "非 x64";
            return $"{architecture} · {elevated} · resolved {_report.ResolvedDirectory ?? "<none>"}";
        }
    }

    public string AssetText
    {
        get
        {
            if (_report is null)
            {
                return "尚未校验原生资源。";
            }

            return $"{DescribeAsset("WinDivert.dll", _report.NativeDll)}"
                + Environment.NewLine
                + DescribeAsset("WinDivert64.sys", _report.DriverSys)
                + Environment.NewLine
                + $"service: {_report.Service.Summary}";
        }
    }

    public string LoadedModuleText => _report?.LoadedModulePath ?? "未在本进程加载 WinDivert.dll。";

    public string PrimaryFailureText => _report is null
        ? string.Empty
        : _report.HasFailure ? _report.PrimaryFailure : string.Empty;

    /// <summary>Raised after a run completes so the page can refresh its bindings.</summary>
    public event EventHandler? ReportChanged;

    /// <summary>
    /// Runs the non-destructive inspection. Returns the report so a caller can
    /// export it without reading mutable state; failures are reported through
    /// <see cref="LastError"/> instead of being swallowed.
    /// </summary>
    public async Task<WinDivertDiagnosticReport?> RefreshAsync(bool probeOpen = false, string? nativeDirectory = null)
    {
        if (_isRunning)
        {
            return _report;
        }

        IsRunning = true;
        StatusText = probeOpen ? "正在检测（含驱动句柄探测）..." : "正在检测...";
        LastError = null;
        try
        {
            var report = await Task.Run(() => _inspect(nativeDirectory, probeOpen)).ConfigureAwait(true);
            Apply(report);
            return report;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            StatusText = $"检测失败：{ex.Message}";
            return null;
        }
        finally
        {
            IsRunning = false;
            _dispatch(() => { });
        }
    }

    /// <summary>
    /// Applies an externally produced report (for example one produced by the
    /// host at startup). Keeps the page consistent with whatever ran.
    /// </summary>
    public void Apply(WinDivertDiagnosticReport report)
    {
        ArgumentNullException.ThrowIfNull(report);
        _report = report;
        Checks.Clear();
        foreach (var check in report.Checks)
        {
            Checks.Add(new DiagnosticRow(check));
        }

        LastRunText = report.Timestamp.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss");
        var failures = report.Checks.Count(check => check.Status == DiagnosticStatus.Fail);
        StatusText = failures == 0
            ? "检测完成，未发现阻断项。"
            : $"检测完成：{failures} 项阻断。";

        OnPropertyChanged(nameof(Report));
        OnPropertyChanged(nameof(HasReport));
        OnPropertyChanged(nameof(HasFailure));
        OnPropertyChanged(nameof(OverallTone));
        OnPropertyChanged(nameof(PassCountText));
        OnPropertyChanged(nameof(EnvironmentText));
        OnPropertyChanged(nameof(AssetText));
        OnPropertyChanged(nameof(LoadedModuleText));
        OnPropertyChanged(nameof(PrimaryFailureText));
        ReportChanged?.Invoke(this, EventArgs.Empty);
    }

    /// <summary>Plain-text report for the clipboard. Empty until a run finished.</summary>
    public string BuildPlainTextReport() => _report?.ToPlainText() ?? string.Empty;

    /// <summary>JSON report for export. Empty until a run finished.</summary>
    public string BuildJsonReport() => _report?.ToJson() ?? string.Empty;

    private static string DescribeAsset(string label, NativeAssetInspection? asset)
    {
        if (asset is null)
        {
            return $"{label}: 未检测";
        }

        if (!asset.Exists)
        {
            return $"{label}: 缺失 · {asset.Path}";
        }

        var hash = asset.HashMatches ? "hash 匹配" : "hash 不匹配";
        return $"{label}: {asset.Length} bytes · {hash}";
    }
}
