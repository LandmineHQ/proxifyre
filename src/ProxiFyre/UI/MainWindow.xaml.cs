using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Threading;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace ProxiFyre;

public partial class MainWindow : Window
{
    private const string DefaultSourceUrl = "https://github.com/LandmineHQ/proxifyre";
    private const int SwRestore = 9;
    private const int LogPageCapacity = 1000;

    private readonly ApplicationRulesManager _rulesManager = new();
    private readonly ObservableCollection<string> _logs = [];
    private readonly ConfigurationStore _configurationStore = new(Path.Combine(AppContext.BaseDirectory, "app-config.json"));
    private readonly SettingsViewModel _settingsViewModel = new();
    private readonly Lazy<UuRuntimePatcher> _uuRuntimePatcher = new(() => new UuRuntimePatcher());
    private readonly DispatcherTimer _uuMonitorTimer = new()
    {
        Interval = TimeSpan.FromSeconds(3)
    };
    private readonly SemaphoreSlim _uuPatchOperationGate = new(1, 1);
    private readonly AotModuleController _moduleController;
    private readonly Forms.NotifyIcon _trayIcon;
    private readonly string _logPath = Path.Combine(AppContext.BaseDirectory, "proxifyre-core.log");
    private readonly CoreLogger? _logger;
    private readonly TrafficTelemetryServer _telemetryServer;
    private readonly object _stopSignalSync = new();
    private TaskCompletionSource<bool>? _relayStoppedSignal;
    private bool _hasShownTrayHint;
    private bool _hasCheckedForUpdates;
    private bool _isAnnouncementDismissed;
    private bool _uuPatchDesired;
    private bool _uuPatchAppliedByCurrentSession;
    private string _sourceUrl = DefaultSourceUrl;
    private string? _lastSinkError;
    private long _lastDroppedRecords;
    private bool _uiResourcesReleased;

    /// <summary>
    /// The rule entry bar now lives on the Application Rules page. Forward the
    /// page's single instance so every existing core-process-name read, save and
    /// request handler in this class keeps addressing the one control.
    /// </summary>
    private RuleEntryBar RuleEntry => Tabs.RuleEntry;

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(nint hWnd, int nCmdShow);

    public MainWindow()
    {
        InitializeComponent();
        _uuMonitorTimer.Tick += UuMonitorTimer_Tick;

        // One structured logger owns the file. A failure to open it must not
        // prevent the console from starting, but it must be visible instead of
        // silently dropping every log line.
        if (!CoreLogger.TryCreate(_logPath, out _logger, out var logError))
        {
            _lastSinkError = logError;
        }

        _trayIcon = CreateTrayIcon();
        Tabs.Apps.ItemsSource = _rulesManager.View;

        // One explicit source for the log projection. The structured records the
        // host writes are appended as typed lines, so level, category and detail
        // survive filtering and copying instead of being re-parsed from text.
        Tabs.AttachLogSource(_logs);
        Tabs.SetLogDirectory(Path.GetDirectoryName(_logPath));
        Tabs.SetSettingsViewModel(_settingsViewModel);
        Tabs.SetConfigPath(_configurationStore.Path);
        Tabs.SearchChanged += (_, _) => _rulesManager.SetSearchText(Tabs.SearchText);
        Tabs.EditAppRequested += Tabs_EditAppRequested;
        Tabs.ToggleEnabledRequested += Tabs_ToggleEnabledRequested;
        Tabs.RemoveAppRequested += Tabs_RemoveAppRequested;
        Tabs.ReloadRequested += (_, _) => ReloadConfigFromUi();
        Tabs.UuPatchToggleRequested += Tabs_UuPatchToggleRequested;
        Tabs.DetailedLoggingToggleRequested += Tabs_DetailedLoggingToggleRequested;
        Tabs.Overview.RelayLog = AppendWarning;
        Header.OpenSourceRequested += (_, _) => OpenSource();
        Announcement.DismissRequested += (_, _) => DismissAnnouncement();
        RuleEntry.AddRuleRequested += (_, e) => AddApp(e.Text);
        RuleEntry.BrowseApplicationRequested += (_, _) => BrowseApplication();
        RuleEntry.BrowseDirectoryRequested += (_, _) => BrowseDirectory();
        RuleEntry.CoreProcessNameChanged += (_, _) => SaveCoreProcessName();
        RuleEntry.CoreProcessName = AppConfiguration.DefaultCoreProcessName;
        _telemetryServer = new TrafficTelemetryServer(
            summary => Dispatcher.InvokeAsync(() => Tabs.ConnectionTelemetry.ApplySummary(summary)),
            AppendLog,
            onConnectionBatch: batch => Dispatcher.InvokeAsync(() => ApplyConnectionBatch(batch)));
        _telemetryServer.Start();
        _moduleController = new AotModuleController(_configurationStore, AppendLog, moduleEvent =>
        {
            Dispatcher.InvokeAsync(() => ApplyModuleEvent(moduleEvent));
        },
        moduleLogPath: _logPath,
        telemetryPipeName: _telemetryServer.PipeName,
        warningLog: AppendWarning);
        Tabs.SetRelayHandlers(StartRelayFromUiAsync, StopRelayFromUiAsync);

        if (_logger is null)
        {
            var message =
                $"日志文件无法打开：{_logPath}。界面日志仍可用，但本次会话不会写入磁盘。" +
                $"请检查目录权限、磁盘空间或文件占用。原因：{logError}";
            WriteUiLog(LogLevel.Error, message, LogCategories.Logging, detail: logError);
            Tabs.RelayControl.AddNote($"日志 sink 不可用：{logError}");
        }
        else
        {
            _logger.RecordWritten += OnRecordWritten;
            _logger.Info($"UI log session started: {_logPath} session={_logger.SessionId}", LogCategories.Logging);
            _logger.Info(
                $"Process: {Process.GetCurrentProcess().ProcessName} pid={Environment.ProcessId} base={AppContext.BaseDirectory}",
                LogCategories.Logging);
            ReportSinkHealth();
        }

        LoadLocalManifestInfo();
        SetVersionStatusChecking();
        UpdateCoreProcessInfo();
        RefreshSettingsInfo();
        LoadConfig();
        Loaded += MainWindow_Loaded;
    }

    private async void MainWindow_Loaded(object sender, RoutedEventArgs e)
    {
        EnsureUuPatchElevationOnStartup();
        if (Application.Current.Dispatcher.HasShutdownStarted)
        {
            return;
        }

        await DiscoverExistingModuleAsync();

        if (_hasCheckedForUpdates)
        {
            return;
        }

        _hasCheckedForUpdates = true;
        await CheckForUpdatesAsync();
    }

    private async Task DiscoverExistingModuleAsync()
    {
        await RefreshExistingModuleAsync(showTargetMissingMessage: true);
    }

    private async Task<ModuleAttachResult> RefreshExistingModuleAsync(bool showTargetMissingMessage)
    {
        try
        {
            var result = await _moduleController.TryAttachExistingAsync(RuleEntry.CoreProcessName);
            switch (result)
            {
                case ModuleAttachResult.Attached:
                    AppendLog("已发现目标进程中的 AOT 模组，正在恢复 UI 连接。");
                    break;
                case ModuleAttachResult.TargetProcessMissing:
                    AppendLog($"未找到模组目标进程：{AppConfiguration.NormalizeCoreProcessName(RuleEntry.CoreProcessName)}。请先启动目标程序。");
                    if (showTargetMissingMessage)
                    {
                        MessageBox.Show(
                            this,
                            $"未找到模组目标进程：{AppConfiguration.NormalizeCoreProcessName(RuleEntry.CoreProcessName)}\n\n请先启动目标程序，然后再载入模组。",
                            "ProxiFyre",
                            MessageBoxButton.OK,
                            MessageBoxImage.Information);
                    }
                    break;
                case ModuleAttachResult.NotLoaded:
                    AppendLog("目标进程已启动，但尚未发现 AOT 模组。");
                    break;
                case ModuleAttachResult.Unresponsive:
                    AppendLog("发现 AOT 模组窗口，但模组未响应心跳；点击载入模组前请确认目标进程状态。");
                    break;
            }
            UpdateCoreProcessInfo();
            return result;
        }
        catch (Exception ex)
        {
            AppendWarning($"Module reconnect failed; continuing with no connected module: {ex.Message}");
            UpdateCoreProcessInfo();
            return ModuleAttachResult.NotLoaded;
        }
    }

    private async Task CheckForUpdatesAsync()
    {
        try
        {
            var result = await UpdateChecker.CheckAsync(AppendLog);
            if (result.CheckFailed)
            {
                SetVersionStatusFailed();
                MessageBox.Show(
                    this,
                    $"{result.ErrorMessage}\n\n这不会影响当前版本继续使用。",
                    "ProxiFyre 更新检查失败",
                    MessageBoxButton.OK,
                    MessageBoxImage.Information);
                return;
            }

            if (!result.HasUpdate)
            {
                ApplyManifestInfo(result.SourceUrl, result.Announcement);
                SetVersionStatusRemote(result.LatestVersion ?? result.CurrentVersion, hasUpdate: false);
                return;
            }

            ApplyManifestInfo(result.SourceUrl, result.Announcement);
            SetVersionStatusRemote(result.LatestVersion ?? "未知", hasUpdate: true);
            MessageBox.Show(
                this,
                $"发现新版本 {result.LatestVersion}\n当前版本：{result.CurrentVersion}\n\n请及时更新！",
                "ProxiFyre 更新提示",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            AppendWarning($"Update check failed; continuing with the local version: {ex.Message}");
        }
    }

    private void LoadLocalManifestInfo()
    {
        var manifestPath = Path.Combine(AppContext.BaseDirectory, "manifest.json");
        if (!File.Exists(manifestPath))
        {
            return;
        }

        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(manifestPath, Encoding.UTF8));
            var root = document.RootElement;
            var sourceUrl = TryGetManifestString(root, "sourceUrl");
            var announcement = TryGetManifestString(root, "announcement");
            ApplyManifestInfo(sourceUrl, announcement);
        }
        catch (Exception ex)
        {
            AppendWarning($"Failed to load local manifest; using defaults: {ex.Message}");
        }
    }

    private static string? TryGetManifestString(JsonElement root, string propertyName)
    {
        return root.ValueKind == JsonValueKind.Object
            && root.TryGetProperty(propertyName, out var value)
            && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;
    }

    private void ApplyManifestInfo(string? sourceUrl, string? announcement)
    {
        var normalizedSourceUrl = NormalizeWebUrl(sourceUrl);
        if (normalizedSourceUrl is not null)
        {
            _sourceUrl = normalizedSourceUrl;
        }

        if (announcement is not null)
        {
            SetAnnouncement(announcement);
        }
    }

    private static string? NormalizeWebUrl(string? sourceUrl)
    {
        if (string.IsNullOrWhiteSpace(sourceUrl))
        {
            return null;
        }

        var trimmed = sourceUrl.Trim();
        return Uri.TryCreate(trimmed, UriKind.Absolute, out var uri)
            && (uri.Scheme == Uri.UriSchemeHttp || uri.Scheme == Uri.UriSchemeHttps)
            ? uri.AbsoluteUri
            : null;
    }

    private void SetAnnouncement(string? announcement)
    {
        var text = announcement?.Trim();
        if (_isAnnouncementDismissed || string.IsNullOrWhiteSpace(text))
        {
            Announcement.HideAnnouncement();
            return;
        }

        Announcement.ShowAnnouncement(text);
    }

    private void DismissAnnouncement()
    {
        _isAnnouncementDismissed = true;
        Announcement.HideAnnouncement();
    }

    private void SetVersionStatusChecking()
    {
        Header.SetVersionChecking(UpdateChecker.CurrentVersion);
    }

    private void SetVersionStatusRemote(string version, bool hasUpdate)
    {
        Header.SetRemoteVersion(version, hasUpdate);
    }

    private void SetVersionStatusFailed()
    {
        Header.SetVersionFailed();
    }

    private void ApplyConnectionBatch(TrafficTelemetryBatch batch)
    {
        if (batch.IsFull)
        {
            Tabs.ConnectionTelemetry.ApplyFull(batch.Upserts, batch.RelayEpoch);
        }
        else
        {
            Tabs.ConnectionTelemetry.ApplyUpsert(batch.Upserts, batch.Removed, batch.RelayEpoch);
        }
    }

    private void LoadConfig()
    {
        _rulesManager.Clear();
        try
        {
            var configuration = _configurationStore.LoadOrCreate(
                RuleEntry.CoreProcessName,
                _rulesManager.BuildEnabledApps(),
                _rulesManager.BuildDisabledApps());
            RuleEntry.CoreProcessName = configuration.CoreProcessName;
            Tabs.SetLicenseKey(configuration.LicenseKey);
            _settingsViewModel.SetDetailedLoggingEnabled(configuration.Detailed);
            _moduleController.SetDetailedLogging(configuration.Detailed);
            _uuPatchDesired = configuration.EnableUuWhitelistPatch;
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            if (UuElevation.IsElevated || !_uuPatchDesired)
            {
                UpdateUuMonitorTimerState();
            }

            foreach (var app in configuration.Apps)
            {
                _rulesManager.AddLoadedRule(app, enabled: true);
            }

            foreach (var app in configuration.DisabledApps)
            {
                _rulesManager.AddLoadedRule(app, enabled: false);
            }

            AppendLog($"Loaded {_rulesManager.Rules.Count} app rule(s).");
            _configurationStore.MarkLoaded(
                RuleEntry.CoreProcessName,
                _rulesManager.BuildEnabledApps(),
                _rulesManager.BuildDisabledApps());
        }
        catch (Exception ex)
        {
            AppendWarning($"Failed to load config; keeping current UI state: {ex.Message}");
        }
    }

    private void ReloadConfigFromUi()
    {
        LoadConfig();
        if (_moduleController.IsRunning)
        {
            _moduleController.Reload();
            AppendLog("已向模组发送配置重载命令。");
        }
    }

    private bool SaveConfig()
    {
        RuleEntry.NormalizeCoreProcessName();
        return _configurationStore.Save(
            RuleEntry.CoreProcessName,
            _rulesManager.BuildEnabledApps(),
            disabledApps: _rulesManager.BuildDisabledApps());
    }

    private string? GetSavedLicenseKey()
    {
        return _configurationStore.GetLicenseKey();
    }

    private void RefreshSettingsInfo()
    {
        Tabs.SetLicenseKey(GetSavedLicenseKey());
        RefreshUuPatchStatus();
    }

    private void RefreshUuPatchStatus()
    {
        try
        {
            var inspection = _uuRuntimePatcher.Value.Inspect();
            ApplyUuPatchInspection(inspection);
        }
        catch (Exception ex)
        {
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            _settingsViewModel.ApplyUuPatchStatus(
                "检测失败",
                ex.Message,
                UuPatchUiState.Error);
        }
    }

    private void ApplyUuPatchInspection(UuPatchInspection inspection)
    {
        if (!inspection.UuRunning)
        {
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            _settingsViewModel.ApplyUuPatchStatus(
                "未运行",
                "未检测到正在运行的 UU 应用。",
                UuPatchUiState.Neutral);
            return;
        }

        if (inspection.Modules.Count == 0)
        {
            var detail = inspection.Errors.Count == 0
                ? "检测到 UU，但 local_proxy.dll 尚未加载。请先在 UU 中开始一次游戏加速。"
                : string.Join(Environment.NewLine, inspection.Errors);
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            _settingsViewModel.ApplyUuPatchStatus(
                "等待加速",
                detail,
                inspection.Errors.Count == 0 ? UuPatchUiState.Ready : UuPatchUiState.Error);
            return;
        }

        var errors = inspection.Modules
            .Where(module => module.State is UuModulePatchState.Error or UuModulePatchState.Unsupported)
            .Select(module => module.Error)
            .Where(error => !string.IsNullOrWhiteSpace(error))
            .Concat(inspection.Errors)
            .ToArray();
        if (errors.Length > 0)
        {
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            _settingsViewModel.ApplyUuPatchStatus(
                "函数未匹配",
                string.Join(Environment.NewLine, errors),
                UuPatchUiState.Error);
            return;
        }

        var allPatched = inspection.Modules.All(module =>
            module.State == UuModulePatchState.AlreadyPatched);
        if (allPatched)
        {
            _settingsViewModel.SetUuPatchEnabled(true);
            _settingsViewModel.ApplyUuPatchStatus(
                "已启用",
                BuildUuPatchModuleSummary(inspection, applied: true),
                UuPatchUiState.Patched);
            return;
        }

        _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
        _settingsViewModel.ApplyUuPatchStatus(
            "可启用",
            BuildUuPatchModuleSummary(inspection, applied: false),
            UuPatchUiState.Ready);
    }

    private static string BuildUuPatchModuleSummary(UuPatchInspection inspection, bool applied)
    {
        var modules = inspection.Modules;
        var processCount = modules.Select(module => module.ProcessId).Distinct().Count();
        var targetCount = modules.Sum(module => module.Profile.Targets.Count);
        var profile = modules
            .Select(module => module.Profile.Label)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault() ?? "未知配置";
        return applied
            ? $"已在 {processCount} 个 UU 进程中应用 {targetCount} 个运行时函数补丁。"
            : $"检测到 {processCount} 个 UU 进程，配置 {profile}，将应用 {targetCount} 个运行时函数补丁。";
    }

    private async void Tabs_UuPatchToggleRequested(object? sender, UuPatchToggleRequestedEventArgs e)
    {
        if (e.Enabled)
        {
            await EnableUuRuntimePatchAsync();
        }
        else
        {
            await DisableUuRuntimePatchAsync();
        }
    }

    private void Tabs_DetailedLoggingToggleRequested(
        object? sender,
        DetailedLoggingToggleRequestedEventArgs e)
    {
        try
        {
            _configurationStore.SaveDetailedLogging(e.Enabled);
            _settingsViewModel.SetDetailedLoggingEnabled(e.Enabled);
            _moduleController.SetDetailedLogging(e.Enabled);
            if (_moduleController.IsRunning)
            {
                _moduleController.Reload();
                AppendLog(
                    $"详细日志已{(e.Enabled ? "开启" : "关闭")}，已向模组发送实时重载命令。");
            }
            else
            {
                AppendLog($"详细日志已{(e.Enabled ? "开启" : "关闭")}，将在下次运行模组时生效。");
            }
        }
        catch (Exception ex)
        {
            _settingsViewModel.SetDetailedLoggingEnabled(_configurationStore.GetDetailedLogging());
            AppendWarning($"Failed to update detailed logging; reverting the toggle: {ex.Message}");
        }
    }

    private bool EnsureUuPatchElevation(bool enabling)
    {
        if (UuElevation.IsElevated)
        {
            return true;
        }

        if (!enabling)
        {
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            MessageBox.Show(
                this,
                "关闭 UU 运行时补丁需要管理员权限。请以管理员身份重新启动 ProxiFyre 后再关闭该开关。",
                "需要管理员权限",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
            return false;
        }

        var confirmation = MessageBox.Show(
            this,
            "UU 当前以管理员权限运行。启用白名单解除需要读取和修改 UU 进程内存，\n\n是否请求 UAC 权限并重新启动 ProxiFyre？",
            "需要管理员权限",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes)
        {
            _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
            return false;
        }

        SetUuPatchDesired(enabled: true, persist: true);
        if (UuElevation.TryRestartElevated())
        {
            Application.Current.Shutdown();
            return false;
        }

        SetUuPatchDesired(enabled: false, persist: true);
        MessageBox.Show(
            this,
            "请求管理员权限失败，UU 运行时补丁未启用。",
            "UAC 权限请求失败",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
        return false;
    }

    private void EnsureUuPatchElevationOnStartup()
    {
        var persistedEnabled = _configurationStore.GetUuWhitelistPatchEnabled();
        if (!persistedEnabled)
        {
            _uuPatchDesired = false;
            _settingsViewModel.SetUuPatchEnabled(false);
            UpdateUuMonitorTimerState();
            return;
        }

        if (!_uuPatchDesired)
        {
            _uuPatchDesired = true;
            _settingsViewModel.SetUuPatchEnabled(true);
        }

        if (UuElevation.IsElevated)
        {
            UpdateUuMonitorTimerState();
            return;
        }

        var confirmation = MessageBox.Show(
            this,
            "已保存 UU 白名单解除设置，但该功能需要管理员权限。\n\n是否请求 UAC 权限并重新启动 ProxiFyre？",
            "UU 运行时补丁需要管理员权限",
            MessageBoxButton.YesNo,
            MessageBoxImage.Question);
        if (confirmation != MessageBoxResult.Yes)
        {
            SetUuPatchDesired(enabled: false, persist: true);
            _settingsViewModel.ApplyUuPatchStatus(
                "未启用",
                "管理员权限请求已取消。",
                UuPatchUiState.Neutral);
            return;
        }

        if (UuElevation.TryRestartElevated())
        {
            Application.Current.Shutdown();
            return;
        }

        SetUuPatchDesired(enabled: false, persist: true);
        MessageBox.Show(
            this,
            "请求管理员权限失败，UU 运行时补丁未启用。",
            "UAC 权限请求失败",
            MessageBoxButton.OK,
            MessageBoxImage.Warning);
    }

    private async Task EnableUuRuntimePatchAsync()
    {
        await _uuPatchOperationGate.WaitAsync();
        try
        {
            if (!EnsureUuPatchElevation(enabling: true))
            {
                return;
            }

            _settingsViewModel.SetUuPatchBusy("正在检测 UU 进程...");
            var inspection = await Task.Run(() => _uuRuntimePatcher.Value.Inspect());
            ApplyUuPatchInspection(inspection);

            if (inspection.Modules.Count > 0
                && inspection.Modules.All(module =>
                    module.State == UuModulePatchState.AlreadyPatched))
            {
                SetUuPatchDesired(enabled: true, persist: true);
                AppendLog("UU 运行时补丁已经存在，无需重复应用。");
                return;
            }

            if (!inspection.HasPatchableModule)
            {
                var hasTerminalError = inspection.Errors.Count > 0
                    || inspection.Modules.Any(module =>
                        module.State is UuModulePatchState.Error or UuModulePatchState.Unsupported);
                if (hasTerminalError)
                {
                    _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
                    MessageBox.Show(
                        this,
                        BuildUuPatchFailureMessage(inspection),
                        "UU 运行时补丁",
                        MessageBoxButton.OK,
                        MessageBoxImage.Information);
                    return;
                }

                var waitForUu = MessageBox.Show(
                    this,
                    "当前未检测到已加载的 local_proxy.dll。是否保存开关，并在 UU 开始加速后每 3 秒自动检测并应用补丁？",
                    "保存 UU 运行时补丁设置",
                    MessageBoxButton.YesNo,
                    MessageBoxImage.Question);
                if (waitForUu == MessageBoxResult.Yes)
                {
                    SetUuPatchDesired(enabled: true, persist: true);
                    ApplyUuPatchInspection(inspection);
                }
                else
                {
                    _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
                }

                return;
            }

            var confirmation = MessageBox.Show(
                this,
                BuildUuPatchConfirmation(inspection),
                "应用 UU 运行时补丁",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirmation != MessageBoxResult.Yes)
            {
                _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
                return;
            }

            _settingsViewModel.SetUuPatchBusy("正在应用运行时补丁...");
            var result = await Task.Run(() => _uuRuntimePatcher.Value.Apply());
            if (!result.Success)
            {
                MessageBox.Show(
                    this,
                    result.Message,
                    "UU 运行时补丁失败",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                RefreshUuPatchStatus();
                return;
            }

            _uuPatchAppliedByCurrentSession = result.TargetCount > 0;
            SetUuPatchDesired(enabled: true, persist: true);
            _settingsViewModel.ApplyUuPatchStatus(
                "已启用",
                result.Message,
                UuPatchUiState.Patched);
            AppendLog(result.Message);
        }
        catch (Exception ex)
        {
            AppendWarning($"UU runtime patch failed: {ex.Message}");
            MessageBox.Show(
                this,
                ex.Message,
                "UU 运行时补丁失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            RefreshUuPatchStatus();
        }
        finally
        {
            _settingsViewModel.SetUuPatchIdle();
            _uuPatchOperationGate.Release();
        }
    }

    private async Task DisableUuRuntimePatchAsync()
    {
        await _uuPatchOperationGate.WaitAsync();
        try
        {
            if (!EnsureUuPatchElevation(enabling: false))
            {
                return;
            }

            _settingsViewModel.SetUuPatchBusy("正在检测 UU 运行时补丁...");
            var inspection = await Task.Run(() => _uuRuntimePatcher.Value.Inspect());
            ApplyUuPatchInspection(inspection);
            if (!inspection.HasPatchedModule)
            {
                SetUuPatchDesired(enabled: false, persist: true);
                return;
            }

            var confirmation = MessageBox.Show(
                this,
                "关闭后会恢复 UU 内存中的原始函数字节，不会修改 local_proxy.dll 文件。是否继续？",
                "恢复 UU 运行时补丁",
                MessageBoxButton.YesNo,
                MessageBoxImage.Question);
            if (confirmation != MessageBoxResult.Yes)
            {
                _settingsViewModel.SetUuPatchEnabled(_uuPatchDesired);
                return;
            }

            _settingsViewModel.SetUuPatchBusy("正在恢复运行时补丁...");
            var result = await Task.Run(() => _uuRuntimePatcher.Value.Restore());
            if (!result.Success)
            {
                MessageBox.Show(
                    this,
                    result.Message,
                    "恢复 UU 运行时补丁失败",
                    MessageBoxButton.OK,
                    MessageBoxImage.Warning);
                RefreshUuPatchStatus();
                return;
            }

            _uuPatchAppliedByCurrentSession = false;
            SetUuPatchDesired(enabled: false, persist: true);
            _settingsViewModel.ApplyUuPatchStatus(
                "未启用",
                result.Message,
                UuPatchUiState.Ready);
            AppendLog(result.Message);
        }
        catch (Exception ex)
        {
            AppendWarning($"UU runtime patch restore failed: {ex.Message}");
            MessageBox.Show(
                this,
                ex.Message,
                "恢复 UU 运行时补丁失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
            RefreshUuPatchStatus();
        }
        finally
        {
            _settingsViewModel.SetUuPatchIdle();
            _uuPatchOperationGate.Release();
        }
    }

    private async void UuMonitorTimer_Tick(object? sender, EventArgs e)
    {
        if (!_uuPatchDesired || !await _uuPatchOperationGate.WaitAsync(0))
        {
            return;
        }

        try
        {
            if (!_uuPatchDesired)
            {
                return;
            }

            var inspection = await Task.Run(() => _uuRuntimePatcher.Value.Inspect());
            if (!_uuPatchDesired)
            {
                return;
            }

            ApplyUuPatchInspection(inspection);
            if (!inspection.UuRunning
                || (inspection.Modules.Count == 0 && inspection.Errors.Count == 0))
            {
                _uuPatchAppliedByCurrentSession = false;
                return;
            }

            var hasTerminalError = inspection.Errors.Count > 0
                || inspection.Modules.Any(module =>
                    module.State is UuModulePatchState.Error or UuModulePatchState.Unsupported);
            if (hasTerminalError
                || inspection.Modules.All(module =>
                    module.State == UuModulePatchState.AlreadyPatched))
            {
                return;
            }

            if (!inspection.HasPatchableModule)
            {
                return;
            }

            var result = await Task.Run(() => _uuRuntimePatcher.Value.Apply());
            if (!result.Success)
            {
                _settingsViewModel.ApplyUuPatchStatus(
                    "自动补丁失败",
                    result.Message,
                    UuPatchUiState.Error);
                return;
            }

            if (result.TargetCount > 0)
            {
                _uuPatchAppliedByCurrentSession = true;
                _settingsViewModel.SetUuPatchEnabled(true);
                _settingsViewModel.ApplyUuPatchStatus(
                    "已启用",
                    result.Message,
                    UuPatchUiState.Patched);
                AppendLog(result.Message);
            }
        }
        catch (Exception ex)
        {
            _settingsViewModel.ApplyUuPatchStatus(
                "自动补丁失败",
                ex.Message,
                UuPatchUiState.Error);
        }
        finally
        {
            _uuPatchOperationGate.Release();
        }
    }

    private void SetUuPatchDesired(bool enabled, bool persist)
    {
        _uuPatchDesired = enabled;
        _settingsViewModel.SetUuPatchEnabled(enabled);
        UpdateUuMonitorTimerState();
        if (!persist)
        {
            return;
        }

        try
        {
            _configurationStore.SaveUuWhitelistPatch(enabled);
        }
        catch (Exception ex)
        {
            AppendWarning($"Failed to save UU whitelist patch setting: {ex.Message}");
        }
    }

    private void UpdateUuMonitorTimerState()
    {
        if (_uuPatchDesired)
        {
            _uuMonitorTimer.Start();
        }
        else
        {
            _uuMonitorTimer.Stop();
        }
    }

    private static string BuildUuPatchConfirmation(UuPatchInspection inspection)
    {
        var lines = new List<string>
        {
            "将对以下 UU 进程的内存代码应用运行时补丁：",
            string.Empty
        };

        foreach (var module in inspection.Modules.Where(module => module.CanApply))
        {
            lines.Add($"{module.ProcessName} ({module.ProcessId})");
            lines.Add(module.ModulePath);
            lines.Add($"配置：{module.Profile.Label}");
            lines.Add($"函数：{module.Profile.Targets.Count} 个");
            lines.Add(string.Empty);
        }

        lines.Add("只修改进程内存，不修改 local_proxy.dll 文件。");
        return string.Join(Environment.NewLine, lines);
    }

    private static string BuildUuPatchFailureMessage(UuPatchInspection inspection)
    {
        if (!inspection.UuRunning)
        {
            return "未检测到正在运行的 UU 应用。";
        }

        if (inspection.Modules.Count == 0)
        {
            return "检测到 UU，但 local_proxy.dll 尚未加载。请先在 UU 中开始一次游戏加速。";
        }

        var errors = inspection.Modules
            .Where(module => !string.IsNullOrWhiteSpace(module.Error))
            .Select(module => $"{module.ProcessName} ({module.ProcessId}): {module.Error}")
            .Concat(inspection.Errors);
        return string.Join(Environment.NewLine, errors);
    }

    private void BrowseApplication()
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Executable (*.exe)|*.exe|All files (*.*)|*.*",
            Title = "选择应用"
        };

        if (dialog.ShowDialog(this) == true)
        {
            AddBrowsedApplication(dialog.FileName);
        }
    }

    private void BrowseDirectory()
    {
        var dialog = new OpenFolderDialog
        {
            Title = "选择目录"
        };

        if (dialog.ShowDialog(this) == true)
        {
            AddBrowsedDirectory(dialog.FolderName);
        }
    }

    private void Tabs_EditAppRequested(object? sender, ItemRequestedEventArgs e)
    {
        if (e.Item is ConfiguredApplication selected)
        {
            EditApplication(selected);
        }
    }

    private void EditApplication(ConfiguredApplication selected)
    {
        if (selected.Kind == ApplicationRuleKind.ExecutablePath)
        {
            ReselectApplicationPath(selected);
            return;
        }

        if (selected.Kind == ApplicationRuleKind.DirectoryPath)
        {
            ReselectDirectory(selected);
            return;
        }

        EditCustomRule(selected);
    }

    private void Tabs_RemoveAppRequested(object? sender, ItemRequestedEventArgs e)
    {
        if (e.Item is ConfiguredApplication selected)
        {
            RemoveApplication(selected);
        }
    }

    private void OpenSource()
    {
        try
        {
            Process.Start(new ProcessStartInfo(_sourceUrl)
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            AppendWarning($"Failed to open source URL; showing it as text: {ex.Message}");
            MessageBox.Show(this, _sourceUrl, "GitHub", MessageBoxButton.OK, MessageBoxImage.Information);
        }
    }

    private async Task<RelayStartOutcome> StartRelayFromUiAsync(
        CancellationToken cancellationToken,
        IProgress<RelayStartPhase> progress)
    {
        try
        {
            await RefreshExistingModuleAsync(showTargetMissingMessage: false).ConfigureAwait(true);
            var result = await _moduleController.LoadAndRunAsync(
                RuleEntry.CoreProcessName,
                _rulesManager.BuildEnabledApps(),
                (deviceId, currentKey) =>
                {
                    var licenseKey = RegistrationDialog.Show(this, deviceId, currentKey);
                    if (!string.IsNullOrWhiteSpace(licenseKey))
                    {
                        Tabs.SetLicenseKey(licenseKey);
                    }

                    return licenseKey;
                },
                cancellationToken,
                progress).ConfigureAwait(true);

            switch (result)
            {
                case ModuleStartResult.Canceled:
                    return RelayStartOutcome.Canceled("启动已取消：许可证未提供或模组拒绝启动。");
                case ModuleStartResult.OutcomeUnknown:
                    return RelayStartOutcome.Unknown(
                        "RUN 命令已送达，但目标进程未在规定时间内确认结果。",
                        "模组可能已经开始转发，也可能尚未启动；为避免关闭目标进程正在使用的 WinDivert 句柄，" +
                        "UI 保留 brokered handles 并等待下一次心跳或模组事件确认。请查看日志页中的 module/relay 记录。");
                default:
                    Tabs.SetLicenseKey(_configurationStore.GetLicenseKey());
                    UpdateCoreProcessInfo();
                    AppendLog("模组已确认启动。");
                    return RelayStartOutcome.Started();
            }
        }
        catch (Exception ex)
        {
            var hint = BuildStartFailureHint(ex);
            var summary = string.IsNullOrWhiteSpace(hint) ? ex.Message : $"{ex.Message} {hint}";
            WriteUiLog(LogLevel.Error, "模组载入失败。", LogCategories.Module, detail: ex.ToString());
            return RelayStartOutcome.Failed(summary, ex.ToString());
        }
    }

    /// <summary>
    /// Adds a page-level remedy for the two failures that depend on the target
    /// process state. The full exception stays in the detail pane; this only makes
    /// the next action obvious without a modal dialog.
    /// </summary>
    private string BuildStartFailureHint(Exception exception)
    {
        var message = exception.Message;
        if (message.Contains("未找到模组目标进程", StringComparison.Ordinal))
        {
            return $"请先启动 {AppConfiguration.NormalizeCoreProcessName(RuleEntry.CoreProcessName)}，再重新载入模组。";
        }

        if (message.Contains("WH_GETMESSAGE", StringComparison.Ordinal))
        {
            return $"请将 {AppConfiguration.NormalizeCoreProcessName(RuleEntry.CoreProcessName)} 切到前台并保持消息循环活跃后重试。";
        }

        if (message.Contains("WinDivert", StringComparison.OrdinalIgnoreCase))
        {
            return "请打开诊断页查看原生资产、哈希、服务状态和 Win32 错误码。";
        }

        return "请查看日志页中的完整异常与模块记录。";
    }

    private async Task StopRelayFromUiAsync()
    {
        TaskCompletionSource<bool> signal;
        lock (_stopSignalSync)
        {
            signal = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            _relayStoppedSignal = signal;
        }

        try
        {
            var accepted = await Task.Run(_moduleController.StopRelay).ConfigureAwait(true);
            if (!accepted)
            {
                throw new InvalidOperationException(
                    "STOP 命令没有被模组确认，无法证明 relay 已经停止。请查看日志中的 module 记录，" +
                    "确认目标进程仍在运行后再重试；UI 不会把未确认的停止显示为已停止。");
            }

            var completed = await WaitForRelayStoppedAsync(signal).ConfigureAwait(true);
            if (!completed)
            {
                throw new TimeoutException(
                    "模组已接受 STOP，但在 10 秒内没有报告 stopped 事件。relay 可能仍在目标进程中运行；" +
                    "请查看日志并确认目标进程状态，必要时退出目标进程。");
            }

            AppendLog("模组已确认 relay 停止。");
        }
        finally
        {
            lock (_stopSignalSync)
            {
                if (ReferenceEquals(_relayStoppedSignal, signal))
                {
                    _relayStoppedSignal = null;
                }
            }
        }
    }

    private static async Task<bool> WaitForRelayStoppedAsync(TaskCompletionSource<bool> signal)
    {
        var timeout = Task.Delay(TimeSpan.FromSeconds(10));
        var finished = await Task.WhenAny(signal.Task, timeout).ConfigureAwait(true);
        return ReferenceEquals(finished, signal.Task) && signal.Task.Result;
    }

    private void AddApp(string value)
    {
        if (!_rulesManager.AddRule(value, out var app))
        {
            if (!string.IsNullOrWhiteSpace(value) && _rulesManager.Contains(value.Trim()))
            {
                ShowDuplicateRuleMessage(value.Trim());
            }

            return;
        }

        var saved = SaveConfig();
        AppendLog($"Added {app.Value}");
        AppendHotReloadHint(saved);
    }

    private void AddBrowsedApplication(string filePath)
    {
        if (!ApplicationRulesManager.TryCreateApplicationPath(filePath, out var app))
        {
            AppendLog($"Invalid application path: {filePath}");
            return;
        }

        if (!_rulesManager.AddApplicationPath(filePath, out app))
        {
            ShowDuplicateRuleMessage(app.FilePath);
            return;
        }

        var saved = SaveConfig();
        AppendLog($"Added {app.FilePath}");
        AppendHotReloadHint(saved);
    }

    private void AddBrowsedDirectory(string directoryPath)
    {
        if (!ApplicationRulesManager.TryCreateDirectoryPath(directoryPath, out var app))
        {
            AppendLog($"Invalid directory path: {directoryPath}");
            return;
        }

        if (!_rulesManager.AddDirectoryPath(directoryPath, out app))
        {
            ShowDuplicateRuleMessage(app.Value);
            return;
        }

        var saved = SaveConfig();
        AppendLog($"Added {app.Value}");
        AppendHotReloadHint(saved);
    }

    private void SaveCoreProcessName()
    {
        var saved = SaveConfig();
        UpdateCoreProcessInfo();
        AppendCoreProcessNameHintIfRunning(saved);
    }

    private void AppendHotReloadHint(bool saved)
    {
        if (saved && _moduleController.IsRunning)
        {
            _moduleController.Reload();
            AppendLog("配置已保存，已向模组发送重载命令；已有连接不会被重启。");
        }
    }

    private void AppendCoreProcessNameHintIfRunning(bool saved)
    {
        if (saved && _moduleController.IsRunning)
        {
            AppendLog("目标进程名已保存；已载入的 AOT 模组不会迁移进程，请在目标进程变更后重新载入。");
        }
    }

    private void ReselectApplicationPath(ConfiguredApplication selected)
    {
        var dialog = new OpenFileDialog
        {
            Filter = "Executable (*.exe)|*.exe|All files (*.*)|*.*",
            Title = "重选应用"
        };

        var directory = Path.GetDirectoryName(selected.FilePath);
        if (!string.IsNullOrWhiteSpace(directory) && Directory.Exists(directory))
        {
            dialog.InitialDirectory = directory;
        }

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        if (!ApplicationRulesManager.TryCreateApplicationPath(dialog.FileName, out var replacement))
        {
            AppendLog($"Invalid application path: {dialog.FileName}");
            return;
        }

        ReplaceApplication(selected, replacement);
    }

    private void ReselectDirectory(ConfiguredApplication selected)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "重选目录"
        };

        if (Directory.Exists(selected.DirectoryPath))
        {
            dialog.InitialDirectory = selected.DirectoryPath;
        }

        if (dialog.ShowDialog(this) != true)
        {
            return;
        }

        if (!ApplicationRulesManager.TryCreateDirectoryPath(dialog.FolderName, out var replacement))
        {
            AppendLog($"Invalid directory path: {dialog.FolderName}");
            return;
        }

        ReplaceApplication(selected, replacement);
    }

    private void EditCustomRule(ConfiguredApplication selected)
    {
        var updatedValue = RuleEditDialog.Show(this, selected.Value);
        if (updatedValue is null)
        {
            return;
        }

        if (!ApplicationRulesManager.TryCreateApplication(updatedValue, out var replacement))
        {
            return;
        }

        ReplaceApplication(selected, replacement);
    }

    private void ReplaceApplication(ConfiguredApplication selected, ConfiguredApplication replacement)
    {
        if (string.Equals(selected.Value, replacement.Value, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (_rulesManager.Contains(replacement.Value, selected))
        {
            ShowDuplicateRuleMessage(replacement.Value);
            return;
        }

        if (!_rulesManager.Replace(selected, replacement))
        {
            return;
        }

        var saved = SaveConfig();
        AppendLog($"Updated {selected.Value} -> {replacement.Value}");
        AppendHotReloadHint(saved);
    }

    private void RemoveApplication(ConfiguredApplication selected)
    {
        if (!_rulesManager.Remove(selected))
        {
            return;
        }

        var saved = SaveConfig();
        AppendLog($"Removed {selected.Value}");
        AppendHotReloadHint(saved);
    }

    private void ShowDuplicateRuleMessage(string value)
    {
        MessageBox.Show(this, $"规则已存在：{value}", "ProxiFyre", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private void SetRunning(bool running)
    {
        Header.SetRunning(running);
        Tabs.RelayControl.AddNote(
            running ? "模组状态：运行中。" : "模组状态：未运行。");
        if (!running)
        {
            Tabs.ConnectionTelemetry.Clear();
        }

        UpdateCoreProcessInfo();
    }

    private void UpdateCoreProcessInfo()
    {
        var info = _moduleController.GetDisplayInfo(RuleEntry.CoreProcessName);
        Tabs.SetCoreProcessInfo(info.Text, info.NetworkOwnerHint);
    }

    private void ApplyModuleEvent(ModuleEvent moduleEvent)
    {
        var eventName = moduleEvent.EventName ?? string.Empty;
        var isWarning = string.Equals(eventName, "warning", StringComparison.OrdinalIgnoreCase);
        var isError = string.Equals(eventName, "error", StringComparison.OrdinalIgnoreCase);
        var isLost = string.Equals(eventName, "lost", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(moduleEvent.Text))
        {
            var level = isError || isLost ? LogLevel.Error : isWarning ? LogLevel.Warn : LogLevel.Info;
            WriteUiLog(level, moduleEvent.Text, LogCategories.Module, source: eventName);
        }

        if (isLost)
        {
            CompleteRelayStoppedSignal(confirmed: false);
            Tabs.RelayControl.NotifyModuleFault(
                string.IsNullOrWhiteSpace(moduleEvent.Text)
                    ? "与 relay 模组的连接已丢失。"
                    : moduleEvent.Text,
                BuildModuleEventDetail(moduleEvent));
            SetRunning(false);
            return;
        }

        if (isError)
        {
            CompleteRelayStoppedSignal(confirmed: false);
            Tabs.RelayControl.NotifyModuleFault(
                string.IsNullOrWhiteSpace(moduleEvent.Text) ? "模组报告错误。" : moduleEvent.Text,
                BuildModuleEventDetail(moduleEvent));
            if (moduleEvent.Running == false)
            {
                SetRunning(false);
            }

            return;
        }

        if (moduleEvent.Running == true)
        {
            Tabs.RelayControl.NotifyModuleRunning(moduleEvent.ProcessId);
            SetRunning(true);
        }
        else if (moduleEvent.Running == false)
        {
            if (string.Equals(eventName, "stopped", StringComparison.OrdinalIgnoreCase))
            {
                Tabs.RelayControl.NotifyModuleStopped(moduleEvent.Text);
                CompleteRelayStoppedSignal(confirmed: true);
                SetRunning(false);
            }
            else
            {
                // "loaded" and periodic status snapshots also report Running=false
                // when the module was attached before RUN. They are observations,
                // not terminal events: treating them as stopped would cancel a
                // start that has not been issued yet, or overwrite a stop that is
                // still waiting for its real confirmation.
                Tabs.RelayControl.AddNote(
                    $"模组快照 {eventName}: relay 未转发（非停止事件）。");
                UpdateCoreProcessInfo();
            }
        }
        else
        {
            UpdateCoreProcessInfo();
        }
    }

    private static string BuildModuleEventDetail(ModuleEvent moduleEvent)
    {
        return $"event={moduleEvent.EventName}\nprocessId={moduleEvent.ProcessId?.ToString() ?? "unknown"}" +
            (string.IsNullOrWhiteSpace(moduleEvent.Text) ? string.Empty : $"\ntext={moduleEvent.Text}");
    }

    private void CompleteRelayStoppedSignal(bool confirmed)
    {
        TaskCompletionSource<bool>? signal;
        lock (_stopSignalSync)
        {
            signal = _relayStoppedSignal;
        }

        signal?.TrySetResult(confirmed);
    }

    private void AppendLog(string message)
    {
        WriteUiLog(LogLevel.Info, message, LogCategories.Ui);
    }

    private void AppendWarning(string message)
    {
        WriteUiLog(LogLevel.Warn, message, LogCategories.Ui);
    }

    /// <summary>
    /// Single structured write path. The record goes to the asynchronous file
    /// logger when it exists; the UI projection is fed from the logger's drain
    /// thread so the two views cannot disagree. When the file sink could not be
    /// opened the UI still receives the line, and the failure is stated once.
    /// </summary>
    private void WriteUiLog(
        LogLevel level,
        string message,
        string category = LogCategories.Ui,
        string source = "ui",
        string? detail = null)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        var record = new LogRecord(
            DateTimeOffset.Now,
            level,
            string.IsNullOrWhiteSpace(category) ? LogCategories.Ui : category,
            source,
            message,
            detail);

        if (_logger is null)
        {
            PublishUiRecord(record);
            return;
        }

        _logger.Log(in record);
    }

    private void OnRecordWritten(LogRecord record)
    {
        PublishUiRecord(record);
        ReportSinkHealth();
    }

    /// <summary>
    /// Publishes one record into the log page projection. Never writes back to
    /// the logger: a failing sink must not produce an endless error loop.
    /// Records that arrive before the log page attached its projection are kept
    /// in the compatibility collection, which the projection replays on attach,
    /// so startup failures are not lost.
    /// </summary>
    private void PublishUiRecord(LogRecord record)
    {
        if (!Dispatcher.CheckAccess())
        {
            Dispatcher.InvokeAsync(() => PublishUiRecord(record));
            return;
        }

        if (Tabs.LogViewModel is { } viewModel)
        {
            viewModel.Append(
                record.Level,
                record.Message,
                record.Category,
                record.Source,
                record.Detail);
            return;
        }

        _logs.Add(record.ToDisplayString());
        while (_logs.Count > LogPageCapacity)
        {
            _logs.RemoveAt(0);
        }
    }

    /// <summary>
    /// Surfaces a file-sink failure or queue drop once per distinct condition.
    /// The warning goes to the UI only, because writing it to the logger would
    /// repeat the same broken operation that produced it.
    /// </summary>
    private void ReportSinkHealth()
    {
        if (_logger is null)
        {
            return;
        }

        var sinkError = _logger.SinkError;
        if (!string.IsNullOrWhiteSpace(sinkError)
            && !string.Equals(sinkError, _lastSinkError, StringComparison.Ordinal))
        {
            _lastSinkError = sinkError;
            PublishUiRecord(new LogRecord(
                DateTimeOffset.Now,
                LogLevel.Warn,
                LogCategories.Logging,
                "log-sink",
                $"日志文件写入失败，后续记录可能丢失：{sinkError}",
                null));
        }

        var dropped = _logger.DroppedRecords;
        if (dropped > _lastDroppedRecords)
        {
            var delta = dropped - _lastDroppedRecords;
            _lastDroppedRecords = dropped;
            PublishUiRecord(new LogRecord(
                DateTimeOffset.Now,
                LogLevel.Warn,
                LogCategories.Logging,
                "log-queue",
                $"日志队列溢出，丢失 {delta} 条记录（总计 {dropped}）。磁盘写入过慢或被阻塞。",
                null));
        }
    }

    protected override void OnStateChanged(EventArgs e)
    {
        base.OnStateChanged(e);
        if (WindowState == WindowState.Minimized)
        {
            MinimizeToTray();
        }
    }

    protected override void OnClosed(EventArgs e)
    {
        ReleaseUiResources();
        base.OnClosed(e);
    }

    /// <summary>
    /// Releases every resource the constructor acquired, without requiring the
    /// window to have been shown or closed by the user. The startup self test
    /// constructs the real window — that is the only way to prove MainWindow.xaml
    /// parses against the real theme — and must hand the tray icon, telemetry
    /// pipe, module controller and log sink back to the process afterwards.
    /// Guarded so a later OnClosed stays a no-op instead of disposing twice.
    /// </summary>
    internal void ReleaseWithoutShowing()
    {
        ReleaseUiResources();
    }

    private void ReleaseUiResources()
    {
        if (_uiResourcesReleased)
        {
            return;
        }

        _uiResourcesReleased = true;
        _uuMonitorTimer.Stop();
        _uuMonitorTimer.Tick -= UuMonitorTimer_Tick;
        RestoreUuPatchOnClose();
        _trayIcon.Visible = false;
        _trayIcon.Dispose();
        _moduleController.Dispose();
        _telemetryServer.Dispose();
        if (_logger is not null)
        {
            _logger.RecordWritten -= OnRecordWritten;
            _logger.Info("UI log session ended.", LogCategories.Logging);
            try
            {
                _logger.Dispose();
            }
            catch (Exception ex)
            {
                // Shutdown must finish. The failure is still made visible in the
                // pane instead of disappearing in an empty catch block.
                PublishUiRecord(new LogRecord(
                    DateTimeOffset.Now,
                    LogLevel.Error,
                    LogCategories.Logging,
                    "log-sink",
                    $"日志文件关闭失败，最后一批记录可能未写入：{ex.GetType().Name}: {ex.Message}",
                    ex.ToString()));
            }
        }
    }

    private void Tabs_ToggleEnabledRequested(object? sender, ItemRequestedEventArgs e)
    {
        if (e.Item is ConfiguredApplication selected
            && _rulesManager.ToggleEnabled(selected))
        {
            var saved = SaveConfig();
            AppendLog($"{(selected.IsEnabled ? "Disabled" : "Enabled")} {selected.Value}");
            AppendHotReloadHint(saved);
        }
    }

    private void RestoreUuPatchOnClose()
    {
        if (!_uuPatchAppliedByCurrentSession)
        {
            return;
        }

        if (!_uuPatchOperationGate.Wait(TimeSpan.FromSeconds(1)))
        {
            AppendWarning("UI 关闭时 UU 运行时补丁操作仍在执行，已跳过本次还原。");
            return;
        }

        try
        {
            var restoreTask = Task.Run(() => _uuRuntimePatcher.Value.Restore());
            if (!restoreTask.Wait(TimeSpan.FromSeconds(3)))
            {
                AppendWarning("UI 关闭时 UU 运行时补丁还原未能在 3 秒内完成。");
                return;
            }

            if (!restoreTask.Result.Success)
            {
                AppendWarning($"UI 关闭时 UU 运行时补丁还原失败：{restoreTask.Result.Message}");
            }
        }
        catch (Exception ex)
        {
            AppendWarning(
                $"UI 关闭时 UU 运行时补丁还原失败：{ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            _uuPatchOperationGate.Release();
        }
    }

    private Forms.NotifyIcon CreateTrayIcon()
    {
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("显示窗口", null, (_, _) => Dispatcher.Invoke(RestoreFromTray));
        menu.Items.Add("退出", null, (_, _) => Dispatcher.Invoke(Close));

        var trayIcon = new Forms.NotifyIcon
        {
            Icon = LoadTrayIcon(),
            Text = "ProxiFyre Direct Relay",
            ContextMenuStrip = menu,
            Visible = false
        };
        trayIcon.DoubleClick += (_, _) => Dispatcher.Invoke(RestoreFromTray);
        return trayIcon;
    }

    private static System.Drawing.Icon LoadTrayIcon()
    {
        var resource = System.Windows.Application.GetResourceStream(new Uri("pack://application:,,,/ProxiFyre;component/Assets/AppIcon.ico", UriKind.Absolute));
        if (resource?.Stream is not null)
        {
            using var stream = resource.Stream;
            return new System.Drawing.Icon(stream);
        }

        return System.Drawing.SystemIcons.Application;
    }

    private void MinimizeToTray()
    {
        Hide();
        ShowInTaskbar = false;
        _trayIcon.Visible = true;
        if (!_hasShownTrayHint)
        {
            _hasShownTrayHint = true;
            _trayIcon.ShowBalloonTip(1200, "ProxiFyre", "已最小化到托盘。双击图标可恢复窗口。", Forms.ToolTipIcon.Info);
        }
    }

    private void RestoreFromTray()
    {
        _trayIcon.Visible = false;
        ShowInTaskbar = true;
        Show();
        WindowState = WindowState.Normal;
        Activate();
    }

    public void ShowAndActivate()
    {
        if (WindowState == WindowState.Minimized || !ShowInTaskbar)
        {
            RestoreFromTray();
        }

        ShowInTaskbar = true;
        Show();
        WindowState = WindowState.Normal;

        var handle = new WindowInteropHelper(this).Handle;
        if (handle != nint.Zero)
        {
            ShowWindow(handle, SwRestore);
        }

        if (Topmost)
        {
            Activate();
            if (handle != nint.Zero)
            {
                SetForegroundWindow(handle);
            }

            return;
        }

        Topmost = true;
        Activate();
        Topmost = false;
        if (handle != nint.Zero)
        {
            SetForegroundWindow(handle);
        }
    }

}
