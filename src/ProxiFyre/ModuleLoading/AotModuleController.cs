using System.IO;
using System.Security.Cryptography;

namespace ProxiFyre;

/// <summary>
/// Orchestration façade for one injected NativeAOT module. It owns the sequence
/// of a start (validate, resolve target, stage runtime, inject, RUN) and nothing
/// else: connection state lives in <see cref="ModuleHostConnection"/>, command
/// framing in <see cref="ModuleCommandChannel"/>, handle ownership in
/// <see cref="ModuleRunCommandService"/>, injection in
/// <see cref="ModuleInjectionPipeline"/>, file staging in
/// <see cref="ModuleRuntimePublisher"/>, and the health schedule in
/// <see cref="ModuleHostHeartbeatMonitor"/>.
///
/// Every public member keeps the behaviour and signature it had before the
/// split, because <see cref="MainWindow"/> and the diagnostic host drive this
/// type directly.
/// </summary>
internal sealed class AotModuleController : IDisposable
{
    private static readonly TimeSpan DefaultCommandTimeout = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan AttachCommandTimeout = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan StopCommandTimeout = TimeSpan.FromSeconds(2);

    private readonly ConfigurationStore _configurationStore;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly Action<ModuleEvent> _moduleEvent;
    private readonly string? _moduleLogPath;
    private readonly string? _telemetryPipeName;
    private readonly string _sessionToken = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));

    /// <summary>Protects <see cref="_channel"/>, <see cref="_nativeDirectory"/> and construction state.</summary>
    private readonly object _lifecycleSync = new();

    /// <summary>
    /// Serializes start, attach, reload, stop and dispose. The heartbeat does not
    /// take it, so a slow command can never freeze the health check.
    /// </summary>
    private readonly SemaphoreSlim _operationGate = new(1, 1);

    private readonly ModuleHostConnection _connection = new();
    private readonly ModuleRunCommandService _runService;
    private readonly ModuleInjectionPipeline _injection;
    private readonly ModuleHostHeartbeatMonitor _heartbeat;

    private ModuleCommandChannel? _channel;
    private string? _nativeDirectory;
    private volatile bool _detailedLogging;
    private int _disposed;

    public AotModuleController(
        ConfigurationStore configurationStore,
        Action<string> log,
        Action<ModuleEvent> moduleEvent,
        string? moduleLogPath = null,
        string? telemetryPipeName = null,
        bool detailedLogging = false,
        Action<string>? warningLog = null)
    {
        _configurationStore = configurationStore;
        _log = log;
        _warningLog = warningLog ?? log;
        _moduleEvent = moduleEvent;
        _moduleLogPath = moduleLogPath;
        _telemetryPipeName = telemetryPipeName;
        _detailedLogging = detailedLogging;

        _runService = new ModuleRunCommandService(
            new WinDivertModuleHandleBroker(),
            _log,
            _warningLog,
            ReadNativeDirectory);

        _injection = new ModuleInjectionPipeline(_log, _warningLog);

        _heartbeat = new ModuleHostHeartbeatMonitor(
            _connection,
            ModuleTargetLocator.TryFindModuleWindow,
            SendHeartbeat,
            ModuleProcessLocator.IsProcessAlive,
            ApplyModuleEvent,
            _log,
            _warningLog);
    }

    public bool IsRunning => _connection.RelayRunning;

    public string? ProcessName => _connection.TargetProcess?.ProcessName;

    public int? ProcessId => _connection.TargetProcess?.ProcessId;

    public void SetDetailedLogging(bool enabled)
    {
        _detailedLogging = enabled;
    }

    /// <summary>
    /// Applies a module event to the host state and forwards it to the UI. The
    /// heartbeat counters are deliberately not reset here: a stopping or faulted
    /// snapshot must not disguise a heartbeat that already failed.
    /// </summary>
    public void ApplyModuleEvent(ModuleEvent moduleEvent)
    {
        _connection.ApplyEvent(moduleEvent);
        _moduleEvent(moduleEvent);
    }

    public Task<ModuleAttachResult> TryAttachExistingAsync(
        string targetProcessName,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(
            () =>
            {
                _operationGate.Wait(cancellationToken);
                try
                {
                    return TryAttachExistingCore(targetProcessName);
                }
                finally
                {
                    _operationGate.Release();
                }
            },
            cancellationToken);
    }

    public async Task<ModuleStartResult> LoadAndRunAsync(
        string targetProcessName,
        IEnumerable<string> apps,
        Func<string, string?, string?> requestLicenseKey,
        CancellationToken cancellationToken = default,
        IProgress<RelayStartPhase>? progress = null)
    {
        return await LoadAndRunCoreAsync(
                null,
                targetProcessName,
                apps,
                requestLicenseKey,
                cancellationToken,
                progress)
            .ConfigureAwait(false);
    }

    internal async Task<ModuleStartResult> LoadAndRunAsync(
        ModuleTargetProcess targetProcess,
        string targetProcessName,
        IEnumerable<string> apps,
        Func<string, string?, string?> requestLicenseKey,
        CancellationToken cancellationToken = default,
        IProgress<RelayStartPhase>? progress = null)
    {
        return await LoadAndRunCoreAsync(
                targetProcess,
                targetProcessName,
                apps,
                requestLicenseKey,
                cancellationToken,
                progress)
            .ConfigureAwait(false);
    }

    private async Task<ModuleStartResult> LoadAndRunCoreAsync(
        ModuleTargetProcess? explicitTargetProcess,
        string targetProcessName,
        IEnumerable<string> apps,
        Func<string, string?, string?> requestLicenseKey,
        CancellationToken cancellationToken,
        IProgress<RelayStartPhase>? progress)
    {
        await _operationGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ThrowIfDisposed();

            progress?.Report(RelayStartPhase.Validating);
            cancellationToken.ThrowIfCancellationRequested();
            _configurationStore.Save(targetProcessName, apps);
            var configuration = _configurationStore.Load();
            var target = ResolveTarget(explicitTargetProcess, configuration.CoreProcessName);
            cancellationToken.ThrowIfCancellationRequested();

            var deviceId = LicenseKey.GetCurrentDeviceId();
            if (!LicenseKey.IsValid(deviceId, configuration.LicenseKey))
            {
                var licenseKey = requestLicenseKey(deviceId, configuration.LicenseKey);
                if (licenseKey is null)
                {
                    _log("Module load canceled: license key is missing or invalid.");
                    return ModuleStartResult.Canceled;
                }

                _configurationStore.SaveLicenseKey(targetProcessName, apps, licenseKey);
                configuration = _configurationStore.Load();
                _log("License key saved.");
            }

            _connection.Attach(target, nint.Zero);
            _log($"Selected module target: {target.ProcessName} pid={target.ProcessId}");
            if (!string.IsNullOrWhiteSpace(target.ProcessPath))
            {
                _log($"Target path: {target.ProcessPath}");
            }

            EnsureMessageClient();
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(RelayStartPhase.Injecting);
            var runtimeDllPath = ModuleRuntimePublisher.PrepareRuntimeModuleDll(
                configuration.ModuleDllName,
                _warningLog);
            var nativeDirectory = ModuleRuntimePublisher.PrepareNativeRuntime(
                ModuleRuntimePublisher.GetNativeDirectoryFor(runtimeDllPath),
                _warningLog);
            lock (_lifecycleSync)
            {
                _nativeDirectory = nativeDirectory;
            }

            var moduleWindow = ModuleTargetLocator.TryFindModuleWindow(target.ProcessId);
            if (moduleWindow == nint.Zero)
            {
                _log($"Prepared runtime AOT module: {runtimeDllPath}");
                _injection.ClearHookHandles();
                moduleWindow = await _injection
                    .InstallAsync(target.ProcessId, runtimeDllPath, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                _log($"Existing module message window found for pid={target.ProcessId}.");
            }

            if (moduleWindow == nint.Zero)
            {
                _injection.ClearHookHandles();
                throw ModuleInjectionPipeline.CreateMissingWindowException();
            }

            // Past this point the module is loaded and the next step hands it the
            // brokered WinDivert handles. Cancellation is refused here because a
            // command already in flight may have consumed a handle that must not
            // be closed by the UI.
            cancellationToken.ThrowIfCancellationRequested();
            _connection.MarkWindow(moduleWindow);
            progress?.Report(RelayStartPhase.Starting);
            var startResult = _runService.Execute(target, _connection.RelayRunning, SendRunCommand);
            switch (startResult)
            {
                case ModuleStartResult.Started:
                    StartHeartbeat();
                    progress?.Report(RelayStartPhase.Running);
                    return ModuleStartResult.Started;
                case ModuleStartResult.OutcomeUnknown:
                    // The module accepted the command channel but did not confirm
                    // the RUN result. The heartbeat becomes the only way to learn
                    // the real state, so it starts here without claiming the relay
                    // is running.
                    StartHeartbeat();
                    _warningLog(
                        $"RUN outcome is unknown for {target.ProcessName} pid={target.ProcessId}; " +
                        "waiting for a module event before reporting a running relay.");
                    return ModuleStartResult.OutcomeUnknown;
                case ModuleStartResult.Canceled:
                    return ModuleStartResult.Canceled;
                default:
                    throw new InvalidOperationException(
                        $"模组收到 RUN 命令后返回失败，relay 未启动。目标: {target.ProcessName} pid={target.ProcessId}。请查看 proxifyre-core.log 中的模组日志与 WinDivert 诊断。");
            }
        }
        finally
        {
            _operationGate.Release();
        }
    }

    public void Reload()
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return;
        }

        _operationGate.Wait();
        try
        {
            if (_connection.ModuleWindow == nint.Zero)
            {
                _log("模组尚未载入，无法发送重载命令。");
                return;
            }

            if (!SendCommand("RELOAD"))
            {
                _log("模组重载命令返回失败。");
            }
        }
        finally
        {
            _operationGate.Release();
        }
    }

    /// <summary>
    /// Sends STOP over the authenticated module channel. Returns true only when
    /// the module acknowledged the command; a delivered-but-rejected or
    /// unconfirmed command must not be presented as a completed stop. The
    /// asynchronous relay teardown still finishes in the target process, so the
    /// caller keeps waiting for the real stopped event.
    /// </summary>
    public bool StopRelay()
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return false;
        }

        _operationGate.Wait();
        try
        {
            return StopRelayCore();
        }
        finally
        {
            _operationGate.Release();
        }
    }

    public ModuleProcessDisplayInfo GetDisplayInfo(string configuredTargetProcessName)
    {
        var snapshot = _connection.Snapshot();
        if (snapshot.TargetProcess is { } target)
        {
            if (!ModuleProcessLocator.IsProcessAlive(target.ProcessId))
            {
                return new ModuleProcessDisplayInfo(
                    $"目标进程已退出: {target.ProcessName}  pid={target.ProcessId}",
                    "请先重新启动目标进程，然后再载入模组。");
            }

            if (snapshot.ModuleWindow == nint.Zero)
            {
                return new ModuleProcessDisplayInfo(
                    $"目标进程存在，但未连接到模组: {target.ProcessName}  pid={target.ProcessId}",
                    "如果该进程已载入过 AOT DLL，UI 会继续尝试重连；否则点击载入模组进行注入。");
            }

            var state = snapshot.RelayRunning ? "已载入并运行" : "已载入，转发已停止";
            return new ModuleProcessDisplayInfo(
                $"{state}: {target.ProcessName}  pid={target.ProcessId}",
                $"网络出站 socket 归属于目标进程 {target.ProcessName}；AOT DLL 会保留到该进程退出。");
        }

        var configuredName = AppConfiguration.NormalizeCoreProcessName(configuredTargetProcessName);
        return new ModuleProcessDisplayInfo(
            $"未载入，目标进程名为 {configuredName}",
            "点击载入模组后，将从同名进程中选择第一个可直接触发 WH_GETMESSAGE 的 GUI 进程。");
    }

    /// <summary>
    /// Kept as a one-line forward because the packet self-test exercises the
    /// content-addressed runtime copy directly.
    /// </summary>
    internal static string PrepareRuntimeCopy(
        string sourceDll,
        string runtimeDirectory,
        string dllName,
        Action<string>? warningLog = null)
    {
        return ModuleRuntimePublisher.PrepareRuntimeCopy(sourceDll, runtimeDirectory, dllName, warningLog);
    }

    public void Dispose()
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return;
        }

        _operationGate.Wait();
        try
        {
            if (Interlocked.Exchange(ref _disposed, 1) == 1)
            {
                return;
            }

            StopHeartbeat();
            if (StopRelayCore())
            {
                _log("STOP sent while disposing the module controller; the target process owns the final teardown.");
            }
            else
            {
                _warningLog(
                    "The module controller was disposed without a confirmed STOP acknowledgement; " +
                    "the relay may still be running in the target process until it exits or the UI reconnects.");
            }

            _injection.Dispose();

            ModuleCommandChannel? channel;
            lock (_lifecycleSync)
            {
                channel = _channel;
                _channel = null;
            }

            channel?.Dispose();

            // Connection state must be dropped after STOP, because Dispose clears
            // the target pid that StopRelayCore still needs.
            _connection.Dispose();
            _heartbeat.Dispose();
        }
        finally
        {
            _operationGate.Release();
        }

        // The semaphore is intentionally left undisposed: a caller may still be
        // blocked on Wait() from Reload or StopRelay, and disposing it would turn
        // that wait into ObjectDisposedException instead of a clean completion.
    }

    private ModuleAttachResult TryAttachExistingCore(string targetProcessName)
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return ModuleAttachResult.NotLoaded;
        }

        var candidates = ModuleProcessLocator.FindAllByConfiguredName(targetProcessName);
        if (candidates.Count == 0)
        {
            _connection.ClearTarget();
            StopHeartbeat();
            return ModuleAttachResult.TargetProcessMissing;
        }

        EnsureMessageClient();

        foreach (var candidate in candidates)
        {
            var moduleWindow = ModuleTargetLocator.TryFindModuleWindow(candidate.ProcessId);
            if (moduleWindow == nint.Zero)
            {
                continue;
            }

            _connection.Attach(candidate, moduleWindow);
            _log($"Existing module message window found for pid={candidate.ProcessId}.");

            if (!SendCommand("ATTACH", AttachCommandTimeout)
                || !SendCommand("PING", AttachCommandTimeout))
            {
                _connection.SetRelayRunning(false);
                return ModuleAttachResult.Unresponsive;
            }

            StartHeartbeat();
            return ModuleAttachResult.Attached;
        }

        var preferred = ModuleTargetSelector.SelectPreferred(
            candidates,
            ModuleTargetLocator.GetHookTargetSummary,
            _warningLog);
        _connection.AttachWithoutWindow(preferred);
        StopHeartbeat();
        return ModuleAttachResult.NotLoaded;
    }

    private ModuleTargetProcess ResolveTarget(
        ModuleTargetProcess? explicitTargetProcess,
        string configuredProcessName)
    {
        if (explicitTargetProcess is not null)
        {
            return explicitTargetProcess;
        }

        return ModuleTargetSelector.Resolve(
            null,
            configuredProcessName,
            ModuleProcessLocator.FindAllByConfiguredName(configuredProcessName),
            _warningLog);
    }

    /// <summary>
    /// Sends RUN through the handle policy. A running relay is re-attached
    /// without brokering a second handle set; a stopped relay gets a freshly
    /// brokered pair whose fate is decided by the module's reply.
    /// </summary>
    private ModuleCommandSendResult SendRunCommand(string command, nint networkHandle, nint flowHandle)
    {
        return SendCommandResult(command, null, networkHandle, flowHandle);
    }

    private bool StopRelayCore()
    {
        if (_connection.ModuleWindow != nint.Zero)
        {
            try
            {
                var result = SendCommandResult("STOP", StopCommandTimeout);
                if (!result.Accepted && !result.RetryLater)
                {
                    _warningLog(
                        result.Delivered
                            ? $"模组拒绝 STOP 命令，relay 可能仍在运行：response={result.Response}."
                            : $"STOP 命令未确认，无法确定 relay 是否仍在运行：Win32={result.Win32Error}.");
                    return false;
                }
            }
            catch (Exception ex)
            {
                _warningLog($"STOP 命令发送失败，无法确定 relay 是否已停止: {ex.GetType().Name}: {ex.Message}");
                return false;
            }

            return true;
        }

        _connection.MarkRelayStoppedIfDisconnected();
        return false;
    }

    private void EnsureMessageClient()
    {
        lock (_lifecycleSync)
        {
            ThrowIfDisposed();
            _channel ??= new ModuleCommandChannel(
                new ModuleMessageClient(ApplyModuleEvent, _sessionToken, _warningLog),
                BuildCommandContext);
        }
    }

    private ModuleHostCommandContext BuildCommandContext()
    {
        lock (_lifecycleSync)
        {
            if (_channel is null)
            {
                throw new InvalidOperationException(ModuleCommandChannel.NotReadyMessage);
            }

            return new ModuleHostCommandContext(
                _channel.ReplyWindow,
                _sessionToken,
                Path.GetFullPath(_configurationStore.Path),
                _moduleLogPath ?? Path.Combine(AppContext.BaseDirectory, "proxifyre-core.log"),
                _detailedLogging,
                _telemetryPipeName,
                _nativeDirectory);
        }
    }

    private string? ReadNativeDirectory()
    {
        lock (_lifecycleSync)
        {
            return _nativeDirectory;
        }
    }

    private ModuleCommandSendResult SendCommandResult(
        string command,
        TimeSpan? timeout = null,
        nint networkHandle = 0,
        nint flowHandle = 0)
    {
        ModuleCommandChannel channel;
        lock (_lifecycleSync)
        {
            channel = _channel ?? throw new InvalidOperationException(ModuleCommandChannel.NotReadyMessage);
        }

        var payload = channel.BuildPayload(command, networkHandle, flowHandle);
        return channel.Send(_connection.ModuleWindow, payload, timeout ?? DefaultCommandTimeout);
    }

    private bool SendCommand(
        string command,
        TimeSpan? timeout = null,
        nint networkHandle = 0,
        nint flowHandle = 0)
    {
        return SendCommandResult(command, timeout, networkHandle, flowHandle).Accepted;
    }

    /// <summary>
    /// Heartbeat sender for the monitor. Exceptions are allowed to escape so the
    /// monitor can record them as the reason for a failed round instead of
    /// turning them into a silent false.
    /// </summary>
    private bool SendHeartbeat(nint moduleWindow)
    {
        if (moduleWindow == nint.Zero)
        {
            return false;
        }

        return SendCommandResult("HEARTBEAT", _heartbeat.SendTimeout).Accepted;
    }

    private void StartHeartbeat()
    {
        if (Volatile.Read(ref _disposed) == 1)
        {
            return;
        }

        _heartbeat.Start();
    }

    private void StopHeartbeat()
    {
        _heartbeat.Stop();
        _connection.ResetHeartbeatWindow();
    }

    private void ThrowIfDisposed()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) == 1, this);
    }
}

public enum ModuleStartResult
{
    Canceled,
    Started,

    /// <summary>
    /// The RUN command was delivered but its result could not be confirmed:
    /// the target may already own the brokered WinDivert handles. Callers must
    /// not report a running relay or close the handles; the heartbeat and the
    /// next module event decide the real state.
    /// </summary>
    OutcomeUnknown
}

public enum ModuleAttachResult
{
    Attached,
    TargetProcessMissing,
    NotLoaded,
    Unresponsive
}

internal sealed record ModuleProcessDisplayInfo(string Text, string NetworkOwnerHint);
