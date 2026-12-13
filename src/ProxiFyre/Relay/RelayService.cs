using System.IO;

namespace ProxiFyre;

internal sealed class RelayService : IDisposable, IAsyncDisposable
{
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly Action<string>? _errorLog;
    private readonly Action<TrafficSnapshot>? _consoleSink;
    private readonly TrafficTelemetryClient? _telemetryClient;
    private readonly DetailedLoggingState _detailedLogging;
    private readonly TimeProvider _timeProvider;
    private readonly ProcessLookup _processLookup;
    private readonly TrafficCounter _trafficCounter = new();
    private readonly PacketWakeSignal _packetWakeSignal = new();
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private CancellationTokenSource? _cts;
    private DynamicAppConfiguration? _configuration;
    private WinDivertPacketRouter? _router;
    private Task? _routerTask;
    private Task? _trafficStatsTask;
    private Task? _configurationWatchTask;
    private ConnectionRegistry? _connections;
    private Exception? _fault;
    private TrafficRateSampler? _rateSampler;
    private int _consoleSinkFailed;


    /// <summary>
    /// First fatal data-plane failure, or null when the relay stopped because
    /// the caller asked it to. The CLI and the injected module both use this to
    /// distinguish a requested stop from a fault.
    /// </summary>
    public Exception? Fault => Volatile.Read(ref _fault);

    /// <summary>
    /// Connection table owned by the current relay session, or null while the
    /// relay is stopped. The telemetry client resolves it lazily so a client
    /// created before <see cref="Start"/> still publishes the first snapshot of
    /// the session that eventually starts.
    /// </summary>
    public ConnectionRegistry? Connections => Volatile.Read(ref _connections);

    public RelayService(
        Action<string> log,
        bool detailedLogging = false,
        Action<TrafficSnapshot>? consoleSink = null,
        TimeProvider? timeProvider = null,
        Action<string>? warningLog = null,
        Action<string>? errorLog = null,
        TrafficTelemetryClient? telemetryClient = null)
    {
        _log = log;
        _warningLog = warningLog ?? log;
        _errorLog = errorLog ?? warningLog ?? log;
        _consoleSink = consoleSink;
        _telemetryClient = telemetryClient;
        _detailedLogging = new DetailedLoggingState(detailedLogging);
        _timeProvider = timeProvider ?? TimeProvider.System;
        _processLookup = new ProcessLookup(log, _timeProvider, warningLog: _warningLog);
    }

    public bool IsRunning => _routerTask is { IsCompleted: false };

    public Task Completion => _routerTask ?? Task.CompletedTask;

    public bool Reload(AppConfiguration configuration)
    {
        if (_configuration is null)
        {
            return false;
        }

        _detailedLogging.Update(configuration.Detailed);
        _configuration.Update(configuration);
        _router?.ApplyConfiguration();
        _log(
            $"Configuration reloaded: coreProcessName={configuration.CoreProcessName}, apps={configuration.Apps.Count}, detailed={configuration.Detailed}");
        return true;
    }

    public void Start(
        AppConfiguration configuration,
        string? configurationPath = null,
        CancellationToken externalCancellationToken = default,
        string? nativeDirectory = null,
        nint networkHandle = 0,
        nint flowHandle = 0)
    {
        _lifecycleGate.Wait();
        try
        {
            StartCore(
                configuration,
                configurationPath,
                externalCancellationToken,
                nativeDirectory,
                networkHandle,
                flowHandle);
        }
        catch
        {
            StopCoreAsync().GetAwaiter().GetResult();
            throw;
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private void StartCore(
        AppConfiguration configuration,
        string? configurationPath,
        CancellationToken externalCancellationToken,
        string? nativeDirectory,
        nint networkHandle,
        nint flowHandle)
    {
        if (IsRunning || _router is not null || _cts is not null)
        {
            return;
        }

        _log($"Configured core process name: {configuration.CoreProcessName}");
        _log($"Configured apps: {string.Join(", ", configuration.Apps)}");
        _log($"WinDivert relay process: {Environment.ProcessPath} pid={Environment.ProcessId}");
        _log($"Detailed packet logging: {(_detailedLogging.Enabled ? "enabled" : "disabled")}");

        _cts = CancellationTokenSource.CreateLinkedTokenSource(externalCancellationToken);
        var cts = _cts;
        _fault = null;
        NetworkInterfaceIndexResolver.SetDiagnosticSink(_warningLog);
        Volatile.Write(ref _connections, new ConnectionRegistry(timeProvider: _timeProvider));
        _configuration = new DynamicAppConfiguration(configuration);
        _trafficCounter.Reset();
        var rateSampler = new TrafficRateSampler(_trafficCounter, _timeProvider);
        _rateSampler = rateSampler;
        _router = new WinDivertPacketRouter(
            configuration: _configuration,
            processLookup: _processLookup,
            log: _log,
            trafficCounter: _trafficCounter,
            packetWakeSignal: _packetWakeSignal,
            timeProvider: _timeProvider,
            detailedLogging: _detailedLogging.Enabled,
            detailedLoggingState: _detailedLogging,
            warningLog: _warningLog,
            connectionRegistry: Volatile.Read(ref _connections));
        _router.Start(
            nativeDirectory,
            cts.Token,
            networkHandle != 0 ? new WinDivertHandle(networkHandle) : null,
            flowHandle != 0 ? new WinDivertHandle(flowHandle) : null);
        _routerTask = _router.Completion;

        _trafficStatsTask = Task.Run(
            () => ReportTrafficStatsAsync(rateSampler, cts.Token),
            CancellationToken.None);
        if (!string.IsNullOrWhiteSpace(configurationPath))
        {
            _configurationWatchTask = Task.Run(
                () => WatchConfigurationAsync(Path.GetFullPath(configurationPath), cts.Token),
                CancellationToken.None);
        }

        _ = WatchRouterTaskAsync(_routerTask, cts);
    }

    private async Task WatchRouterTaskAsync(Task routerTask, CancellationTokenSource cts)
    {
        var unexpectedStop = false;
        Exception? failure = null;
        try
        {
            await routerTask.ConfigureAwait(false);
            if (!cts.IsCancellationRequested)
            {
                failure = new InvalidOperationException(
                    "The WinDivert packet router ended without a cancellation request.");
                unexpectedStop = true;
            }
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
        }
        catch (Exception ex)
        {
            failure = ex;
            unexpectedStop = true;
        }

        if (failure is not null)
        {
            RecordFault(failure, "WinDivert packet router");
        }

        if (unexpectedStop)
        {
            try
            {
                await StopAsync().ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                _warningLog(
                    $"WinDivert relay cleanup after data-plane failure failed: " +
                    $"{ex.GetType().Name}: {ex.Message}");
            }
        }
    }

    private void RecordFault(Exception exception, string stage)
    {
        if (Interlocked.CompareExchange(ref _fault, exception, null) is not null)
        {
            return;
        }

        var message =
            $"{stage} failed unexpectedly: {exception.GetType().Name}: {exception.Message}";
        if (_errorLog is not null)
        {
            _errorLog(message);
            _errorLog(exception.ToString());
        }
        else
        {
            _log(message);
            _log(exception.ToString());
        }
    }

    private async Task WatchConfigurationAsync(string configurationPath, CancellationToken cancellationToken)
    {
        var lastKey = BuildConfigurationKey(_configuration?.Current);
        var lastWrite = GetLastWriteTime(configurationPath);
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(500), _timeProvider);

        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            var currentWrite = GetLastWriteTime(configurationPath);
            if (currentWrite == lastWrite)
            {
                continue;
            }

            lastWrite = currentWrite;
            await Task.Delay(TimeSpan.FromMilliseconds(150), cancellationToken).ConfigureAwait(false);
            try
            {
                var configuration = AppConfiguration.Load(configurationPath);
                var key = BuildConfigurationKey(configuration);
                if (string.Equals(key, lastKey, StringComparison.Ordinal))
                {
                    continue;
                }

                Reload(configuration);
                lastKey = key;
            }
            catch (Exception ex) when (!cancellationToken.IsCancellationRequested)
            {
                _warningLog(
                    $"Configuration hot reload failed; keeping the active configuration: {ex.Message}");
            }
        }
    }

    private static DateTimeOffset GetLastWriteTime(string path)
    {
        return File.Exists(path)
            ? File.GetLastWriteTimeUtc(path)
            : DateTimeOffset.MinValue;
    }

    private static string BuildConfigurationKey(AppConfiguration? configuration)
    {
        if (configuration is null)
        {
            return string.Empty;
        }

        return AppConfiguration.NormalizeCoreProcessName(configuration.CoreProcessName)
            + "\n"
            + string.Join("\n", configuration.Apps.Order(StringComparer.OrdinalIgnoreCase))
            + "\n--detailed--\n"
            + configuration.Detailed;
    }

    private async Task ReportTrafficStatsAsync(
        TrafficRateSampler rateSampler,
        CancellationToken cancellationToken)
    {
        using var timer = new PeriodicTimer(TimeSpan.FromSeconds(1), _timeProvider);

        while (await timer.WaitForNextTickAsync(cancellationToken).ConfigureAwait(false))
        {
            var snapshot = rateSampler.Sample();
            PublishConnectionChanges();
            PublishSummary(snapshot);
        }
    }

    /// <summary>
    /// Publishes one aggregate sample through the single telemetry entry point.
    /// The CLI may observe the same object on stdout, but a console callback is
    /// never a second IPC or log-file path.</summary>
    private void PublishSummary(TrafficSnapshot snapshot)
    {
        if (_telemetryClient is not null)
        {
            _telemetryClient.PublishSummary(snapshot);
        }

        if (_consoleSink is null)
        {
            return;
        }

        if (Interlocked.CompareExchange(ref _consoleSinkFailed, 1, 0) != 0)
        {
            return;
        }

        try
        {
            _consoleSink(snapshot);
            Volatile.Write(ref _consoleSinkFailed, 0);
        }
        catch (Exception ex)
        {
            // A console writer is host code. A broken stdout must not terminate
            // the relay or turn every sample into a log record, so a failing
            // console sink is reported once and then skipped.
            _warningLog(
                $"Console traffic sink failed; further samples will not be printed: " +
                $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Ages the connection table and hands the accumulated delta to the
    /// telemetry client. Telemetry is optional: a failing sink must never stop
    /// the relay or block packet processing, so every failure is reported once
    /// per tick through the warning channel instead of escaping.
    /// </summary>
    private void PublishConnectionChanges()
    {
        var connections = Volatile.Read(ref _connections);
        if (connections is null)
        {
            return;
        }

        try
        {
            connections.CleanupExpired();
        }
        catch (Exception ex)
        {
            _warningLog(
                $"Connection table expiry pass failed; the next snapshot will rebuild state: " +
                $"{ex.GetType().Name}: {ex.Message}");
        }

        if (_telemetryClient is null)
        {
            return;
        }

        try
        {
            _telemetryClient.PublishChanges(connections);
        }
        catch (Exception ex)
        {
            _warningLog(
                $"Connection telemetry publish failed; relay continues without live connection data: " +
                $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public async Task StopAsync()
    {
        await _lifecycleGate.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopCoreAsync().ConfigureAwait(false);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    private async Task StopCoreAsync()
    {
        if (_cts is null && _router is null)
        {
            return;
        }

        _cts?.Cancel();
        var stopped =
            await WaitForTaskAsync(_trafficStatsTask, "traffic stats").ConfigureAwait(false)
            && await WaitForTaskAsync(_configurationWatchTask, "configuration watcher").ConfigureAwait(false)
            && await WaitForTaskAsync(_routerTask, "WinDivert router").ConfigureAwait(false);
        if (!stopped)
        {
            throw new TimeoutException("WinDivert relay tasks did not stop before the shutdown deadline.");
        }

        if (_router is not null)
        {
            await _router.DisposeAsync().ConfigureAwait(false);
        }

        RetireConnectionTable();
        _cts?.Dispose();
        _routerTask = null;
        _trafficStatsTask = null;
        _configurationWatchTask = null;
        _router = null;
        _configuration = null;
        _cts = null;
        _rateSampler = null;
        _log("Stopped.");
    }

    /// <summary>
    /// Publishes the final state of the session, then drops the table. The
    /// client keeps its own last snapshot, so the UI shows terminal rows rather
    /// than silently keeping live-looking connections after a stop.
    /// </summary>
    private void RetireConnectionTable()
    {
        var connections = Volatile.Read(ref _connections);
        if (connections is null)
        {
            return;
        }

        // Close every still-live row with an explicit reason before the table
        // disappears, so the final snapshot the UI receives describes a stop
        // rather than leaving rows that look as if the relay is still running.
        try
        {
            var live = connections.Snapshot();
            var closed = 0;
            foreach (var connection in live)
            {
                if (connection.IsLive && connections.Close(connection.Id, "relayStopped"))
                {
                    closed++;
                }
            }

            if (closed > 0)
            {
                _log($"Closed {closed} connection record(s) because the relay stopped.");
            }
        }
        catch (Exception ex)
        {
            _warningLog(
                $"Closing connection records for relay shutdown failed: {ex.GetType().Name}: {ex.Message}");
        }

        // Publish while the client's registry provider still resolves this
        // table; clearing the field first would turn the final snapshot into an
        // empty epoch-less frame and erase the terminal rows.
        if (_telemetryClient is not null)
        {
            try
            {
                _telemetryClient.PublishFullSnapshot();
            }
            catch (Exception ex)
            {
                _warningLog(
                    $"Final connection snapshot publish failed: {ex.GetType().Name}: {ex.Message}");
            }
        }

        Interlocked.CompareExchange(ref _connections, null, connections);
        connections.Dispose();
    }

    private async Task<bool> WaitForTaskAsync(Task? task, string name)
    {
        if (task is null)
        {
            return true;
        }

        try
        {
            await task.WaitAsync(TimeSpan.FromSeconds(3)).ConfigureAwait(false);
            return true;
        }
        catch (TimeoutException)
        {
            _warningLog(
                $"WinDivert relay shutdown timed out waiting for the {name} task after 3s; " +
                $"the handle was retained to avoid closing storage still in use.");
            return false;
        }
        catch (OperationCanceledException)
        {
            return true;
        }
        catch (Exception ex)
        {
            RecordFault(ex, name);
            return true;
        }
    }

    public void Stop()
    {
        StopAsync().GetAwaiter().GetResult();
    }

    public void Dispose()
    {
        Stop();
        _packetWakeSignal.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        await StopAsync().ConfigureAwait(false);
        _packetWakeSignal.Dispose();
    }
}
