namespace ProxiFyre;

/// <summary>
/// Drives the periodic HEARTBEAT and decides when the host stops believing the
/// module is reachable. The monitor owns only the schedule and the retry
/// policy; the connection state lives in <see cref="ModuleHostConnection"/> so
/// a command path and a heartbeat tick never fight over separate fields.
///
/// One failed round is not a disconnect: the monitor relocates the module
/// window and retries immediately, which covers the common case of a target
/// process that recreated its control window. Two consecutive failed rounds
/// report a single loss event.
/// </summary>
internal sealed class ModuleHostHeartbeatMonitor : IDisposable
{
    private static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(2);
    private static readonly TimeSpan DefaultSendTimeout = TimeSpan.FromSeconds(1);

    private readonly ModuleHostConnection _connection;
    private readonly Func<int, nint> _locateWindow;
    private readonly Func<nint, bool> _sendHeartbeat;
    private readonly Func<int, bool> _isProcessAlive;
    private readonly Action<ModuleEvent> _publishEvent;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly TimeSpan _interval;
    private readonly TimeSpan _sendTimeout;
    private readonly object _timerSync = new();

    private Timer? _timer;
    private int _checking;
    private bool _disposed;

    public ModuleHostHeartbeatMonitor(
        ModuleHostConnection connection,
        Func<int, nint> locateWindow,
        Func<nint, bool> sendHeartbeat,
        Func<int, bool> isProcessAlive,
        Action<ModuleEvent> publishEvent,
        Action<string> log,
        Action<string> warningLog,
        TimeSpan? interval = null,
        TimeSpan? sendTimeout = null)
    {
        _connection = connection;
        _locateWindow = locateWindow;
        _sendHeartbeat = sendHeartbeat;
        _isProcessAlive = isProcessAlive;
        _publishEvent = publishEvent;
        _log = log;
        _warningLog = warningLog;
        _interval = interval ?? DefaultInterval;
        _sendTimeout = sendTimeout ?? DefaultSendTimeout;
    }

    public TimeSpan SendTimeout => _sendTimeout;

    public void Start()
    {
        lock (_timerSync)
        {
            if (_disposed || _connection.IsDisposed)
            {
                return;
            }

            _timer ??= new Timer(TimerCallback, null, _interval, _interval);
        }
    }

    public void Stop()
    {
        Timer? timer;
        lock (_timerSync)
        {
            timer = _timer;
            _timer = null;
        }

        timer?.Dispose();
    }

    private void TimerCallback(object? state)
    {
        // A slow SendMessageTimeoutW can outlast the timer period; skipping the
        // overlapping tick keeps the check serialized without blocking the
        // thread pool.
        if (Interlocked.Exchange(ref _checking, 1) == 1)
        {
            return;
        }

        try
        {
            CheckOnce();
        }
        catch (Exception ex)
        {
            _warningLog($"Module heartbeat check failed unexpectedly: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            Interlocked.Exchange(ref _checking, 0);
        }
    }

    /// <summary>
    /// Performs one heartbeat round. Internal so a self-test can drive the
    /// policy deterministically instead of waiting on a real timer.
    /// </summary>
    internal void CheckOnce()
    {
        var snapshot = _connection.Snapshot();
        if (snapshot.Disposed)
        {
            Stop();
            return;
        }

        if (snapshot.TargetProcess is not { } target)
        {
            Stop();
            return;
        }

        if (!_isProcessAlive(target.ProcessId))
        {
            _connection.MarkProcessExited();
            Stop();
            _publishEvent(new ModuleEvent(
                "lost",
                $"目标进程已退出，已断开模组连接: {target.ProcessName} pid={target.ProcessId}",
                false,
                target.ProcessId));
            return;
        }

        if (snapshot.ModuleWindow == nint.Zero)
        {
            RelocateWindow(target.ProcessId);
        }

        if (TrySendHeartbeat(out var failure))
        {
            MarkHeartbeatSuccess(target.ProcessId, reconnected: false);
            return;
        }

        // One retry after relocating the window. A target that restarted its
        // control window recovers here without being reported as lost.
        if (RelocateWindow(target.ProcessId) && TrySendHeartbeat(out _))
        {
            MarkHeartbeatSuccess(target.ProcessId, reconnected: true);
            return;
        }

        if (!_connection.TryRegisterHeartbeatFailure(out var missed))
        {
            return;
        }

        var reason = failure is null
            ? "no acknowledgement from the module message window"
            : $"{failure.GetType().Name}: {failure.Message}";
        var window = _connection.ModuleWindow;
        _warningLog(
            $"Module heartbeat was lost after {missed} attempts for {target.ProcessName} pid={target.ProcessId}: {reason}. " +
            $"moduleWindow=0x{window.ToInt64():X}. The next command re-attaches when the module is available.");
        _publishEvent(new ModuleEvent(
            "lost",
            $"UI 与 relay 模组心跳中断，但目标进程仍存在: {target.ProcessName} pid={target.ProcessId} ({reason})",
            false,
            target.ProcessId));
    }

    private bool TrySendHeartbeat(out Exception? failure)
    {
        failure = null;
        var window = _connection.ModuleWindow;
        if (window == nint.Zero)
        {
            return false;
        }

        try
        {
            return _sendHeartbeat(window);
        }
        catch (Exception ex)
        {
            failure = ex;
            return false;
        }
    }

    private bool RelocateWindow(int processId)
    {
        var located = _locateWindow(processId);
        if (located == nint.Zero)
        {
            return false;
        }

        _connection.MarkWindow(located);
        return true;
    }

    private void MarkHeartbeatSuccess(int processId, bool reconnected)
    {
        var recovered = _connection.MarkHeartbeatSuccess();
        if (reconnected)
        {
            _log($"Reconnected to module message window for pid={processId}.");
        }
        else if (recovered)
        {
            _log($"Module heartbeat recovered for pid={processId}.");
        }
    }

    public void Dispose()
    {
        lock (_timerSync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        Stop();
    }
}
