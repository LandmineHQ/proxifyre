namespace ProxiFyre;

/// <summary>
/// Single source of truth for the host's module connection: which target is
/// being driven, which module window answers, and whether the relay reports
/// itself running. Every field is read and written under one lock so the
/// heartbeat callback and the command path cannot observe a half-applied
/// transition.
///
/// Module events deliberately do not reset the heartbeat counters. A module can
/// emit a Stopping or Faulted snapshot after the heartbeat already failed, and
/// resetting there would hide a real disconnect behind a log line.
/// </summary>
internal sealed class ModuleHostConnection
{
    /// <summary>Consecutive failed heartbeats required before reporting a loss.</summary>
    public const int HeartbeatFailureThreshold = 2;

    private readonly object _sync = new();
    private ModuleTargetProcess? _targetProcess;
    private nint _moduleWindow;
    private bool _relayRunning;
    private int _missedHeartbeats;
    private bool _heartbeatLossReported;
    private bool _disposed;

    public bool IsDisposed
    {
        get
        {
            lock (_sync)
            {
                return _disposed;
            }
        }
    }

    public ModuleTargetProcess? TargetProcess
    {
        get
        {
            lock (_sync)
            {
                return _targetProcess;
            }
        }
    }

    /// <summary>Module window currently used for commands, or zero.</summary>
    public nint ModuleWindow
    {
        get
        {
            lock (_sync)
            {
                return _moduleWindow;
            }
        }
    }

    public bool RelayRunning
    {
        get
        {
            lock (_sync)
            {
                return _relayRunning;
            }
        }
    }

    public void Attach(ModuleTargetProcess target, nint moduleWindow)
    {
        ArgumentNullException.ThrowIfNull(target);
        lock (_sync)
        {
            _targetProcess = target;
            _moduleWindow = moduleWindow;
        }
    }

    /// <summary>
    /// Records a target without a live module window, used when a process was
    /// found but no module answered.
    /// </summary>
    public void AttachWithoutWindow(ModuleTargetProcess target)
    {
        ArgumentNullException.ThrowIfNull(target);
        lock (_sync)
        {
            _targetProcess = target;
            _moduleWindow = nint.Zero;
            _relayRunning = false;
        }
    }

    public void SetRelayRunning(bool running)
    {
        lock (_sync)
        {
            _relayRunning = running;
        }
    }

    public void MarkWindow(nint moduleWindow)
    {
        lock (_sync)
        {
            _moduleWindow = moduleWindow;
        }
    }

    /// <summary>Drops the connection after the target process exited.</summary>
    public void MarkProcessExited()
    {
        lock (_sync)
        {
            _targetProcess = null;
            _moduleWindow = nint.Zero;
            _relayRunning = false;
        }
    }

    /// <summary>
    /// Forgets the target entirely. Used when no candidate process exists, so a
    /// stale target cannot keep being reported as the selected one.
    /// </summary>
    public void ClearTarget()
    {
        lock (_sync)
        {
            _targetProcess = null;
            _moduleWindow = nint.Zero;
            _relayRunning = false;
        }
    }

    /// <summary>
    /// Clears relay state when there is no window to send a STOP to. Leaves the
    /// target in place so the UI can still show which process was driven.
    /// </summary>
    public void MarkRelayStoppedIfDisconnected()
    {
        lock (_sync)
        {
            if (_moduleWindow == nint.Zero)
            {
                _relayRunning = false;
            }
        }
    }

    /// <summary>
    /// Applies a module event. Only an explicit <c>running</c> value changes the
    /// relay state, and only an explicit pid updates the target, so a
    /// diagnostic log event can never clear a connection.
    /// </summary>
    public void ApplyEvent(ModuleEvent moduleEvent)
    {
        ArgumentNullException.ThrowIfNull(moduleEvent);
        lock (_sync)
        {
            if (moduleEvent.Running is { } running)
            {
                _relayRunning = running;
            }

            if (moduleEvent.ProcessId is { } processId && _targetProcess is { } target)
            {
                _targetProcess = target with { ProcessId = processId };
            }
        }
    }

    /// <summary>
    /// Clears the heartbeat failure counters after a successful round trip.
    /// Returns true when this call ended a previously reported loss, which is
    /// the only moment a reconnect is worth logging.
    /// </summary>
    public bool MarkHeartbeatSuccess()
    {
        lock (_sync)
        {
            var recovered = _heartbeatLossReported;
            _missedHeartbeats = 0;
            _heartbeatLossReported = false;
            return recovered;
        }
    }

    /// <summary>
    /// Clears the failure counters without claiming a successful round trip.
    /// Used when the monitor is stopped deliberately, so a later restart begins
    /// from a clean window.
    /// </summary>
    public void ResetHeartbeatWindow()
    {
        lock (_sync)
        {
            _missedHeartbeats = 0;
            _heartbeatLossReported = false;
        }
    }

    /// <summary>
    /// Counts one failed heartbeat round. Returns true exactly once per loss
    /// episode, when the threshold is reached, so the caller emits one event
    /// instead of one per tick.
    /// </summary>
    public bool TryRegisterHeartbeatFailure(out int missedHeartbeats)
    {
        lock (_sync)
        {
            _missedHeartbeats++;
            missedHeartbeats = _missedHeartbeats;
            if (_missedHeartbeats < HeartbeatFailureThreshold || _heartbeatLossReported)
            {
                return false;
            }

            _heartbeatLossReported = true;
            _relayRunning = false;
            return true;
        }
    }

    public ModuleHostSnapshot Snapshot()
    {
        lock (_sync)
        {
            return new ModuleHostSnapshot(_targetProcess, _moduleWindow, _relayRunning, _disposed);
        }
    }

    /// <summary>
    /// Marks the connection unusable and drops the target. A caller must send
    /// STOP before disposing, because the target pid is no longer available
    /// afterwards.
    /// </summary>
    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _moduleWindow = nint.Zero;
            _relayRunning = false;
            _targetProcess = null;
        }
    }
}
