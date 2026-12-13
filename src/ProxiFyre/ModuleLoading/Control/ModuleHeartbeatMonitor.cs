namespace ProxiFyre;

/// <summary>
/// Watches the authenticated controller heartbeat and stops the relay after the
/// controller has been silent for the configured timeout.
/// </summary>
/// <remarks>
/// The monitor only requests a stop; it never claims that a stop completed. It
/// also reconciles a generation that ended on its own before the operator
/// stopped it, so a faulted router is torn down without being reported as a
/// successful stop.
/// </remarks>
internal sealed class ModuleHeartbeatMonitor : IDisposable
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan DefaultInterval = TimeSpan.FromSeconds(2);

    private readonly ModuleSessionAuthorizer _authorizer;
    private readonly ModuleRelaySession _relay;
    private readonly ModuleLogRouter _log;
    private readonly TimeSpan _timeout;
    private readonly Timer _timer;
    private int _checking;
    private bool _disposed;

    public ModuleHeartbeatMonitor(
        ModuleSessionAuthorizer authorizer,
        ModuleRelaySession relay,
        ModuleLogRouter log,
        TimeSpan? timeout = null,
        TimeSpan? interval = null)
    {
        _authorizer = authorizer;
        _relay = relay;
        _log = log;
        _timeout = timeout ?? DefaultTimeout;
        _timer = new Timer(
            OnTick,
            state: null,
            interval ?? DefaultInterval,
            interval ?? DefaultInterval);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _timer.Dispose();
    }

    private void OnTick(object? state)
    {
        if (Interlocked.Exchange(ref _checking, 1) != 0)
        {
            return;
        }

        try
        {
            // Fault reconciliation is independent of heartbeat age: a generation
            // that already ended must not keep a stopping state alive.
            _relay.ObserveHealth();

            var snapshot = _relay.Snapshot();
            if (!snapshot.IsRunning || !_authorizer.HasHeartbeatExpired(_timeout))
            {
                return;
            }

            var age = _authorizer.GetHeartbeatAge();
            _log.Warning(
                $"UI heartbeat lost for {age.TotalMilliseconds:F0} ms; stopping the relay to avoid an unmanaged capture session.");
            _relay.RequestStop("UI heartbeat lost.");
        }
        catch (Exception ex)
        {
            _log.Warning(
                $"UI heartbeat check failed: {ex.GetType().Name}: {ex.Message}; the relay keeps running.");
        }
        finally
        {
            Volatile.Write(ref _checking, 0);
        }
    }
}
