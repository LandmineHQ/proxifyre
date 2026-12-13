namespace ProxiFyre;

/// <summary>
/// Composition root for the injected module. It wires the control pipeline,
/// owns the message thread, and bounds shutdown by the process lifetime.
/// </summary>
/// <remarks>
/// Ordering is intentional: the authorizer grants access independently of the
/// relay, the log router exists before any command can arrive, and the control
/// window is created last because it is the only type that needs all of them
/// plus a message thread. Events travel through <see cref="ModuleEventBroker"/>,
/// which is attached to the window once the window exists.
/// </remarks>
internal sealed class ModuleHost : IDisposable
{
    private static readonly Lazy<ModuleHost> Shared =
        new(() => new ModuleHost(), LazyThreadSafetyMode.ExecutionAndPublication);

    private static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(10);

    private readonly ModuleSessionAuthorizer _authorizer;
    private readonly ModuleRelaySession _relay;
    private readonly ModuleLogRouter _log;
    private readonly ModuleEventBroker _events;
    private readonly ModuleControlWindow _window;
    private readonly ModuleHeartbeatMonitor _heartbeat;
    private readonly Thread _messageThread;
    private int _shutdownStarted;

    private ModuleHost()
    {
        _events = new ModuleEventBroker();
        _authorizer = new ModuleSessionAuthorizer(new ModuleSenderIdentity(), TimeProvider.System);
        _log = new ModuleLogRouter(_events);
        _relay = new ModuleRelaySession(
            new RelayGenerationFactory(),
            new DiagnosticsBridge(_log),
            _events);

        var dispatcher = new ModuleCommandDispatcher(_authorizer, _relay, _log, _events);
        _window = new ModuleControlWindow(
            dispatcher,
            _log,
            () => _authorizer.Endpoint)
        {
            CloseRequested = RequestShutdown
        };
        _events.Attach(_window, _relay.Snapshot, () => _authorizer.Endpoint);
        _heartbeat = new ModuleHeartbeatMonitor(_authorizer, _relay, _log);

        _messageThread = new Thread(MessageThreadMain)
        {
            IsBackground = true,
            Name = "ProxiFyre module message loop"
        };
        _messageThread.SetApartmentState(ApartmentState.STA);
        _messageThread.Start();
    }

    public static void EnsureStarted()
    {
        _ = Shared.Value;
    }

    public ModuleRelaySession Relay => _relay;

    public void Dispose()
    {
        RequestShutdown();
        _heartbeat.Dispose();
        _window.Dispose();
        _relay.Dispose();
        _log.Dispose();
    }

    /// <summary>
    /// Schedules one orderly shutdown. The relay stop runs on a pool thread so
    /// the message thread and the controller's synchronous send are never held
    /// by router teardown. The window is destroyed only after the stop attempt
    /// completes or the bounded wait expires.
    /// </summary>
    private void RequestShutdown()
    {
        if (Interlocked.Exchange(ref _shutdownStarted, 1) != 0)
        {
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await _relay.StopAsync("Module control window is closing.", publishStoppedEvent: false)
                    .WaitAsync(ShutdownTimeout)
                    .ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                _log.Warning(
                    "Relay stop did not finish within the close timeout; the module window will close and the target process exit owns the remaining teardown.");
            }
            catch (Exception ex)
            {
                _log.Warning($"Relay stop during window close failed: {ex.GetType().Name}: {ex.Message}");
            }
            finally
            {
                _window.RequestClose();
            }
        });
    }

    private void MessageThreadMain()
    {
        try
        {
            _window.RunMessageLoop();
        }
        catch (Exception ex)
        {
            _log.Error($"Module message loop failed: {ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            // The process may simply exit; this is the only place that releases
            // the session and logger while the module is still loaded.
            _heartbeat.Dispose();
            try
            {
                _relay.StopAsync("Module message loop exited.", publishStoppedEvent: false)
                    .WaitAsync(ShutdownTimeout)
                    .GetAwaiter()
                    .GetResult();
            }
            catch (Exception ex)
            {
                _log.Warning($"Relay stop after message-loop exit failed: {ex.GetType().Name}: {ex.Message}");
            }

            _log.Dispose();
        }
    }

    /// <summary>
    /// Adapts the log router to the diagnostics interface without letting the
    /// relay session call back into logging while a log write is in progress.
    /// </summary>
    private sealed class DiagnosticsBridge(ModuleLogRouter log) : IModuleRelayDiagnostics
    {
        public void Info(string message) => log.Info(message);

        public void Warning(string message) => log.Warning(message);

        public void Error(string message) => log.Error(message);
    }
}

/// <summary>Production factory for relay generations.</summary>
internal sealed class RelayGenerationFactory : IModuleRelayFactory
{
    public IModuleRelayGeneration Create(
        ModuleRunOptions options,
        AppConfiguration configuration,
        IModuleRelayDiagnostics diagnostics)
    {
        return RelayGeneration.Create(options, configuration, diagnostics);
    }
}
