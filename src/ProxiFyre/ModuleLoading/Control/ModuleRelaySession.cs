namespace ProxiFyre;

/// <summary>
/// Owns exactly one relay generation at a time: the relay engine, the telemetry
/// client created for that engine, and the background stop task.
/// </summary>
/// <remarks>
/// <para>
/// One lifecycle gate serializes RUN, RELOAD, STOP and fault teardown. RUN and
/// RELOAD release the gate themselves. A stop is different: the caller detaches
/// the generation and transfers gate ownership to the background stop task,
/// which releases it only after the engine and its telemetry client have been
/// disposed. A RUN that arrives while that disposal is still in progress finds
/// <see cref="ModuleRelayPhase.Stopping"/>, blocks on the gate, and then starts a
/// fresh generation; this is what makes "STOP accepted, then retry RUN" a real
/// state transition instead of a permanent lock.
/// </para>
/// <para>
/// The telemetry client is created and disposed with its engine, so the final
/// connection snapshot published during relay stop always precedes channel
/// shutdown. A generation that fails to start is disposed before the gate is
/// released, which leaves the session clean for the next RUN.
/// </para>
/// </remarks>
internal sealed class ModuleRelaySession : IDisposable
{
    private readonly IModuleRelayFactory _factory;
    private readonly IModuleRelayDiagnostics _diagnostics;
    private readonly IModuleEventSink _events;
    private readonly SemaphoreSlim _lifecycleGate = new(1, 1);
    private readonly object _stateSync = new();
    private ModuleGeneration? _current;
    private ModuleRelayPhase _phase = ModuleRelayPhase.Stopped;
    private Exception? _fault;
    private long _generationCounter;
    private TaskCompletionSource _stopCompletion = CompletedSource();
    private Task _stopTask = Task.CompletedTask;
    private int _disposed;

    public ModuleRelaySession(
        IModuleRelayFactory factory,
        IModuleRelayDiagnostics diagnostics,
        IModuleEventSink events)
    {
        _factory = factory;
        _diagnostics = diagnostics;
        _events = events;
    }

    /// <summary>Point-in-time state read under one lock, never a set of flags.</summary>
    public ModuleRelaySnapshot Snapshot()
    {
        lock (_stateSync)
        {
            return new ModuleRelaySnapshot(
                _phase,
                _fault,
                _current?.Generation ?? 0,
                Environment.ProcessId);
        }
    }

    /// <summary>
    /// Validates the RUN options, loads the configuration, and starts one
    /// generation. A running session applies the configuration as a reload
    /// instead of replacing its handles or telemetry epoch.
    /// </summary>
    public ModuleRelayRunResult Run(ModuleRunOptions options, ModuleLogRouter logRouter)
    {
        // A RUN must never block the controller's WM_COPYDATA send while a
        // previous generation is still disposing: the host treats a timed-out
        // RUN as an unknown outcome and retains the brokered handles. Report
        // RetryLater instead, which is the retry signal the controller already
        // understands.
        if (!_lifecycleGate.Wait(0))
        {
            return ModuleRelayRunResult.RetryLater("The previous relay generation is still stopping.");
        }

        try
        {
            return RunCore(options, logRouter);
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    /// <summary>
    /// Applies a configuration to the running relay. Returns false when the
    /// relay is not running or rejected the configuration; a stopped relay is
    /// never reported as reloaded.
    /// </summary>
    public bool Reload(AppConfiguration configuration)
    {
        if (!_lifecycleGate.Wait(0))
        {
            return false;
        }

        try
        {
            ModuleGeneration? generation;
            lock (_stateSync)
            {
                if (_phase != ModuleRelayPhase.Running)
                {
                    return false;
                }

                generation = _current;
            }

            return generation is not null && generation.Engine.Reload(configuration);
        }
        catch (Exception ex)
        {
            _diagnostics.Warning($"Configuration reload failed: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
        finally
        {
            _lifecycleGate.Release();
        }
    }

    /// <summary>
    /// Detaches the current generation and transfers the lifecycle gate to a
    /// background stop task. Returns false only when no generation is running or
    /// starting. Repeated calls while stopping return true without queueing a
    /// second teardown.
    /// </summary>
    public bool RequestStop(string reason, bool publishStoppedEvent = true)
    {
        _lifecycleGate.Wait();

        ModuleGeneration? generation;
        TaskCompletionSource completion = CompletedSource();
        lock (_stateSync)
        {
            if (_current is null)
            {
                // An idle stop must not hold the gate: release it and report
                // that there was nothing to stop.
                _lifecycleGate.Release();
                return _phase == ModuleRelayPhase.Stopping;
            }

            generation = _current;
            _current = null;
            _phase = ModuleRelayPhase.Stopping;
            completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _stopCompletion = completion;
        }

        // Gate ownership moves into the stop task. It releases the gate in its
        // own finally block, after disposal and the terminal notification.
        _diagnostics.Info($"Stopping relay generation {generation.Generation}: {reason}");
        Volatile.Write(
            ref _stopTask,
            Task.Run(() => StopGeneration(generation, reason, publishStoppedEvent, completion)));
        return true;
    }

    /// <summary>Stops and waits for the current generation, bounded by the caller.</summary>
    public async Task StopAsync(string reason, bool publishStoppedEvent = false)
    {
        var requested = RequestStop(reason, publishStoppedEvent);
        Task completion;
        lock (_stateSync)
        {
            completion = _stopCompletion.Task;
        }

        if (!requested)
        {
            return;
        }

        await completion.ConfigureAwait(false);
    }

    /// <summary>
    /// Reconciles a generation that ended on its own, such as a router task that
    /// faulted. Never blocks the caller: the actual teardown is scheduled on a
    /// pool thread and reports the fault through the snapshot.
    /// </summary>
    public void ObserveHealth()
    {
        ModuleGeneration? generation;
        Exception? fault;
        lock (_stateSync)
        {
            if (_phase != ModuleRelayPhase.Running || _current is null)
            {
                return;
            }

            generation = _current;
            fault = generation.Engine.Fault;
            if (fault is null && generation.Engine.IsHealthy)
            {
                return;
            }

            fault ??= new InvalidOperationException(
                "The relay stopped forwarding without an operator request.");
            _fault = fault;
        }

        _diagnostics.Error(
            $"Relay generation {generation.Generation} ended unexpectedly: {fault.GetType().Name}: {fault.Message}");

        _ = Task.Run(() => BeginFaultTeardown(generation, fault));
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        if (RequestStop("The module is unloading.", publishStoppedEvent: false))
        {
            var stopTask = Volatile.Read(ref _stopTask);
            if (!stopTask.Wait(TimeSpan.FromSeconds(10)))
            {
                _diagnostics.Warning(
                    "Relay stop did not finish within 10 seconds while unloading; the target process exit owns the remaining teardown.");
            }
        }
    }

    private ModuleRelayRunResult RunCore(ModuleRunOptions options, ModuleLogRouter logRouter)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return ModuleRelayRunResult.Failed("The module is shutting down.");
        }

        ModuleGeneration? running;
        lock (_stateSync)
        {
            if (_phase == ModuleRelayPhase.Stopping)
            {
                return ModuleRelayRunResult.RetryLater("The previous relay generation is still stopping.");
            }

            running = _phase == ModuleRelayPhase.Running ? _current : null;
        }

        if (running is not null)
        {
            return ReloadRunning(running, options);
        }

        AppConfiguration configuration;
        try
        {
            configuration = NormalizeForCurrentProcess(AppConfiguration.Load(options.ConfigPath));
        }
        catch (Exception ex)
        {
            return ModuleRelayRunResult.Failed(
                $"Configuration could not be loaded from '{options.ConfigPath}': {ex.GetType().Name}: {ex.Message}");
        }

        logRouter.UseLogFile(options.LogPath);
        ModuleGeneration? generation = null;
        try
        {
            generation = new ModuleGeneration(++_generationCounter, _factory.Create(options, configuration, _diagnostics));
            generation.Engine.Start();
        }
        catch (Exception ex)
        {
            DisposeFailedGeneration(generation);
            lock (_stateSync)
            {
                _phase = ModuleRelayPhase.Stopped;
                _fault = null;
            }

            return ModuleRelayRunResult.Failed(
                $"The relay failed to start: {ex.GetType().Name}: {ex.Message}");
        }

        lock (_stateSync)
        {
            _current = generation;
            _phase = ModuleRelayPhase.Running;
            _fault = null;
            _stopCompletion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        }

        _events.Send(
            "running",
            $"Relay running in target process pid={Environment.ProcessId}.",
            running: true,
            processId: Environment.ProcessId);
        return ModuleRelayRunResult.Started;
    }

    private void BeginFaultTeardown(ModuleGeneration generation, Exception fault)
    {
        _lifecycleGate.Wait();
        TaskCompletionSource completion;
        lock (_stateSync)
        {
            if (!ReferenceEquals(_current, generation) || _phase != ModuleRelayPhase.Running)
            {
                // An operator stop or a newer RUN already took ownership.
                _lifecycleGate.Release();
                return;
            }

            _current = null;
            _phase = ModuleRelayPhase.Faulted;
            completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _stopCompletion = completion;
        }

        _diagnostics.Info($"Disposing faulted relay generation {generation.Generation}.");
        Volatile.Write(
            ref _stopTask,
            Task.Run(() => StopGeneration(
                generation,
                "Relay generation ended unexpectedly.",
                publishStoppedEvent: false,
                completion)));
    }

    private void DisposeFailedGeneration(ModuleGeneration? generation)
    {
        if (generation is null)
        {
            return;
        }

        try
        {
            generation.Engine.Dispose();
        }
        catch (Exception ex)
        {
            _diagnostics.Warning(
                $"A relay generation that failed to start could not be disposed cleanly: {ex.GetType().Name}: {ex.Message}");
        }
    }

    private ModuleRelayRunResult ReloadRunning(ModuleGeneration running, ModuleRunOptions options)
    {
        try
        {
            var configuration = NormalizeForCurrentProcess(AppConfiguration.Load(options.ConfigPath));
            running.Engine.Reload(configuration);
            return ModuleRelayRunResult.AlreadyRunning;
        }
        catch (Exception ex)
        {
            return ModuleRelayRunResult.Failed(
                $"The running relay could not apply the new configuration: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Disposes one detached generation, publishes its terminal state, and
    /// releases the lifecycle gate it was given. The gate is released even when
    /// disposal throws, so a broken engine cannot wedge the module permanently.
    /// </summary>
    private void StopGeneration(
        ModuleGeneration generation,
        string reason,
        bool publishStoppedEvent,
        TaskCompletionSource completion)
    {
        try
        {
            generation.Engine.Dispose();
            _diagnostics.Info($"Relay generation {generation.Generation} stopped: {reason}");
            if (publishStoppedEvent)
            {
                _events.Send(
                    "stopped",
                    "Relay stopped. AOT module remains loaded until the target process exits.",
                    running: false,
                    processId: Environment.ProcessId);
            }
        }
        catch (Exception ex)
        {
            _diagnostics.Error(
                $"Relay generation {generation.Generation} failed during stop: {ex.GetType().Name}: {ex.Message}");
            _events.Send("error", $"Stop failed: {ex.Message}", running: false, processId: Environment.ProcessId);
        }
        finally
        {
            lock (_stateSync)
            {
                if (_current is null && _phase is ModuleRelayPhase.Stopping or ModuleRelayPhase.Faulted)
                {
                    _phase = _fault is null ? ModuleRelayPhase.Stopped : ModuleRelayPhase.Faulted;
                }
            }

            completion.TrySetResult();
            _lifecycleGate.Release();
        }
    }

    private static AppConfiguration NormalizeForCurrentProcess(AppConfiguration configuration)
    {
        var processName = System.Diagnostics.Process.GetCurrentProcess().ProcessName;
        if (!processName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
        {
            processName += ".exe";
        }

        return new AppConfiguration
        {
            CoreProcessName = processName,
            LicenseKey = configuration.LicenseKey,
            ModuleDllName = configuration.ModuleDllName,
            EnableFakeIpWhitelist = configuration.EnableFakeIpWhitelist,
            Detailed = configuration.Detailed,
            Apps = configuration.Apps
        };
    }

    private static TaskCompletionSource CompletedSource()
    {
        var source = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        source.SetResult();
        return source;
    }

    private sealed class ModuleGeneration(long number, IModuleRelayGeneration engine)
    {
        public long Generation { get; } = number;

        public IModuleRelayGeneration Engine { get; } = engine;
    }
}
