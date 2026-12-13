namespace ProxiFyre;

/// <summary>
/// Observable phase of the relay owned by one injected module. It is a single
/// value rather than a set of independent flags, so a snapshot can never report
/// "stopping" and "running" at the same time.
/// </summary>
internal enum ModuleRelayPhase
{
    Stopped,
    Starting,
    Running,
    Stopping,
    Faulted
}

/// <summary>Consistent point-in-time view of the module relay session.</summary>
internal readonly record struct ModuleRelaySnapshot(
    ModuleRelayPhase Phase,
    Exception? Fault,
    long Generation,
    int ProcessId)
{
    public bool IsRunning => Phase == ModuleRelayPhase.Running;
}

/// <summary>
/// One authenticated controller endpoint, read atomically by the event sink so
/// an event is never stamped with a token that does not belong to its window.
/// </summary>
internal readonly record struct ModuleControllerEndpoint(string? Token, nint Window);

/// <summary>
/// Abstraction over window and process identity so session authorization can be
/// exercised without a Win32 window or a second process.
/// </summary>
internal interface IModuleSenderIdentity
{
    int GetProcessId(nint window);

    bool IsWindowAlive(nint window);

    bool IsProcessAlive(int processId);

    string? GetProcessName(int processId);

    bool IsSameSession(int processId);
}

/// <summary>
/// Module-to-controller event channel. Implementations own the transport; the
/// control pipeline only names the event and its text.
/// </summary>
internal interface IModuleEventSink
{
    void Send(string eventName, string text, bool? running, int? processId);
}

/// <summary>Diagnostics raised by the control pipeline to the module logger.</summary>
internal interface IModuleRelayDiagnostics
{
    void Info(string message);

    void Warning(string message);

    void Error(string message);
}

/// <summary>
/// One RUN generation: a relay engine paired with the telemetry client that
/// belongs to exactly that engine. The implementation owns disposal order so a
/// final connection snapshot is published before the telemetry channel closes.
/// </summary>
internal interface IModuleRelayGeneration : IDisposable
{
    Exception? Fault { get; }

    /// <summary>
    /// False once the generation is no longer forwarding, for example because
    /// its router task ended. A heartbeat watchdog uses this instead of assuming
    /// that every tracked generation is still running.
    /// </summary>
    bool IsHealthy { get; }

    void Start();

    bool Reload(AppConfiguration configuration);
}

/// <summary>Creates a relay generation for validated RUN options.</summary>
internal interface IModuleRelayFactory
{
    IModuleRelayGeneration Create(
        ModuleRunOptions options,
        AppConfiguration configuration,
        IModuleRelayDiagnostics diagnostics);
}

/// <summary>Result of one RUN attempt, before it is mapped to a wire response.</summary>
internal enum ModuleRelayRunOutcome
{
    Started,
    AlreadyRunning,
    RetryLater,
    Failed
}

internal readonly record struct ModuleRelayRunResult(ModuleRelayRunOutcome Outcome, string Detail)
{
    public static ModuleRelayRunResult Started { get; } = new(ModuleRelayRunOutcome.Started, string.Empty);

    public static ModuleRelayRunResult AlreadyRunning { get; } = new(ModuleRelayRunOutcome.AlreadyRunning, string.Empty);

    public static ModuleRelayRunResult RetryLater(string detail) => new(ModuleRelayRunOutcome.RetryLater, detail);

    public static ModuleRelayRunResult Failed(string detail) => new(ModuleRelayRunOutcome.Failed, detail);
}
