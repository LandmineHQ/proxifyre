namespace ProxiFyre;

/// <summary>
/// Turns one decoded command frame into a wire response. The dispatcher owns no
/// transport: the window adapter hands it a sender window, and the dispatcher
/// answers with an integer and, when appropriate, an event.
/// </summary>
/// <remarks>
/// The order is fixed for every frame: decode, authorize, record the accepted
/// controller, then act. A rejected frame therefore cannot redirect events,
/// refresh the heartbeat, read the relay snapshot, or change logging.
/// </remarks>
internal sealed class ModuleCommandDispatcher
{
    private readonly ModuleSessionAuthorizer _authorizer;
    private readonly ModuleRelaySession _relay;
    private readonly ModuleLogRouter _log;
    private readonly IModuleEventSink _events;
    private string? _lastRunConfigPath;

    public ModuleCommandDispatcher(
        ModuleSessionAuthorizer authorizer,
        ModuleRelaySession relay,
        ModuleLogRouter log,
        IModuleEventSink events)
    {
        _authorizer = authorizer;
        _relay = relay;
        _log = log;
        _events = events;
    }

    /// <summary>
    /// Handles one raw payload. Malformed frames and unknown commands are both
    /// rejected, but only a decoded unknown command produces an error event.
    /// </summary>
    public int Handle(string payload, nint senderWindow)
    {
        return ModuleMessageProtocol.TryParseCommand(payload, out var request)
            ? Handle(request, senderWindow)
            : ModuleCommandResponses.Rejected;
    }

    public int Handle(ModuleCommandRequest request, nint senderWindow)
    {
        var replyWindow = ModuleMessageProtocol.GetReplyHwnd(AsMutable(request.Parameters));
        if (!_authorizer.TryAccept(request.Kind, request.Parameters, senderWindow, replyWindow))
        {
            // Do not answer with a diagnostic here: an unauthenticated caller
            // must not learn module state or the reason for the rejection.
            return ModuleCommandResponses.Rejected;
        }

        switch (request.Kind)
        {
            case ModuleCommandKind.Heartbeat:
                return ModuleCommandResponses.Accepted;

            case ModuleCommandKind.Ping:
                SendStatus();
                return ModuleCommandResponses.Accepted;

            case ModuleCommandKind.Attach:
                SendAttachStatus();
                return ModuleCommandResponses.Accepted;

            case ModuleCommandKind.Run:
                return Run(request);

            case ModuleCommandKind.Reload:
                return Reload(request);

            case ModuleCommandKind.Stop:
                // Acceptance means "the stop has been requested", not "the
                // relay has finished stopping". The stopped event reports that.
                _relay.RequestStop("STOP command received.");
                return ModuleCommandResponses.Accepted;

            default:
                _events.Send(
                    "error",
                    $"Unknown module command: {request.CommandName}",
                    running: null,
                    processId: Environment.ProcessId);
                return ModuleCommandResponses.Rejected;
        }
    }

    private int Run(ModuleCommandRequest request)
    {
        if (!ModuleRunOptions.TryCreate(request.Parameters, out var options, out var error))
        {
            _events.Send("error", $"RUN rejected: {error}", running: false, processId: Environment.ProcessId);
            return ModuleCommandResponses.Rejected;
        }

        var result = _relay.Run(options, _log);
        switch (result.Outcome)
        {
            case ModuleRelayRunOutcome.Started:
                _lastRunConfigPath = options.ConfigPath;
                return ModuleCommandResponses.Accepted;

            case ModuleRelayRunOutcome.AlreadyRunning:
                _lastRunConfigPath = options.ConfigPath;
                _events.Send(
                    "running",
                    "Relay was already running; configuration reloaded.",
                    running: true,
                    processId: Environment.ProcessId);
                return ModuleCommandResponses.AlreadyRunning;

            case ModuleRelayRunOutcome.RetryLater:
                _events.Send(
                    "error",
                    $"Relay is still stopping; retry RUN. {result.Detail}",
                    running: false,
                    processId: Environment.ProcessId);
                return ModuleCommandResponses.RetryLater;

            default:
                _events.Send("error", result.Detail, running: false, processId: Environment.ProcessId);
                return ModuleCommandResponses.Rejected;
        }
    }

    private int Reload(ModuleCommandRequest request)
    {
        var configPath = request.Parameters.TryGetValue("configPath", out var supplied)
            && !string.IsNullOrWhiteSpace(supplied)
                ? supplied
                : _lastRunConfigPath;

        if (string.IsNullOrWhiteSpace(configPath))
        {
            _events.Send(
                "error",
                "Cannot reload because configPath is unknown.",
                running: _relay.Snapshot().IsRunning,
                processId: Environment.ProcessId);
            return ModuleCommandResponses.Rejected;
        }

        AppConfiguration configuration;
        try
        {
            configuration = AppConfiguration.Load(configPath);
        }
        catch (Exception ex)
        {
            _events.Send(
                "error",
                $"Configuration reload failed to read '{configPath}': {ex.GetType().Name}: {ex.Message}",
                running: _relay.Snapshot().IsRunning,
                processId: Environment.ProcessId);
            return ModuleCommandResponses.Rejected;
        }

        if (!_relay.Reload(configuration))
        {
            _events.Send(
                "stopped",
                "Configuration loaded, but relay is not running.",
                running: false,
                processId: Environment.ProcessId);
            return ModuleCommandResponses.Rejected;
        }

        _events.Send(
            "reloaded",
            $"Configuration reloaded from {configPath}.",
            running: true,
            processId: Environment.ProcessId);
        return ModuleCommandResponses.Accepted;
    }

    private void SendStatus()
    {
        var snapshot = _relay.Snapshot();
        _events.Send(
            "status",
            BuildStatusText(snapshot),
            running: snapshot.IsRunning,
            processId: Environment.ProcessId);
    }

    private void SendAttachStatus()
    {
        var snapshot = _relay.Snapshot();
        if (snapshot.Phase == ModuleRelayPhase.Faulted)
        {
            // A fault is not a successful stop: the controller must see the
            // error and must not be told that an operator stop completed.
            _events.Send("error", BuildStatusText(snapshot), running: false, processId: Environment.ProcessId);
            return;
        }

        if (snapshot.Phase == ModuleRelayPhase.Stopping)
        {
            _events.Send("status", BuildStatusText(snapshot), running: false, processId: Environment.ProcessId);
            return;
        }

        var text = snapshot.IsRunning
            ? $"Relay running in target process pid={Environment.ProcessId}."
            : $"Module attached; relay is {DescribePhase(snapshot.Phase)}.";
        _events.Send(
            snapshot.IsRunning ? "running" : "stopped",
            text,
            running: snapshot.IsRunning,
            processId: Environment.ProcessId);
    }

    private string BuildStatusText(ModuleRelaySnapshot snapshot)
    {
        if (snapshot.Fault is { } fault)
        {
            return $"Relay faulted in pid={Environment.ProcessId}: {fault.GetType().Name}: {fault.Message}";
        }

        return snapshot.IsRunning
            ? $"Relay running in pid={Environment.ProcessId}."
            : $"Module loaded in pid={Environment.ProcessId}; relay is {DescribePhase(snapshot.Phase)}.";
    }

    private static string DescribePhase(ModuleRelayPhase phase)
    {
        return phase switch
        {
            ModuleRelayPhase.Running => "running",
            ModuleRelayPhase.Starting => "starting",
            ModuleRelayPhase.Stopping => "stopping",
            ModuleRelayPhase.Faulted => "faulted",
            _ => "stopped"
        };
    }

    private static Dictionary<string, string> AsMutable(IReadOnlyDictionary<string, string> parameters)
    {
        return parameters as Dictionary<string, string>
            ?? new Dictionary<string, string>(parameters, StringComparer.OrdinalIgnoreCase);
    }
}
