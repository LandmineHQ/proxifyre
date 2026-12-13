namespace ProxiFyre;

/// <summary>
/// Late-bound event transport. The dispatcher, relay session and log router
/// need to send events before the Win32 control window exists, and the window
/// itself needs the dispatcher. The broker breaks that construction cycle while
/// keeping a single delivery path.
/// </summary>
internal sealed class ModuleEventBroker : IModuleEventSink
{
    private IModuleEventSink? _transport;
    private Func<ModuleRelaySnapshot>? _snapshot;
    private Func<ModuleControllerEndpoint>? _endpoint;

    public void Attach(
        IModuleEventSink transport,
        Func<ModuleRelaySnapshot> snapshot,
        Func<ModuleControllerEndpoint> endpoint)
    {
        _transport = transport;
        _snapshot = snapshot;
        _endpoint = endpoint;
    }

    public void Send(string eventName, string text, bool? running, int? processId)
    {
        var transport = _transport;
        if (transport is null)
        {
            return;
        }

        // Events raised without an explicit running flag (routine log mirroring,
        // warnings) still describe the current session, so fill it in from one
        // consistent snapshot instead of leaving the controller to guess.
        var effectiveRunning = running;
        if (effectiveRunning is null && _snapshot?.Invoke() is { } snapshot)
        {
            effectiveRunning = snapshot.IsRunning;
        }

        var effectiveProcessId = processId ?? Environment.ProcessId;
        transport.Send(eventName, text, effectiveRunning, effectiveProcessId);
    }

    public ModuleControllerEndpoint Endpoint => _endpoint?.Invoke() ?? default;
}
