namespace ProxiFyre;

/// <summary>
/// Adapts <see cref="ModuleMessageClient"/> to <see cref="IModuleCommandTransport"/>.
/// The channel owns payload assembly, so every command that leaves the host
/// carries the same session token, reply window, and log path. Command policy
/// stays in <see cref="ModuleRunCommandService"/>; this type only puts bytes on
/// the wire.
/// </summary>
internal sealed class ModuleCommandChannel : IModuleCommandTransport
{
    /// <summary>
    /// Thrown when a command is attempted before a module window exists. The
    /// text is part of the operator-facing diagnostics and is asserted by the
    /// host self-test.
    /// </summary>
    public const string NotReadyMessage = "Module message channel is not ready.";

    private readonly ModuleMessageClient _client;
    private readonly Func<ModuleHostCommandContext> _context;

    public ModuleCommandChannel(ModuleMessageClient client, Func<ModuleHostCommandContext> context)
    {
        _client = client;
        _context = context;
    }

    public nint ReplyWindow => _client.WindowHandle;

    public ModuleCommandSendResult Send(nint moduleWindow, string payload, TimeSpan timeout)
    {
        if (moduleWindow == nint.Zero)
        {
            throw new InvalidOperationException(NotReadyMessage);
        }

        return _client.SendCommand(moduleWindow, payload, timeout);
    }

    /// <summary>
    /// Builds one command frame using the current host context. The caller keeps
    /// the send, because only the caller knows whether the reply means a
    /// confirmed start, a retry, or an unknown outcome.
    /// </summary>
    public string BuildPayload(string command, nint networkHandle = 0, nint flowHandle = 0)
    {
        return BuildPayload(_context(), command, networkHandle, flowHandle);
    }

    /// <summary>
    /// Pure payload assembly. Kept static so a test can assert the wire shape
    /// without an STA message window.
    /// </summary>
    public static string BuildPayload(
        ModuleHostCommandContext context,
        string command,
        nint networkHandle = 0,
        nint flowHandle = 0)
    {
        ArgumentNullException.ThrowIfNull(context);

        return ModuleMessageProtocol.BuildCommand(
            command,
            context.ConfigPath,
            context.LogPath,
            context.ReplyWindow,
            context.Detailed,
            context.TelemetryPipeName,
            context.NativeDirectory,
            networkHandle,
            flowHandle,
            context.SessionToken);
    }

    public void Dispose()
    {
        _client.Dispose();
    }
}
