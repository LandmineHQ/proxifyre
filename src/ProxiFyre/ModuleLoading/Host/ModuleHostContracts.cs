namespace ProxiFyre;

/// <summary>
/// Everything a module command needs besides the command name itself. It is a
/// value, not controller state, so a policy test can build a frame without a
/// controller, a window, or an elevated process.
/// </summary>
internal sealed record ModuleHostCommandContext(
    nint ReplyWindow,
    string SessionToken,
    string ConfigPath,
    string LogPath,
    bool Detailed,
    string? TelemetryPipeName,
    string? NativeDirectory);

/// <summary>
/// The host's authenticated command carrier. The controller owns exactly one,
/// created lazily, and disposes it after the relay has been stopped.
/// </summary>
internal interface IModuleCommandTransport : IDisposable
{
    /// <summary>Reply window that receives module events, or zero.</summary>
    nint ReplyWindow { get; }

    ModuleCommandSendResult Send(nint moduleWindow, string payload, TimeSpan timeout);
}

/// <summary>
/// WinDivert handle brokering as the host needs it. Separating it from the
/// static broker lets startup policy be tested without opening a driver handle
/// or requiring Administrator rights.
/// </summary>
internal interface IModuleHandleBroker
{
    BrokeredWinDivertHandles OpenForTarget(int processId, Action<string>? warningLog);

    void CloseForTarget(int processId, BrokeredWinDivertHandles handles, Action<string>? warningLog);
}

/// <summary>Production broker: the only host type that opens WinDivert handles.</summary>
internal sealed class WinDivertModuleHandleBroker : IModuleHandleBroker
{
    public BrokeredWinDivertHandles OpenForTarget(int processId, Action<string>? warningLog)
    {
        return WinDivertHandleBroker.OpenForTarget(processId, warningLog);
    }

    public void CloseForTarget(int processId, BrokeredWinDivertHandles handles, Action<string>? warningLog)
    {
        WinDivertHandleBroker.CloseForTarget(processId, handles, warningLog);
    }
}

/// <summary>One consistent view of the host's module connection.</summary>
internal readonly record struct ModuleHostSnapshot(
    ModuleTargetProcess? TargetProcess,
    nint ModuleWindow,
    bool RelayRunning,
    bool Disposed)
{
    public bool IsConnected => ModuleWindow != nint.Zero;
}

internal static class ModuleHostConstants
{
    /// <summary>Win32 ERROR_TIMEOUT reported by a SendMessageTimeoutW that got no reply.</summary>
    public const int ErrorTimeout = 1460;
}
