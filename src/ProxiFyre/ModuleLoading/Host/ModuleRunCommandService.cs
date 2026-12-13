using System.Globalization;

namespace ProxiFyre;

/// <summary>
/// Startup policy for the RUN command, including who owns the brokered
/// WinDivert handles. The rule that matters most is the asymmetric one: a
/// handle set that may already have been consumed by the target must never be
/// closed by the host, because closing it under a live relay turns into a
/// silent dead socket instead of an error.
/// </summary>
internal sealed class ModuleRunCommandService
{
    private readonly IModuleHandleBroker _broker;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly Func<string?> _nativeDirectory;

    public ModuleRunCommandService(
        IModuleHandleBroker broker,
        Action<string> log,
        Action<string> warningLog,
        Func<string?> nativeDirectory)
    {
        _broker = broker;
        _log = log;
        _warningLog = warningLog;
        _nativeDirectory = nativeDirectory;
    }

    /// <summary>
    /// Maps a RUN reply onto the caller-visible start result. Pure, so the
    /// mapping can be asserted without a transport.
    /// </summary>
    public static ModuleStartResult DecideRunResult(ModuleCommandSendResult result)
    {
        if (result.Accepted || result.AlreadyRunning)
        {
            // AlreadyRunning means a previous generation still owns the relay;
            // the caller is attached to it and must not report a failure.
            return ModuleStartResult.Started;
        }

        if (!result.Delivered && result.Win32Error == ModuleHostConstants.ErrorTimeout)
        {
            return ModuleStartResult.OutcomeUnknown;
        }

        return ModuleStartResult.Canceled;
    }

    /// <summary>
    /// Runs the startup policy for one target. <paramref name="sendRun"/>
    /// performs the actual RUN send and receives the handle values to forward.
    /// </summary>
    public ModuleStartResult Execute(
        ModuleTargetProcess target,
        bool relayRunning,
        Func<string, nint, nint, ModuleCommandSendResult> sendRun)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(sendRun);

        // A module that already reports a running relay is re-attached through
        // the authenticated command channel. Brokering a second set of handles
        // would leak the previous generation.
        if (relayRunning)
        {
            var existingResult = DecideRunResult(sendRun("RUN", 0, 0));
            if (existingResult == ModuleStartResult.OutcomeUnknown)
            {
                _warningLog(
                    $"RUN 命令等待响应超时；将继续通过心跳确认目标进程状态，不把超时当作启动成功。target={target.ProcessName} pid={target.ProcessId}。");
            }

            return existingResult;
        }

        BrokeredWinDivertHandles handles;
        try
        {
            handles = _broker.OpenForTarget(target.ProcessId, _warningLog);
        }
        catch (Exception ex)
        {
            // Never fall back to opening the driver inside the target process:
            // that requires the target to be elevated, silently changes the
            // security boundary and hides the real driver failure behind a
            // second, less informative error.
            throw new InvalidOperationException(
                "WinDivert handles could not be brokered into the target process, so the relay was not started. " +
                $"Target: {target.ProcessName} pid={target.ProcessId}. " +
                $"Native directory: {_nativeDirectory() ?? WinDivertNative.NativeDirectory ?? "unresolved"}. " +
                $"Cause: {ex.Message} See proxifyre-core.log for the staged driver diagnostic.",
                ex);
        }

        _log(string.Format(
            CultureInfo.InvariantCulture,
            "Prepared WinDivert handles for target pid={0}: network=0x{1:X}, flow=0x{2:X}.",
            target.ProcessId,
            handles.Network.ToInt64(),
            handles.Flow.ToInt64()));

        ModuleCommandSendResult result;
        try
        {
            result = sendRun("RUN", handles.Network, handles.Flow);
        }
        catch
        {
            // The send did not return, so this handle set was never confirmed as
            // consumed. Keep the historical behaviour and close it; a send that
            // fails this way normally means the frame never left the host.
            _broker.CloseForTarget(target.ProcessId, handles, _warningLog);
            throw;
        }

        var startResult = DecideRunResult(result);
        switch (startResult)
        {
            case ModuleStartResult.Started when result.Accepted:
                // The target now owns the handles; the host keeps the module
                // window and never closes them on the success path.
                return ModuleStartResult.Started;
            case ModuleStartResult.Started:
                _broker.CloseForTarget(target.ProcessId, handles, _warningLog);
                return ModuleStartResult.Started;
            case ModuleStartResult.OutcomeUnknown:
                _warningLog(
                    $"RUN 命令等待响应超时，无法确认目标进程是否已接管 WinDivert handles；为避免关闭正在使用的句柄，本次保留 brokered handles。target={target.ProcessName} pid={target.ProcessId}。");
                return ModuleStartResult.OutcomeUnknown;
            default:
                _broker.CloseForTarget(target.ProcessId, handles, _warningLog);
                return ModuleStartResult.Canceled;
        }
    }
}
