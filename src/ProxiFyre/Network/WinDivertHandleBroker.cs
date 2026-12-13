using System.ComponentModel;
using System.Runtime.InteropServices;

namespace ProxiFyre;

internal readonly record struct BrokeredWinDivertHandles(nint Network, nint Flow);

internal static class WinDivertHandleBroker
{
    private const uint ProcessDuplicateHandle = 0x0040;
    private const uint DuplicateSameAccess = 0x00000002;
    private const uint DuplicateCloseSource = 0x00000001;

    public static BrokeredWinDivertHandles OpenForTarget(
        int processId,
        Action<string>? warningLog = null)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("WinDivert handle brokering requires Windows.");
        }

        WinDivertNative.Configure(AppContext.BaseDirectory);
        var processHandle = OpenProcess(ProcessDuplicateHandle, false, processId);
        if (processHandle == nint.Zero)
        {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(
                error,
                $"Could not open target process {processId} for WinDivert handle duplication: " +
                $"{WinDivertErrorCatalog.SymbolFor(error)} ({error}). " +
                "The broker needs PROCESS_DUP_HANDLE; run both processes at the same or appropriate integrity level.");
        }

        nint network = 0;
        nint flow = 0;
        try
        {
            using var sourceNetwork = WinDivertProfile.OpenNetworkHandle(warningLog);
            network = DuplicateToTarget(
                processHandle,
                sourceNetwork.DangerousGetHandle(),
                WinDivertProfile.NetworkLayerName,
                processId);

            // The FLOW handle is an attribution accelerator, not a capture
            // requirement: the target can relay correctly with the Windows
            // owner table alone. A flow *open* failure therefore degrades to
            // "no flow handle" and keeps the network handle. Only the open is
            // tolerized: a failed duplication is a real brokering defect, so it
            // propagates and the outer handler rolls the network handle back.
            WinDivertHandle? sourceFlow = null;
            try
            {
                sourceFlow = WinDivertProfile.OpenFlowHandle(warningLog);
            }
            catch (Exception ex)
            {
                warningLog?.Invoke(
                    $"WinDivert flow handle could not be opened for pid={processId}; the target will attribute " +
                    $"processes from the Windows owner table only: {ex.GetType().Name}: {ex.Message}");
            }

            if (sourceFlow is not null)
            {
                using (sourceFlow)
                {
                    flow = DuplicateToTarget(
                        processHandle,
                        sourceFlow.DangerousGetHandle(),
                        WinDivertProfile.FlowLayerName,
                        processId);
                }
            }

            return new BrokeredWinDivertHandles(network, flow);
        }
        catch
        {
            CloseTargetHandle(processHandle, network, WinDivertProfile.NetworkLayerName, processId, warningLog);
            network = 0;
            throw;
        }
        finally
        {
            if (!CloseHandle(processHandle))
            {
                var error = Marshal.GetLastWin32Error();
                warningLog?.Invoke(
                    $"Closing the target process handle for pid={processId} failed: " +
                    $"{WinDivertErrorCatalog.SymbolFor(error)} ({error}). The handle is released when this process exits.");
            }
        }
    }

    public static void CloseForTarget(
        int processId,
        BrokeredWinDivertHandles handles,
        Action<string>? warningLog = null)
    {
        if (handles.Network == 0 && handles.Flow == 0)
        {
            return;
        }

        var processHandle = OpenProcess(ProcessDuplicateHandle, false, processId);
        if (processHandle == nint.Zero)
        {
            var error = Marshal.GetLastWin32Error();
            warningLog?.Invoke(
                $"Brokered WinDivert handles could not be closed in pid={processId} because the target process " +
                $"cannot be opened: {WinDivertErrorCatalog.SymbolFor(error)} ({error}). " +
                "The target may have exited already; no further cleanup is possible from this process.");
            return;
        }

        try
        {
            CloseTargetHandle(processHandle, handles.Network, WinDivertProfile.NetworkLayerName, processId, warningLog);
            CloseTargetHandle(processHandle, handles.Flow, WinDivertProfile.FlowLayerName, processId, warningLog);
        }
        finally
        {
            if (!CloseHandle(processHandle))
            {
                var error = Marshal.GetLastWin32Error();
                warningLog?.Invoke(
                    $"Closing the target process handle for pid={processId} after broker cleanup failed: " +
                    $"{WinDivertErrorCatalog.SymbolFor(error)} ({error}).");
            }
        }
    }

    private static nint DuplicateToTarget(
        nint processHandle,
        nint sourceHandle,
        string name,
        int processId)
    {
        if (!DuplicateHandle(
                GetCurrentProcess(),
                sourceHandle,
                processHandle,
                out var duplicate,
                0,
                false,
                DuplicateSameAccess))
        {
            var error = Marshal.GetLastWin32Error();
            throw new Win32Exception(
                error,
                $"Could not duplicate the WinDivert {name} handle into target pid={processId}: " +
                $"{WinDivertErrorCatalog.SymbolFor(error)} ({error}). Source handle=0x{sourceHandle.ToInt64():X}.");
        }

        return duplicate;
    }

    private static void CloseTargetHandle(
        nint processHandle,
        nint targetHandle,
        string name,
        int processId,
        Action<string>? warningLog)
    {
        if (targetHandle == 0)
        {
            return;
        }

        if (!DuplicateHandle(
                processHandle,
                targetHandle,
                nint.Zero,
                out _,
                0,
                false,
                DuplicateCloseSource))
        {
            var error = Marshal.GetLastWin32Error();
            warningLog?.Invoke(
                $"Could not close the brokered {name} WinDivert handle in target pid={processId}: " +
                $"{WinDivertErrorCatalog.SymbolFor(error)} ({error}). " +
                $"Target handle=0x{targetHandle.ToInt64():X}. The handle is released when the target process exits.");
        }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DuplicateHandle(
        nint sourceProcessHandle,
        nint sourceHandle,
        nint targetProcessHandle,
        out nint targetHandle,
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        uint options);

    [DllImport("kernel32.dll")]
    private static extern nint GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint handle);
}
