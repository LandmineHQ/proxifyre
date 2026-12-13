using System.Diagnostics.CodeAnalysis;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

[assembly: SuppressMessage("Usage", "CA2255", Justification = "NativeAOT module uses a module initializer to start its control host on load.")]

namespace ProxiFyre;

/// <summary>
/// Native exports of the injected module. This file is deliberately limited to
/// the hook entry point, the load initializer, and a wake helper; the control
/// pipeline lives in <see cref="ModuleHost"/> and its collaborators.
/// </summary>
public static class ModuleExports
{
    /// <summary>
    /// Exported hook procedure installed through WH_GETMESSAGE by the controller.
    /// Running the host from here guarantees the control window exists even when
    /// the module initializer did not run first.
    /// </summary>
    [UnmanagedCallersOnly(EntryPoint = ModuleMessageProtocol.HookExportName, CallConvs = [typeof(CallConvStdcall)])]
    public static nint GetMsgProc(int code, nint wParam, nint lParam)
    {
        if (code >= 0)
        {
            ModuleHost.EnsureStarted();
        }

        return ModuleWindowInterop.CallNextHookEx(nint.Zero, code, wParam, lParam);
    }

    [ModuleInitializer]
    public static void InitializeModule()
    {
        ModuleHost.EnsureStarted();
    }
}
