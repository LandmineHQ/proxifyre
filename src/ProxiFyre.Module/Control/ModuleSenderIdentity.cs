using System.ComponentModel;
using System.Diagnostics;

namespace ProxiFyre;

/// <summary>
/// Production window/process identity used by the session authorizer. Every
/// method is best effort: an unreadable process reports "not alive"/"unknown"
/// instead of throwing into the message loop.
/// </summary>
internal sealed class ModuleSenderIdentity : IModuleSenderIdentity
{
    public int GetProcessId(nint window)
    {
        return window != nint.Zero
            && ModuleWindowInterop.GetWindowThreadProcessId(window, out var processId) != 0
            ? processId
            : 0;
    }

    public bool IsWindowAlive(nint window)
    {
        return window != nint.Zero && ModuleWindowInterop.IsWindow(window);
    }

    public bool IsProcessAlive(int processId)
    {
        if (processId <= 0)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            return !process.HasExited;
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (InvalidOperationException)
        {
            return false;
        }
        catch (Win32Exception)
        {
            // Access denied means the process exists but cannot be inspected.
            return true;
        }
    }

    public string? GetProcessName(int processId)
    {
        if (processId <= 0)
        {
            return null;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            var name = process.ProcessName;
            return name.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? name : name + ".exe";
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            return null;
        }
    }

    public bool IsSameSession(int processId)
    {
        if (processId <= 0)
        {
            return false;
        }

        try
        {
            using var process = Process.GetProcessById(processId);
            using var current = Process.GetCurrentProcess();
            return process.SessionId == current.SessionId;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception)
        {
            // The previous implementation treated an unreadable SessionId as a
            // match once the process name had already been verified. Preserve
            // that behaviour rather than silently rejecting a valid controller.
            return true;
        }
    }
}
