using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Loads the NativeAOT module into a target process, either by installing a
/// WH_GETMESSAGE hook on a thread that pumps messages or, when the target has
/// no window threads, by a CreateRemoteThread LoadLibraryW call.
///
/// This type owns every hook handle it creates. Handles are released exactly
/// once, on success (left installed, as the module keeps its control window
/// alive) or on failure (released before the exception reaches the caller).
/// </summary>
internal sealed class ModuleInjectionPipeline : IDisposable
{
    private const int WhGetMessage = 3;
    private static readonly TimeSpan HookInstallWait = TimeSpan.FromMilliseconds(500);
    private static readonly TimeSpan FinalWindowWait = TimeSpan.FromSeconds(5);
    private static readonly TimeSpan RemoteThreadWindowWait = TimeSpan.FromSeconds(5);

    private readonly List<nint> _hookHandles = [];
    private readonly object _sync = new();
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private bool _disposed;

    public ModuleInjectionPipeline(Action<string> log, Action<string> warningLog)
    {
        _log = log;
        _warningLog = warningLog;
    }

    public int InstalledHookCount
    {
        get
        {
            lock (_sync)
            {
                return _hookHandles.Count;
            }
        }
    }

    /// <summary>
    /// Injects <paramref name="dllPath"/> and returns the module control window,
    /// or zero when the module never created one.
    /// </summary>
    public async Task<nint> InstallAsync(
        int targetProcessId,
        string dllPath,
        CancellationToken cancellationToken)
    {
        var hookTargets = ModuleTargetLocator.FindHookTargetsByProcessId(targetProcessId).ToArray();
        var windowThreadCount = hookTargets.Count(target => target.HasWindow);

        _log($"Injection: target process pid={targetProcessId}, window threads={windowThreadCount}, all threads={hookTargets.Length}");

        var remoteThreadAttempted = false;
        var remoteThreadError = string.Empty;

        // A daemon or background process has no window thread, so no message
        // loop exists to trigger WH_GETMESSAGE. CreateRemoteThread is the only
        // option; it also starts the module's own message thread.
        if (windowThreadCount == 0 || hookTargets.Length == 0)
        {
            _log("Target process has no window threads. Attempting injection via CreateRemoteThread...");
            remoteThreadAttempted = true;
            if (InjectViaCreateRemoteThread(targetProcessId, dllPath, out remoteThreadError))
            {
                _log("CreateRemoteThread injection succeeded. Waiting for module message window...");
                var remoteWindow = await ModuleTargetLocator
                    .WaitForModuleWindowAsync(targetProcessId, RemoteThreadWindowWait, cancellationToken)
                    .ConfigureAwait(false);
                if (remoteWindow != nint.Zero)
                {
                    _log("Module message window found via CreateRemoteThread injection.");
                    return remoteWindow;
                }

                _log("Warning: CreateRemoteThread succeeded but module message window was not found.");
            }
            else
            {
                _log($"CreateRemoteThread injection failed: {remoteThreadError}");
            }
        }

        if (hookTargets.Length == 0)
        {
            throw new InvalidOperationException($"无法注入模组：目标进程没有线程且 CreateRemoteThread 失败 ({remoteThreadError})。");
        }

        _log("Attempting injection via WH_GETMESSAGE hooks...");
        var hookModule = LoadLibraryW(dllPath);
        if (hookModule == nint.Zero)
        {
            ThrowLastWin32Error($"LoadLibraryW failed: {dllPath}");
        }

        var hookProc = GetProcAddress(hookModule, ModuleMessageProtocol.HookExportName);
        if (hookProc == nint.Zero)
        {
            ThrowLastWin32Error($"GetProcAddress failed: {ModuleMessageProtocol.HookExportName}");
        }

        _log($"WH_GETMESSAGE hook candidates for pid={targetProcessId}: threads={hookTargets.Length}, windowThreads={windowThreadCount}, fallbackThreads={hookTargets.Length - windowThreadCount}.");

        var failures = new List<string>();
        foreach (var target in hookTargets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var hook = SetWindowsHookExW(WhGetMessage, hookProc, hookModule, target.ThreadId);
            if (hook == nint.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                failures.Add($"tid={target.ThreadId} source={target.Source} error={error}");
                continue;
            }

            lock (_sync)
            {
                _hookHandles.Add(hook);
            }

            ModuleTargetLocator.WakeHookTarget(target);

            var moduleWindow = await ModuleTargetLocator
                .WaitForModuleWindowAsync(targetProcessId, HookInstallWait, cancellationToken)
                .ConfigureAwait(false);
            if (moduleWindow != nint.Zero)
            {
                _log($"Module hook installed for pid={targetProcessId}: hooks={InstalledHookCount}, triggerThread={target.ThreadId}, source={target.Source}.");
                return moduleWindow;
            }
        }

        var installed = InstalledHookCount;
        if (installed == 0)
        {
            var detail = failures.Count == 0 ? "no hook target accepted" : string.Join("; ", failures.Take(5));
            var extraError = remoteThreadAttempted ? $", CreateRemoteThread error: {remoteThreadError}" : string.Empty;
            throw new InvalidOperationException($"无法在目标进程的任何线程安装 WH_GETMESSAGE hook：{detail}{extraError}");
        }

        _log($"Module hook installed for pid={targetProcessId}: hooks={installed}; waiting for a target thread to process messages.");
        var finalWindow = await ModuleTargetLocator
            .WaitForModuleWindowAsync(targetProcessId, FinalWindowWait, cancellationToken)
            .ConfigureAwait(false);
        if (finalWindow == nint.Zero && !remoteThreadAttempted)
        {
            _warningLog("WH_GETMESSAGE timed out; falling back to CreateRemoteThread injection.");
            if (InjectViaCreateRemoteThread(targetProcessId, dllPath, out remoteThreadError))
            {
                _warningLog("CreateRemoteThread fallback injection succeeded; waiting for module message window.");
                finalWindow = await ModuleTargetLocator
                    .WaitForModuleWindowAsync(targetProcessId, RemoteThreadWindowWait, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                _warningLog($"CreateRemoteThread fallback injection failed: {remoteThreadError}");
            }
        }

        return finalWindow;
    }

    /// <summary>Throws the operator-facing error used when injection produced no window.</summary>
    public static InvalidOperationException CreateMissingWindowException()
    {
        return new InvalidOperationException(
            "模组已尝试注入，但未找到模组消息窗口。请确认目标进程存在正在泵消息的 GUI 线程；WH_GETMESSAGE 只能在处理消息循环的线程中触发。");
    }

    private static bool InjectViaCreateRemoteThread(int targetProcessId, string dllPath, out string errorMessage)
    {
        errorMessage = string.Empty;
        nint hProcess = nint.Zero;
        nint pRemoteMem = nint.Zero;
        nint hThread = nint.Zero;

        try
        {
            hProcess = OpenProcess(ProcessAllAccess, false, targetProcessId);
            if (hProcess == nint.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                errorMessage = $"OpenProcess failed with error code: {err}.";
                return false;
            }

            int sizeInBytes = (dllPath.Length + 1) * 2;
            pRemoteMem = VirtualAllocEx(hProcess, nint.Zero, (uint)sizeInBytes, MemCommit | MemReserve, PageReadWrite);
            if (pRemoteMem == nint.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                errorMessage = $"VirtualAllocEx failed with error code: {err}.";
                return false;
            }

            byte[] bytes = Encoding.Unicode.GetBytes(dllPath + "\0");
            if (!WriteProcessMemory(hProcess, pRemoteMem, bytes, (uint)bytes.Length, out _))
            {
                var err = Marshal.GetLastWin32Error();
                errorMessage = $"WriteProcessMemory failed with error code: {err}.";
                return false;
            }

            var hKernel32 = GetModuleHandleWString("kernel32.dll");
            if (hKernel32 == nint.Zero)
            {
                errorMessage = "GetModuleHandleW for kernel32.dll failed.";
                return false;
            }

            var pLoadLibrary = GetProcAddress(hKernel32, "LoadLibraryW");
            if (pLoadLibrary == nint.Zero)
            {
                errorMessage = "GetProcAddress for LoadLibraryW failed.";
                return false;
            }

            hThread = CreateRemoteThread(hProcess, nint.Zero, 0, pLoadLibrary, pRemoteMem, 0, out _);
            if (hThread == nint.Zero)
            {
                var err = Marshal.GetLastWin32Error();
                errorMessage = $"CreateRemoteThread failed with error code: {err}.";
                return false;
            }

            uint waitResult = WaitForSingleObject(hThread, 5000);
            if (waitResult == WaitTimeout)
            {
                errorMessage = "WaitForSingleObject timed out waiting for LoadLibraryW thread.";
                return false;
            }

            if (GetExitCodeThread(hThread, out uint exitCode))
            {
                if (exitCode == 0)
                {
                    errorMessage = "LoadLibraryW returned NULL in the remote process (DLL loading failed).";
                    return false;
                }
            }
            else
            {
                var err = Marshal.GetLastWin32Error();
                errorMessage = $"GetExitCodeThread failed with error code: {err}.";
                return false;
            }

            return true;
        }
        catch (Exception ex)
        {
            errorMessage = $"Exception during CreateRemoteThread injection: {ex.Message}";
            return false;
        }
        finally
        {
            if (pRemoteMem != nint.Zero && hProcess != nint.Zero)
            {
                _ = VirtualFreeEx(hProcess, pRemoteMem, 0, MemRelease);
            }
            if (hThread != nint.Zero)
            {
                _ = CloseHandle(hThread);
            }
            if (hProcess != nint.Zero)
            {
                _ = CloseHandle(hProcess);
            }
        }
    }

    /// <summary>
    /// Releases every hook handle. The hook module itself is intentionally not
    /// freed: the module image stays mapped in the target for the lifetime of
    /// the process, and unloading it while a hook is still installed would make
    /// the system call into unmapped code.
    /// </summary>
    public void ClearHookHandles()
    {
        nint[] handles;
        lock (_sync)
        {
            handles = [.. _hookHandles];
            _hookHandles.Clear();
        }

        foreach (var hookHandle in handles)
        {
            if (hookHandle != nint.Zero)
            {
                _ = UnhookWindowsHookEx(hookHandle);
            }
        }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        ClearHookHandles();
    }

    private static void ThrowLastWin32Error(string message)
    {
        var error = Marshal.GetLastWin32Error();
        throw new Win32Exception(error, $"{message}. Win32 Error = {error}");
    }

    private const uint ProcessAllAccess = 0x001F0FFF;
    private const uint MemCommit = 0x00001000;
    private const uint MemReserve = 0x00002000;
    private const uint MemRelease = 0x00008000;
    private const uint PageReadWrite = 0x04;
    private const uint WaitTimeout = 0x00000102;

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint LoadLibraryW(string lpLibFileName);

    [DllImport("kernel32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Ansi)]
    private static extern nint GetProcAddress(nint hModule, string lpProcName);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint SetWindowsHookExW(int idHook, nint lpfn, nint hMod, uint dwThreadId);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnhookWindowsHookEx(nint hhk);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint OpenProcess(uint processAccess, [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint VirtualAllocEx(nint hProcess, nint lpAddress, uint dwSize, uint flAllocationType, uint flProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool WriteProcessMemory(nint hProcess, nint lpBaseAddress, byte[] lpBuffer, uint nSize, out nint lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern nint CreateRemoteThread(nint hProcess, nint lpThreadAttributes, uint dwStackSize, nint lpStartAddress, nint lpParameter, uint dwCreationFlags, out uint lpThreadId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(nint hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetExitCodeThread(nint hThread, out uint lpExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool VirtualFreeEx(nint hProcess, nint lpAddress, uint dwSize, uint dwFreeType);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(nint hObject);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleHandleW", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint GetModuleHandleWString(string lpModuleName);
}
