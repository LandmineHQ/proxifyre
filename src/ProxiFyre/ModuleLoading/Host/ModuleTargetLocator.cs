using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Win32 window and thread discovery for module injection. This type answers
/// "where is the module's control window" and "which threads can carry a
/// WH_GETMESSAGE hook"; it makes no decision about which target to prefer.
/// </summary>
internal static class ModuleTargetLocator
{
    private const int HwndMessage = -3;
    private const uint WmNull = 0x0000;

    /// <summary>
    /// Finds the module control window owned by one process, or zero.
    /// </summary>
    public static nint TryFindModuleWindow(int targetProcessId)
    {
        var parent = new nint(HwndMessage);
        nint current = nint.Zero;

        while (true)
        {
            current = FindWindowExW(parent, current, ModuleMessageProtocol.WindowClassName, null);
            if (current == nint.Zero)
            {
                return nint.Zero;
            }

            _ = GetWindowThreadProcessId(current, out var windowProcessId);
            if (windowProcessId == targetProcessId)
            {
                return current;
            }
        }
    }

    /// <summary>
    /// Enumerates the process's top-level windows, low-priority classes last so
    /// a hook is never installed on an IME or crash-handler window while a real
    /// application window is available.
    /// </summary>
    public static IEnumerable<WindowInfo> FindHookWindowsByProcessId(int processId)
    {
        var windows = new List<WindowInfo>();
        EnumWindows((hWnd, lParam) =>
        {
            var threadId = GetWindowThreadProcessId(hWnd, out var windowProcessId);
            if (windowProcessId == processId)
            {
                var className = GetClassNameText(hWnd);
                windows.Add(new WindowInfo(
                    hWnd,
                    threadId,
                    IsWindowVisible(hWnd),
                    IsLowPriorityHookWindowClass(className)));
            }

            return true;
        }, nint.Zero);

        return windows
            .OrderBy(window => window.IsLowPriority)
            .ThenByDescending(window => window.IsVisible);
    }

    public static HookTargetSummary GetHookTargetSummary(int processId)
    {
        var windows = FindHookWindowsByProcessId(processId).ToArray();
        var visibleWindows = windows.Count(window => window.IsVisible && !window.IsLowPriority);
        var hiddenWindows = windows.Count(window => !window.IsVisible && !window.IsLowPriority);
        var lowPriorityWindows = windows.Count(window => window.IsLowPriority);
        var threadCount = FindProcessThreadIds(processId).Count;
        return new HookTargetSummary(visibleWindows, hiddenWindows, lowPriorityWindows, threadCount);
    }

    /// <summary>
    /// Lists every thread a hook can target: window threads first, then bare
    /// process threads as a last resort.
    /// </summary>
    public static IEnumerable<HookTargetInfo> FindHookTargetsByProcessId(int processId)
    {
        var seenThreadIds = new HashSet<uint>();

        foreach (var window in FindHookWindowsByProcessId(processId))
        {
            if (window.ThreadId == 0 || !seenThreadIds.Add(window.ThreadId))
            {
                continue;
            }

            yield return new HookTargetInfo(
                window.HWnd,
                window.ThreadId,
                window.IsVisible,
                window.IsLowPriority,
                HasWindow: true);
        }

        foreach (var threadId in FindProcessThreadIds(processId))
        {
            if (threadId == 0 || !seenThreadIds.Add(threadId))
            {
                continue;
            }

            yield return new HookTargetInfo(
                nint.Zero,
                threadId,
                IsVisible: false,
                IsLowPriority: false,
                HasWindow: false);
        }
    }

    public static IReadOnlyList<uint> FindProcessThreadIds(int processId)
    {
        try
        {
            using var process = Process.GetProcessById(processId);
            var threadIds = new List<uint>();

            foreach (ProcessThread thread in process.Threads)
            {
                try
                {
                    threadIds.Add((uint)thread.Id);
                }
                finally
                {
                    thread.Dispose();
                }
            }

            return threadIds.OrderBy(threadId => threadId).ToArray();
        }
        catch (ArgumentException)
        {
            return [];
        }
        catch (InvalidOperationException)
        {
            return [];
        }
        catch (Win32Exception)
        {
            return [];
        }
    }

    public static bool IsLowPriorityHookWindowClass(string className)
    {
        return className.Equals("IME", StringComparison.OrdinalIgnoreCase)
            || className.Equals("MSCTFIME UI", StringComparison.OrdinalIgnoreCase)
            || className.Equals("crashpad_SessionEndWatcher", StringComparison.OrdinalIgnoreCase);
    }

    public static string GetClassNameText(nint hWnd)
    {
        var builder = new StringBuilder(256);
        var copied = GetClassNameW(hWnd, builder, builder.Capacity);
        return copied <= 0 ? string.Empty : builder.ToString();
    }

    public static void WakeTargetProcess(int targetProcessId)
    {
        foreach (var target in FindHookTargetsByProcessId(targetProcessId))
        {
            WakeHookTarget(target);
        }
    }

    public static void WakeHookTarget(HookTargetInfo target)
    {
        _ = PostThreadMessageW(target.ThreadId, WmNull, nint.Zero, nint.Zero);

        if (target.HWnd != nint.Zero)
        {
            _ = PostMessageW(target.HWnd, WmNull, nint.Zero, nint.Zero);
        }
    }

    /// <summary>
    /// Polls for the module control window until the timeout elapses, waking
    /// the target's message threads on each pass so a hook fires and the module
    /// creates its window.
    /// </summary>
    public static async Task<nint> WaitForModuleWindowAsync(
        int targetProcessId,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var window = TryFindModuleWindow(targetProcessId);
            if (window != nint.Zero)
            {
                return window;
            }

            WakeTargetProcess(targetProcessId);
            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        return nint.Zero;
    }

    private delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool EnumWindows(EnumWindowsProc lpEnumFunc, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern uint GetWindowThreadProcessId(nint hWnd, out int lpdwProcessId);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern int GetClassNameW(nint hWnd, StringBuilder lpClassName, int nMaxCount);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern nint FindWindowExW(nint hWndParent, nint hWndChildAfter, string? lpszClass, string? lpszWindow);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostThreadMessageW(uint idThread, uint Msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(nint hWnd, uint Msg, nint wParam, nint lParam);
}

internal readonly record struct WindowInfo(nint HWnd, uint ThreadId, bool IsVisible, bool IsLowPriority);

internal readonly record struct HookTargetInfo(nint HWnd, uint ThreadId, bool IsVisible, bool IsLowPriority, bool HasWindow)
{
    public string Source => HasWindow
        ? IsVisible ? "visible-window" : IsLowPriority ? "low-priority-window" : "hidden-window"
        : "process-thread";
}

/// <summary>
/// How suitable one candidate process is for WH_GETMESSAGE injection. Lower
/// <see cref="Rank"/> is better: a visible window pumps messages reliably, a
/// bare thread may never pump at all.
/// </summary>
internal readonly record struct HookTargetSummary(
    int VisibleWindowCount,
    int HiddenWindowCount,
    int LowPriorityWindowCount,
    int ThreadCount)
{
    public int Rank
    {
        get
        {
            if (VisibleWindowCount > 0)
            {
                return 0;
            }

            if (HiddenWindowCount > 0)
            {
                return 1;
            }

            if (LowPriorityWindowCount > 0)
            {
                return 2;
            }

            return ThreadCount > 0 ? 3 : 4;
        }
    }

    public string Description
    {
        get
        {
            if (VisibleWindowCount > 0)
            {
                return $"visible hook window(s)={VisibleWindowCount}";
            }

            if (HiddenWindowCount > 0)
            {
                return $"hidden hook window(s)={HiddenWindowCount}";
            }

            if (LowPriorityWindowCount > 0)
            {
                return $"low-priority hook window(s)={LowPriorityWindowCount}";
            }

            return ThreadCount > 0 ? $"threads={ThreadCount}, no top-level window" : "no available thread";
        }
    }
}
