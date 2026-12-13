using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Owns the UI-side message window that receives module events and sends
/// authenticated commands. All Win32 failures are surfaced: a message-loop
/// error, a rejected UIPI filter change, or an oversized payload is reported by
/// the same diagnostic sink instead of disappearing into a discarded return
/// value.
/// </summary>
internal sealed unsafe class ModuleMessageClient : IDisposable
{
    private const int HwndMessage = -3;
    private const uint CopyDataTimeoutMs = 3000;
    private const uint SmtoAbortIfHung = 0x0002;
    private const uint WmClose = 0x0010;
    private const uint WmDestroy = 0x0002;
    private const uint WmNull = 0x0000;
    private const int ErrorInsufficientBuffer = 122;

    private readonly AutoResetEvent _windowReady = new(false);
    private readonly WndProcDelegate _wndProc;
    private readonly Thread _thread;
    private readonly string _sessionToken;
    private readonly Action<string>? _diagnosticLog;
    private int _disposed;
    private nint _windowHandle;
    private uint _threadId;

    public ModuleMessageClient(
        Action<ModuleEvent> eventHandler,
        string sessionToken,
        Action<string>? diagnosticLog = null)
    {
        EventHandler = eventHandler;
        _sessionToken = sessionToken;
        _diagnosticLog = diagnosticLog;
        _wndProc = WindowProc;
        _thread = new Thread(MessageThreadMain)
        {
            IsBackground = true,
            Name = "ProxiFyre UI module message client"
        };
        _thread.SetApartmentState(ApartmentState.STA);
        _thread.Start();

        if (!_windowReady.WaitOne(TimeSpan.FromSeconds(3)) || _windowHandle == nint.Zero)
        {
            throw new InvalidOperationException("Failed to create UI module message window.");
        }
    }

    public nint WindowHandle => _windowHandle;

    private Action<ModuleEvent> EventHandler { get; }

    public ModuleCommandSendResult SendCommand(nint moduleWindow, string commandPayload)
    {
        return SendCommand(moduleWindow, commandPayload, TimeSpan.FromSeconds(5));
    }

    public ModuleCommandSendResult SendCommand(nint moduleWindow, string commandPayload, TimeSpan timeout)
    {
        return SendCopyData(moduleWindow, WindowHandle, ModuleMessageProtocol.CommandDataId, commandPayload, timeout);
    }

    private void MessageThreadMain()
    {
        _threadId = GetCurrentThreadId();
        try
        {
            _windowHandle = CreateMessageWindow();
            _windowReady.Set();

            MSG message;
            while (true)
            {
                var result = GetMessageW(&message, nint.Zero, 0, 0);

                // GetMessageW returns int, not BOOL: -1 is an error and 0 is
                // WM_QUIT. Treating -1 as "message available" spins the loop on
                // an uninitialized MSG and hides the real failure.
                if (result == 0)
                {
                    break;
                }

                if (result == -1)
                {
                    var error = Marshal.GetLastWin32Error();
                    _diagnosticLog?.Invoke(
                        $"UI module message loop stopped: GetMessageW failed with Win32 error {error}.");
                    break;
                }

                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
        finally
        {
            _windowReady.Set();
        }
    }

    private nint CreateMessageWindow()
    {
        nint procPtr = Marshal.GetFunctionPointerForDelegate(_wndProc);
        fixed (char* className = "ProxiFyre.UI.ModuleMessageClient")
        fixed (char* title = "ProxiFyre UI Module Client")
        {
            var wndClass = new WNDCLASSEX
            {
                cbSize = (uint)sizeof(WNDCLASSEX),
                style = 0,
                lpfnWndProc = procPtr,
                hInstance = GetModuleHandleW(null),
                lpszClassName = className
            };

            _ = RegisterClassExW(&wndClass);

            var handle = CreateWindowExW(
                0,
                className,
                title,
                0,
                0,
                0,
                0,
                0,
                new nint(HwndMessage),
                nint.Zero,
                wndClass.hInstance,
                nint.Zero);

            if (handle == nint.Zero)
            {
                throw new InvalidOperationException($"CreateWindowExW failed. Win32={Marshal.GetLastWin32Error()}");
            }

            // The module runs at the target's integrity level; when that level
            // is higher than the UI's, WM_COPYDATA is filtered by UIPI. A
            // silent failure here shows up later as "no events arrive", so it
            // is reported with the Win32 code.
            if (!ChangeWindowMessageFilter(ModuleMessageProtocol.WmCopyData, MsgfltAdd))
            {
                var error = Marshal.GetLastWin32Error();
                _diagnosticLog?.Invoke(
                    $"ChangeWindowMessageFilter(WM_COPYDATA) failed with Win32 error {error}. " +
                    "Module events from a higher-integrity target may never reach this window.");
            }

            return handle;
        }
    }

    private nint WindowProc(nint hWnd, uint msg, nint wParam, nint lParam)
    {
        if (msg == ModuleMessageProtocol.WmCopyData)
        {
            return HandleCopyData(lParam) ? ModuleCommandResponses.Accepted : ModuleCommandResponses.Rejected;
        }

        if (msg == WmClose)
        {
            DestroyWindow(hWnd);
            return 0;
        }

        if (msg == WmDestroy)
        {
            PostQuitMessage(0);
            return 0;
        }

        return DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private bool HandleCopyData(nint lParam)
    {
        var copyData = Marshal.PtrToStructure<COPYDATASTRUCT>(lParam);
        if (copyData.dwData != ModuleMessageProtocol.EventDataId
            || copyData.lpData == nint.Zero
            || !ModuleMessageProtocol.IsValidPayloadByteCount(copyData.cbData))
        {
            return false;
        }

        var bytes = new byte[copyData.cbData];
        Marshal.Copy(copyData.lpData, bytes, 0, copyData.cbData);

        if (!TryDecodeEventPayload(bytes, _sessionToken, out var moduleEvent))
        {
            return false;
        }

        EventHandler(moduleEvent);
        return true;
    }

    /// <summary>
    /// Decodes one event payload: a NUL-terminated UTF-16 string carrying the
    /// session token, event name, text, optional running flag, and optional pid.
    /// Returns false for a wrong token, a malformed frame, or an out-of-range
    /// byte count, so a stale or hostile sender cannot reach the event handler.
    /// </summary>
    internal static bool TryDecodeEventPayload(byte[] utf16Bytes, string expectedToken, out ModuleEvent moduleEvent)
    {
        moduleEvent = null!;
        if (utf16Bytes is null || utf16Bytes.Length < 4
            || !ModuleMessageProtocol.IsValidPayloadByteCount(utf16Bytes.Length))
        {
            return false;
        }

        var payload = Encoding.Unicode.GetString(utf16Bytes, 0, utf16Bytes.Length - 2);
        if (string.IsNullOrWhiteSpace(payload) || !ModuleMessageProtocol.TryParse(payload, out var values))
        {
            return false;
        }

        if (!values.TryGetValue("sessionToken", out var eventToken)
            || !eventToken.Equals(expectedToken, StringComparison.Ordinal))
        {
            return false;
        }

        var eventName = values.TryGetValue("event", out var rawEvent) ? rawEvent : "log";
        var text = ModuleMessageProtocol.GetText(values);
        bool? running = values.TryGetValue("running", out _)
            ? ModuleMessageProtocol.GetBool(values, "running")
            : null;
        var processId = values.TryGetValue("pid", out var rawPid) && int.TryParse(rawPid, out var parsedPid)
            ? parsedPid
            : default(int?);

        moduleEvent = new ModuleEvent(eventName, text, running, processId);
        return true;
    }

    public static ModuleCommandSendResult SendCopyData(
        nint targetWindow,
        nint senderWindow,
        int dataId,
        string payload,
        TimeSpan? timeout = null)
    {
        var timeoutMs = timeout is null
            ? CopyDataTimeoutMs
            : (uint)Math.Clamp(timeout.Value.TotalMilliseconds, 1, uint.MaxValue);

        // One UTF-16 code unit per char plus the terminator. Rejecting an
        // oversized payload before encoding keeps a bad config or log path from
        // becoming an unbounded allocation.
        if (payload.Length >= ModuleMessageProtocol.MaxPayloadBytes / 2)
        {
            return new ModuleCommandSendResult(false, nint.Zero, ErrorInsufficientBuffer);
        }

        var bytes = Encoding.Unicode.GetBytes(payload + '\0');
        if (!ModuleMessageProtocol.IsValidPayloadByteCount(bytes.Length))
        {
            return new ModuleCommandSendResult(false, nint.Zero, ErrorInsufficientBuffer);
        }

        fixed (byte* bytesPtr = bytes)
        {
            var copyData = new COPYDATASTRUCT
            {
                dwData = dataId,
                cbData = bytes.Length,
                lpData = (nint)bytesPtr
            };

            var callResult = SendMessageTimeoutW(
                targetWindow,
                ModuleMessageProtocol.WmCopyData,
                senderWindow,
                (nint)(&copyData),
                SmtoAbortIfHung,
                timeoutMs,
                out var result);
            return callResult != nint.Zero
                ? new ModuleCommandSendResult(true, result, 0)
                : new ModuleCommandSendResult(false, nint.Zero, Marshal.GetLastWin32Error());
        }
    }

    /// <summary>
    /// True when the dispose call came from a different thread than the message
    /// loop, which is the only case where the synchronous WM_CLOSE handshake
    /// cannot deadlock on itself.
    /// </summary>
    internal static bool CanSendCloseFromCurrentThread(uint ownerThreadId, uint currentThreadId)
    {
        return ownerThreadId != 0 && currentThreadId != 0 && ownerThreadId != currentThreadId;
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) == 1)
        {
            return;
        }

        var ownerThreadId = _threadId;
        var currentThreadId = GetCurrentThreadId();

        if (CanSendCloseFromCurrentThread(ownerThreadId, currentThreadId))
        {
            if (_windowHandle != nint.Zero)
            {
                _ = PostMessageW(_windowHandle, WmClose, nint.Zero, nint.Zero);
            }
            else
            {
                _ = PostThreadMessageW(ownerThreadId, WmNull, nint.Zero, nint.Zero);
            }

            if (!_thread.Join(TimeSpan.FromSeconds(2)))
            {
                // WM_QUIT is the only remaining way to end the pump; the thread
                // is a background thread, so a stuck loop cannot keep the UI
                // process alive.
                _ = PostThreadMessageW(ownerThreadId, WmNull, nint.Zero, nint.Zero);
                _diagnosticLog?.Invoke(
                    "UI module message thread did not stop within 2 seconds of WM_CLOSE; posted WM_QUIT.");
            }
        }
        else if (ownerThreadId == currentThreadId && _windowHandle != nint.Zero)
        {
            // Disposing from the message thread itself: SendMessageW(WM_CLOSE)
            // would wait for the very thread that is blocked in it.
            DestroyWindow(_windowHandle);
        }

        _windowReady.Dispose();
    }

    private delegate nint WndProcDelegate(nint hWnd, uint msg, nint wParam, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct POINT
    {
        public int x;
        public int y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MSG
    {
        public nint hwnd;
        public uint message;
        public nint wParam;
        public nint lParam;
        public uint time;
        public POINT pt;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WNDCLASSEX
    {
        public uint cbSize;
        public uint style;
        public nint lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public nint hInstance;
        public nint hIcon;
        public nint hCursor;
        public nint hbrBackground;
        public char* lpszMenuName;
        public char* lpszClassName;
        public nint hIconSm;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct COPYDATASTRUCT
    {
        public nint dwData;
        public int cbData;
        public nint lpData;
    }

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern nint GetModuleHandleW(char* lpModuleName);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    private static extern uint GetCurrentThreadId();

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern ushort RegisterClassExW(WNDCLASSEX* lpWndClass);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint CreateWindowExW(
        uint dwExStyle,
        char* lpClassName,
        char* lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint DefWindowProcW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern void PostQuitMessage(int nExitCode);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern int GetMessageW(MSG* lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool TranslateMessage(MSG* lpMsg);

    [DllImport("user32.dll", ExactSpelling = true)]
    private static extern nint DispatchMessageW(MSG* lpMsg);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ChangeWindowMessageFilter(uint message, uint dwFlag);

    private const uint MsgfltAdd = 1;

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    private static extern nint SendMessageTimeoutW(
        nint hWnd,
        uint msg,
        nint wParam,
        nint lParam,
        uint fuFlags,
        uint uTimeout,
        out nint lpdwResult);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostThreadMessageW(uint idThread, uint Msg, nint wParam, nint lParam);
}

internal readonly record struct ModuleCommandSendResult(bool Delivered, nint Response, int Win32Error)
{
    public bool Accepted => Delivered && Response == ModuleCommandResponses.Accepted;

    public bool RetryLater => Delivered && Response == ModuleCommandResponses.RetryLater;

    public bool AlreadyRunning => Delivered && Response == ModuleCommandResponses.AlreadyRunning;
}

public sealed record ModuleEvent(string EventName, string Text, bool? Running, int? ProcessId);
