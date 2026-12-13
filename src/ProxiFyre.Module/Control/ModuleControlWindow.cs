using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// The module's hidden message window: it creates the class/window, decodes
/// authenticated command frames, and forwards module events to the controller.
/// </summary>
/// <remarks>
/// This type is a transport adapter. It never starts a relay, reads a
/// configuration, or decides who may send a command; it hands a decoded payload
/// to <see cref="ModuleCommandDispatcher"/> and marshals the integer answer back
/// to the sender.
/// </remarks>
internal sealed unsafe class ModuleControlWindow : IModuleEventSink, IDisposable
{
    private readonly ModuleCommandDispatcher _dispatcher;
    private readonly ModuleLogRouter _log;
    private readonly ModuleWindowInterop.WindowProc _windowProc;
    private readonly Func<ModuleControllerEndpoint> _endpoint;
    private readonly TaskCompletionSource? _threadReady;
    private nint _windowHandle;
    private uint _windowThreadId;
    private int _closeRequested;
    private bool _disposed;

    public ModuleControlWindow(
        ModuleCommandDispatcher dispatcher,
        ModuleLogRouter log,
        Func<ModuleControllerEndpoint> endpoint,
        TaskCompletionSource? threadReady = null)
    {
        _dispatcher = dispatcher;
        _log = log;
        _endpoint = endpoint;
        _threadReady = threadReady;
        _windowProc = WindowProc;
    }

    /// <summary>Handle of the module control window, valid on the message thread.</summary>
    public nint WindowHandle => _windowHandle;

    public uint WindowThreadId => _windowThreadId;

    /// <summary>
    /// Raises host shutdown once. The window does not destroy itself here: the
    /// host requests the relay stop and destroys the window after the message
    /// loop exits, so a close never waits on router teardown inside WndProc.
    /// </summary>
    public Action? CloseRequested { get; set; }

    /// <summary>
    /// Creates the window on the current (STA) thread and pumps messages until
    /// WM_QUIT. Startup failures are reported through the log router and the
    /// readiness source instead of escaping the thread.
    /// </summary>
    public void RunMessageLoop()
    {
        try
        {
            _windowThreadId = ModuleWindowInterop.GetCurrentThreadId();
            _windowHandle = CreateWindow();
            _log.LocalInfo($"Module message window created: hwnd=0x{_windowHandle.ToInt64():X}");
            _threadReady?.TrySetResult();
        }
        catch (Exception ex)
        {
            _log.Error($"Module message window could not be created: {ex.GetType().Name}: {ex.Message}");
            _threadReady?.TrySetException(ex);
            return;
        }

        try
        {
            while (true)
            {
                ModuleWindowInterop.Msg message;
                var getMessageResult = ModuleWindowInterop.GetMessageW(&message, nint.Zero, 0, 0);
                if (getMessageResult == 0)
                {
                    break;
                }

                if (getMessageResult < 0)
                {
                    var error = Marshal.GetLastWin32Error();
                    _log.Error($"Module message loop could not read a message. Win32={error}");
                    break;
                }

                _ = ModuleWindowInterop.TranslateMessage(&message);
                _ = ModuleWindowInterop.DispatchMessageW(&message);
            }
        }
        catch (Exception ex)
        {
            _log.Error($"Module message loop failed: {ex.GetType().Name}: {ex.Message}");
        }
    }

    /// <summary>
    /// Posts WM_QUIT/wakeup to this window's thread. Safe from any thread and
    /// idempotent. Called after the host has started relay teardown.
    /// </summary>
    public void RequestClose()
    {
        var threadId = _windowThreadId;
        var handle = _windowHandle;
        if (handle != nint.Zero)
        {
            _ = ModuleWindowInterop.PostMessageW(handle, ModuleWindowInterop.WmClose, nint.Zero, nint.Zero);
        }
        else if (threadId != 0)
        {
            _ = ModuleWindowInterop.PostThreadMessageW(threadId, ModuleWindowInterop.WmNull, nint.Zero, nint.Zero);
        }
    }

    public void Send(string eventName, string text, bool? running, int? processId)
    {
        var endpoint = _endpoint();
        if (endpoint.Window == nint.Zero)
        {
            return;
        }

        var payload = ModuleMessageProtocol.BuildEvent(eventName, text, running, processId, endpoint.Token);
        SendCopyData(endpoint.Window, ModuleMessageProtocol.EventDataId, payload);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        RequestClose();
    }

    private nint CreateWindow()
    {
        var windowProcPointer = Marshal.GetFunctionPointerForDelegate(_windowProc);
        fixed (char* className = ModuleMessageProtocol.WindowClassName)
        fixed (char* title = "ProxiFyre Module")
        {
            var windowClass = new ModuleWindowInterop.WindowClassEx
            {
                Size = (uint)sizeof(ModuleWindowInterop.WindowClassEx),
                Style = ModuleWindowInterop.CsHRedraw | ModuleWindowInterop.CsVRedraw,
                WindowProc = windowProcPointer,
                Instance = ModuleWindowInterop.GetModuleHandleW(null),
                ClassName = className
            };

            _ = ModuleWindowInterop.RegisterClassExW(&windowClass);

            var handle = ModuleWindowInterop.CreateWindowExW(
                0,
                className,
                title,
                0,
                0,
                0,
                0,
                0,
                new nint(ModuleWindowInterop.HwndMessage),
                nint.Zero,
                windowClass.Instance,
                nint.Zero);

            if (handle == nint.Zero)
            {
                throw new InvalidOperationException(
                    $"Failed to create module message window. Win32={Marshal.GetLastWin32Error()}");
            }

            return handle;
        }
    }

    private nint WindowProc(nint hWnd, uint msg, nint wParam, nint lParam)
    {
        try
        {
            if (msg == ModuleMessageProtocol.WmCopyData)
            {
                return HandleCopyData(wParam, lParam);
            }

            if (msg == ModuleWindowInterop.WmClose)
            {
                // Only the first close schedules host teardown; the window
                // itself stays alive until the message loop exits.
                if (Interlocked.Exchange(ref _closeRequested, 1) == 0)
                {
                    CloseRequested?.Invoke();
                }

                _ = ModuleWindowInterop.DestroyWindow(hWnd);
                return 0;
            }

            if (msg == ModuleWindowInterop.WmDestroy)
            {
                ModuleWindowInterop.PostQuitMessage(0);
                return 0;
            }
        }
        catch (Exception ex)
        {
            _log.Error($"Module window procedure failed: {ex.GetType().Name}: {ex.Message}");
            return ModuleCommandResponses.Rejected;
        }

        return ModuleWindowInterop.DefWindowProcW(hWnd, msg, wParam, lParam);
    }

    private nint HandleCopyData(nint senderWindow, nint lParam)
    {
        var copyData = Marshal.PtrToStructure<ModuleWindowInterop.CopyDataStruct>(lParam);
        if (copyData.DataId != ModuleMessageProtocol.CommandDataId
            || !ModuleMessageProtocol.IsValidPayloadByteCount(copyData.ByteCount)
            || copyData.Data == nint.Zero)
        {
            return ModuleCommandResponses.Rejected;
        }

        var payload = Marshal.PtrToStringUni(
            copyData.Data,
            (copyData.ByteCount / sizeof(char)) - 1);
        if (string.IsNullOrWhiteSpace(payload))
        {
            return ModuleCommandResponses.Rejected;
        }

        return _dispatcher.Handle(payload, senderWindow);
    }

    private void SendCopyData(nint targetWindow, int dataId, string payload)
    {
        var bytes = Encoding.Unicode.GetBytes(payload + '\0');
        fixed (byte* bytesPointer = bytes)
        {
            var copyData = new ModuleWindowInterop.CopyDataStruct
            {
                DataId = dataId,
                ByteCount = bytes.Length,
                Data = (nint)bytesPointer
            };

            _ = ModuleWindowInterop.SendMessageTimeoutW(
                targetWindow,
                ModuleMessageProtocol.WmCopyData,
                _windowHandle,
                (nint)(&copyData),
                ModuleWindowInterop.SmtoAbortIfHung,
                ModuleWindowInterop.CopyDataTimeoutMs,
                out _);
        }
    }
}
