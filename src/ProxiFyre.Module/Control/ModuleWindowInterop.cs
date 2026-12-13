using System.Runtime.InteropServices;

namespace ProxiFyre;

/// <summary>
/// All Win32 declarations used by the injected module's control window live
/// here, so the pipeline types stay free of P/Invoke and can be tested without a
/// message pump.
/// </summary>
internal static unsafe class ModuleWindowInterop
{
    public const int CsHRedraw = 0x0002;
    public const int CsVRedraw = 0x0001;
    public const int HwndMessage = -3;
    public const int WhGetMessage = 3;
    public const uint CopyDataTimeoutMs = 1000;
    public const uint SmtoAbortIfHung = 0x0002;
    public const uint WmNull = 0x0000;
    public const uint WmClose = 0x0010;
    public const uint WmDestroy = 0x0002;

    [StructLayout(LayoutKind.Sequential)]
    public struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Msg
    {
        public nint Hwnd;
        public uint Message;
        public nint WParam;
        public nint LParam;
        public uint Time;
        public Point Pt;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct WindowClassEx
    {
        public uint Size;
        public uint Style;
        public nint WindowProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint SmallIcon;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CopyDataStruct
    {
        public nint DataId;
        public int ByteCount;
        public nint Data;
    }

    public delegate nint WindowProc(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern nint GetModuleHandleW(char* moduleName);

    [DllImport("kernel32.dll", ExactSpelling = true)]
    public static extern uint GetCurrentThreadId();

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern ushort RegisterClassExW(WindowClassEx* windowClass);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern nint CreateWindowExW(
        uint exStyle,
        char* className,
        char* windowName,
        uint style,
        int x,
        int y,
        int width,
        int height,
        nint parent,
        nint menu,
        nint instance,
        nint parameter);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint DefWindowProcW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool DestroyWindow(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool IsWindow(nint hWnd);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern uint GetWindowThreadProcessId(nint hWnd, out int processId);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern void PostQuitMessage(int exitCode);

    // Declared as int, not BOOL: GetMessageW returns -1 on error and the
    // marshalled bool would turn that into an ordinary "message available".
    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern int GetMessageW(Msg* message, nint hWnd, uint filterMin, uint filterMax);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool TranslateMessage(Msg* message);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint DispatchMessageW(Msg* message);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PostThreadMessageW(uint threadId, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool PostMessageW(nint hWnd, uint msg, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true)]
    public static extern nint CallNextHookEx(nint hook, int code, nint wParam, nint lParam);

    [DllImport("user32.dll", ExactSpelling = true, SetLastError = true)]
    public static extern nint SendMessageTimeoutW(
        nint hWnd,
        uint msg,
        nint wParam,
        nint lParam,
        uint flags,
        uint timeout,
        out nint result);
}
