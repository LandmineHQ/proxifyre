using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ProxiFyre;

internal enum WinDivertParameter
{
    QueueLength = 0,
    QueueTime = 1,
    QueueSize = 2,
    VersionMajor = 3,
    VersionMinor = 4
}

internal enum WinDivertShutdown
{
    Receive = 1,
    Send = 2,
    Both = 3
}

[Flags]
internal enum WinDivertOpenFlags : ulong
{
    None = 0,
    Sniff = 0x0001,
    Drop = 0x0002,
    ReceiveOnly = 0x0004,
    SendOnly = 0x0008,
    NoInstall = 0x0010,
    Fragments = 0x0020
}

internal sealed class WinDivertHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    internal WinDivertHandle(nint handle)
        : base(ownsHandle: true)
    {
        SetHandle(handle);
    }

    protected override bool ReleaseHandle()
    {
        return WinDivertNative.Close(handle);
    }
}

/// <summary>
/// Thrown when the WinDivert native assets or driver cannot be prepared. It
/// keeps the structured diagnostic so callers can show the exact stage instead
/// of only <c>ERROR_FILE_NOT_FOUND</c>.
/// </summary>
internal sealed class WinDivertInitializationException : Exception
{
    public WinDivertInitializationException(
        string message,
        WinDivertDiagnosticReport report,
        Exception? innerException = null)
        : base(message, innerException)
    {
        Report = report;
    }

    public WinDivertDiagnosticReport Report { get; }
}

/// <summary>
/// The WinDivert P/Invoke boundary.
///
/// This type contains four kinds of member only: asset resolution and
/// verification, the loader identity check, the native declarations, and thin
/// wrappers over them. The diagnostic narrative lives in
/// <see cref="WinDivertRuntimeInspector"/> and the filter/queue policy lives in
/// <see cref="WinDivertProfile"/>, so this file reads as an ABI contract instead
/// of a mixed-purpose utility.
/// </summary>
internal static class WinDivertNative
{
    internal const int ErrorAccessDenied = 5;
    internal const int ErrorFileNotFound = 2;
    internal const int ErrorNoData = 232;
    internal const int ErrorOperationAborted = 995;
    internal const string WinDivertDllSha256 = "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2";
    internal const string WinDivertDriverSha256 = "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2";
    internal const string DriverFileName = "WinDivert64.sys";
    internal const string NativeDllFileName = "WinDivert.dll";

    private static readonly object Sync = new();
    private static string? _nativeDirectory;
    private static string? _loadedModulePath;
    private static bool _resolverRegistered;
    private static bool _initialized;

    /// <summary>Directory that contains the WinDivert native DLL currently in use.</summary>
    internal static string? NativeDirectory => _nativeDirectory;

    /// <summary>Full path reported by the loader for the loaded WinDivert.dll.</summary>
    internal static string? LoadedModulePath => _loadedModulePath;

    internal static void Configure(string? nativeDirectory = null)
    {
        var resolvedDirectory = ResolveNativeDirectory(nativeDirectory);
        lock (Sync)
        {
            if (_nativeDirectory is not null
                && !string.Equals(_nativeDirectory, resolvedDirectory, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"WinDivert native directory was already initialized as '{_nativeDirectory}'. " +
                    $"A second directory '{resolvedDirectory}' cannot be loaded into the same process.");
            }

            if (_initialized)
            {
                return;
            }

            VerifyNativeAssets(resolvedDirectory);
            _nativeDirectory = resolvedDirectory;
            if (!_resolverRegistered)
            {
                NativeLibrary.SetDllImportResolver(
                    typeof(WinDivertNative).Assembly,
                    ResolveDllImport);
                _resolverRegistered = true;
            }

            _initialized = true;
        }
    }

    /// <summary>
    /// Resolves the asset directory without loading native code. Used by the UI
    /// diagnostic before asking for elevation or staging a module.
    /// </summary>
    internal static string ResolveNativeDirectory(string? requestedDirectory)
    {
        if (!string.IsNullOrWhiteSpace(requestedDirectory))
        {
            var fullPath = NormalizeDirectory(requestedDirectory);
            if (!File.Exists(Path.Combine(fullPath, NativeDllFileName)))
            {
                throw new FileNotFoundException(
                    $"WinDivert.dll was not found in the requested native directory '{fullPath}'.",
                    Path.Combine(fullPath, NativeDllFileName));
            }

            return fullPath;
        }

        var baseDirectory = NormalizeDirectory(AppContext.BaseDirectory);
        var baseDll = Path.Combine(baseDirectory, NativeDllFileName);
        if (File.Exists(baseDll))
        {
            return baseDirectory;
        }

        throw new FileNotFoundException(
            $"WinDivert.dll was not found next to the running application. Expected '{baseDll}'. " +
            "Rebuild or reinstall ProxiFyre so the native assets are published together.",
            baseDll);
    }

    /// <summary>
    /// Canonical directory form for identity comparisons. <see cref="AppContext.BaseDirectory"/>
    /// and <c>Path.GetFullPath</c> keep a trailing separator, while
    /// <c>Path.GetDirectoryName</c> strips it. Comparing the raw strings made a
    /// correctly loaded DLL look like it came from another directory.
    /// </summary>
    private static string NormalizeDirectory(string path)
    {
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    /// <summary>
    /// Loads the native library and verifies that the loader resolved the DLL
    /// from the directory whose assets were validated. WinDivert locates
    /// WinDivert64.sys relative to <em>its own</em> module, so this check is what
    /// distinguishes "our package is missing the driver" from "another
    /// WinDivert.dll is already loaded from a different directory".
    /// </summary>
    internal static string EnsureLoaded(string? nativeDirectory = null)
    {
        Configure(nativeDirectory);

        lock (Sync)
        {
            if (_loadedModulePath is not null)
            {
                return _loadedModulePath;
            }

            var expectedDll = Path.Combine(_nativeDirectory!, NativeDllFileName);
            nint module;
            try
            {
                module = NativeLibrary.Load(expectedDll, typeof(WinDivertNative).Assembly, null);
            }
            catch (Exception ex) when (ex is DllNotFoundException or BadImageFormatException or IOException)
            {
                var error = Marshal.GetLastWin32Error();
                throw new WinDivertInitializationException(
                    $"WinDivert.dll could not be loaded from '{expectedDll}' ({WinDivertErrorCatalog.SymbolFor(error)}).",
                    WinDivertRuntimeInspector.BuildLoadFailureReport(expectedDll, error, ex),
                    ex);
            }

            string? loaderPath;
            try
            {
                loaderPath = GetModuleFileName(module);
            }
            catch (Exception ex) when (ex is EntryPointNotFoundException or MarshalDirectiveException)
            {
                // An ABI or export-name defect in this file is not a missing
                // driver: the DLL loaded, but its own path cannot be read, so
                // the directory identity check below could not run at all.
                var error = Marshal.GetLastWin32Error();
                throw new WinDivertInitializationException(
                    $"The loaded WinDivert.dll path could not be read because the native path query failed " +
                    $"({ex.GetType().Name}: {ex.Message}). Driver loading was not attempted.",
                    WinDivertRuntimeInspector.BuildLoadFailureReport(expectedDll, error, ex),
                    ex);
            }

            var actualPath = loaderPath;
            _loadedModulePath = string.IsNullOrWhiteSpace(actualPath) ? expectedDll : actualPath;
            var actualDirectory = Path.GetDirectoryName(_loadedModulePath!);
            if (string.IsNullOrWhiteSpace(actualDirectory))
            {
                throw new WinDivertInitializationException(
                    $"The loader reported an unusable WinDivert.dll path: '{_loadedModulePath}'.",
                    WinDivertRuntimeInspector.BuildLoadFailureReport(expectedDll, 0, null));
            }

            if (!string.Equals(
                    NormalizeDirectory(actualDirectory),
                    NormalizeDirectory(_nativeDirectory!),
                    StringComparison.OrdinalIgnoreCase))
            {
                var report = WinDivertRuntimeInspector.BuildLoadFailureReport(expectedDll, 0, null);
                throw new WinDivertInitializationException(
                    $"The loaded WinDivert.dll is '{_loadedModulePath}', not from the validated directory " +
                    $"'{_nativeDirectory}'. WinDivert searches for {DriverFileName} next to the loaded DLL, " +
                    "so the driver would be resolved from the wrong location.",
                    report);
            }

            return _loadedModulePath;
        }
    }

    public static WinDivertHandle Open(
        string filter,
        WinDivertLayer layer,
        short priority = 0,
        WinDivertOpenFlags flags = WinDivertOpenFlags.None)
    {
        _ = EnsureLoaded();
        var filterBytes = Encoding.ASCII.GetBytes(filter + '\0');
        SetLastError(0);
        var handle = OpenNative(filterBytes, layer, priority, (ulong)flags);
        if (handle == nint.Zero || handle == new nint(-1))
        {
            var error = Marshal.GetLastWin32Error();
            var symbol = WinDivertErrorCatalog.SymbolFor(error);
            var description = WinDivertErrorCatalog.Describe(error);
            var service = WinDivertServiceDiagnostics.Inspect();
            var detail =
                $"native={_loadedModulePath}; nativeDirectory={_nativeDirectory}; " +
                $"driver={Path.Combine(_nativeDirectory ?? string.Empty, DriverFileName)}; " +
                $"service={service.Summary}; elevation={DiagnosticEnvironment.IsElevated}";
            throw new Win32Exception(
                error,
                $"WinDivertOpen failed for layer={layer}, filter='{filter}', flags={flags}: " +
                $"{symbol}: {description} ({detail})");
        }

        return new WinDivertHandle(handle);
    }

    public static bool TryReceive(
        WinDivertHandle handle,
        byte[] packet,
        out int packetLength,
        out WinDivertAddress address,
        out int error)
    {
        packetLength = 0;
        address = default;
        var receiveLength = 0u;
        var success = ReceiveNative(
            handle,
            packet,
            (uint)packet.Length,
            ref receiveLength,
            ref address);
        if (!success)
        {
            error = Marshal.GetLastWin32Error();
            return false;
        }

        packetLength = checked((int)receiveLength);
        error = 0;
        return true;
    }

    public static unsafe bool TrySend(
        WinDivertHandle handle,
        ReadOnlySpan<byte> packet,
        in WinDivertAddress address,
        out int error)
    {
        var sendLength = 0u;
        var localAddress = address;
        bool success;
        fixed (byte* packetPtr = packet)
        {
            success = SendNative(
                handle,
                packetPtr,
                (uint)packet.Length,
                ref sendLength,
                ref localAddress);
        }

        if (!success || sendLength != packet.Length)
        {
            error = Marshal.GetLastWin32Error();
            return false;
        }

        error = 0;
        return true;
    }

    public static void ShutdownReceive(WinDivertHandle handle)
    {
        _ = ShutdownNative(handle, WinDivertShutdown.Receive);
    }

    public static bool TrySetParameter(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        ulong value,
        out int error)
    {
        if (SetParameterNative(handle, parameter, value))
        {
            error = 0;
            return true;
        }

        error = Marshal.GetLastWin32Error();
        return false;
    }

    public static bool TrySetParameter(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        ulong value)
    {
        return TrySetParameter(handle, parameter, value, out _);
    }

    public static bool TryGetParameter(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        out ulong value)
    {
        return TryGetParameter(handle, parameter, out value, out _);
    }

    public static bool TryGetParameter(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        out ulong value,
        out int error)
    {
        if (GetParameterNative(handle, parameter, out value))
        {
            error = 0;
            return true;
        }

        error = Marshal.GetLastWin32Error();
        return false;
    }

    /// <summary>
    /// Compiles a WinDivert filter expression without opening a handle.
    ///
    /// This is the only way to prove a filter string is valid for its layer
    /// before it reaches <see cref="Open"/>, where the same defect would surface
    /// only as a failed relay start on a user machine.
    /// </summary>
    internal static bool TryCompileFilter(
        string filter,
        WinDivertLayer layer,
        out string? errorMessage)
    {
        errorMessage = null;
        _ = EnsureLoaded();
        var filterBytes = Encoding.ASCII.GetBytes(filter + '\0');
        if (CompileFilterNative(
                filterBytes,
                layer,
                nint.Zero,
                0,
                out var errorPointer,
                out var errorPosition))
        {
            // The DLL leaves *errorStr pointing at its own "No error" literal on
            // success, so the return value alone decides the outcome.
            return true;
        }

        errorMessage = DescribeFilterError(errorPointer, errorPosition);
        return false;
    }

    private static string DescribeFilterError(nint errorPointer, uint errorPosition)
    {
        var text = errorPointer != nint.Zero ? Marshal.PtrToStringAnsi(errorPointer) : null;
        if (!string.IsNullOrEmpty(text))
        {
            return $"{text} (pos={errorPosition})";
        }

        return WinDivertErrorCatalog.SymbolFor(Marshal.GetLastWin32Error());
    }

    /// <summary>
    /// Evaluates a filter against one address and packet.
    ///
    /// The layer comes from <paramref name="address"/>: the DLL takes no layer
    /// argument, so the address's own <c>layer</c> field selects the predicates.
    /// For the FLOW layer <paramref name="packet"/> may be empty; an empty span
    /// fixes to a null pointer, which is the documented "no packet" form.
    ///
    /// <paramref name="matched"/> is false both for "the filter did not match"
    /// and "the filter could not be evaluated"; the return value distinguishes
    /// the two so a self test never reports a layout defect as a match failure.
    /// </summary>
    internal static unsafe bool TryEvalFilter(
        string filter,
        ReadOnlySpan<byte> packet,
        in WinDivertAddress address,
        out bool matched,
        out string? errorMessage)
    {
        matched = false;
        if (!TryCompileFilter(filter, address.Layer, out errorMessage))
        {
            return false;
        }

        _ = EnsureLoaded();
        var filterBytes = Encoding.ASCII.GetBytes(filter + '\0');
        var localAddress = address;
        bool result;
        SetLastError(0);
        fixed (byte* packetPointer = packet)
        {
            result = EvalFilterNative(
                filterBytes,
                packetPointer,
                (uint)packet.Length,
                ref localAddress);
        }

        matched = result;
        if (result)
        {
            return true;
        }

        var error = Marshal.GetLastWin32Error();
        if (error == 0)
        {
            // A clean "no match": the predicate was evaluated and was false.
            return true;
        }

        errorMessage = WinDivertErrorCatalog.SymbolFor(error);
        return false;
    }

    private static string? GetModuleFileName(nint module)
    {
        // The export name is explicit. A declaration-derived "Native" suffix
        // would ask the loader for "GetModuleFileNameNative", which kernel32
        // does not export.
        var buffer = new StringBuilder(1024);
        var length = GetModuleFileNameNative(module, buffer, buffer.Capacity);
        return length <= 0 ? null : buffer.ToString(0, length);
    }

    private static nint ResolveDllImport(
        string libraryName,
        Assembly assembly,
        DllImportSearchPath? searchPath)
    {
        if (!string.Equals(libraryName, NativeDllFileName, StringComparison.OrdinalIgnoreCase))
        {
            return nint.Zero;
        }

        lock (Sync)
        {
            if (_nativeDirectory is null)
            {
                return nint.Zero;
            }

            var path = Path.Combine(_nativeDirectory, NativeDllFileName);
            return File.Exists(path) ? NativeLibrary.Load(path, assembly, searchPath) : nint.Zero;
        }
    }

    private static void VerifyNativeAssets(string nativeDirectory)
    {
        VerifyHash(
            Path.Combine(nativeDirectory, NativeDllFileName),
            WinDivertDllSha256);
        VerifyHash(
            Path.Combine(nativeDirectory, DriverFileName),
            WinDivertDriverSha256);
    }

    private static void VerifyHash(string path, string expectedHex)
    {
        if (!File.Exists(path))
        {
            throw new FileNotFoundException(
                $"Required WinDivert native asset is missing: '{path}'. " +
                "ProxiFyre requires both WinDivert.dll and WinDivert64.sys in the native directory.",
                path);
        }

        string actual;
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                FileOptions.SequentialScan);
            actual = Convert.ToHexString(SHA256.HashData(stream));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException(
                $"WinDivert native asset '{path}' could not be read for verification: {ex.Message}",
                ex);
        }

        if (!actual.Equals(expectedHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"WinDivert native asset hash mismatch for '{path}'. " +
                $"Expected {expectedHex}, actual {actual}. " +
                "ProxiFyre only loads the pinned official WinDivert 2.2.2 assets.");
        }
    }

    /// <summary>
    /// Forwarding member kept so <c>Cli</c>, the WPF view models and the self
    /// tests keep referring to the native type as the diagnostic entry point.
    /// The implementation lives in <see cref="WinDivertRuntimeInspector"/>.
    /// </summary>
    internal static WinDivertDiagnosticReport Inspect(string? nativeDirectory, bool probeOpen)
    {
        return WinDivertRuntimeInspector.Inspect(nativeDirectory, probeOpen);
    }

    /// <summary>
    /// Forwarding member; see <see cref="WinDivertRuntimeInspector.ForeignInstanceCheck"/>.
    /// </summary>
    internal static DiagnosticCheck ForeignInstanceCheck(
        WinDivertServiceState service,
        string? resolvedDirectory)
    {
        return WinDivertRuntimeInspector.ForeignInstanceCheck(service, resolvedDirectory);
    }

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertOpen", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    private static extern nint OpenNative(
        byte[] filter,
        WinDivertLayer layer,
        short priority,
        ulong flags);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertRecv", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ReceiveNative(
        WinDivertHandle handle,
        [Out] byte[] packet,
        uint packetLength,
        ref uint receiveLength,
        ref WinDivertAddress address);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSend", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern unsafe bool SendNative(
        WinDivertHandle handle,
        byte* packet,
        uint packetLength,
        ref uint sendLength,
        ref WinDivertAddress address);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertShutdown", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShutdownNative(
        WinDivertHandle handle,
        WinDivertShutdown shutdown);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertSetParam", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetParameterNative(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        ulong value);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertGetParam", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetParameterNative(
        WinDivertHandle handle,
        WinDivertParameter parameter,
        out ulong value);

    // BOOL WinDivertHelperCompileFilter(const char *filter, WINDIVERT_LAYER layer,
    //     char *errorStr, UINT errorStrLen, void **object, UINT *objectLen);
    // The compiled-object out parameters are optional and unused here: this call
    // only validates the expression. The error string is owned by the DLL and must
    // not be freed; on success it points at the literal "No error", so the BOOL
    // return value, never the pointer, decides success.
    [DllImport("WinDivert.dll", EntryPoint = "WinDivertHelperCompileFilter", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CompileFilterNative(
        byte[] filter,
        WinDivertLayer layer,
        nint objectBuffer,
        uint objectBufferLength,
        out nint errorStr,
        out uint errorPos);

    // BOOL WinDivertHelperEvalFilter(const char *filter, const void *packet,
    //     UINT packetLen, const WINDIVERT_ADDRESS *pAddr);
    // There is no layer argument and the packet precedes the address. Both facts
    // were confirmed by calling the bundled 2.2.2 DLL: an address-first or
    // layer-carrying signature returns ERROR_INVALID_PARAMETER for every filter.
    // The FLOW layer accepts a null packet pointer with a zero length.
    [DllImport("WinDivert.dll", EntryPoint = "WinDivertHelperEvalFilter", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern unsafe bool EvalFilterNative(
        byte[] filter,
        byte* packet,
        uint packetLength,
        ref WinDivertAddress address);

    [DllImport("kernel32.dll", EntryPoint = "GetModuleFileNameW", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern int GetModuleFileNameNative(nint module, [Out] StringBuilder filename, int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern void SetLastError(uint errorCode);

    [DllImport("WinDivert.dll", EntryPoint = "WinDivertClose", ExactSpelling = true, CallingConvention = CallingConvention.Cdecl, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseNativeCore(nint handle);

    internal static bool Close(nint handle)
    {
        return CloseNativeCore(handle);
    }
}
