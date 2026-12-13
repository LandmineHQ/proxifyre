using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Read-only Windows Service Control Manager inspection for the WinDivert
/// kernel service. Nothing here creates, modifies or stops a service; it only
/// reports what Windows would use when <c>WinDivertOpen</c> asks the driver to
/// load. Query failures are reported rather than hidden.
/// </summary>
internal static class WinDivertServiceDiagnostics
{
    private const string ServiceName = "windivert";
    private const uint ScManagerEnumerateService = 0x0004;
    private const uint ServiceQueryConfig = 0x0001;
    private const uint ServiceQueryStatus = 0x0004;
    private const int ErrorServiceDoesNotExist = 1060;
    private const uint ServiceStopped = 0x00000001;
    private const uint ServiceStartPending = 0x00000002;
    private const uint ServiceStopPending = 0x00000003;
    private const uint ServiceRunning = 0x00000004;
    private const uint ServiceContinuePending = 0x00000005;
    private const uint ServicePausePending = 0x00000006;
    private const uint ServicePaused = 0x00000007;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatus
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    public static WinDivertServiceState Inspect()
    {
        var manager = OpenSCManagerW(null, null, ScManagerEnumerateService);
        if (manager == nint.Zero)
        {
            var error = Marshal.GetLastWin32Error();
            return new WinDivertServiceState(
                QueryAvailable: false,
                ServicePresent: false,
                ImagePath: null,
                State: null,
                Win32Error: error,
                Error: $"{WinDivertErrorCatalog.SymbolFor(error)}: {new Win32Exception(error).Message}");
        }

        nint service = nint.Zero;
        try
        {
            service = OpenServiceW(
                manager,
                ServiceName,
                ServiceQueryConfig | ServiceQueryStatus);
            if (service == nint.Zero)
            {
                var error = Marshal.GetLastWin32Error();
                if (error == ErrorServiceDoesNotExist)
                {
                    return new WinDivertServiceState(
                        QueryAvailable: true,
                        ServicePresent: false,
                        ImagePath: null,
                        State: null,
                        Win32Error: error,
                        Error: null);
                }

                return new WinDivertServiceState(
                    QueryAvailable: false,
                    ServicePresent: false,
                    ImagePath: null,
                    State: null,
                    Win32Error: error,
                    Error: $"{WinDivertErrorCatalog.SymbolFor(error)}: {new Win32Exception(error).Message}");
            }

            var status = QueryStatus(service, out var statusError);
            var imagePath = QueryImagePath(service, out var configError);
            return new WinDivertServiceState(
                QueryAvailable: true,
                ServicePresent: true,
                ImagePath: imagePath,
                State: status,
                Win32Error: statusError ?? configError,
                Error: status is null && statusError is not null
                    ? new Win32Exception(statusError.Value).Message
                    : null);
        }
        finally
        {
            if (service != nint.Zero)
            {
                _ = CloseServiceHandle(service);
            }

            _ = CloseServiceHandle(manager);
        }
    }

    private static string? QueryStatus(nint service, out int? error)
    {
        error = null;
        var buffer = new byte[Marshal.SizeOf<ServiceStatusProcess>()];
        if (!QueryServiceStatusEx(
                service,
                0,
                buffer,
                (uint)buffer.Length,
                out _))
        {
            error = Marshal.GetLastWin32Error();
            return null;
        }

        var status = MemoryMarshal.Read<ServiceStatusProcess>(buffer);
        return status.CurrentState switch
        {
            ServiceStopped => "stopped",
            ServiceStartPending => "start-pending",
            ServiceStopPending => "stop-pending",
            ServiceRunning => $"running(pid={status.ProcessId})",
            ServiceContinuePending => "continue-pending",
            ServicePausePending => "pause-pending",
            ServicePaused => "paused",
            _ => $"unknown({status.CurrentState})"
        };
    }

    private static string? QueryImagePath(nint service, out int? error)
    {
        error = null;
        _ = QueryServiceConfigW(service, nint.Zero, 0, out var needed);
        if (needed == 0)
        {
            error = Marshal.GetLastWin32Error();
            return null;
        }

        var buffer = Marshal.AllocHGlobal((int)needed);
        try
        {
            if (!QueryServiceConfigW(service, buffer, needed, out _))
            {
                error = Marshal.GetLastWin32Error();
                return null;
            }

            // QUERY_SERVICE_CONFIGW is a fixed header followed by pointers into
            // the same buffer:
            //   DWORD dwServiceType;                    offset 0
            //   DWORD dwStartType;                      offset 4
            //   DWORD dwErrorControl;                   offset 8
            //   LPWSTR lpBinaryPathName;                offset 16 (after two
            //                                           pointer-size alignment
            //                                           padding bytes at 12..15
            //                                           on x64)
            // Only the first three fields are DWORDs. Reading a pointer at offset
            // 8 yields dwErrorControl plus padding, which is why the previous
            // implementation reported "ImagePath is not readable" even though
            // sc.exe could read the same service.
            var binaryPath = Marshal.PtrToStringUni(
                Marshal.ReadIntPtr(buffer, Marshal.OffsetOf<ServiceConfigHeader>(nameof(ServiceConfigHeader.BinaryPathName)).ToInt32()));
            return string.IsNullOrWhiteSpace(binaryPath) ? null : binaryPath;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceConfigHeader
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public nint BinaryPathName;
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenSCManagerW(string? machineName, string? databaseName, uint desiredAccess);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern nint OpenServiceW(nint manager, string serviceName, uint desiredAccess);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceStatusEx(
        nint service,
        int infoLevel,
        byte[] buffer,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryServiceConfigW(
        nint service,
        nint config,
        uint bufferSize,
        out uint bytesNeeded);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseServiceHandle(nint handle);

    public static string DescribePathProblem(string? imagePath)
    {
        var normalized = NormalizeImagePath(imagePath);
        if (normalized is null)
        {
            return "service ImagePath is not readable";
        }

        try
        {
            return System.IO.File.Exists(normalized)
                ? $"service ImagePath exists: {normalized}"
                : $"service ImagePath points to a missing file: {normalized}";
        }
        catch (Exception ex) when (ex is IOException or ArgumentException or NotSupportedException)
        {
            return $"service ImagePath could not be inspected: {ex.Message}";
        }
    }

    /// <summary>
    /// Extracts the driver file path from a raw SCM <c>lpBinaryPathName</c>,
    /// removing the <c>\??\</c> NT prefix, surrounding quotes and any trailing
    /// arguments. Returns null when the value carries no usable path. This is a
    /// pure string operation so a self test can assert it without touching SCM.
    /// </summary>
    public static string? NormalizeImagePath(string? imagePath)
    {
        if (string.IsNullOrWhiteSpace(imagePath))
        {
            return null;
        }

        var normalized = imagePath.Trim();
        if (normalized.StartsWith('"'))
        {
            var end = normalized.IndexOf('"', 1);
            normalized = end > 1 ? normalized[1..end] : normalized[1..];
        }
        else
        {
            var extension = normalized.IndexOf(".sys", StringComparison.OrdinalIgnoreCase);
            if (extension > 0)
            {
                normalized = normalized[..(extension + 4)];
            }
        }

        normalized = StripNtPrefix(normalized);
        return string.IsNullOrWhiteSpace(normalized) ? null : normalized;
    }

    private static string StripNtPrefix(string path)
    {
        // SCM stores kernel driver paths as \??\C:\...; that prefix is not a file
        // system path component and makes File.Exists report a false miss.
        if (path.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return path[4..];
        }

        return path;
    }
}
