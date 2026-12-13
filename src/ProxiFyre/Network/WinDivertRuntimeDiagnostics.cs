using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;

namespace ProxiFyre;

internal enum DiagnosticStatus
{
    Pass,
    Warn,
    Fail,
    Skipped
}

/// <summary>
/// One observable check in the WinDivert bring-up sequence. The code is stable
/// so the UI, log and JSON report can be cross-referenced; <see cref="Remediation"/>
/// is a user-facing next action, not a guess about the failure.
/// </summary>
internal sealed record DiagnosticCheck(
    string Code,
    string Stage,
    DiagnosticStatus Status,
    string Summary,
    string? Detail = null,
    string? Remediation = null,
    int? Win32Error = null,
    string? Win32Symbol = null)
{
    public string StatusText => Status switch
    {
        DiagnosticStatus.Pass => "PASS",
        DiagnosticStatus.Warn => "WARN",
        DiagnosticStatus.Fail => "FAIL",
        _ => "SKIP"
    };
}

internal sealed record NativeAssetInspection(
    string Path,
    bool Exists,
    long Length,
    string? Sha256,
    bool HashMatches,
    string? Error)
{
    public static NativeAssetInspection Inspect(string path, string expectedSha256)
    {
        try
        {
            if (!File.Exists(path))
            {
                return new NativeAssetInspection(path, false, 0, null, false, "file does not exist");
            }

            var info = new FileInfo(path);
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                FileOptions.SequentialScan);
            var hash = Convert.ToHexString(SHA256.HashData(stream));
            var matches = hash.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase);
            return new NativeAssetInspection(path, true, info.Length, hash, matches, null);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return new NativeAssetInspection(path, true, 0, null, false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }
}

/// <summary>
/// Read-only view of the WinDivert kernel service. WinDivert 2.2 registers a
/// demand-start service named "windivert" whose ImagePath points at the
/// WinDivert64.sys that was present when the service was first created. A stale
/// ImagePath is a common cause of a driver that reports "file not found" even
/// though the current package contains the sys file.
/// </summary>
internal sealed record WinDivertServiceState(
    bool QueryAvailable,
    bool ServicePresent,
    string? ImagePath,
    string? State,
    int? Win32Error,
    string? Error)
{
    public string Summary
    {
        get
        {
            if (!QueryAvailable)
            {
                return $"service query unavailable: {Error}";
            }

            if (!ServicePresent)
            {
                return "service not registered (it is created on first WinDivertOpen)";
            }

            return $"service={State} image={ImagePath ?? "unknown"}";
        }
    }
}

internal sealed record WinDivertOpenAttempt(
    string Layer,
    string Filter,
    DiagnosticStatus Status,
    string Summary,
    int? Win32Error = null,
    string? Win32Symbol = null,
    ulong? VersionMajor = null,
    ulong? VersionMinor = null);

internal sealed class WinDivertDiagnosticReport
{
    public WinDivertDiagnosticReport(
        DateTimeOffset timestamp,
        IReadOnlyList<DiagnosticCheck> checks,
        NativeAssetInspection? nativeDll,
        NativeAssetInspection? driverSys,
        WinDivertServiceState service,
        string? loadedModulePath,
        string? resolvedDirectory)
    {
        Timestamp = timestamp;
        Checks = checks;
        NativeDll = nativeDll;
        DriverSys = driverSys;
        Service = service;
        LoadedModulePath = loadedModulePath;
        ResolvedDirectory = resolvedDirectory;
    }

    public DateTimeOffset Timestamp { get; }

    public IReadOnlyList<DiagnosticCheck> Checks { get; }

    public NativeAssetInspection? NativeDll { get; }

    public NativeAssetInspection? DriverSys { get; }

    public WinDivertServiceState Service { get; }

    public string? LoadedModulePath { get; }

    public string? ResolvedDirectory { get; }

    public bool HasFailure => Checks.Any(check => check.Status == DiagnosticStatus.Fail);

    public string PrimaryFailure =>
        Checks.FirstOrDefault(check => check.Status == DiagnosticStatus.Fail)?.Summary
        ?? "no failing check";

    public string ToPlainText()
    {
        var builder = new StringBuilder();
        builder.AppendLine($"ProxiFyre WinDivert diagnostic {Timestamp:yyyy-MM-dd HH:mm:ss zzz}");
        builder.AppendLine($"pid={Environment.ProcessId} arch={RuntimeInformation.ProcessArchitecture} elevated={DiagnosticEnvironment.IsElevated}");
        builder.AppendLine($"resolved directory: {ResolvedDirectory ?? "<none>"}");
        builder.AppendLine($"loaded module: {LoadedModulePath ?? "<not loaded>"}");
        builder.AppendLine($"native dll: {DescribeAsset(NativeDll)}");
        builder.AppendLine($"driver sys: {DescribeAsset(DriverSys)}");
        builder.AppendLine($"service: {Service.Summary}");
        builder.AppendLine();
        foreach (var check in Checks)
        {
            builder.AppendLine($"[{check.StatusText}] {check.Code} ({check.Stage}) {check.Summary}");
            if (!string.IsNullOrWhiteSpace(check.Detail))
            {
                builder.AppendLine($"        detail: {check.Detail}");
            }

            if (!string.IsNullOrWhiteSpace(check.Remediation))
            {
                builder.AppendLine($"        next: {check.Remediation}");
            }
        }

        return builder.ToString();
    }

    private static string DescribeAsset(NativeAssetInspection? asset)
    {
        if (asset is null)
        {
            return "<not inspected>";
        }

        return asset.Exists
            ? $"{asset.Path} ({asset.Length} bytes, sha256={asset.Sha256 ?? "unreadable"}, hashMatch={asset.HashMatches})"
            : $"{asset.Path} (missing)";
    }

    /// <summary>
    /// Explicit JSON writer so the report stays NativeAOT-friendly and does not
    /// require reflection-based serialization.
    /// </summary>
    public string ToJson()
    {
        var builder = new StringBuilder();
        builder.Append('{');
        AppendJson(builder, "timestamp", Timestamp.ToString("O"));
        builder.Append(',');
        AppendJson(builder, "processId", Environment.ProcessId);
        builder.Append(',');
        AppendJson(builder, "architecture", RuntimeInformation.ProcessArchitecture.ToString());
        builder.Append(',');
        AppendJson(builder, "elevated", DiagnosticEnvironment.IsElevated);
        builder.Append(',');
        AppendJson(builder, "resolvedDirectory", ResolvedDirectory);
        builder.Append(',');
        AppendJson(builder, "loadedModulePath", LoadedModulePath);
        builder.Append(',');
        builder.Append("\"nativeDll\":");
        AppendAsset(builder, NativeDll);
        builder.Append(',');
        builder.Append("\"driverSys\":");
        AppendAsset(builder, DriverSys);
        builder.Append(',');
        builder.Append("\"service\":{");
        AppendJson(builder, "queryAvailable", Service.QueryAvailable);
        builder.Append(',');
        AppendJson(builder, "present", Service.ServicePresent);
        builder.Append(',');
        AppendJson(builder, "state", Service.State);
        builder.Append(',');
        AppendJson(builder, "imagePath", Service.ImagePath);
        builder.Append(',');
        AppendJson(builder, "error", Service.Error);
        builder.Append('}');
        builder.Append(',');
        builder.Append("\"checks\":[");
        for (var index = 0; index < Checks.Count; index++)
        {
            if (index > 0)
            {
                builder.Append(',');
            }

            var check = Checks[index];
            builder.Append('{');
            AppendJson(builder, "code", check.Code);
            builder.Append(',');
            AppendJson(builder, "stage", check.Stage);
            builder.Append(',');
            AppendJson(builder, "status", check.StatusText);
            builder.Append(',');
            AppendJson(builder, "summary", check.Summary);
            builder.Append(',');
            AppendJson(builder, "detail", check.Detail);
            builder.Append(',');
            AppendJson(builder, "remediation", check.Remediation);
            builder.Append(',');
            builder.Append("\"win32\":");
            builder.Append(check.Win32Error?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "null");
            builder.Append(',');
            AppendJson(builder, "win32Symbol", check.Win32Symbol);
            builder.Append('}');
        }

        builder.Append("]}");
        return builder.ToString();
    }

    private static void AppendAsset(StringBuilder builder, NativeAssetInspection? asset)
    {
        if (asset is null)
        {
            builder.Append("null");
            return;
        }

        builder.Append('{');
        AppendJson(builder, "path", asset.Path);
        builder.Append(',');
        AppendJson(builder, "exists", asset.Exists);
        builder.Append(',');
        builder.Append("\"length\":");
        builder.Append(asset.Length.ToString(System.Globalization.CultureInfo.InvariantCulture));
        builder.Append(',');
        AppendJson(builder, "sha256", asset.Sha256);
        builder.Append(',');
        AppendJson(builder, "hashMatches", asset.HashMatches);
        builder.Append(',');
        AppendJson(builder, "error", asset.Error);
        builder.Append('}');
    }

    private static void AppendJson(StringBuilder builder, string name, string? value)
    {
        builder.Append('"').Append(name).Append("\":");
        if (value is null)
        {
            builder.Append("null");
            return;
        }

        builder.Append('"');
        foreach (var character in value)
        {
            switch (character)
            {
                case '"':
                    builder.Append("\\\"");
                    break;
                case '\\':
                    builder.Append("\\\\");
                    break;
                case '\n':
                    builder.Append("\\n");
                    break;
                case '\r':
                    builder.Append("\\r");
                    break;
                case '\t':
                    builder.Append("\\t");
                    break;
                default:
                    if (character < ' ')
                    {
                        builder.Append("\\u").Append(((int)character).ToString("x4", System.Globalization.CultureInfo.InvariantCulture));
                    }
                    else
                    {
                        builder.Append(character);
                    }

                    break;
            }
        }

        builder.Append('"');
    }

    private static void AppendJson(StringBuilder builder, string name, bool value)
    {
        builder.Append('"').Append(name).Append("\":").Append(value ? "true" : "false");
    }

    private static void AppendJson(StringBuilder builder, string name, int value)
    {
        builder.Append('"').Append(name).Append("\":")
            .Append(value.ToString(System.Globalization.CultureInfo.InvariantCulture));
    }
}

internal static class DiagnosticEnvironment
{
    public static bool IsElevated
    {
        get
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or InvalidOperationException)
            {
                return false;
            }
        }
    }
}

/// <summary>
/// Maps Win32 codes that WinDivert surfaces through <c>GetLastError</c> to a
/// stable symbol and a remediation hint. The hint is intentionally descriptive:
/// the same code (notably 2) can mean a missing DLL, a missing sys file, or a
/// stale service ImagePath, so the caller combines it with the asset and
/// service checks before telling the user what happened.
/// </summary>
internal static class WinDivertErrorCatalog
{
    public const int ErrorFileNotFound = 2;
    public const int ErrorPathNotFound = 3;
    public const int ErrorAccessDenied = 5;
    public const int ErrorInvalidHandle = 6;
    public const int ErrorNotEnoughMemory = 8;
    public const int ErrorInvalidParameter = 87;
    public const int ErrorInvalidName = 123;
    public const int ErrorBadPathname = 161;
    public const int ErrorAlreadyExists = 183;
    public const int ErrorFilenameExcedRange = 206;
    public const int ErrorServiceDoesNotExist = 1060;
    public const int ErrorServiceExists = 1073;
    public const int ErrorServiceDisabled = 1058;
    public const int ErrorDriverFailedPriorUnload = 1075;
    public const int ErrorInvalidImageHash = 577;
    public const int ErrorProcessAborted = 1067;
    public const int ErrorDriverBlocked = 1275;
    public const int ErrorCodeIntegrity = unchecked((int)0x800B010C);
    public const int ErrorOperationAborted = 995;
    public const int ErrorNoData = 232;

    public static string SymbolFor(int error) => error switch
    {
        ErrorFileNotFound => "ERROR_FILE_NOT_FOUND",
        ErrorPathNotFound => "ERROR_PATH_NOT_FOUND",
        ErrorAccessDenied => "ERROR_ACCESS_DENIED",
        ErrorInvalidHandle => "ERROR_INVALID_HANDLE",
        ErrorNotEnoughMemory => "ERROR_NOT_ENOUGH_MEMORY",
        ErrorInvalidParameter => "ERROR_INVALID_PARAMETER",
        ErrorInvalidName => "ERROR_INVALID_NAME",
        ErrorBadPathname => "ERROR_BAD_PATHNAME",
        ErrorAlreadyExists => "ERROR_ALREADY_EXISTS",
        ErrorFilenameExcedRange => "ERROR_FILENAME_EXCED_RANGE",
        ErrorServiceDoesNotExist => "ERROR_SERVICE_DOES_NOT_EXIST",
        ErrorServiceExists => "ERROR_SERVICE_EXISTS",
        ErrorServiceDisabled => "ERROR_SERVICE_DISABLED",
        ErrorInvalidImageHash => "ERROR_INVALID_IMAGE_HASH",
        ErrorDriverBlocked => "ERROR_DRIVER_BLOCKED",
        ErrorCodeIntegrity => "STATUS_INVALID_IMAGE_HASH (0x800B0109 code integrity)",
        ErrorOperationAborted => "ERROR_OPERATION_ABORTED",
        ErrorNoData => "ERROR_NO_DATA",
        _ => $"Win32 {error}"
    };

    public static string Describe(int error) => error switch
    {
        ErrorFileNotFound =>
            "The driver service could not start because a file required by it was not found. " +
            "This can be the published WinDivert64.sys, or a stale service ImagePath left by an older install.",
        ErrorPathNotFound => "A path component of the driver file no longer exists.",
        ErrorAccessDenied =>
            "Access was denied. Opening the WinDivert driver requires an elevated process and a policy that allows the driver.",
        ErrorInvalidParameter => "The filter, layer, priority or flags were rejected by WinDivertOpen.",
        ErrorAlreadyExists => "A conflicting WinDivert handle with the same filter and priority is already open.",
        ErrorInvalidImageHash =>
            "Windows rejected the driver image hash. Code Integrity, HVCI or an endpoint protection product may be blocking WinDivert64.sys, " +
            "or the deployed driver does not match the WinDivert version.",
        ErrorDriverBlocked =>
            "The driver is blocked by Windows or a security product.",
        ErrorServiceDoesNotExist =>
            "The WinDivert service is not registered and NO_INSTALL was requested.",
        ErrorServiceDisabled =>
            "The WinDivert service exists but is disabled.",
        ErrorCodeIntegrity =>
            "Code Integrity rejected the driver image. Check the CodeIntegrity event log and the deployed driver signature.",
        ErrorOperationAborted => "The operation was aborted because the handle is closing.",
        ErrorNoData => "No packet data is currently available.",
        _ => "WinDivert reported an error."
    };

    public static string? RemediationFor(int error) => error switch
    {
        ErrorFileNotFound =>
            "Verify that WinDivert.dll and WinDivert64.sys are deployed next to the loaded native DLL, then check the windivert service ImagePath " +
            "with the built-in diagnostic. Do not copy the driver into system directories.",
        ErrorPathNotFound =>
            "The service points at a path that no longer exists. Re-open WinDivert from the current package so the service is recreated, " +
            "or remove the stale service manually after confirming no other product depends on it.",
        ErrorAccessDenied => "Start ProxiFyre elevated and confirm that no security policy blocks the driver.",
        ErrorInvalidImageHash =>
            "Use the official WinDivert 2.2.2 DLL and signed driver, and review CodeIntegrity/HVCI or endpoint protection policy.",
        ErrorDriverBlocked => "Review Windows security policy and the endpoint protection product's driver rules.",
        ErrorCodeIntegrity => "Inspect CodeIntegrity operational events and the deployed driver signature.",
        _ => null
    };
}
