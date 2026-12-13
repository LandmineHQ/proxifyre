using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;

namespace ProxiFyre;

/// <summary>
/// Non-destructive inspection of the WinDivert deployment: assets, driver
/// service, loader identity and an optional handle probe.
///
/// This lives beside <see cref="WinDivertNative"/> rather than inside it because
/// the two have different jobs. <see cref="WinDivertNative"/> is the P/Invoke
/// boundary and must stay small enough to audit for ABI correctness; this class
/// is the diagnostic narrative the UI and CLI present, and it never changes
/// driver state, service state or the registry.
/// </summary>
internal static class WinDivertRuntimeInspector
{
    // WinDivert's own driver lookup uses GetModuleFileName with a MAX_PATH
    // buffer. Keeping the resolved directory below this bound avoids a silent
    // truncation that would make the driver look missing.
    internal const int MaxNativePathLength = 248;

    /// <summary>
    /// Runs every non-destructive check available from this process.
    /// </summary>
    internal static WinDivertDiagnosticReport Inspect(string? nativeDirectory, bool probeOpen)
    {
        var checks = new List<DiagnosticCheck>();
        string? resolvedDirectory = null;
        NativeAssetInspection? dll = null;
        NativeAssetInspection? sys = null;

        checks.Add(new DiagnosticCheck(
            "runtime.elevation",
            "runtime",
            DiagnosticEnvironment.IsElevated ? DiagnosticStatus.Pass : DiagnosticStatus.Warn,
            DiagnosticEnvironment.IsElevated
                ? "Process is elevated."
                : "Process is not elevated; opening the WinDivert driver will fail with access denied.",
            Remediation: DiagnosticEnvironment.IsElevated
                ? null
                : "Restart ProxiFyre as Administrator before starting the relay."));

        checks.Add(new DiagnosticCheck(
            "runtime.architecture",
            "runtime",
            Environment.Is64BitProcess ? DiagnosticStatus.Pass : DiagnosticStatus.Fail,
            $"Process architecture={RuntimeInformation.ProcessArchitecture}, OS={RuntimeInformation.OSDescription}",
            Remediation: Environment.Is64BitProcess
                ? null
                : "Use the x64 build of ProxiFyre and the x64 WinDivert driver."));

        try
        {
            resolvedDirectory = WinDivertNative.ResolveNativeDirectory(nativeDirectory);
            checks.Add(new DiagnosticCheck(
                "assets.directory",
                "assets",
                resolvedDirectory.Length < MaxNativePathLength ? DiagnosticStatus.Pass : DiagnosticStatus.Fail,
                $"Native asset directory: {resolvedDirectory}",
                Detail: $"length={resolvedDirectory.Length}, WinDivert lookup limit={MaxNativePathLength}",
                Remediation: resolvedDirectory.Length < MaxNativePathLength
                    ? null
                    : "Move ProxiFyre to a shorter installation path; WinDivert uses a fixed-length path buffer for its driver lookup."));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            checks.Add(new DiagnosticCheck(
                "assets.directory",
                "assets",
                DiagnosticStatus.Fail,
                $"Native asset directory could not be resolved: {ex.Message}",
                Remediation: "Rebuild or reinstall ProxiFyre so WinDivert.dll is published next to ProxiFyre.exe."));
        }

        var directoryMatches = true;
        if (resolvedDirectory is not null)
        {
            var loadedDirectory = WinDivertNative.NativeDirectory;
            if (loadedDirectory is not null
                && !string.Equals(
                    Path.GetFullPath(loadedDirectory),
                    Path.GetFullPath(resolvedDirectory),
                    StringComparison.OrdinalIgnoreCase))
            {
                checks.Add(new DiagnosticCheck(
                    "native.directory-match",
                    "driver",
                    DiagnosticStatus.Fail,
                    $"This process already loaded WinDivert.dll from '{loadedDirectory}', which differs from the inspected directory '{resolvedDirectory}'.",
                    Detail: $"loaded={WinDivertNative.LoadedModulePath ?? loadedDirectory}, requested={resolvedDirectory}",
                    Remediation: "Restart ProxiFyre so the new native directory is used; a process cannot switch WinDivert.dll after it has been loaded."));
                directoryMatches = false;
            }
        }

        if (resolvedDirectory is not null)
        {
            dll = NativeAssetInspection.Inspect(
                Path.Combine(resolvedDirectory, WinDivertNative.NativeDllFileName),
                WinDivertNative.WinDivertDllSha256);
            sys = NativeAssetInspection.Inspect(
                Path.Combine(resolvedDirectory, WinDivertNative.DriverFileName),
                WinDivertNative.WinDivertDriverSha256);

            checks.Add(AssetCheck("assets.windivert-dll", dll, WinDivertNative.NativeDllFileName));
            checks.Add(AssetCheck("assets.windivert-sys", sys, WinDivertNative.DriverFileName));
        }

        var service = WinDivertServiceDiagnostics.Inspect();
        checks.Add(new DiagnosticCheck(
            "driver.service",
            "driver",
            !service.QueryAvailable
                ? DiagnosticStatus.Warn
                : service.ServicePresent ? DiagnosticStatus.Pass : DiagnosticStatus.Warn,
            service.Summary,
            Detail: service.ServicePresent
                ? WinDivertServiceDiagnostics.DescribePathProblem(service.ImagePath)
                : null,
            Remediation: service.QueryAvailable && service.ServicePresent
                ? WinDivertServiceDiagnostics.DescribePathProblem(service.ImagePath).Contains(
                    "missing",
                    StringComparison.OrdinalIgnoreCase)
                    ? "The registered service points at a missing driver. Restart the relay from a valid package path to recreate the service, " +
                      "or remove the stale service after confirming no other product uses it."
                    : null
                : service.QueryAvailable
                    ? null
                    : "Run the diagnostic elevated to query the WinDivert service state.",
            Win32Error: service.Win32Error,
            Win32Symbol: service.Win32Error is { } code ? WinDivertErrorCatalog.SymbolFor(code) : null));

        checks.Add(ForeignInstanceCheck(service, resolvedDirectory));

        string? loadedModule = null;
        if (directoryMatches
            && dll is { Exists: true, HashMatches: true }
            && sys is { Exists: true, HashMatches: true })
        {
            try
            {
                loadedModule = WinDivertNative.EnsureLoaded(resolvedDirectory);
                checks.Add(new DiagnosticCheck(
                    "native.load",
                    "driver",
                    DiagnosticStatus.Pass,
                    $"WinDivert.dll loaded from {loadedModule}",
                    Detail: $"loader-reported directory={Path.GetDirectoryName(loadedModule)}"));
            }
            catch (Exception ex) when (ex is WinDivertInitializationException
                or DllNotFoundException
                or BadImageFormatException
                or EntryPointNotFoundException
                or MarshalDirectiveException)
            {
                checks.Add(new DiagnosticCheck(
                    "native.load",
                    "driver",
                    DiagnosticStatus.Fail,
                    $"WinDivert.dll could not be loaded from the validated directory: {ex.Message}",
                    Detail: ex.ToString(),
                    Remediation: "Check the deployment layout and whether another WinDivert.dll is already loaded in this process."));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                checks.Add(new DiagnosticCheck(
                    "native.load",
                    "driver",
                    DiagnosticStatus.Fail,
                    $"WinDivert.dll access failed: {ex.Message}",
                    Detail: ex.ToString(),
                    Remediation: "Verify file permissions and that no security product is blocking the DLL."));
            }
        }
        else
        {
            checks.Add(new DiagnosticCheck(
                "native.load",
                "driver",
                DiagnosticStatus.Skipped,
                "Native load skipped because an asset is missing or its hash does not match."));
        }

        if (probeOpen && loadedModule is not null)
        {
            checks.Add(ProbeOpen(
                WinDivertProfile.NetworkLayerName,
                WinDivertProfile.NetworkCaptureFilter,
                WinDivertLayer.Network,
                WinDivertOpenFlags.Fragments));
            checks.Add(ProbeOpen(
                WinDivertProfile.FlowLayerName,
                WinDivertProfile.FlowCaptureFilter,
                WinDivertLayer.Flow,
                WinDivertOpenFlags.Sniff | WinDivertOpenFlags.ReceiveOnly));
        }
        else if (probeOpen)
        {
            checks.Add(new DiagnosticCheck(
                "driver.open",
                "driver",
                DiagnosticStatus.Skipped,
                "Handle probe skipped because the native library is not loaded.",
                Remediation: "Resolve the native asset checks first."));
        }

        return new WinDivertDiagnosticReport(
            DateTimeOffset.Now,
            checks,
            dll,
            sys,
            service,
            loadedModule ?? WinDivertNative.LoadedModulePath,
            resolvedDirectory);
    }

    /// <summary>
    /// Detects a WinDivert kernel service that is already running from a
    /// different directory than the package this process inspected. WinDivert 2.2
    /// registers one machine-wide service; a running instance loaded by another
    /// product keeps that service bound to its own WinDivert64.sys, so this
    /// package cannot assume its own driver is the one currently filtering
    /// traffic. The check is deliberately a warning: it is evidence of possible
    /// interference, not proof that this relay cannot open a handle.
    /// </summary>
    internal static DiagnosticCheck ForeignInstanceCheck(
        WinDivertServiceState service,
        string? resolvedDirectory)
    {
        const string code = "driver.service-foreign-instance";
        if (!service.QueryAvailable)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Skipped,
                "Service ownership was not inspected because the service query is unavailable.");
        }

        if (!service.ServicePresent)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Skipped,
                "No WinDivert service is registered yet, so no instance can already own it.");
        }

        var running = service.State?.Contains("running", StringComparison.OrdinalIgnoreCase) == true;
        if (!running)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Skipped,
                $"The registered WinDivert service is not running (state={service.State ?? "unknown"}).");
        }

        var imagePath = WinDivertServiceDiagnostics.NormalizeImagePath(service.ImagePath);
        if (imagePath is null)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Warn,
                "The WinDivert service is running but its ImagePath could not be read, so the active driver file is unknown.",
                Remediation: "Run the diagnostic elevated and compare the service ImagePath with the deployed WinDivert64.sys before assuming this package owns the running driver.");
        }

        if (resolvedDirectory is null)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Skipped,
                $"A WinDivert service is running from '{imagePath}', but this package's native directory is unknown.",
                Detail: $"running ImagePath={imagePath}");
        }

        var expected = Path.GetFullPath(Path.Combine(resolvedDirectory, WinDivertNative.DriverFileName));
        string actual;
        try
        {
            actual = Path.GetFullPath(imagePath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Warn,
                $"A WinDivert service is running and its ImagePath could not be normalized: {ex.Message}",
                Detail: $"running ImagePath={imagePath}");
        }

        if (string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
        {
            return new DiagnosticCheck(
                code,
                "driver",
                DiagnosticStatus.Pass,
                "The running WinDivert service uses this package's driver.",
                Detail: $"ImagePath={actual}");
        }

        return new DiagnosticCheck(
            code,
            "driver",
            DiagnosticStatus.Warn,
            $"A WinDivert service is already running from another location: {actual}",
            Detail: $"running ImagePath={actual}, this package expects={expected}, service state={service.State}",
            Remediation:
                "WinDivert registers one machine-wide service. Another product that has already loaded WinDivert64.sys keeps the service bound to its own driver, " +
                "which can interfere with packet capture and loopback delivery. Exit that product and rerun the diagnostic instead of replacing, resigning or " +
                "stopping the driver here. This warning does not prove that the other product is blocking traffic.");
    }

    private static DiagnosticCheck ProbeOpen(
        string layerName,
        string filter,
        WinDivertLayer layer,
        WinDivertOpenFlags flags)
    {
        try
        {
            using var handle = WinDivertNative.Open(filter, layer, priority: 0, flags);
            _ = WinDivertNative.TryGetParameter(handle, WinDivertParameter.VersionMajor, out var major, out _);
            _ = WinDivertNative.TryGetParameter(handle, WinDivertParameter.VersionMinor, out var minor, out _);
            return new DiagnosticCheck(
                $"driver.open.{layerName}",
                "driver",
                DiagnosticStatus.Pass,
                $"Opened {layerName} handle; driver version={major}.{minor}.",
                Detail: $"filter='{filter}', flags={flags}");
        }
        catch (Win32Exception ex)
        {
            return new DiagnosticCheck(
                $"driver.open.{layerName}",
                "driver",
                DiagnosticStatus.Fail,
                $"Could not open the {layerName} handle: {ex.Message}",
                Detail: ex.ToString(),
                Remediation: WinDivertErrorCatalog.RemediationFor(ex.NativeErrorCode),
                Win32Error: ex.NativeErrorCode,
                Win32Symbol: WinDivertErrorCatalog.SymbolFor(ex.NativeErrorCode));
        }
        catch (Exception ex) when (ex is WinDivertInitializationException or InvalidOperationException or EntryPointNotFoundException)
        {
            return new DiagnosticCheck(
                $"driver.open.{layerName}",
                "driver",
                DiagnosticStatus.Fail,
                $"Could not open the {layerName} handle: {ex.Message}",
                Detail: ex.ToString(),
                Remediation: "Resolve the native asset checks first.");
        }
    }

    private static DiagnosticCheck AssetCheck(
        string code,
        NativeAssetInspection asset,
        string displayName)
    {
        if (!asset.Exists)
        {
            return new DiagnosticCheck(
                code,
                "assets",
                DiagnosticStatus.Fail,
                $"{displayName} is missing: {asset.Path}",
                Remediation: "Rebuild or reinstall ProxiFyre so the native assets are published together; do not copy the driver from an unrelated install.");
        }

        if (asset.Error is not null)
        {
            return new DiagnosticCheck(
                code,
                "assets",
                DiagnosticStatus.Fail,
                $"{displayName} could not be read: {asset.Error}",
                Detail: asset.Path,
                Remediation: "Check file permissions and whether a security product is locking the file.");
        }

        if (!asset.HashMatches)
        {
            return new DiagnosticCheck(
                code,
                "assets",
                DiagnosticStatus.Fail,
                $"{displayName} does not match the pinned WinDivert 2.2.2 hash.",
                Detail: $"path={asset.Path}, sha256={asset.Sha256}",
                Remediation: "Replace the file with the official WinDivert 2.2.2 asset. ProxiFyre will not load an unverified driver.");
        }

        return new DiagnosticCheck(
            code,
            "assets",
            DiagnosticStatus.Pass,
            $"{displayName} verified ({asset.Length} bytes).",
            Detail: asset.Path);
    }

    /// <summary>
    /// Builds the failure report used when the DLL cannot be loaded at all. It
    /// is intentionally independent of a successfully resolved directory: the
    /// caller may have failed before the directory was known good.
    /// </summary>
    internal static WinDivertDiagnosticReport BuildLoadFailureReport(
        string expectedDll,
        int error,
        Exception? exception)
    {
        var checks = new List<DiagnosticCheck>
        {
            new(
                "native.load",
                "driver",
                DiagnosticStatus.Fail,
                $"WinDivert.dll could not be loaded from '{expectedDll}'.",
                Detail: exception?.ToString(),
                Remediation: WinDivertErrorCatalog.RemediationFor(error) ??
                    "Verify the native asset layout and that the process architecture matches the DLL.",
                Win32Error: error,
                Win32Symbol: WinDivertErrorCatalog.SymbolFor(error))
        };
        return new WinDivertDiagnosticReport(
            DateTimeOffset.Now,
            checks,
            NativeAssetInspection.Inspect(expectedDll, WinDivertNative.WinDivertDllSha256),
            null,
            WinDivertServiceDiagnostics.Inspect(),
            null,
            Path.GetDirectoryName(expectedDll));
    }
}
