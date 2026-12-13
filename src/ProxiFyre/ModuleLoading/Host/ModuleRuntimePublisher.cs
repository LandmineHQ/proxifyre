using System.IO;
using System.Security.Cryptography;

namespace ProxiFyre;

/// <summary>
/// Stages the NativeAOT module and the pinned WinDivert runtime into a
/// content-addressed directory beside the UI executable. Every file that leaves
/// this type has been hash-verified, and every failure is reported with the
/// source and destination paths so a missing-driver report is actionable
/// instead of a bare "file not found".
/// </summary>
internal static class ModuleRuntimePublisher
{
    private const long CleanupWarningIntervalMs = 60_000;
    private const int MaxCleanupWarningEntries = 64;
    private static readonly Dictionary<string, long> CleanupWarningTimes = new(StringComparer.OrdinalIgnoreCase);

    public static string PrepareRuntimeModuleDll(string dllName, Action<string>? warningLog = null)
    {
        var nativeDll = FindNativeModuleDll(dllName, warningLog);
        var configuration = GetConfigurationName(nativeDll);
        var runtimeDirectory = Path.Combine(AppContext.BaseDirectory, "runtime", configuration);
        return PrepareRuntimeCopy(nativeDll, runtimeDirectory, dllName, warningLog);
    }

    public static string PrepareNativeRuntime(string runtimeDirectory, Action<string>? warningLog = null)
    {
        Directory.CreateDirectory(runtimeDirectory);
        PublishNativeAsset(runtimeDirectory, "WinDivert.dll", WinDivertNative.WinDivertDllSha256, warningLog);
        PublishNativeAsset(runtimeDirectory, "WinDivert64.sys", WinDivertNative.WinDivertDriverSha256, warningLog);
        return runtimeDirectory;
    }

    public static string GetNativeDirectoryFor(string runtimeDllPath)
    {
        return Path.GetDirectoryName(runtimeDllPath)
            ?? throw new InvalidOperationException($"Runtime module path has no directory: {runtimeDllPath}");
    }

    /// <summary>
    /// Stage one pinned WinDivert asset into the runtime directory. The source
    /// and the published copy are both verified against the pinned SHA-256
    /// before the file is announced. Publication uses a temporary file followed
    /// by an atomic move so a crashed copy can never leave a truncated driver
    /// that WinDivert would later fail to start with a misleading error.
    /// </summary>
    private static void PublishNativeAsset(
        string runtimeDirectory,
        string fileName,
        string expectedSha256,
        Action<string>? warningLog)
    {
        var source = Path.Combine(AppContext.BaseDirectory, fileName);
        if (!File.Exists(source))
        {
            throw new FileNotFoundException(
                $"Required WinDivert runtime file was not published: {source}. " +
                "The relay cannot start without both WinDivert.dll and WinDivert64.sys in the application directory.",
                source);
        }

        var sourceHashHex = ComputeFileHashHex(source, fileName);
        if (!sourceHashHex.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidDataException(
                $"Published {fileName} does not match the pinned WinDivert 2.2.2 hash. " +
                $"Expected {expectedSha256}, actual {sourceHashHex}. Source: {source}");
        }

        var destination = Path.Combine(runtimeDirectory, fileName);
        if (FileMatchesHash(destination, expectedSha256))
        {
            return;
        }

        var temporary = Path.Combine(
            runtimeDirectory,
            $".{fileName}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp");
        try
        {
            try
            {
                File.Copy(source, temporary, overwrite: false);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new IOException(
                    $"Could not stage {fileName} from '{source}' into '{temporary}': {ex.Message}",
                    ex);
            }

            var stagedHash = ComputeFileHashHex(temporary, fileName);
            if (!stagedHash.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    $"Staged {fileName} changed while copying. Expected {expectedSha256}, actual {stagedHash}. " +
                    $"Source: {source}");
            }

            try
            {
                File.Move(temporary, destination, overwrite: true);
            }
            catch (IOException) when (FileMatchesHash(destination, expectedSha256))
            {
                // Another ProxiFyre instance published the same content first.
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                throw new IOException(
                    $"Could not publish {fileName} to '{destination}'. The file may be locked by a running module or " +
                    $"blocked by permissions. Source: '{source}'. {ex.Message}",
                    ex);
            }
        }
        finally
        {
            TryDeleteFile(temporary, warningLog);
        }

        if (!FileMatchesHash(destination, expectedSha256))
        {
            throw new IOException(
                $"Published {fileName} at '{destination}' does not match the pinned WinDivert 2.2.2 hash after the copy.");
        }
    }

    private static string ComputeFileHashHex(string path, string fileName)
    {
        try
        {
            return Convert.ToHexString(ComputeFileHash(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new IOException(
                $"{fileName} could not be read for verification at '{path}': {ex.Message}",
                ex);
        }
    }

    public static string PrepareRuntimeCopy(
        string sourceDll,
        string runtimeDirectory,
        string dllName,
        Action<string>? warningLog = null)
    {
        Directory.CreateDirectory(runtimeDirectory);

        var sourceHash = ComputeFileHash(sourceDll);
        var hashText = Convert.ToHexString(sourceHash);
        var baseName = Path.GetFileNameWithoutExtension(dllName);
        var runtimeDll = Path.Combine(runtimeDirectory, $"{baseName}.{hashText}.dll");

        if (!FileMatchesHash(runtimeDll, sourceHash))
        {
            try
            {
                File.Delete(runtimeDll);
            }
            catch (IOException) when (FileMatchesHash(runtimeDll, sourceHash))
            {
                // Another ProxiFyre instance already published and loaded this content.
            }
        }

        if (!FileMatchesHash(runtimeDll, sourceHash))
        {
            var temporaryDll = Path.Combine(
                runtimeDirectory,
                $".{baseName}.{hashText}.{Environment.ProcessId}.{Guid.NewGuid():N}.tmp");
            try
            {
                File.Copy(sourceDll, temporaryDll, overwrite: false);
                if (!ComputeFileHash(temporaryDll).AsSpan().SequenceEqual(sourceHash))
                {
                    throw new IOException($"AOT module changed while copying: {sourceDll}");
                }

                try
                {
                    File.Move(temporaryDll, runtimeDll, overwrite: false);
                }
                catch (IOException) when (FileMatchesHash(runtimeDll, sourceHash))
                {
                    // Another ProxiFyre instance published the same content first.
                }
            }
            finally
            {
                TryDeleteFile(temporaryDll, warningLog);
            }
        }

        CleanupRuntimeCopies(runtimeDirectory, baseName, runtimeDll, warningLog);
        return runtimeDll;
    }

    private static byte[] ComputeFileHash(string path)
    {
        using var stream = new FileStream(
            path,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read | FileShare.Delete,
            bufferSize: 4096,
            FileOptions.SequentialScan);
        return SHA256.HashData(stream);
    }

    private static bool FileMatchesHash(string path, string expectedHashHex)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            return ComputeFileHashHex(path, Path.GetFileName(path))
                .Equals(expectedHashHex, StringComparison.OrdinalIgnoreCase);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static bool FileMatchesHash(string path, ReadOnlySpan<byte> expectedHash)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            return ComputeFileHash(path).AsSpan().SequenceEqual(expectedHash);
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }

    private static void CleanupRuntimeCopies(
        string runtimeDirectory,
        string baseName,
        string currentDll,
        Action<string>? warningLog)
    {
        foreach (var candidate in Directory.EnumerateFiles(runtimeDirectory, $"{baseName}*.dll"))
        {
            if (string.Equals(candidate, currentDll, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            TryDeleteFile(candidate, warningLog);
        }

        var staleTemporaryCutoff = DateTime.UtcNow - TimeSpan.FromHours(1);
        foreach (var candidate in Directory.EnumerateFiles(runtimeDirectory, $".{baseName}.*.tmp"))
        {
            try
            {
                if (File.GetLastWriteTimeUtc(candidate) < staleTemporaryCutoff)
                {
                    TryDeleteFile(candidate, warningLog);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                ReportCleanupFailure(candidate, "read the last-write time of", ex, warningLog);
            }
        }
    }

    /// <summary>
    /// Deletes a staging or superseded runtime file. A failure is normal while a
    /// module image is loaded, but it is still reported (rate limited per path)
    /// so a persistently undeletable file cannot hide behind a silent catch.
    /// </summary>
    private static void TryDeleteFile(string path, Action<string>? warningLog = null)
    {
        try
        {
            File.Delete(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ReportCleanupFailure(path, "delete", ex, warningLog);
        }
    }

    private static void ReportCleanupFailure(
        string path,
        string operation,
        Exception exception,
        Action<string>? warningLog)
    {
        if (warningLog is null || !ShouldReportCleanupFailure(path))
        {
            return;
        }

        warningLog(
            $"Could not {operation} runtime file '{path}': {exception.GetType().Name}: {exception.Message}. " +
            "A loaded module image stays locked until the target process exits; leftovers are retried on the next load.");
    }

    private static bool ShouldReportCleanupFailure(string path)
    {
        var now = Environment.TickCount64;
        lock (CleanupWarningTimes)
        {
            if (CleanupWarningTimes.TryGetValue(path, out var lastReported)
                && now - lastReported < CleanupWarningIntervalMs)
            {
                return false;
            }

            if (CleanupWarningTimes.Count >= MaxCleanupWarningEntries)
            {
                CleanupWarningTimes.Clear();
            }

            CleanupWarningTimes[path] = now;
            return true;
        }
    }

    private static string FindNativeModuleDll(string dllName, Action<string>? warningLog)
    {
        var baseDirectory = AppContext.BaseDirectory;
        var preferredConfiguration = GetPreferredConfigurationName(baseDirectory);
        var alternateConfiguration = preferredConfiguration.Equals("Release", StringComparison.OrdinalIgnoreCase)
            ? "Debug"
            : "Release";
        var candidates = new[]
        {
            Path.Combine(baseDirectory, dllName),
            Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "native", preferredConfiguration, dllName)),
            Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "native", preferredConfiguration, dllName)),
            Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "..", "native", alternateConfiguration, dllName)),
            Path.GetFullPath(Path.Combine(baseDirectory, "..", "..", "..", "native", alternateConfiguration, dllName)),
        };

        var existing = candidates
            .Where(File.Exists)
            .FirstOrDefault();

        if (existing is not null)
        {
            var resolvedConfiguration = GetConfigurationName(existing);
            if (!resolvedConfiguration.Equals(preferredConfiguration, StringComparison.OrdinalIgnoreCase))
            {
                warningLog?.Invoke(
                    $"Preferred {preferredConfiguration} AOT module was not found; falling back to {resolvedConfiguration}: {existing}");
            }

            return existing;
        }

        throw new FileNotFoundException(
            $"未找到 {dllName}。请先执行 build/publish 生成 AOT 模组。已检查: {string.Join("; ", candidates)}",
            candidates[0]);
    }

    private static string GetPreferredConfigurationName(string baseDirectory)
    {
        var directoryName = Path.GetFileName(baseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        return directoryName.StartsWith("release_", StringComparison.OrdinalIgnoreCase)
            ? "Release"
            : "Debug";
    }

    private static string GetConfigurationName(string nativeDll)
    {
        var parent = Directory.GetParent(nativeDll);
        return parent?.Name is "Debug" or "Release" ? parent.Name : "Debug";
    }
}
