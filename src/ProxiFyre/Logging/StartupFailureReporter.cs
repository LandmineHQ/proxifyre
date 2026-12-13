using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Windows;

namespace ProxiFyre;

/// <summary>
/// Records a startup failure that happened before the normal log sink existed.
///
/// The UI runs as a WinExe with an unattended <c>requireAdministrator</c>
/// manifest, so an exception thrown from <c>App.InitializeComponent</c> or from
/// the first window construction terminates the process without any visible
/// message. Writing the exception to a known file and showing a bounded message
/// box turns that into a report an operator can act on.
///
/// This reporter is deliberately separate from <see cref="CoreLogger"/>: the
/// failure may be that the UI never reached a state where a sink could be
/// created, and a failing report must never replace the original exception.
/// </summary>
internal static class StartupFailureReporter
{
    private const string LogFileName = "startup-errors.log";
    private const string LogDirectoryName = "logs";
    private const long MaxLogBytes = 1024 * 1024;

    /// <summary>
    /// Writes the failure to <c>logs/startup-errors.log</c> beside the
    /// executable, falling back to the temporary directory, and shows a message
    /// box. Returns the exit code the caller should use.
    /// </summary>
    public static int Report(Exception exception, string stage)
    {
        ArgumentNullException.ThrowIfNull(exception);

        var logPath = TryWrite(Path.Combine(AppContext.BaseDirectory, LogDirectoryName), stage, exception);
        logPath ??= TryWrite(Path.Combine(Path.GetTempPath(), "ProxiFyre"), stage, exception);

        if (logPath is null)
        {
            // Last resort: no file is writable. The trace listener is whatever
            // the host provides; DebugView or a debugger can still see it.
            Trace.WriteLine($"[ProxiFyre] startup failure in {stage}: {exception}");
        }

        ShowMessage(stage, exception, logPath);
        return 1;
    }

    /// <summary>
    /// Test seam: writes one record under an explicit directory and returns the
    /// file path, or null when nothing could be written. Never throws.
    /// </summary>
    internal static string? TryWrite(string directory, string stage, Exception exception)
    {
        if (string.IsNullOrWhiteSpace(directory))
        {
            return null;
        }

        try
        {
            Directory.CreateDirectory(directory);
            var path = Path.Combine(directory, LogFileName);

            // Bound the file instead of letting repeated failed launches grow it
            // without limit. The newest record wins over old ones.
            if (File.Exists(path) && new FileInfo(path).Length > MaxLogBytes)
            {
                Rewrite(path, stage, exception);
                return path;
            }

            File.AppendAllText(path, BuildRecord(stage, exception), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            return path;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            // Reporting must not become a second failure.
            return null;
        }
    }

    private static void Rewrite(string path, string stage, Exception exception)
    {
        var temporary = path + ".new";
        try
        {
            File.WriteAllText(temporary, BuildRecord(stage, exception), new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            try
            {
                if (File.Exists(temporary))
                {
                    File.Delete(temporary);
                }
            }
            catch (Exception)
            {
                // The temporary file is beside the real one; a leftover is
                // harmless and is retried on the next failure.
            }
        }
    }

    private static string BuildRecord(string stage, Exception exception)
    {
        // One JSON object per failure. A crash dump in the event log is not
        // always enabled, so the record carries the full ToString including the
        // stack and any inner exception, plus the Win32 code when the message
        // itself carries one.
        var record = new
        {
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            stage,
            processId = Environment.ProcessId,
            baseDirectory = AppContext.BaseDirectory,
            exceptionType = exception.GetType().FullName,
            message = exception.Message,
            detail = exception.ToString()
        };

        return JsonSerializer.Serialize(record, new JsonSerializerOptions { WriteIndented = false }) + Environment.NewLine;
    }

    private static void ShowMessage(string stage, Exception exception, string? logPath)
    {
        try
        {
            var text = new StringBuilder()
                .AppendLine("ProxiFyre 启动失败。")
                .AppendLine()
                .AppendLine($"启动阶段：{stage}")
                .AppendLine($"异常类型：{exception.GetType().Name}")
                .AppendLine($"异常消息：{exception.Message}")
                .AppendLine();

            if (logPath is null)
            {
                text.AppendLine("未能写入启动错误日志。完整堆栈请查看 Windows 事件查看器的应用程序日志。");
            }
            else
            {
                text.AppendLine($"详细错误信息已写入：{logPath}");
            }

            MessageBox.Show(
                text.ToString(),
                "ProxiFyre 启动失败",
                MessageBoxButton.OK,
                MessageBoxImage.Error);
        }
        catch (Exception msgEx)
        {
            // No desktop, no message box service, or the process is already
            // tearing down. The file record is the remaining evidence.
            Trace.WriteLine($"[ProxiFyre] could not show the startup failure dialog: {msgEx}");
        }
    }
}
