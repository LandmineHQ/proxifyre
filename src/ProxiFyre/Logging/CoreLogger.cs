using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading.Channels;

namespace ProxiFyre;

/// <summary>
/// Single-writer, bounded, non-blocking log sink shared by the CLI, the
/// injected NativeAOT module and the WPF UI.
///
/// Callers enqueue a <see cref="LogRecord"/>; a background drain task performs
/// all file and console I/O. A slow or failing disk therefore cannot stall the
/// WinDivert receive thread, a relay socket callback or the UI thread. When the
/// queue is saturated, records are dropped and the drop count is reported on the
/// next successful write instead of blocking the caller.
/// </summary>
internal sealed class CoreLogger : IDisposable
{
    private const int DefaultQueueCapacity = 8192;
    private const long DefaultMaxFileBytes = 8L * 1024 * 1024;
    private const int DefaultArchiveCount = 3;
    private static readonly TimeSpan ShutdownTimeout = TimeSpan.FromSeconds(3);

    private readonly object _stateSync = new();
    private readonly Channel<LogRecord> _queue;
    private readonly Task _drainTask;
    private readonly bool _writeToConsole;
    private readonly long _maxFileBytes;
    private readonly int _archiveCount;
    private readonly string _sessionId;
    private StreamWriter? _writer;
    private long _droppedRecords;
    private long _sinkFailures;
    private bool _consoleDisabled;
    private bool _disposed;
    private string? _sinkError;

    private CoreLogger(
        string logPath,
        int queueCapacity,
        long maxFileBytes,
        int archiveCount,
        bool writeToConsole)
    {
        LogPath = logPath;
        _maxFileBytes = maxFileBytes;
        _archiveCount = archiveCount;
        _writeToConsole = writeToConsole;
        _sessionId = Guid.NewGuid().ToString("N")[..8];
        _queue = Channel.CreateBounded<LogRecord>(
            new BoundedChannelOptions(queueCapacity)
            {
                SingleReader = true,
                SingleWriter = false,
                FullMode = BoundedChannelFullMode.DropWrite
            },
            _ => Interlocked.Increment(ref _droppedRecords));

        Directory.CreateDirectory(Path.GetDirectoryName(logPath) ?? AppContext.BaseDirectory);
        _writer = OpenWriter(logPath);
        _drainTask = Task.Run(DrainAsync);
    }

    public string LogPath { get; }

    public string SessionId => _sessionId;

    /// <summary>Non-null when the file sink could not be opened or later failed.</summary>
    public string? SinkError
    {
        get
        {
            lock (_stateSync)
            {
                return _sinkError;
            }
        }
    }

    public long DroppedRecords => Interlocked.Read(ref _droppedRecords);

    /// <summary>Raised on the drain thread for every persisted record.</summary>
    public event Action<LogRecord>? RecordWritten;

    public static CoreLogger Create(string logPath)
    {
        return new CoreLogger(
            Path.GetFullPath(logPath),
            DefaultQueueCapacity,
            DefaultMaxFileBytes,
            DefaultArchiveCount,
            writeToConsole: false);
    }

    internal static CoreLogger Create(
        string logPath,
        int queueCapacity,
        long maxFileBytes,
        int archiveCount,
        bool writeToConsole)
    {
        return new CoreLogger(logPath, queueCapacity, maxFileBytes, archiveCount, writeToConsole);
    }

    public static CoreLogger CreateForCurrentProcess()
    {
        var logPath = Path.Combine(AppContext.BaseDirectory, "proxifyre-core.log");
        var logger = new CoreLogger(
            logPath,
            DefaultQueueCapacity,
            DefaultMaxFileBytes,
            DefaultArchiveCount,
            writeToConsole: true);
        logger.WriteSessionHeader();
        return logger;
    }

    /// <summary>
    /// Best-effort creation for code that must keep running when logging is
    /// impossible (for example an injected module before its first command).
    /// </summary>
    public static bool TryCreate(
        string logPath,
        out CoreLogger? logger,
        out string? error,
        bool writeToConsole = false)
    {
        try
        {
            logger = new CoreLogger(
                Path.GetFullPath(logPath),
                DefaultQueueCapacity,
                DefaultMaxFileBytes,
                DefaultArchiveCount,
                writeToConsole);
            error = null;
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            logger = null;
            error = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    public void Info(string message)
    {
        Log(LogLevel.Info, message, LogCategories.General, null);
    }

    public void Info(string message, string category, string? detail = null)
    {
        Log(LogLevel.Info, message, category, detail);
    }

    public void Warning(string message)
    {
        Log(LogLevel.Warn, message, LogCategories.General, null);
    }

    public void Warning(string message, string category, string? detail = null)
    {
        Log(LogLevel.Warn, message, category, detail);
    }

    public void Error(string message)
    {
        Log(LogLevel.Error, message, LogCategories.General, null);
    }

    public void Error(string message, string category, string? detail = null)
    {
        Log(LogLevel.Error, message, category, detail);
    }

    public void Debug(string message, string category = LogCategories.General, string? detail = null)
    {
        Log(LogLevel.Debug, message, category, detail);
    }

    public void Log(
        LogLevel level,
        string message,
        string category = LogCategories.General,
        string? detail = null,
        string source = "")
    {
        var record = new LogRecord(
            DateTimeOffset.Now,
            level,
            string.IsNullOrWhiteSpace(category) ? LogCategories.General : category,
            source,
            SanitizeLine(message),
            detail);

        if (_disposed)
        {
            return;
        }

        _queue.Writer.TryWrite(record);
    }

    public void Log(in LogRecord record)
    {
        if (_disposed)
        {
            return;
        }

        _queue.Writer.TryWrite(record);
    }

    private void WriteSessionHeader()
    {
        Info(
            $"Core log session started: {LogPath} session={_sessionId}",
            LogCategories.Logging);
        Info(
            $"Process: {SafeProcessName()} pid={Environment.ProcessId} base={AppContext.BaseDirectory}",
            LogCategories.Logging);
        Info(
            $"Runtime: {Environment.OSVersion} arch={System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture}",
            LogCategories.Logging);
    }

    private async Task DrainAsync()
    {
        try
        {
            while (await _queue.Reader.WaitToReadAsync().ConfigureAwait(false))
            {
                while (_queue.Reader.TryRead(out var record))
                {
                    WriteRecord(record);
                }
            }
        }
        catch (Exception ex)
        {
            RecordSinkError("log drain loop failed", ex);
        }
    }

    private void WriteRecord(in LogRecord record)
    {
        WriteDroppedSummaryIfNeeded();
        var line = record.ToLogLine();
        try
        {
            lock (_stateSync)
            {
                if (_writer is null)
                {
                    return;
                }

                _writer.WriteLine(line);
                RotateIfNeeded();
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            RecordSinkError("log file write failed", ex);
        }

        if (_writeToConsole)
        {
            WriteConsole(record, line);
        }

        try
        {
            RecordWritten?.Invoke(record);
        }
        catch
        {
            // A subscriber must never take the relay down.
        }
    }

    private void WriteDroppedSummaryIfNeeded()
    {
        var dropped = Interlocked.Exchange(ref _droppedRecords, 0);
        if (dropped <= 0)
        {
            return;
        }

        var summary = new LogRecord(
            DateTimeOffset.Now,
            LogLevel.Warn,
            LogCategories.Logging,
            "logger",
            $"{dropped} log record(s) were dropped because the log queue was full.",
            null);
        try
        {
            lock (_stateSync)
            {
                _writer?.WriteLine(summary.ToLogLine());
            }
        }
        catch
        {
            // The writer is already broken; the drop counter was reported.
        }

        try
        {
            RecordWritten?.Invoke(summary);
        }
        catch
        {
        }
    }

    private void WriteConsole(in LogRecord record, string line)
    {
        if (_consoleDisabled)
        {
            return;
        }

        try
        {
            var target = record.Level >= LogLevel.Warn ? Console.Error : Console.Out;
            target.WriteLine(line);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            _consoleDisabled = true;
        }
    }

    /// <summary>Must be called while holding <see cref="_stateSync"/>.</summary>
    private void RotateIfNeeded()
    {
        if (_writer is null || _maxFileBytes <= 0)
        {
            return;
        }

        try
        {
            if (_writer.BaseStream.Length < _maxFileBytes)
            {
                return;
            }
        }
        catch (NotSupportedException)
        {
            return;
        }
        catch (ObjectDisposedException)
        {
            return;
        }

        var currentPath = LogPath;
        _writer.Dispose();
        _writer = null;

        for (var index = _archiveCount; index >= 1; index--)
        {
            var archive = ArchivePath(currentPath, index);
            var previous = index == 1 ? currentPath : ArchivePath(currentPath, index - 1);
            try
            {
                if (index == _archiveCount && File.Exists(archive))
                {
                    File.Delete(archive);
                }

                if (File.Exists(previous))
                {
                    File.Move(previous, archive, overwrite: true);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                RecordSinkError($"log rotation to '{archive}' failed", ex);
                break;
            }
        }

        _writer = OpenWriter(currentPath);
    }

    private static string ArchivePath(string logPath, int index)
    {
        var directory = Path.GetDirectoryName(logPath) ?? ".";
        var name = Path.GetFileNameWithoutExtension(logPath);
        var extension = Path.GetExtension(logPath);
        return Path.Combine(directory, $"{name}.{index}{extension}");
    }

    private static StreamWriter OpenWriter(string logPath)
    {
        var stream = new FileStream(
            logPath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 16 * 1024,
            FileOptions.SequentialScan);
        return new StreamWriter(stream, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false))
        {
            // Every record is flushed so a process or machine crash cannot lose
            // the diagnostic context that explains why the previous session ended.
            // The drain thread owns this writer, so the flush never runs on a
            // packet or socket callback.
            AutoFlush = true
        };
    }

    private void RecordSinkError(string operation, Exception ex)
    {
        var message = $"{operation}: {ex.GetType().Name}: {ex.Message}";
        lock (_stateSync)
        {
            _sinkError = message;
        }

        Interlocked.Increment(ref _sinkFailures);
        try
        {
            Console.Error.WriteLine($"[logging] {message} (log file: {LogPath})");
        }
        catch
        {
        }

        try
        {
            System.Diagnostics.Debug.WriteLine($"[ProxiFyre logging] {message}");
        }
        catch
        {
        }
    }

    private static string SanitizeLine(string message)
    {
        return string.IsNullOrEmpty(message)
            ? string.Empty
            : message.Replace('\r', ' ').Replace('\n', ' ');
    }

    private static string SafeProcessName()
    {
        try
        {
            return Process.GetCurrentProcess().ProcessName;
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            return "unknown";
        }
    }

    public void Dispose()
    {
        lock (_stateSync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
        }

        _queue.Writer.TryComplete();
        try
        {
            if (!_drainTask.Wait(ShutdownTimeout))
            {
                RecordSinkError(
                    "log drain loop did not finish before the shutdown deadline",
                    new TimeoutException(
                        $"Log flush timed out after {ShutdownTimeout.TotalSeconds:0.#}s; pending records may be lost."));
            }
        }
        catch (AggregateException ex)
        {
            RecordSinkError("log drain task faulted during shutdown", ex.GetBaseException());
        }

        lock (_stateSync)
        {
            _writer?.WriteLine(
                $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss.fff zzz} [INFO] [{LogCategories.Logging}] Core log session ended: session={_sessionId} dropped={DroppedRecords} sinkFailures={Interlocked.Read(ref _sinkFailures)}");
            try
            {
                _writer?.Dispose();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
                RecordSinkError("closing the log file failed", ex);
            }

            _writer = null;
        }
    }
}
