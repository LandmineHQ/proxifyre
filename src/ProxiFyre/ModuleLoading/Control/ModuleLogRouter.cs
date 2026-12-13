using System.IO;

namespace ProxiFyre;

/// <summary>
/// Single owner of the module's structured log file and of the low-rate event
/// mirror sent to the controller.
/// </summary>
/// <remarks>
/// The file sink is created once per requested path and rotated by
/// <see cref="CoreLogger"/> as before. Routine relay information is mirrored to
/// the controller at most once per second because the mirror is a synchronous
/// <c>WM_COPYDATA</c> send; warnings and errors are mirrored immediately.
/// Telemetry samples never pass through here, and a sink failure can never
/// escape into relay control flow.
/// </remarks>
internal sealed class ModuleLogRouter : IModuleRelayDiagnostics, IDisposable
{
    private const long UiForwardIntervalMs = 1000;

    private readonly IModuleEventSink _events;
    private readonly object _sync = new();
    private CoreLogger? _logger;
    private long _lastEventForwardTick;
    private int _eventFailureReported;

    public ModuleLogRouter(IModuleEventSink events)
    {
        _events = events;
    }

    /// <summary>Current file path, or empty when no sink has been created yet.</summary>
    public string LogPath
    {
        get
        {
            lock (_sync)
            {
                return _logger?.LogPath ?? string.Empty;
            }
        }
    }

    /// <summary>
    /// Opens or switches the file sink. A RUN that names a different path
    /// replaces the previous sink; an unchanged path is reused. The replacement
    /// is created before the old writer is disposed, so a failing create leaves
    /// the existing sink usable.
    /// </summary>
    public void UseLogFile(string? requestedPath)
    {
        if (string.IsNullOrWhiteSpace(requestedPath))
        {
            EnsureDefaultLogger();
            return;
        }

        CoreLogger? replacement;
        CoreLogger? previous;
        lock (_sync)
        {
            if (_logger is not null
                && string.Equals(_logger.LogPath, requestedPath, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }
        }

        replacement = CoreLogger.Create(requestedPath);
        lock (_sync)
        {
            previous = _logger;
            _logger = replacement;
        }

        previous?.Dispose();
    }

    public void Info(string message)
    {
        EnsureDefaultLogger();
        Write(logger => logger.Info(message, LogCategories.Relay));
        ForwardIfAllowed("log", message);
    }

    public void Warning(string message)
    {
        EnsureDefaultLogger();
        Write(logger => logger.Warning(message, LogCategories.Relay));
        SendSafely("warning", message);
    }

    public void Error(string message)
    {
        EnsureDefaultLogger();
        Write(logger => logger.Error(message, LogCategories.Relay));
        SendSafely("error", message);
    }

    /// <summary>
    /// Module-local record that must not become a controller event, for example
    /// a message-loop startup detail.
    /// </summary>
    public void LocalInfo(string message)
    {
        EnsureDefaultLogger();
        Write(logger => logger.Info(message, LogCategories.Module));
    }

    public void Dispose()
    {
        CoreLogger? logger;
        lock (_sync)
        {
            logger = _logger;
            _logger = null;
        }

        logger?.Dispose();
    }

    private void EnsureDefaultLogger()
    {
        CoreLogger? replacement = null;
        lock (_sync)
        {
            if (_logger is not null)
            {
                return;
            }
        }

        var requestedPath = Environment.GetEnvironmentVariable("PROXIFYRE_MODULE_LOG");
        replacement = string.IsNullOrWhiteSpace(requestedPath)
            ? CoreLogger.CreateForCurrentProcess()
            : CoreLogger.Create(requestedPath);

        lock (_sync)
        {
            // Another thread may have created a sink while this one was opening
            // the default; keep the existing writer instead of leaking one.
            if (_logger is null)
            {
                _logger = replacement;
                replacement = null;
            }
        }

        replacement?.Dispose();
    }

    private void Write(Action<CoreLogger> write)
    {
        CoreLogger? logger;
        lock (_sync)
        {
            logger = _logger;
        }

        if (logger is null)
        {
            return;
        }

        try
        {
            write(logger);
        }
        catch (Exception ex) when (ex is IOException or ObjectDisposedException or InvalidOperationException)
        {
            // The file sink is best effort. Report through the debugger instead
            // of letting a logging failure escape into relay control flow.
            System.Diagnostics.Debug.WriteLine(
                $"[ProxiFyre module log] {ex.GetType().Name}: {ex.Message}");
        }
    }

    private void ForwardIfAllowed(string eventName, string text)
    {
        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastEventForwardTick);
        if (now - last < UiForwardIntervalMs
            || Interlocked.CompareExchange(ref _lastEventForwardTick, now, last) != last)
        {
            return;
        }

        SendSafely(eventName, text);
    }

    /// <summary>
    /// One event send that cannot throw. A failed mirror is reported once per
    /// process through the debugger rather than through this same channel, which
    /// would recurse into the failing transport.
    /// </summary>
    private void SendSafely(string eventName, string text)
    {
        try
        {
            _events.Send(eventName, text, running: null, processId: null);
        }
        catch (Exception ex)
        {
            if (Interlocked.Exchange(ref _eventFailureReported, 1) == 0)
            {
                System.Diagnostics.Debug.WriteLine(
                    $"[ProxiFyre module event] {eventName} could not be delivered: {ex.GetType().Name}: {ex.Message}");
            }
        }
    }
}
