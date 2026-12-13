namespace ProxiFyre;

/// <summary>
/// Severity used by both the file logger and the UI log view. The numeric
/// order is intentional: filtering uses <c>&gt;= minimumLevel</c>.
/// </summary>
internal enum LogLevel
{
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4
}

/// <summary>
/// Stable log category identifiers. They are short ASCII tokens so they can be
/// transported over the telemetry pipe without extra escaping.
/// </summary>
internal static class LogCategories
{
    public const string General = "general";
    public const string Driver = "driver";
    public const string Network = "network";
    public const string Relay = "relay";
    public const string Module = "module";
    public const string Telemetry = "telemetry";
    public const string Configuration = "config";
    public const string Ui = "ui";
    public const string Uu = "uu";
    public const string Logging = "logging";
}

/// <summary>
/// One structured log record. <see cref="Detail"/> carries the full exception
/// text or multi-line diagnostic context; <see cref="Message"/> stays a single
/// line so it can also be shown in a compact table.
/// </summary>
internal readonly record struct LogRecord(
    DateTimeOffset Timestamp,
    LogLevel Level,
    string Category,
    string Source,
    string Message,
    string? Detail)
{
    public string LevelText => Level switch
    {
        LogLevel.Trace => "TRACE",
        LogLevel.Debug => "DEBUG",
        LogLevel.Info => "INFO",
        LogLevel.Warn => "WARN",
        LogLevel.Error => "ERROR",
        _ => "INFO"
    };

    public string ToLogLine()
    {
        var line = $"{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{LevelText}] [{Category}] {Message}";
        return string.IsNullOrEmpty(Detail) ? line : line + Environment.NewLine + Detail;
    }

    public string ToDisplayString()
    {
        var source = string.IsNullOrEmpty(Source) ? Category : Source;
        return $"{Timestamp:HH:mm:ss.fff}  {LevelText,-5}  {source,-10}  {Message}";
    }

    public override string ToString() => ToDisplayString();
}
