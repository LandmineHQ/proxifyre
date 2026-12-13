using System.Text;

namespace ProxiFyre;

internal static class ModuleMessageProtocol
{
    public const uint WmCopyData = 0x004A;
    public const int CommandDataId = 0x50584643;
    public const int EventDataId = 0x50584645;
    public const string WindowClassName = "ProxiFyre.Module.ControlWindow";
    public const string HookExportName = "ProxiFyre_GetMsgProc";

    /// <summary>
    /// Hard ceiling for one WM_COPYDATA payload. The previous receiver accepted
    /// any byte count and marshalled it directly; a hostile or corrupted sender
    /// could therefore force an unbounded allocation on the target UI thread.
    /// </summary>
    public const int MaxPayloadBytes = 64 * 1024;

    public static string BuildCommand(
        string command,
        string? configPath = null,
        string? logPath = null,
        nint replyHwnd = 0,
        bool detailed = false,
        string? telemetryPipeName = null,
        string? nativeDirectory = null,
        nint networkHandle = 0,
        nint flowHandle = 0,
        string? sessionToken = null)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["command"] = command,
            ["detailed"] = detailed ? "1" : "0"
        };

        if (!string.IsNullOrWhiteSpace(configPath))
        {
            values["configPath"] = configPath;
        }

        if (!string.IsNullOrWhiteSpace(logPath))
        {
            values["logPath"] = logPath;
        }

        if (!string.IsNullOrWhiteSpace(telemetryPipeName))
        {
            values["telemetryPipeName"] = telemetryPipeName;
        }

        if (!string.IsNullOrWhiteSpace(nativeDirectory))
        {
            values["nativeDirectory"] = nativeDirectory;
        }

        if (networkHandle != 0)
        {
            values["networkHandle"] = networkHandle.ToInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        if (flowHandle != 0)
        {
            values["flowHandle"] = flowHandle.ToInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            values["sessionToken"] = sessionToken;
        }

        if (replyHwnd != 0)
        {
            values["replyHwnd"] = replyHwnd.ToInt64().ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        return Serialize(values);
    }

    public static string BuildEvent(
        string eventName,
        string text,
        bool? running = null,
        int? pid = null,
        string? sessionToken = null)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["event"] = eventName,
            ["text64"] = Convert.ToBase64String(Encoding.UTF8.GetBytes(text))
        };

        if (running is not null)
        {
            values["running"] = running.Value ? "1" : "0";
        }

        if (pid is not null)
        {
            values["pid"] = pid.Value.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        if (!string.IsNullOrWhiteSpace(sessionToken))
        {
            values["sessionToken"] = sessionToken;
        }

        return Serialize(values);
    }

    /// <summary>
    /// Parses one command frame into a typed request. A frame that has no
    /// <c>command</c> key is malformed; a frame whose command name is not part
    /// of the protocol is unknown. Callers must keep those two outcomes
    /// distinct: both are rejected, but only one indicates a version mismatch.
    /// </summary>
    public static bool TryParseCommand(string payload, out ModuleCommandRequest request)
    {
        request = default;
        if (!TryParse(payload, out var values)
            || !values.TryGetValue("command", out var commandName))
        {
            return false;
        }

        var kind = ParseCommandKind(commandName);
        request = new ModuleCommandRequest(kind, commandName, values);
        return true;
    }

    public static ModuleCommandKind ParseCommandKind(string commandName)
    {
        return commandName.ToUpperInvariant() switch
        {
            "ATTACH" => ModuleCommandKind.Attach,
            "RUN" => ModuleCommandKind.Run,
            "RELOAD" => ModuleCommandKind.Reload,
            "STOP" => ModuleCommandKind.Stop,
            "PING" => ModuleCommandKind.Ping,
            "HEARTBEAT" => ModuleCommandKind.Heartbeat,
            _ => ModuleCommandKind.Unknown
        };
    }

    public static bool IsValidPayloadByteCount(int byteCount)
    {
        // COPYDATASTRUCT contains a UTF-16 string including one NUL terminator,
        // so the count must be a positive even number greater than the terminator
        // and no larger than the protocol ceiling.
        return byteCount > sizeof(char)
            && byteCount <= MaxPayloadBytes
            && byteCount % sizeof(char) == 0;
    }

    public static bool TryParse(string payload, out Dictionary<string, string> values)
    {
        values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in payload.Split('\n'))
        {
            var trimmed = line.TrimEnd('\r');
            if (trimmed.Length == 0)
            {
                continue;
            }

            var separator = trimmed.IndexOf('=');
            if (separator <= 0)
            {
                return false;
            }

            var key = trimmed[..separator];
            var value = trimmed[(separator + 1)..];
            values[key] = value;
        }

        return values.Count > 0;
    }

    public static string GetText(Dictionary<string, string> values)
    {
        if (!values.TryGetValue("text64", out var encoded) || string.IsNullOrWhiteSpace(encoded))
        {
            return values.TryGetValue("text", out var text) ? text : string.Empty;
        }

        try
        {
            return Encoding.UTF8.GetString(Convert.FromBase64String(encoded));
        }
        catch
        {
            return string.Empty;
        }
    }

    public static nint GetReplyHwnd(Dictionary<string, string> values)
    {
        return GetHandle(values, "replyHwnd");
    }

    public static nint GetHandle(Dictionary<string, string> values, string key)
    {
        return values.TryGetValue(key, out var raw)
            && long.TryParse(
                raw,
                System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture,
                out var handle)
            ? new nint(handle)
            : 0;
    }

    public static bool GetBool(Dictionary<string, string> values, string key)
    {
        return values.TryGetValue(key, out var raw)
            && (string.Equals(raw, "1", StringComparison.Ordinal)
                || string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase));
    }

    private static string Serialize(Dictionary<string, string> values)
    {
        var builder = new StringBuilder();
        foreach (var pair in values)
        {
            builder.Append(pair.Key);
            builder.Append('=');
            builder.Append(pair.Value.Replace('\r', ' ').Replace('\n', ' '));
            builder.Append('\n');
        }

        return builder.ToString();
    }
}

internal enum ModuleCommandKind
{
    Unknown,
    Attach,
    Run,
    Reload,
    Stop,
    Ping,
    Heartbeat
}

/// <summary>One decoded command frame, still carrying its raw parameters.</summary>
internal readonly record struct ModuleCommandRequest(
    ModuleCommandKind Kind,
    string CommandName,
    IReadOnlyDictionary<string, string> Parameters);

/// <summary>
/// Command response values carried in the WM_COPYDATA return value. Both the
/// sender and the injected module use these constants instead of repeating
/// bare integers on each side of the boundary.
/// </summary>
internal static class ModuleCommandResponses
{
    public const int Rejected = 0;
    public const int Accepted = 1;
    public const int RetryLater = 2;
    public const int AlreadyRunning = 3;
}

/// <summary>
/// Validated RUN payload. Parsing happens once, at the protocol boundary, so the
/// relay session never receives a partially filled options object.
/// </summary>
internal sealed record ModuleRunOptions(
    string ConfigPath,
    string? LogPath,
    string? TelemetryPipeName,
    string? NativeDirectory,
    nint NetworkHandle,
    nint FlowHandle,
    bool Detailed)
{
    public static bool TryCreate(
        IReadOnlyDictionary<string, string> parameters,
        out ModuleRunOptions options,
        out string error)
    {
        options = null!;
        error = string.Empty;
        if (!parameters.TryGetValue("configPath", out var configPath)
            || string.IsNullOrWhiteSpace(configPath))
        {
            error = "configPath is required.";
            return false;
        }

        parameters.TryGetValue("logPath", out var logPath);
        parameters.TryGetValue("telemetryPipeName", out var telemetryPipeName);
        parameters.TryGetValue("nativeDirectory", out var nativeDirectory);
        options = new ModuleRunOptions(
            configPath,
            string.IsNullOrWhiteSpace(logPath) ? null : logPath,
            string.IsNullOrWhiteSpace(telemetryPipeName) ? null : telemetryPipeName,
            string.IsNullOrWhiteSpace(nativeDirectory) ? null : nativeDirectory,
            ReadHandle(parameters, "networkHandle"),
            ReadHandle(parameters, "flowHandle"),
            ReadBool(parameters, "detailed"));
        return true;
    }

    private static nint ReadHandle(IReadOnlyDictionary<string, string> parameters, string key)
    {
        return parameters.TryGetValue(key, out var raw)
            && long.TryParse(
                raw,
                System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture,
                out var handle)
            ? new nint(handle)
            : 0;
    }

    private static bool ReadBool(IReadOnlyDictionary<string, string> parameters, string key)
    {
        return parameters.TryGetValue(key, out var raw)
            && (string.Equals(raw, "1", StringComparison.Ordinal)
                || string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase));
    }
}
