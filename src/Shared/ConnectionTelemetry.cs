using System.Globalization;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Describes whether the relay claimed a flow (relayed) or let the operating
/// system keep the original path (passed through).
/// </summary>
internal enum ConnectionDisposition
{
    Relayed = 0,
    Passed = 1
}

internal enum ConnectionTransport
{
    Tcp = 0,
    Udp = 1
}

/// <summary>
/// Per-connection lifecycle. <see cref="Active"/> is the state used by UDP
/// leases, which stay active while the shared socket keeps accepting traffic.
/// </summary>
internal enum ConnectionState
{
    Connecting = 0,
    Handshaking = 1,
    Established = 2,
    Active = 3,
    Closing = 4,
    Closed = 5,
    Failed = 6
}

/// <summary>
/// Why a captured flow was passed through instead of relayed. Every pass site
/// in the packet router maps onto one of these values.
/// </summary>
internal enum PassReason
{
    RuleNotMatched = 0,
    RelayProcessExcluded = 1,
    BroadcastMulticast = 2,
    NonInitialTcp = 3,
    OwnerUnavailable = 4,
    ProcessIdentityUnavailable = 5,
    InterfaceUnavailable = 6,
    RelayCapacity = 7,
    QueueSaturated = 8,
    SendFailed = 9,
    Unspecified = 10
}

/// <summary>
/// Explains how trustworthy the byte counters of a connection are. UDP relay
/// sessions multiplex many remote targets on one outbound socket, so per
/// target byte counts cannot be attributed exactly.
/// </summary>
internal enum ConnectionStatsScope
{
    ExactPerConnection = 0,
    SharedSocketAggregateUnknown = 1
}

/// <summary>
/// Immutable description of one relayed or passed-through flow. Instances are
/// produced by ConnectionRegistry and travel to the UI over the telemetry pipe.
/// </summary>
internal readonly record struct ConnectionSnapshot(
    long Id,
    long RelayEpoch,
    ConnectionTransport Transport,
    ConnectionDisposition Disposition,
    ConnectionState State,
    PassReason? PassReason = null,
    string CloseReason = "",
    int ProcessId = 0,
    string ProcessName = "",
    string ProcessPath = "",
    long ProcessStartTimeUtcTicks = 0,
    string MatchedPattern = "",
    string ClientAddress = "",
    ushort ClientPort = 0,
    string RemoteAddress = "",
    ushort RemotePort = 0,
    string LastRemotePeer = "",
    uint InterfaceIndex = 0,
    uint SubInterfaceIndex = 0,
    long UdpGeneration = 0,
    DateTimeOffset CreatedAt = default,
    DateTimeOffset LastActivityAt = default,
    DateTimeOffset? ClosedAt = null,
    long UploadBytes = 0,
    long DownloadBytes = 0,
    long UploadPackets = 0,
    long DownloadPackets = 0,
    ConnectionStatsScope StatsScope = ConnectionStatsScope.ExactPerConnection,
    bool IsLease = false)
{
    public bool IsTerminal => State is ConnectionState.Closed or ConnectionState.Failed;

    public bool IsLive => State is not (ConnectionState.Closed or ConnectionState.Failed);

    public string ClientEndpoint => ClientPort == 0 ? ClientAddress : $"{ClientAddress}:{ClientPort}";

    public string RemoteEndpoint => RemotePort == 0 ? RemoteAddress : $"{RemoteAddress}:{RemotePort}";

    public override string ToString()
    {
        return $"{Transport} id={Id} state={State} disposition={Disposition} client={ClientEndpoint} remote={RemoteEndpoint}";
    }
}

/// <summary>
/// Incremental registry delta: upserted snapshots plus ids that disappeared.
/// </summary>
/// <remarks>
/// This is the registry-side change batch. It has no full-snapshot semantics;
/// the wire-level batch delivered by the pipe server is
/// <see cref="TrafficTelemetryBatch"/>.
/// </remarks>
internal readonly struct ConnectionRegistryDelta
{
    public ConnectionRegistryDelta(
        long relayEpoch,
        IReadOnlyList<ConnectionSnapshot> upserts,
        IReadOnlyList<long> removed)
    {
        RelayEpoch = relayEpoch;
        Upserts = upserts;
        Removed = removed;
    }

    public long RelayEpoch { get; }

    public IReadOnlyList<ConnectionSnapshot> Upserts { get; }

    public IReadOnlyList<long> Removed { get; }

    public bool IsEmpty => Upserts.Count == 0 && Removed.Count == 0;

    public static ConnectionRegistryDelta Empty(long relayEpoch)
    {
        return new ConnectionRegistryDelta(relayEpoch, [], []);
    }
}

/// <summary>
/// One complete wire-level batch as reassembled by the pipe server: a full
/// reset (<see cref="IsFull"/>) or an incremental upsert batch, always scoped to
/// a single client session and a single relay epoch.
/// </summary>
internal readonly struct TrafficTelemetryBatch
{
    public TrafficTelemetryBatch(
        long relayEpoch,
        bool isFull,
        IReadOnlyList<ConnectionSnapshot> upserts,
        IReadOnlyList<long> removed)
    {
        RelayEpoch = relayEpoch;
        IsFull = isFull;
        Upserts = upserts;
        Removed = removed;
    }

    public long RelayEpoch { get; }

    /// <summary>True when the batch replaces all known state for its epoch.</summary>
    public bool IsFull { get; }

    public IReadOnlyList<ConnectionSnapshot> Upserts { get; }

    public IReadOnlyList<long> Removed { get; }

    public bool IsEmpty => Upserts.Count == 0 && Removed.Count == 0;

    public static TrafficTelemetryBatch Empty(long relayEpoch, bool isFull = false)
    {
        return new TrafficTelemetryBatch(relayEpoch, isFull, [], []);
    }
}

/// <summary>
/// Canonical wire text for the telemetry enums. Parsing is restricted to the
/// exact tokens so an unknown or hostile value cannot smuggle in a state.
/// </summary>
internal static class ConnectionTelemetryNames
{
    public const string None = "none";

    public static string ToText(ConnectionDisposition value)
    {
        return value switch
        {
            ConnectionDisposition.Relayed => "relayed",
            ConnectionDisposition.Passed => "passed",
            _ => "relayed"
        };
    }

    public static string ToText(ConnectionTransport value)
    {
        return value switch
        {
            ConnectionTransport.Tcp => "tcp",
            ConnectionTransport.Udp => "udp",
            _ => "tcp"
        };
    }

    public static string ToText(ConnectionState value)
    {
        return value switch
        {
            ConnectionState.Connecting => "connecting",
            ConnectionState.Handshaking => "handshaking",
            ConnectionState.Established => "established",
            ConnectionState.Active => "active",
            ConnectionState.Closing => "closing",
            ConnectionState.Closed => "closed",
            ConnectionState.Failed => "failed",
            _ => "closed"
        };
    }

    public static string ToText(PassReason value)
    {
        return value switch
        {
            PassReason.RuleNotMatched => "ruleNotMatched",
            PassReason.RelayProcessExcluded => "relayProcessExcluded",
            PassReason.BroadcastMulticast => "broadcastMulticast",
            PassReason.NonInitialTcp => "nonInitialTcp",
            PassReason.OwnerUnavailable => "ownerUnavailable",
            PassReason.ProcessIdentityUnavailable => "processIdentityUnavailable",
            PassReason.InterfaceUnavailable => "interfaceUnavailable",
            PassReason.RelayCapacity => "relayCapacity",
            PassReason.QueueSaturated => "queueSaturated",
            PassReason.SendFailed => "sendFailed",
            _ => "unspecified"
        };
    }

    public static string ToText(ConnectionStatsScope value)
    {
        return value switch
        {
            ConnectionStatsScope.ExactPerConnection => "exact",
            ConnectionStatsScope.SharedSocketAggregateUnknown => "sharedAggregate",
            _ => "exact"
        };
    }

    public static bool TryParseDisposition(ReadOnlySpan<char> text, out ConnectionDisposition value)
    {
        if (text.SequenceEqual("relayed"))
        {
            value = ConnectionDisposition.Relayed;
            return true;
        }

        if (text.SequenceEqual("passed"))
        {
            value = ConnectionDisposition.Passed;
            return true;
        }

        value = ConnectionDisposition.Relayed;
        return false;
    }

    public static bool TryParseTransport(ReadOnlySpan<char> text, out ConnectionTransport value)
    {
        if (text.SequenceEqual("tcp"))
        {
            value = ConnectionTransport.Tcp;
            return true;
        }

        if (text.SequenceEqual("udp"))
        {
            value = ConnectionTransport.Udp;
            return true;
        }

        value = ConnectionTransport.Tcp;
        return false;
    }

    public static bool TryParseState(ReadOnlySpan<char> text, out ConnectionState value)
    {
        if (text.SequenceEqual("connecting"))
        {
            value = ConnectionState.Connecting;
            return true;
        }

        if (text.SequenceEqual("handshaking"))
        {
            value = ConnectionState.Handshaking;
            return true;
        }

        if (text.SequenceEqual("established"))
        {
            value = ConnectionState.Established;
            return true;
        }

        if (text.SequenceEqual("active"))
        {
            value = ConnectionState.Active;
            return true;
        }

        if (text.SequenceEqual("closing"))
        {
            value = ConnectionState.Closing;
            return true;
        }

        if (text.SequenceEqual("closed"))
        {
            value = ConnectionState.Closed;
            return true;
        }

        if (text.SequenceEqual("failed"))
        {
            value = ConnectionState.Failed;
            return true;
        }

        value = ConnectionState.Closed;
        return false;
    }

    public static bool TryParsePassReason(ReadOnlySpan<char> text, out PassReason value)
    {
        if (text.SequenceEqual("ruleNotMatched"))
        {
            value = PassReason.RuleNotMatched;
            return true;
        }

        if (text.SequenceEqual("relayProcessExcluded"))
        {
            value = PassReason.RelayProcessExcluded;
            return true;
        }

        if (text.SequenceEqual("broadcastMulticast"))
        {
            value = PassReason.BroadcastMulticast;
            return true;
        }

        if (text.SequenceEqual("nonInitialTcp"))
        {
            value = PassReason.NonInitialTcp;
            return true;
        }

        if (text.SequenceEqual("ownerUnavailable"))
        {
            value = PassReason.OwnerUnavailable;
            return true;
        }

        if (text.SequenceEqual("processIdentityUnavailable"))
        {
            value = PassReason.ProcessIdentityUnavailable;
            return true;
        }

        if (text.SequenceEqual("interfaceUnavailable"))
        {
            value = PassReason.InterfaceUnavailable;
            return true;
        }

        if (text.SequenceEqual("relayCapacity"))
        {
            value = PassReason.RelayCapacity;
            return true;
        }

        if (text.SequenceEqual("queueSaturated"))
        {
            value = PassReason.QueueSaturated;
            return true;
        }

        if (text.SequenceEqual("sendFailed"))
        {
            value = PassReason.SendFailed;
            return true;
        }

        if (text.SequenceEqual("unspecified"))
        {
            value = PassReason.Unspecified;
            return true;
        }

        value = PassReason.Unspecified;
        return false;
    }

    public static bool TryParseStatsScope(ReadOnlySpan<char> text, out ConnectionStatsScope value)
    {
        if (text.SequenceEqual("exact"))
        {
            value = ConnectionStatsScope.ExactPerConnection;
            return true;
        }

        if (text.SequenceEqual("sharedAggregate"))
        {
            value = ConnectionStatsScope.SharedSocketAggregateUnknown;
            return true;
        }

        value = ConnectionStatsScope.ExactPerConnection;
        return false;
    }
}

/// <summary>
/// Percent-encodes telemetry string values as UTF-8 bytes, keeping only the
/// RFC 3986 unreserved ASCII set literal. Encoding is unconditional so the
/// encoding of a value is a pure function of the value.
/// </summary>
internal static class TelemetryValueCodec
{
    private const string HexDigits = "0123456789ABCDEF";
    private static readonly UTF8Encoding StrictUtf8 = new(
        encoderShouldEmitUTF8Identifier: false,
        throwOnInvalidBytes: true);

    public static string Encode(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        value = Clamp(value);
        var bytes = StrictUtf8.GetBytes(value);
        var builder = new StringBuilder(bytes.Length);
        foreach (var b in bytes)
        {
            if (IsUnreserved(b))
            {
                builder.Append((char)b);
                continue;
            }

            builder.Append('%');
            builder.Append(HexDigits[b >> 4]);
            builder.Append(HexDigits[b & 0x0F]);
        }

        return builder.ToString();
    }

    public static bool TryDecode(ReadOnlySpan<char> value, out string decoded)
    {
        decoded = string.Empty;
        if (value.IsEmpty)
        {
            return true;
        }

        var bytes = new byte[value.Length];
        var count = 0;
        for (var index = 0; index < value.Length; index++)
        {
            var character = value[index];
            if (character == '%')
            {
                if (index + 2 >= value.Length)
                {
                    return false;
                }

                if (!TryParseHex(value[index + 1], out var high)
                    || !TryParseHex(value[index + 2], out var low))
                {
                    return false;
                }

                bytes[count++] = (byte)((high << 4) | low);
                index += 2;
                continue;
            }

            if (character < 0x80 && IsUnreserved((byte)character))
            {
                bytes[count++] = (byte)character;
                continue;
            }

            return false;
        }

        try
        {
            decoded = StrictUtf8.GetString(bytes, 0, count);
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    private static string Clamp(string value)
    {
        var limit = TrafficTelemetryProtocol.MaxFieldChars;
        if (value.Length <= limit)
        {
            return value;
        }

        var cut = limit;
        if (char.IsHighSurrogate(value[cut - 1]))
        {
            cut--;
        }

        return value[..cut];
    }

    private static bool IsUnreserved(byte value)
    {
        return value is >= (byte)'A' and <= (byte)'Z'
            or >= (byte)'a' and <= (byte)'z'
            or >= (byte)'0' and <= (byte)'9'
            or (byte)'-'
            or (byte)'_'
            or (byte)'.'
            or (byte)'~';
    }

    private static bool TryParseHex(char character, out int value)
    {
        if (character is >= '0' and <= '9')
        {
            value = character - '0';
            return true;
        }

        if (character is >= 'A' and <= 'F')
        {
            value = character - 'A' + 10;
            return true;
        }

        if (character is >= 'a' and <= 'f')
        {
            value = character - 'a' + 10;
            return true;
        }

        value = 0;
        return false;
    }
}

/// <summary>
/// Connection-record half of the telemetry wire protocol. Frame framing lives
/// in TrafficTelemetry.cs; this file owns the per-connection field set.
/// </summary>
internal static partial class TrafficTelemetryProtocol
{
    internal static void AppendConnectionFields(StringBuilder builder, ConnectionSnapshot connection)
    {
        builder.Append(" id=").AppendNumber(connection.Id);
        builder.Append(" relEpoch=").AppendNumber(connection.RelayEpoch);
        builder.Append(" transport=").Append(ConnectionTelemetryNames.ToText(connection.Transport));
        builder.Append(" disp=").Append(ConnectionTelemetryNames.ToText(connection.Disposition));
        builder.Append(" state=").Append(ConnectionTelemetryNames.ToText(connection.State));
        builder.Append(" pass=").Append(connection.PassReason is { } reason
            ? ConnectionTelemetryNames.ToText(reason)
            : ConnectionTelemetryNames.None);
        builder.Append(" close=").Append(TelemetryValueCodec.Encode(connection.CloseReason));
        builder.Append(" pid=").AppendNumber(connection.ProcessId);
        builder.Append(" pname=").Append(TelemetryValueCodec.Encode(connection.ProcessName));
        builder.Append(" ppath=").Append(TelemetryValueCodec.Encode(connection.ProcessPath));
        builder.Append(" pstart=").AppendNumber(connection.ProcessStartTimeUtcTicks);
        builder.Append(" pattern=").Append(TelemetryValueCodec.Encode(connection.MatchedPattern));
        builder.Append(" client=").Append(TelemetryValueCodec.Encode(connection.ClientAddress));
        builder.Append(" cport=").AppendNumber(connection.ClientPort);
        builder.Append(" remote=").Append(TelemetryValueCodec.Encode(connection.RemoteAddress));
        builder.Append(" rport=").AppendNumber(connection.RemotePort);
        builder.Append(" peer=").Append(TelemetryValueCodec.Encode(connection.LastRemotePeer));
        builder.Append(" ifIndex=").AppendNumber(connection.InterfaceIndex);
        builder.Append(" subIf=").AppendNumber(connection.SubInterfaceIndex);
        builder.Append(" udpGen=").AppendNumber(connection.UdpGeneration);
        builder.Append(" created=").AppendNumber(ToUnixMilliseconds(connection.CreatedAt));
        builder.Append(" seen=").AppendNumber(ToUnixMilliseconds(connection.LastActivityAt));
        builder.Append(" closedAt=").AppendNumber(connection.ClosedAt is { } closedAt
            ? ToUnixMilliseconds(closedAt)
            : -1);
        builder.Append(" up=").AppendNumber(connection.UploadBytes);
        builder.Append(" down=").AppendNumber(connection.DownloadBytes);
        builder.Append(" upPkts=").AppendNumber(connection.UploadPackets);
        builder.Append(" downPkts=").AppendNumber(connection.DownloadPackets);
        builder.Append(" scope=").Append(ConnectionTelemetryNames.ToText(connection.StatsScope));
        builder.Append(" lease=").Append(connection.IsLease ? '1' : '0');
    }

    internal static bool TryParseConnectionFields(
        ReadOnlySpan<char> line,
        out ConnectionSnapshot connection,
        out long connectionId)
    {
        connection = default;
        connectionId = 0;
        var parsed = default(ConnectionSnapshot);

        var fields = new FieldEnumerator(line);
        while (fields.MoveNext())
        {
            var key = fields.CurrentKey;
            var value = fields.CurrentValue;
            if (key.SequenceEqual("id"))
            {
                if (!TryParseLong(value, out var id))
                {
                    return false;
                }

                connectionId = id;
                parsed = parsed with { Id = id };
            }
            else if (key.SequenceEqual("relEpoch"))
            {
                if (!TryParseLong(value, out var relayEpoch))
                {
                    return false;
                }

                parsed = parsed with { RelayEpoch = relayEpoch };
            }
            else if (key.SequenceEqual("transport"))
            {
                if (!ConnectionTelemetryNames.TryParseTransport(value, out var transport))
                {
                    return false;
                }

                parsed = parsed with { Transport = transport };
            }
            else if (key.SequenceEqual("disp"))
            {
                if (!ConnectionTelemetryNames.TryParseDisposition(value, out var disposition))
                {
                    return false;
                }

                parsed = parsed with { Disposition = disposition };
            }
            else if (key.SequenceEqual("state"))
            {
                if (!ConnectionTelemetryNames.TryParseState(value, out var state))
                {
                    return false;
                }

                parsed = parsed with { State = state };
            }
            else if (key.SequenceEqual("pass"))
            {
                if (value.SequenceEqual(ConnectionTelemetryNames.None))
                {
                    parsed = parsed with { PassReason = null };
                    continue;
                }

                if (!ConnectionTelemetryNames.TryParsePassReason(value, out var passReason))
                {
                    return false;
                }

                parsed = parsed with { PassReason = passReason };
            }
            else if (key.SequenceEqual("close"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var closeReason))
                {
                    return false;
                }

                parsed = parsed with { CloseReason = closeReason };
            }
            else if (key.SequenceEqual("pid"))
            {
                if (!TryParseLong(value, out var processId)
                    || processId is < int.MinValue or > int.MaxValue)
                {
                    return false;
                }

                parsed = parsed with { ProcessId = (int)processId };
            }
            else if (key.SequenceEqual("pname"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var processName))
                {
                    return false;
                }

                parsed = parsed with { ProcessName = processName };
            }
            else if (key.SequenceEqual("ppath"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var processPath))
                {
                    return false;
                }

                parsed = parsed with { ProcessPath = processPath };
            }
            else if (key.SequenceEqual("pstart"))
            {
                if (!TryParseLong(value, out var processStart))
                {
                    return false;
                }

                parsed = parsed with { ProcessStartTimeUtcTicks = processStart };
            }
            else if (key.SequenceEqual("pattern"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var pattern))
                {
                    return false;
                }

                parsed = parsed with { MatchedPattern = pattern };
            }
            else if (key.SequenceEqual("client"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var clientAddress))
                {
                    return false;
                }

                parsed = parsed with { ClientAddress = clientAddress };
            }
            else if (key.SequenceEqual("cport"))
            {
                if (!TryParseLong(value, out var clientPort) || clientPort is < 0 or > ushort.MaxValue)
                {
                    return false;
                }

                parsed = parsed with { ClientPort = (ushort)clientPort };
            }
            else if (key.SequenceEqual("remote"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var remoteAddress))
                {
                    return false;
                }

                parsed = parsed with { RemoteAddress = remoteAddress };
            }
            else if (key.SequenceEqual("rport"))
            {
                if (!TryParseLong(value, out var remotePort) || remotePort is < 0 or > ushort.MaxValue)
                {
                    return false;
                }

                parsed = parsed with { RemotePort = (ushort)remotePort };
            }
            else if (key.SequenceEqual("peer"))
            {
                if (!TelemetryValueCodec.TryDecode(value, out var peer))
                {
                    return false;
                }

                parsed = parsed with { LastRemotePeer = peer };
            }
            else if (key.SequenceEqual("ifIndex"))
            {
                if (!TryParseLong(value, out var interfaceIndex)
                    || interfaceIndex is < 0 or > uint.MaxValue)
                {
                    return false;
                }

                parsed = parsed with { InterfaceIndex = (uint)interfaceIndex };
            }
            else if (key.SequenceEqual("subIf"))
            {
                if (!TryParseLong(value, out var subInterfaceIndex)
                    || subInterfaceIndex is < 0 or > uint.MaxValue)
                {
                    return false;
                }

                parsed = parsed with { SubInterfaceIndex = (uint)subInterfaceIndex };
            }
            else if (key.SequenceEqual("udpGen"))
            {
                if (!TryParseLong(value, out var generation))
                {
                    return false;
                }

                parsed = parsed with { UdpGeneration = generation };
            }
            else if (key.SequenceEqual("created"))
            {
                if (!TryParseLong(value, out var created))
                {
                    return false;
                }

                parsed = parsed with { CreatedAt = FromUnixMilliseconds(created) };
            }
            else if (key.SequenceEqual("seen"))
            {
                if (!TryParseLong(value, out var seen))
                {
                    return false;
                }

                parsed = parsed with { LastActivityAt = FromUnixMilliseconds(seen) };
            }
            else if (key.SequenceEqual("closedAt"))
            {
                if (!TryParseLong(value, out var closedAt))
                {
                    return false;
                }

                parsed = parsed with
                {
                    ClosedAt = closedAt < 0 ? null : FromUnixMilliseconds(closedAt)
                };
            }
            else if (key.SequenceEqual("up"))
            {
                if (!TryParseLong(value, out var upload))
                {
                    return false;
                }

                parsed = parsed with { UploadBytes = upload };
            }
            else if (key.SequenceEqual("down"))
            {
                if (!TryParseLong(value, out var download))
                {
                    return false;
                }

                parsed = parsed with { DownloadBytes = download };
            }
            else if (key.SequenceEqual("upPkts"))
            {
                if (!TryParseLong(value, out var uploadPackets))
                {
                    return false;
                }

                parsed = parsed with { UploadPackets = uploadPackets };
            }
            else if (key.SequenceEqual("downPkts"))
            {
                if (!TryParseLong(value, out var downloadPackets))
                {
                    return false;
                }

                parsed = parsed with { DownloadPackets = downloadPackets };
            }
            else if (key.SequenceEqual("scope"))
            {
                if (!ConnectionTelemetryNames.TryParseStatsScope(value, out var scope))
                {
                    return false;
                }

                parsed = parsed with { StatsScope = scope };
            }
            else if (key.SequenceEqual("lease"))
            {
                if (value.SequenceEqual("0"))
                {
                    parsed = parsed with { IsLease = false };
                }
                else if (value.SequenceEqual("1"))
                {
                    parsed = parsed with { IsLease = true };
                }
                else
                {
                    return false;
                }
            }
            else if (!IsEnvelopeToken(key))
            {
                // Strict: one unknown connection token invalidates the whole
                // record instead of being silently ignored.
                return false;
            }
        }

        if (connectionId <= 0)
        {
            return false;
        }

        connection = parsed;
        return true;
    }

    internal static long ToUnixMilliseconds(DateTimeOffset value)
    {
        return value.ToUnixTimeMilliseconds();
    }

    /// <summary>
    /// Envelope keys that legitimately appear on a <c>kind=conn</c> line in
    /// addition to the connection fields. They are validated by the frame
    /// parser, so the connection parser only has to tolerate them.
    /// </summary>
    private static bool IsEnvelopeToken(ReadOnlySpan<char> key)
    {
        return key.SequenceEqual("v")
            || key.SequenceEqual("kind")
            || key.SequenceEqual("epoch")
            || key.SequenceEqual("seq");
    }

    internal static DateTimeOffset FromUnixMilliseconds(long value)
    {
        if (value is < UnixEpochMinMilliseconds or > UnixEpochMaxMilliseconds)
        {
            return value < 0 ? DateTimeOffset.MinValue : DateTimeOffset.MaxValue;
        }

        return DateTimeOffset.FromUnixTimeMilliseconds(value);
    }

    private const long UnixEpochMinMilliseconds = -62135596800000L;
    private const long UnixEpochMaxMilliseconds = 253402300799999L;

    /// <summary>
    /// Enumerates "key=value" tokens and yields the split spans without
    /// allocating intermediate strings.
    /// </summary>
    internal static FieldEnumerator EnumerateFields(ReadOnlySpan<char> line)
    {
        return new FieldEnumerator(line);
    }

    internal ref struct FieldEnumerator
    {
        private readonly ReadOnlySpan<char> _line;
        private int _index;

        public FieldEnumerator(ReadOnlySpan<char> line)
        {
            _line = line;
            _index = 0;
            CurrentKey = default;
            CurrentValue = default;
        }

        public ReadOnlySpan<char> CurrentKey { get; private set; }

        public ReadOnlySpan<char> CurrentValue { get; private set; }

        public bool MoveNext()
        {
            while (_index < _line.Length && _line[_index] == ' ')
            {
                _index++;
            }

            if (_index >= _line.Length)
            {
                return false;
            }

            var start = _index;
            while (_index < _line.Length && _line[_index] != ' ')
            {
                _index++;
            }

            var token = _line[start.._index];
            var separator = token.IndexOf('=');
            if (separator <= 0)
            {
                return false;
            }

            CurrentKey = token[..separator];
            CurrentValue = token[(separator + 1)..];
            return true;
        }
    }

    internal static StringBuilder AppendNumber(this StringBuilder builder, long value)
    {
        return builder.Append(value.ToString(CultureInfo.InvariantCulture));
    }

    private static bool TryParseLong(ReadOnlySpan<char> value, out long parsed)
    {
        return long.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed);
    }
}
