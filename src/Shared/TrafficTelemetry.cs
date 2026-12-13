using System.Globalization;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Wire protocol for the traffic telemetry channel.
/// Telemetry is streamed over a named pipe as compact single-line key=value
/// frames and is intentionally kept out of the log files.
/// </summary>
/// <remarks>
/// Frame kinds:
/// <list type="bullet">
/// <item><c>kind=summary</c> aggregate counters plus a live connection count.</item>
/// <item><c>kind=full</c> batch header announcing <c>count</c> following <c>kind=conn</c> records.</item>
/// <item><c>kind=upsert</c> batch header announcing <c>count</c> following <c>kind=conn</c> records.</item>
/// <item><c>kind=remove</c> up to <see cref="MaxRemovedIdsPerFrame"/> ids in one line.</item>
/// <item><c>kind=conn</c> one <see cref="ConnectionSnapshot"/>.</item>
/// </list>
/// Legacy v1 lines (<c>seq=.. up=..</c> without a <c>v=</c>/<c>kind=</c> token)
/// are still accepted as summaries so an older relay can drive a newer UI.
/// </remarks>
internal static partial class TrafficTelemetryProtocol
{
    /// <summary>Named pipe name shared by the UI server and the relay client.</summary>
    public const string PipeName = "ProxiFyre.Telemetry.v1";

    /// <summary>Wire revision written by this build.</summary>
    public const int ProtocolVersion = 2;

    /// <summary>Hard limit for one line, newline excluded. Longer lines are a protocol violation.</summary>
    public const int MaxLineChars = 256 * 1024;

    /// <summary>Hard limit for connection records accepted in one full/delta batch.</summary>
    public const int MaxConnectionsPerFrame = 8192;

    /// <summary>Hard limit for ids packed into a single <c>kind=remove</c> frame.</summary>
    public const int MaxRemovedIdsPerFrame = 256;

    /// <summary>
    /// Per-string-field limit applied when encoding. Keeps one record line far
    /// below <see cref="MaxLineChars"/> even when paths are pathological.
    /// </summary>
    public const int MaxFieldChars = 2048;

    private const string VersionKey = "v";
    private const string KindKey = "kind";

    /// <summary>Writes the legacy v1 summary line without a <c>v=</c>/<c>kind=</c> token.</summary>
    public static string Serialize(TrafficSnapshot snapshot, long sequence)
    {
        return string.Create(
            CultureInfo.InvariantCulture,
            $"seq={sequence} up={snapshot.UploadBytes} down={snapshot.DownloadBytes} upRate={snapshot.UploadBytesPerSecond} downRate={snapshot.DownloadBytesPerSecond} tcpUp={snapshot.TcpUploadBytes} tcpDown={snapshot.TcpDownloadBytes} tcpUpRate={snapshot.TcpUploadBytesPerSecond} tcpDownRate={snapshot.TcpDownloadBytesPerSecond} udpUp={snapshot.UdpUploadBytes} udpDown={snapshot.UdpDownloadBytes} udpUpRate={snapshot.UdpUploadBytesPerSecond} udpDownRate={snapshot.UdpDownloadBytesPerSecond}");
    }

    /// <summary>Serializes one <c>kind=summary</c> frame.</summary>
    public static string SerializeSummary(TrafficSnapshot snapshot, long epoch, long sequence, int connectionCount)
    {
        var builder = new StringBuilder(384);
        AppendEnvelope(builder, TrafficTelemetryFrameKind.Summary, epoch, sequence);
        builder.Append(" conns=").Append(Format(Math.Max(0, connectionCount)));
        AppendSnapshotCounters(builder, snapshot);
        return builder.ToString();
    }

    /// <summary>Serializes a <c>kind=full</c> or <c>kind=upsert</c> batch header.</summary>
    public static string SerializeBatchHeader(
        TrafficTelemetryFrameKind kind,
        long epoch,
        long sequence,
        int count)
    {
        if (kind is not (TrafficTelemetryFrameKind.Full or TrafficTelemetryFrameKind.Upsert))
        {
            throw new ArgumentOutOfRangeException(nameof(kind), kind, "Only full and upsert frames are batch headers.");
        }

        var builder = new StringBuilder(112);
        AppendEnvelope(builder, kind, epoch, sequence);
        builder.Append(" count=").Append(Format(Math.Clamp(count, 0, MaxConnectionsPerFrame)));
        return builder.ToString();
    }

    /// <summary>Serializes one <c>kind=conn</c> connection record.</summary>
    public static string SerializeConnection(ConnectionSnapshot connection, long epoch, long sequence)
    {
        var builder = new StringBuilder(640);
        AppendEnvelope(builder, TrafficTelemetryFrameKind.Connection, epoch, sequence);
        AppendConnectionFields(builder, connection);
        return builder.ToString();
    }

    /// <summary>
    /// Serializes one <c>kind=remove</c> frame. The id count is clamped to
    /// <see cref="MaxRemovedIdsPerFrame"/>; callers must chunk larger removals by
    /// advancing <paramref name="startIndex"/>.
    /// </summary>
    public static string SerializeRemoved(
        long epoch,
        long sequence,
        IReadOnlyList<long> ids,
        int startIndex = 0,
        int count = -1)
    {
        var start = Math.Clamp(startIndex, 0, ids.Count);
        var take = Math.Clamp(
            count < 0 ? ids.Count - start : count,
            0,
            Math.Min(ids.Count - start, MaxRemovedIdsPerFrame));
        var builder = new StringBuilder(72 + (take * 8));
        AppendEnvelope(builder, TrafficTelemetryFrameKind.Remove, epoch, sequence);
        builder.Append(" count=").Append(Format(take));
        if (take > 0)
        {
            builder.Append(" ids=");
            for (var index = 0; index < take; index++)
            {
                if (index > 0)
                {
                    builder.Append(',');
                }

                builder.Append(Format(ids[start + index]));
            }
        }

        return builder.ToString();
    }

    /// <summary>
    /// Parses any frame. Returns false for malformed, unsupported, or
    /// over-sized input; the caller must treat that as a protocol violation.
    /// </summary>
    public static bool TryParseFrame(ReadOnlySpan<char> line, out TrafficTelemetryFrame frame)
    {
        frame = default;
        var trimmed = line.Trim();
        if (trimmed.IsEmpty || trimmed.Length > MaxLineChars)
        {
            return false;
        }

        return LooksLikeFrame(trimmed)
            ? TryParseStructuredFrame(trimmed, out frame)
            : TryParseLegacySummary(trimmed, out frame);
    }

    /// <summary>
    /// Parses a v2 summary frame or a legacy v1 <c>seq= up= down=..</c> line.
    /// Retained so existing callers and older relays keep working.
    /// </summary>
    public static bool TryParse(string line, out long sequence, out TrafficSnapshot snapshot)
    {
        sequence = 0;
        snapshot = default;
        if (!TryParseFrame(line, out var frame))
        {
            return false;
        }

        switch (frame.Kind)
        {
            case TrafficTelemetryFrameKind.Summary:
            case TrafficTelemetryFrameKind.LegacySummary:
                sequence = frame.Sequence;
                snapshot = frame.Snapshot;
                return true;
            default:
                return false;
        }
    }

    /// <summary>
    /// True when the token stream contains a <c>kind=</c> or <c>v=</c> token,
    /// i.e. it is a v2 frame rather than a legacy summary.
    /// </summary>
    private static bool LooksLikeFrame(ReadOnlySpan<char> line)
    {
        var fields = new FieldEnumerator(line);
        while (fields.MoveNext())
        {
            if (fields.CurrentKey.SequenceEqual(KindKey)
                || fields.CurrentKey.SequenceEqual(VersionKey))
            {
                return true;
            }
        }

        return false;
    }

    private static bool TryParseStructuredFrame(ReadOnlySpan<char> line, out TrafficTelemetryFrame frame)
    {
        frame = default;
        var version = 0;
        var kindText = ReadOnlySpan<char>.Empty;
        long epoch = 0;
        long sequence = 0;
        var count = -1;
        var connectionCount = -1;
        var hasUnknownKey = false;
        List<long>? removed = null;

        var fields = new FieldEnumerator(line);
        while (fields.MoveNext())
        {
            var key = fields.CurrentKey;
            var value = fields.CurrentValue;
            if (key.SequenceEqual(VersionKey))
            {
                if (!TryParseInt32(value, out version) || version != ProtocolVersion)
                {
                    return false;
                }

                continue;
            }

            if (key.SequenceEqual(KindKey))
            {
                kindText = value;
                continue;
            }

            if (key.SequenceEqual("epoch"))
            {
                if (!TryParseLong(value, out epoch))
                {
                    return false;
                }

                continue;
            }

            if (key.SequenceEqual("seq"))
            {
                if (!TryParseLong(value, out sequence))
                {
                    return false;
                }

                continue;
            }

            if (key.SequenceEqual("count"))
            {
                if (!TryParseInt32(value, out count) || count is < 0 or > MaxConnectionsPerFrame)
                {
                    return false;
                }

                continue;
            }

            if (key.SequenceEqual("conns"))
            {
                if (!TryParseInt32(value, out connectionCount) || connectionCount < 0)
                {
                    return false;
                }

                continue;
            }

            if (key.SequenceEqual("ids"))
            {
                if (!TryParseRemovedIds(value, out removed))
                {
                    return false;
                }

                continue;
            }

            // Summary counters and connection fields have their own strict
            // parsers, which reject any token they do not know. Only the
            // header-only kinds (full/upsert/remove) rely on the envelope being
            // closed, so an unknown token there is a protocol violation.
            hasUnknownKey = true;
        }

        if (version != ProtocolVersion || kindText.IsEmpty)
        {
            return false;
        }

        var isSummaryKind = kindText.SequenceEqual("summary");
        var isConnectionKind = kindText.SequenceEqual("conn");
        if (hasUnknownKey && !isSummaryKind && !isConnectionKind)
        {
            return false;
        }

        if (epoch <= 0 || sequence <= 0)
        {
            return false;
        }

        if (isSummaryKind)
        {
            if (!TryParseSnapshotCounters(line, out var snapshot) || connectionCount < 0)
            {
                return false;
            }

            frame = new TrafficTelemetryFrame(
                TrafficTelemetryFrameKind.Summary,
                epoch,
                sequence,
                connectionCount,
                snapshot,
                default,
                0,
                []);
            return true;
        }

        if (kindText.SequenceEqual("full") || kindText.SequenceEqual("upsert"))
        {
            // A zero-count full is legal and means "the relay owns no live
            // connections"; the reader must clear its set. A zero-count upsert
            // carries no information and is therefore rejected.
            var isFull = kindText.SequenceEqual("full");
            if (count < 0 || (!isFull && count == 0))
            {
                return false;
            }

            frame = new TrafficTelemetryFrame(
                isFull
                    ? TrafficTelemetryFrameKind.Full
                    : TrafficTelemetryFrameKind.Upsert,
                epoch,
                sequence,
                count,
                default,
                default,
                0,
                []);
            return true;
        }

        if (kindText.SequenceEqual("remove"))
        {
            if (count <= 0 || removed is null || removed.Count != count)
            {
                return false;
            }

            frame = new TrafficTelemetryFrame(
                TrafficTelemetryFrameKind.Remove,
                epoch,
                sequence,
                count,
                default,
                default,
                0,
                removed);
            return true;
        }

        if (kindText.SequenceEqual("conn"))
        {
            if (!TryParseConnectionFields(line, out var connection, out var connectionId))
            {
                return false;
            }

            if (connection.RelayEpoch != 0 && connection.RelayEpoch != epoch)
            {
                return false;
            }

            frame = new TrafficTelemetryFrame(
                TrafficTelemetryFrameKind.Connection,
                epoch,
                sequence,
                1,
                default,
                connection,
                connectionId,
                []);
            return true;
        }

        return false;
    }

    private static bool TryParseLegacySummary(ReadOnlySpan<char> line, out TrafficTelemetryFrame frame)
    {
        frame = default;
        if (!TryParseSnapshotCounters(line, out var snapshot, out var sequence))
        {
            return false;
        }

        if (sequence <= 0)
        {
            return false;
        }

        frame = new TrafficTelemetryFrame(
            TrafficTelemetryFrameKind.LegacySummary,
            0,
            sequence,
            0,
            snapshot,
            default,
            0,
            []);
        return true;
    }

    /// <summary>
    /// Reads the twelve aggregate counters. Rejects unknown keys so a
    /// mismatched writer is detected rather than silently mis-parsed.
    /// </summary>
    private static bool TryParseSnapshotCounters(ReadOnlySpan<char> line, out TrafficSnapshot snapshot)
    {
        return TryParseSnapshotCounters(line, out snapshot, out _);
    }

    private static bool TryParseSnapshotCounters(
        ReadOnlySpan<char> line,
        out TrafficSnapshot snapshot,
        out long sequence)
    {
        snapshot = default;
        sequence = 0;
        long up = 0;
        long down = 0;
        long upRate = 0;
        long downRate = 0;
        long tcpUp = 0;
        long tcpDown = 0;
        long tcpUpRate = 0;
        long tcpDownRate = 0;
        long udpUp = 0;
        long udpDown = 0;
        long udpUpRate = 0;
        long udpDownRate = 0;
        var hasSequence = false;

        var fields = new FieldEnumerator(line);
        while (fields.MoveNext())
        {
            var key = fields.CurrentKey;
            var value = fields.CurrentValue;
            if (IsEnvelopeKey(key))
            {
                continue;
            }

            if (!TryParseLong(value, out var parsed))
            {
                return false;
            }

            switch (key)
            {
                case "seq":
                    sequence = parsed;
                    hasSequence = true;
                    break;
                case "up":
                    up = parsed;
                    break;
                case "down":
                    down = parsed;
                    break;
                case "upRate":
                    upRate = parsed;
                    break;
                case "downRate":
                    downRate = parsed;
                    break;
                case "tcpUp":
                    tcpUp = parsed;
                    break;
                case "tcpDown":
                    tcpDown = parsed;
                    break;
                case "tcpUpRate":
                    tcpUpRate = parsed;
                    break;
                case "tcpDownRate":
                    tcpDownRate = parsed;
                    break;
                case "udpUp":
                    udpUp = parsed;
                    break;
                case "udpDown":
                    udpDown = parsed;
                    break;
                case "udpUpRate":
                    udpUpRate = parsed;
                    break;
                case "udpDownRate":
                    udpDownRate = parsed;
                    break;
                default:
                    return false;
            }
        }

        if (!hasSequence)
        {
            return false;
        }

        snapshot = new TrafficSnapshot(
            up,
            down,
            upRate,
            downRate,
            tcpUp,
            tcpDown,
            tcpUpRate,
            tcpDownRate,
            udpUp,
            udpDown,
            udpUpRate,
            udpDownRate);
        return true;
    }

    private static bool IsEnvelopeKey(ReadOnlySpan<char> key)
    {
        return key.SequenceEqual(VersionKey)
            || key.SequenceEqual(KindKey)
            || key.SequenceEqual("epoch")
            || key.SequenceEqual("count")
            || key.SequenceEqual("conns")
            || key.SequenceEqual("ids");
    }

    private static bool TryParseRemovedIds(ReadOnlySpan<char> value, out List<long>? ids)
    {
        var parsed = new List<long>(Math.Min(MaxRemovedIdsPerFrame, 16));
        while (!value.IsEmpty)
        {
            var separator = value.IndexOf(',');
            var token = separator < 0 ? value : value[..separator];
            if (!TryParseLong(token, out var id) || id <= 0)
            {
                ids = null;
                return false;
            }

            parsed.Add(id);
            if (parsed.Count > MaxRemovedIdsPerFrame)
            {
                ids = null;
                return false;
            }

            value = separator < 0 ? ReadOnlySpan<char>.Empty : value[(separator + 1)..];
        }

        if (parsed.Count == 0)
        {
            ids = null;
            return false;
        }

        ids = parsed;
        return true;
    }

    private static void AppendEnvelope(
        StringBuilder builder,
        TrafficTelemetryFrameKind kind,
        long epoch,
        long sequence)
    {
        builder.Append(VersionKey)
            .Append('=')
            .Append(Format(ProtocolVersion))
            .Append(' ')
            .Append(KindKey)
            .Append('=')
            .Append(KindText(kind))
            .Append(" epoch=")
            .Append(Format(epoch))
            .Append(" seq=")
            .Append(Format(sequence));
    }

    private static void AppendSnapshotCounters(StringBuilder builder, TrafficSnapshot snapshot)
    {
        builder.Append(" up=").Append(Format(snapshot.UploadBytes));
        builder.Append(" down=").Append(Format(snapshot.DownloadBytes));
        builder.Append(" upRate=").Append(Format(snapshot.UploadBytesPerSecond));
        builder.Append(" downRate=").Append(Format(snapshot.DownloadBytesPerSecond));
        builder.Append(" tcpUp=").Append(Format(snapshot.TcpUploadBytes));
        builder.Append(" tcpDown=").Append(Format(snapshot.TcpDownloadBytes));
        builder.Append(" tcpUpRate=").Append(Format(snapshot.TcpUploadBytesPerSecond));
        builder.Append(" tcpDownRate=").Append(Format(snapshot.TcpDownloadBytesPerSecond));
        builder.Append(" udpUp=").Append(Format(snapshot.UdpUploadBytes));
        builder.Append(" udpDown=").Append(Format(snapshot.UdpDownloadBytes));
        builder.Append(" udpUpRate=").Append(Format(snapshot.UdpUploadBytesPerSecond));
        builder.Append(" udpDownRate=").Append(Format(snapshot.UdpDownloadBytesPerSecond));
    }

    private static string KindText(TrafficTelemetryFrameKind kind)
    {
        return kind switch
        {
            TrafficTelemetryFrameKind.Summary => "summary",
            TrafficTelemetryFrameKind.LegacySummary => "summary",
            TrafficTelemetryFrameKind.Full => "full",
            TrafficTelemetryFrameKind.Upsert => "upsert",
            TrafficTelemetryFrameKind.Remove => "remove",
            TrafficTelemetryFrameKind.Connection => "conn",
            _ => "conn"
        };
    }

    private static string Format(long value)
    {
        return value.ToString(CultureInfo.InvariantCulture);
    }

    private static string Format(int value)
    {
        return value.ToString(CultureInfo.InvariantCulture);
    }

    private static bool TryParseInt32(ReadOnlySpan<char> value, out int parsed)
    {
        return int.TryParse(value, NumberStyles.Integer, CultureInfo.InvariantCulture, out parsed);
    }
}

/// <summary>Frame kinds understood by <see cref="TrafficTelemetryProtocol.TryParseFrame"/>.</summary>
internal enum TrafficTelemetryFrameKind
{
    Unknown = 0,
    Summary = 1,
    LegacySummary = 2,
    Full = 3,
    Upsert = 4,
    Remove = 5,
    Connection = 6
}

/// <summary>One parsed telemetry frame.</summary>
internal readonly record struct TrafficTelemetryFrame(
    TrafficTelemetryFrameKind Kind,
    long Epoch,
    long Sequence,
    int Count,
    TrafficSnapshot Snapshot,
    ConnectionSnapshot Connection,
    long ConnectionId,
    IReadOnlyList<long> RemovedIds)
{
    public bool IsConnectionRecord => Kind == TrafficTelemetryFrameKind.Connection;

    public bool IsBatchHeader => Kind is TrafficTelemetryFrameKind.Full or TrafficTelemetryFrameKind.Upsert;

    public bool IsAggregate => Kind is TrafficTelemetryFrameKind.Summary or TrafficTelemetryFrameKind.LegacySummary;
}

/// <summary>
/// Typed aggregate message handed to the UI. The snapshot is the rate-bearing
/// state; epoch and sequence identify the relay session and the sample, so a
/// late summary cannot overwrite a newer relay session.
/// </summary>
internal readonly record struct TrafficSummaryMessage(
    TrafficSnapshot Snapshot,
    long RelayEpoch,
    long Sequence,
    int ConnectionCount)
{
    public static TrafficSummaryMessage Empty => new(TrafficSnapshot.Empty, 0, 0, 0);
}
