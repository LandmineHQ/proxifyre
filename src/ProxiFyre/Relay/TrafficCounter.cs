namespace ProxiFyre;

/// <summary>
/// Raw cumulative relay payload counters. Reading them never computes a rate
/// and never publishes telemetry: the data plane only performs atomic adds.
/// </summary>
internal sealed class TrafficCounter
{
    private long _tcpUploadBytes;
    private long _tcpDownloadBytes;
    private long _udpUploadBytes;
    private long _udpDownloadBytes;

    public void AddTcpUpload(long bytes)
    {
        Add(ref _tcpUploadBytes, bytes);
    }

    public void AddTcpDownload(long bytes)
    {
        Add(ref _tcpDownloadBytes, bytes);
    }

    public void AddUdpUpload(long bytes)
    {
        Add(ref _udpUploadBytes, bytes);
    }

    public void AddUdpDownload(long bytes)
    {
        Add(ref _udpDownloadBytes, bytes);
    }

    /// <summary>Reads the four cumulative values without deriving rates.</summary>
    public TrafficTotals Read()
    {
        return new TrafficTotals(
            Interlocked.Read(ref _tcpUploadBytes),
            Interlocked.Read(ref _tcpDownloadBytes),
            Interlocked.Read(ref _udpUploadBytes),
            Interlocked.Read(ref _udpDownloadBytes));
    }

    public void Reset()
    {
        Interlocked.Exchange(ref _tcpUploadBytes, 0);
        Interlocked.Exchange(ref _tcpDownloadBytes, 0);
        Interlocked.Exchange(ref _udpUploadBytes, 0);
        Interlocked.Exchange(ref _udpDownloadBytes, 0);
    }

    private static void Add(ref long counter, long bytes)
    {
        if (bytes > 0)
        {
            Interlocked.Add(ref counter, bytes);
        }
    }
}

/// <summary>One point-in-time read of the cumulative relay counters.</summary>
internal readonly record struct TrafficTotals(
    long TcpUploadBytes,
    long TcpDownloadBytes,
    long UdpUploadBytes,
    long UdpDownloadBytes)
{
    public long UploadBytes => TcpUploadBytes + UdpUploadBytes;

    public long DownloadBytes => TcpDownloadBytes + UdpDownloadBytes;
}

/// <summary>
/// Snapshot published to the UI and the CLI. The cumulative fields are relay
/// payload bytes; the rate fields are derived by <see cref="TrafficRateSampler"/>.
/// </summary>
internal readonly record struct TrafficSnapshot(
    long UploadBytes,
    long DownloadBytes,
    long UploadBytesPerSecond,
    long DownloadBytesPerSecond,
    long TcpUploadBytes,
    long TcpDownloadBytes,
    long TcpUploadBytesPerSecond,
    long TcpDownloadBytesPerSecond,
    long UdpUploadBytes,
    long UdpDownloadBytes,
    long UdpUploadBytesPerSecond,
    long UdpDownloadBytesPerSecond)
{
    public TrafficSnapshot(
        long uploadBytes,
        long downloadBytes,
        long uploadBytesPerSecond,
        long downloadBytesPerSecond)
        : this(
            uploadBytes,
            downloadBytes,
            uploadBytesPerSecond,
            downloadBytesPerSecond,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0)
    {
    }

    public static TrafficSnapshot Empty => new(0, 0, 0, 0);
}
