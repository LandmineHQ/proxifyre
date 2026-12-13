namespace ProxiFyre;

/// <summary>
/// Converts cumulative relay payload counters into rates on one sampling task.
/// The first sample only establishes a baseline; bytes counted before sampling
/// began are not attributed to a fictional one-second interval.
/// </summary>
internal sealed class TrafficRateSampler
{
    private readonly TrafficCounter _counter;
    private readonly TimeProvider _timeProvider;
    private TrafficTotals _previous;
    private long _previousTimestamp;
    private bool _hasBaseline;

    public TrafficRateSampler(TrafficCounter counter, TimeProvider timeProvider)
    {
        _counter = counter ?? throw new ArgumentNullException(nameof(counter));
        _timeProvider = timeProvider ?? throw new ArgumentNullException(nameof(timeProvider));
    }

    /// <summary>Samples the live counters against the monotonic-clock baseline.</summary>
    public TrafficSnapshot Sample()
    {
        var timestamp = _timeProvider.GetTimestamp();
        var elapsed = _hasBaseline
            ? _timeProvider.GetElapsedTime(_previousTimestamp, timestamp)
            : TimeSpan.Zero;
        return SampleAt(_counter.Read(), elapsed, timestamp);
    }

    /// <summary>
    /// Forgets the rate baseline. A new relay session must not inherit the
    /// previous session's totals or clock sample.
    /// </summary>
    public void Reset()
    {
        _hasBaseline = false;
        _previous = default;
        _previousTimestamp = 0;
    }

    // Kept separate from the clock so first-sample, sub-second, zero-interval
    // and counter-reset behavior can be tested deterministically.
    internal TrafficSnapshot SampleAt(TrafficTotals current, TimeSpan elapsed, long timestamp = 0)
    {
        var rateElapsed = _hasBaseline && elapsed > TimeSpan.Zero
            ? elapsed.TotalSeconds
            : 0;
        var snapshot = new TrafficSnapshot(
            current.UploadBytes,
            current.DownloadBytes,
            Rate(current.UploadBytes, _previous.UploadBytes, rateElapsed),
            Rate(current.DownloadBytes, _previous.DownloadBytes, rateElapsed),
            current.TcpUploadBytes,
            current.TcpDownloadBytes,
            Rate(current.TcpUploadBytes, _previous.TcpUploadBytes, rateElapsed),
            Rate(current.TcpDownloadBytes, _previous.TcpDownloadBytes, rateElapsed),
            current.UdpUploadBytes,
            current.UdpDownloadBytes,
            Rate(current.UdpUploadBytes, _previous.UdpUploadBytes, rateElapsed),
            Rate(current.UdpDownloadBytes, _previous.UdpDownloadBytes, rateElapsed));

        _previous = current;
        _previousTimestamp = timestamp;
        _hasBaseline = true;
        return snapshot;
    }

    private static long Rate(long current, long previous, double elapsedSeconds)
    {
        if (elapsedSeconds <= 0 || current <= previous)
        {
            return 0;
        }

        var delta = current - previous;
        var rate = delta / elapsedSeconds;
        return rate >= long.MaxValue ? long.MaxValue : (long)rate;
    }
}
