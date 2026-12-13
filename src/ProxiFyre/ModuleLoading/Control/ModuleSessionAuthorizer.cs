namespace ProxiFyre;

/// <summary>
/// Owns the authenticated controller identity for one loaded module: the
/// session token, the controller window that receives events, and the heartbeat
/// timestamp. It deliberately has no access to the relay, so a rejected command
/// cannot observe or mutate relay state through this type.
/// </summary>
/// <remarks>
/// Trust rules preserved from the previous single-class implementation:
/// the first controller must be a same-session <c>ProxiFyre.exe</c> or
/// <c>TrafficTest.exe</c> and must send ATTACH or RUN. A different token may
/// take over only through such a sender and only after the previous reply
/// window/process is gone. Every other command requires the established token.
/// </remarks>
internal sealed class ModuleSessionAuthorizer
{
    private static readonly string[] TrustedProcessNames = ["ProxiFyre.exe", "TrafficTest.exe"];

    private readonly IModuleSenderIdentity _identity;
    private readonly TimeProvider _timeProvider;
    private readonly object _sync = new();
    private string? _sessionToken;
    private nint _replyWindow;
    private int _replyProcessId;
    private long _lastHeartbeatTimestamp;

    public ModuleSessionAuthorizer(IModuleSenderIdentity identity, TimeProvider timeProvider)
    {
        _identity = identity;
        _timeProvider = timeProvider;
    }

    public string? SessionToken
    {
        get
        {
            lock (_sync)
            {
                return _sessionToken;
            }
        }
    }

    /// <summary>Controller window that receives module events, or zero.</summary>
    public nint ReplyWindow
    {
        get
        {
            lock (_sync)
            {
                return _replyWindow;
            }
        }
    }

    /// <summary>
    /// Current controller endpoint: the window that receives events and the
    /// token stamped on them. Both are read under one lock so an event can never
    /// mix the previous controller's window with a newer token.
    /// </summary>
    public ModuleControllerEndpoint Endpoint
    {
        get
        {
            lock (_sync)
            {
                return new ModuleControllerEndpoint(_sessionToken, _replyWindow);
            }
        }
    }

    public long LastHeartbeatMilliseconds
    {
        get
        {
            lock (_sync)
            {
                return _lastHeartbeatTimestamp;
            }
        }
    }

    /// <summary>
    /// Authorizes one command and, when it is accepted, records the controller
    /// that receives events. Authorization and binding happen under one lock so
    /// a rejected frame can never redirect events, while a valid takeover cannot
    /// be observed half-applied.
    /// </summary>
    public bool TryAccept(
        ModuleCommandKind kind,
        IReadOnlyDictionary<string, string> parameters,
        nint senderWindow,
        nint replyWindow)
    {
        if (!parameters.TryGetValue("sessionToken", out var token) || string.IsNullOrWhiteSpace(token))
        {
            return false;
        }

        lock (_sync)
        {
            if (string.IsNullOrEmpty(_sessionToken))
            {
                if (kind is not (ModuleCommandKind.Attach or ModuleCommandKind.Run)
                    || !IsTrustedBootstrapper(senderWindow))
                {
                    return false;
                }

                _sessionToken = token;
            }
            else if (!token.Equals(_sessionToken, StringComparison.Ordinal))
            {
                if (kind is not (ModuleCommandKind.Attach or ModuleCommandKind.Run)
                    || senderWindow == nint.Zero
                    || !IsTrustedBootstrapper(senderWindow)
                    || IsReplySessionAliveLocked())
                {
                    return false;
                }

                _sessionToken = token;
            }

            if (replyWindow != nint.Zero)
            {
                _replyWindow = replyWindow;
                _replyProcessId = _identity.GetProcessId(senderWindow);
            }

            _lastHeartbeatTimestamp = _timeProvider.GetTimestamp();
            return true;
        }
    }

    /// <summary>Marks a heartbeat without changing which window receives events.</summary>
    public void MarkHeartbeat()
    {
        lock (_sync)
        {
            _lastHeartbeatTimestamp = _timeProvider.GetTimestamp();
        }
    }

    /// <summary>True when the controller has been silent longer than the timeout.</summary>
    public bool HasHeartbeatExpired(TimeSpan timeout)
    {
        long timestamp;
        lock (_sync)
        {
            timestamp = _lastHeartbeatTimestamp;
        }

        if (timestamp == 0)
        {
            return false;
        }

        var elapsed = _timeProvider.GetElapsedTime(timestamp);
        return elapsed > timeout;
    }

    public TimeSpan GetHeartbeatAge()
    {
        long timestamp;
        lock (_sync)
        {
            timestamp = _lastHeartbeatTimestamp;
        }

        return timestamp == 0 ? TimeSpan.Zero : _timeProvider.GetElapsedTime(timestamp);
    }

    private bool IsReplySessionAliveLocked()
    {
        if (_replyWindow == nint.Zero || !_identity.IsWindowAlive(_replyWindow))
        {
            return false;
        }

        if (_replyProcessId <= 0)
        {
            return true;
        }

        return _identity.IsProcessAlive(_replyProcessId)
            && _identity.IsSameSession(_replyProcessId);
    }

    private bool IsTrustedBootstrapper(nint senderWindow)
    {
        var processId = _identity.GetProcessId(senderWindow);
        if (processId <= 0)
        {
            return false;
        }

        var processName = _identity.GetProcessName(processId);
        if (processName is null
            || !TrustedProcessNames.Any(name => name.Equals(processName, StringComparison.OrdinalIgnoreCase)))
        {
            return false;
        }

        return _identity.IsSameSession(processId);
    }
}
