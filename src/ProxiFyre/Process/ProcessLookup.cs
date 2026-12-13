using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace ProxiFyre;

internal sealed class ProcessLookup
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;
    private const int UdpTableOwnerPid = 1;
    private const int ErrorInsufficientBuffer = 122;
    private const int NoError = 0;
    private const uint ProcessQueryLimitedInformation = 0x1000;
    private static readonly TimeSpan ForcedRefreshInterval = TimeSpan.FromMilliseconds(100);

    private readonly TimeSpan _refreshInterval = TimeSpan.FromMilliseconds(250);
    private readonly TimeSpan _processCacheTtl = TimeSpan.FromSeconds(1);
    private readonly TimeSpan _processIdentityCacheTtl = TimeSpan.FromMilliseconds(250);
    private readonly ConcurrentDictionary<int, CachedProcessInfo> _processCache = new();
    private readonly ConcurrentDictionary<int, ProcessIdentityCheck> _processIdentityChecks = new();
    private readonly ConcurrentDictionary<string, long> _warningTimes = new();
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly TimeProvider _timeProvider;
    private readonly bool _logRefreshes;
    private readonly object _sync = new();
    private TcpTableSnapshot _tcpSnapshot = TcpTableSnapshot.Empty;
    private UdpTableSnapshot _udpSnapshot = UdpTableSnapshot.Empty;
    private DateTimeOffset _lastTcpRefresh = DateTimeOffset.MinValue;
    private DateTimeOffset _lastUdpRefresh = DateTimeOffset.MinValue;
    private DateTimeOffset _nextTcpForcedRefresh = DateTimeOffset.MinValue;
    private DateTimeOffset _nextUdpForcedRefresh = DateTimeOffset.MinValue;

    public ProcessLookup(
        Action<string>? log = null,
        TimeProvider? timeProvider = null,
        bool logRefreshes = false,
        Action<string>? warningLog = null)
    {
        _log = log ?? (_ => { });
        _warningLog = warningLog ?? _log;
        _timeProvider = timeProvider ?? TimeProvider.System;
        _logRefreshes = logRefreshes;
    }

    public ProcessInfo? LookupTcpOwner(TcpSessionKey session, bool forceRefresh = false)
    {
        return TryGetTcpOwnerPid(session, forceRefresh, out var pid)
            ? GetProcessInfo(pid)
            : null;
    }

    public bool TryGetTcpOwnerPid(
        TcpSessionKey session,
        bool forceRefresh,
        out int pid)
    {
        if (forceRefresh)
        {
            RefreshTcp(force: true);
        }
        else
        {
            EnsureTcpFresh();
        }

        // The snapshot is read once and reused for every probe in this call: a table
        // swap between two dictionary lookups could otherwise produce a "session is
        // owned but no local endpoint" answer from two different tables.
        var snapshot = Volatile.Read(ref _tcpSnapshot);
        if (snapshot.Owners.TryGetValue(session, out var ownerPid) && ownerPid > 0)
        {
            pid = ownerPid;
            return true;
        }

        if (TryLookupTcpLocalPid(snapshot, session.LocalAddress, session.LocalPort, out pid))
        {
            return true;
        }

        RefreshTcp(force: true);
        snapshot = Volatile.Read(ref _tcpSnapshot);

        if (snapshot.Owners.TryGetValue(session, out ownerPid) && ownerPid > 0)
        {
            pid = ownerPid;
            return true;
        }

        return TryLookupTcpLocalPid(snapshot, session.LocalAddress, session.LocalPort, out pid);
    }

    public ProcessInfo? LookupUdpOwner(UdpEndpointKey endpoint, bool forceRefresh = false)
    {
        return TryGetUdpOwnerPid(endpoint, forceRefresh, out var pid)
            ? GetProcessInfo(pid)
            : null;
    }

    public bool TryGetUdpOwnerPid(
        UdpEndpointKey endpoint,
        bool forceRefresh,
        out int pid)
    {
        if (forceRefresh)
        {
            RefreshUdp(force: true);
        }
        else
        {
            EnsureUdpFresh();
        }

        if (TryLookupUdpPid(endpoint, out var ownerPid) && ownerPid > 0)
        {
            pid = ownerPid;
            return true;
        }

        RefreshUdp(force: true);

        return TryLookupUdpPid(endpoint, out pid);
    }

    private bool TryLookupUdpPid(UdpEndpointKey endpoint, out int pid)
    {
        return TryResolveUdpOwnerFromTable(Volatile.Read(ref _udpSnapshot).Owners, endpoint, out pid);
    }

    /// <summary>
    /// Resolves a UDP endpoint against one owner table.
    ///
    /// The exact endpoint is tried first, then the same-family wildcard bind
    /// (<c>0.0.0.0</c> or <c>::</c>) on the same port. An IPv4 endpoint is then
    /// checked against an IPv6 wildcard: a dual-stack socket bound to <c>::</c>
    /// owns IPv4 traffic too, but the IP Helper table reports it only as an IPv6
    /// row, so without this last probe every IPv4 datagram sent through a
    /// dual-stack socket would be attributed to nobody.
    /// </summary>
    internal static bool TryResolveUdpOwnerFromTable(
        IReadOnlyDictionary<UdpEndpointKey, int> owners,
        UdpEndpointKey endpoint,
        out int pid)
    {
        if (owners.TryGetValue(endpoint, out pid) && pid > 0)
        {
            return true;
        }

        var isIpv4 = endpoint.LocalAddress.AddressFamily == AddressFamily.InterNetwork;
        var wildcard = isIpv4 ? IPAddress.Any : IPAddress.IPv6Any;
        if (owners.TryGetValue(new UdpEndpointKey(wildcard, endpoint.LocalPort), out pid) && pid > 0)
        {
            return true;
        }

        if (isIpv4
            && owners.TryGetValue(new UdpEndpointKey(IPAddress.IPv6Any, endpoint.LocalPort), out pid)
            && pid > 0)
        {
            return true;
        }

        pid = 0;
        return false;
    }

    private static bool TryLookupTcpLocalPid(
        TcpTableSnapshot snapshot,
        IPAddress localAddress,
        ushort localPort,
        out int pid)
    {
        var endpoint = new UdpEndpointKey(localAddress, localPort);
        if (snapshot.LocalOwners.TryGetValue(endpoint, out pid) && pid > 0)
        {
            return true;
        }

        if (snapshot.Listeners.TryGetValue(endpoint, out pid) && pid > 0)
        {
            return true;
        }

        var isIpv4 = localAddress.AddressFamily == AddressFamily.InterNetwork;
        var wildcard = isIpv4 ? IPAddress.Any : IPAddress.IPv6Any;
        var wildcardEndpoint = new UdpEndpointKey(wildcard, localPort);
        if (snapshot.LocalOwners.TryGetValue(wildcardEndpoint, out pid) && pid > 0)
        {
            return true;
        }

        if (snapshot.Listeners.TryGetValue(wildcardEndpoint, out pid) && pid > 0)
        {
            return true;
        }

        // Same dual-stack argument as for UDP: a listener bound to [::] also accepts
        // IPv4 connections.
        if (isIpv4)
        {
            var dualStackEndpoint = new UdpEndpointKey(IPAddress.IPv6Any, localPort);
            if (snapshot.LocalOwners.TryGetValue(dualStackEndpoint, out pid) && pid > 0)
            {
                return true;
            }

            if (snapshot.Listeners.TryGetValue(dualStackEndpoint, out pid) && pid > 0)
            {
                return true;
            }
        }

        if (snapshot.PortOwners.TryGetValue(localPort, out pid) && pid > 0)
        {
            return true;
        }

        pid = 0;
        return false;
    }

    private void EnsureTcpFresh()
    {
        if (_timeProvider.GetUtcNow() - _lastTcpRefresh > _refreshInterval)
        {
            RefreshTcp();
        }
    }

    private void EnsureUdpFresh()
    {
        if (_timeProvider.GetUtcNow() - _lastUdpRefresh > _refreshInterval)
        {
            RefreshUdp();
        }
    }

    private void RefreshTcp(bool force = false)
    {
        lock (_sync)
        {
            var now = _timeProvider.GetUtcNow();
            if (force && now < _nextTcpForcedRefresh)
            {
                return;
            }

            if (!force && now - _lastTcpRefresh <= _refreshInterval)
            {
                return;
            }

            if (force)
            {
                _nextTcpForcedRefresh = now + ForcedRefreshInterval;
            }

            var owners = new Dictionary<TcpSessionKey, int>();
            var localOwners = new Dictionary<UdpEndpointKey, int>();
            var portOwners = new Dictionary<ushort, int>();
            var listeners = new Dictionary<UdpEndpointKey, int>();
            // A family whose query fails must not publish a table missing that family:
            // it would replace real owners with an empty set and the relay would fall
            // back to pass-through for every flow on that family until the next refresh.
            var ipv4Succeeded = AddTcp4(owners, localOwners, portOwners, listeners);
            var ipv6Succeeded = AddTcp6(owners, localOwners, portOwners, listeners);
            if (!ipv4Succeeded && !ipv6Succeeded)
            {
                return;
            }

            Volatile.Write(
                ref _tcpSnapshot,
                new TcpTableSnapshot(owners, localOwners, portOwners, listeners));
            _lastTcpRefresh = now;
            if (_logRefreshes)
            {
                _log($"Process lookup TCP table refreshed: sessions={owners.Count}, listeners={listeners.Count}");
            }
        }
    }

    private void RefreshUdp(bool force = false)
    {
        lock (_sync)
        {
            var now = _timeProvider.GetUtcNow();
            if (force && now < _nextUdpForcedRefresh)
            {
                return;
            }

            if (!force && now - _lastUdpRefresh <= _refreshInterval)
            {
                return;
            }

            if (force)
            {
                _nextUdpForcedRefresh = now + ForcedRefreshInterval;
            }

            var owners = new Dictionary<UdpEndpointKey, int>();
            var ipv4Succeeded = AddUdp4(owners);
            var ipv6Succeeded = AddUdp6(owners);
            if (!ipv4Succeeded && !ipv6Succeeded)
            {
                return;
            }

            Volatile.Write(ref _udpSnapshot, new UdpTableSnapshot(owners));
            _lastUdpRefresh = now;
            if (_logRefreshes)
            {
                _log($"Process lookup UDP table refreshed: endpoints={owners.Count}");
            }
        }
    }

    private bool AddTcp4(
        Dictionary<TcpSessionKey, int> owners,
        Dictionary<UdpEndpointKey, int> localOwners,
        Dictionary<ushort, int> portOwners,
        Dictionary<UdpEndpointKey, int> listeners)
    {
        return QueryTable(
            "TCP IPv4 owner table",
            (IntPtr buffer, ref int size) => GetExtendedTcpTable(buffer, ref size, false, AfInet, TcpTableOwnerPidAll, 0),
            buffer =>
            {
                var rowCount = Marshal.ReadInt32(buffer);
                var rowPtr = IntPtr.Add(buffer, sizeof(uint));
                var rowSize = Marshal.SizeOf<MibTcpRowOwnerPid>();

                for (var i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    var localPort = FromNetworkOrderPort(row.LocalPort);
                    var remotePort = FromNetworkOrderPort(row.RemotePort);
                    if (localPort == 0)
                    {
                        continue;
                    }

                    var localAddress = FromIpv4RowAddress(row.LocalAddr);
                    AddTcpLocalOwner(localOwners, portOwners, localAddress, localPort, row.OwningPid);
                    if (remotePort == 0)
                    {
                        AddOwner(
                            listeners,
                            new UdpEndpointKey(localAddress, localPort),
                            row.OwningPid);
                        continue;
                    }

                    owners[new TcpSessionKey(localAddress, FromIpv4RowAddress(row.RemoteAddr), localPort, remotePort)] = row.OwningPid;
                }
            });
    }

    private bool AddTcp6(
        Dictionary<TcpSessionKey, int> owners,
        Dictionary<UdpEndpointKey, int> localOwners,
        Dictionary<ushort, int> portOwners,
        Dictionary<UdpEndpointKey, int> listeners)
    {
        return QueryTable(
            "TCP IPv6 owner table",
            (IntPtr buffer, ref int size) => GetExtendedTcpTable(buffer, ref size, false, AfInet6, TcpTableOwnerPidAll, 0),
            buffer =>
            {
                var rowCount = Marshal.ReadInt32(buffer);
                var rowPtr = IntPtr.Add(buffer, sizeof(uint));
                var rowSize = Marshal.SizeOf<MibTcp6RowOwnerPid>();

                for (var i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibTcp6RowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    var localPort = FromNetworkOrderPort(row.LocalPort);
                    var remotePort = FromNetworkOrderPort(row.RemotePort);
                    if (localPort == 0)
                    {
                        continue;
                    }

                    // The scope id is deliberately dropped: a captured packet carries no
                    // scope id, and keeping the table's copy makes every link-local lookup
                    // miss. NetworkAddress.Normalize strips it from the other side.
                    var localAddress = new IPAddress(row.LocalAddr);
                    AddTcpLocalOwner(localOwners, portOwners, localAddress, localPort, row.OwningPid);
                    if (remotePort == 0)
                    {
                        AddOwner(
                            listeners,
                            new UdpEndpointKey(localAddress, localPort),
                            row.OwningPid);
                        continue;
                    }

                    owners[new TcpSessionKey(localAddress, new IPAddress(row.RemoteAddr), localPort, remotePort)] = row.OwningPid;
                }
            });
    }

    private static void AddTcpLocalOwner(
        Dictionary<UdpEndpointKey, int> localOwners,
        Dictionary<ushort, int> portOwners,
        IPAddress localAddress,
        ushort localPort,
        int pid)
    {
        AddOwner(
            localOwners,
            new UdpEndpointKey(localAddress, localPort),
            pid);

        if (portOwners.TryGetValue(localPort, out var existingPid))
        {
            if (existingPid != pid)
            {
                portOwners[localPort] = -1;
            }

            return;
        }

        portOwners[localPort] = pid;
    }

    private static void AddOwner(
        Dictionary<UdpEndpointKey, int> owners,
        UdpEndpointKey key,
        int pid)
    {
        if (owners.TryGetValue(key, out var existingPid) && existingPid != pid)
        {
            owners[key] = -1;
            return;
        }

        owners[key] = pid;
    }

    private bool AddUdp4(Dictionary<UdpEndpointKey, int> owners)
    {
        return QueryTable(
            "UDP IPv4 owner table",
            (IntPtr buffer, ref int size) => GetExtendedUdpTable(buffer, ref size, false, AfInet, UdpTableOwnerPid, 0),
            buffer =>
            {
                var rowCount = Marshal.ReadInt32(buffer);
                var rowPtr = IntPtr.Add(buffer, sizeof(uint));
                var rowSize = Marshal.SizeOf<MibUdpRowOwnerPid>();

                for (var i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibUdpRowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    var localPort = FromNetworkOrderPort(row.LocalPort);
                    if (localPort == 0)
                    {
                        continue;
                    }

                    AddOwner(
                        owners,
                        new UdpEndpointKey(FromIpv4RowAddress(row.LocalAddr), localPort),
                        row.OwningPid);
                }
            });
    }

    private bool AddUdp6(Dictionary<UdpEndpointKey, int> owners)
    {
        return QueryTable(
            "UDP IPv6 owner table",
            (IntPtr buffer, ref int size) => GetExtendedUdpTable(buffer, ref size, false, AfInet6, UdpTableOwnerPid, 0),
            buffer =>
            {
                var rowCount = Marshal.ReadInt32(buffer);
                var rowPtr = IntPtr.Add(buffer, sizeof(uint));
                var rowSize = Marshal.SizeOf<MibUdp6RowOwnerPid>();

                for (var i = 0; i < rowCount; i++)
                {
                    var row = Marshal.PtrToStructure<MibUdp6RowOwnerPid>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);

                    var localPort = FromNetworkOrderPort(row.LocalPort);
                    if (localPort == 0)
                    {
                        continue;
                    }

                    // Scope id dropped for the same reason as in AddTcp6.
                    AddOwner(
                        owners,
                        new UdpEndpointKey(new IPAddress(row.LocalAddr), localPort),
                        row.OwningPid);
                }
            });
    }

    /// <summary>
    /// Runs one IP Helper table query and feeds the buffer to <paramref name="process"/>.
    ///
    /// Returns false when the table could not be read, so the caller can keep the
    /// previous snapshot instead of publishing a table that is missing this family.
    /// The size handshake is retried because the table can grow between the sizing
    /// call and the fill call; a single retry was not enough under a busy host, where
    /// the table gains rows faster than one pass can pick them up.
    /// </summary>
    private bool QueryTable(
        string tableName,
        QueryTableDelegate query,
        Action<IntPtr> process)
    {
        const int maxAttempts = 3;
        var size = 0;
        var result = query(IntPtr.Zero, ref size);
        if (result != ErrorInsufficientBuffer && result != NoError)
        {
            LogWarningThrottled(
                $"process-table-size:{tableName}",
                $"Process lookup {tableName} size query failed with Win32 error {result}; retaining the previous table.");
            return false;
        }

        for (var attempt = 0; attempt < maxAttempts; attempt++)
        {
            // The sizing call reports the exact byte count, but the table keeps growing
            // between calls, so every attempt asks for extra headroom proportional to the
            // table size.
            var capacity = Math.Max(size, 1) + Math.Max(4096, size / 4);
            var buffer = Marshal.AllocHGlobal(capacity);
            try
            {
                var requested = capacity;
                result = query(buffer, ref requested);
                if (result == NoError)
                {
                    process(buffer);
                    return true;
                }

                if (result != ErrorInsufficientBuffer)
                {
                    LogWarningThrottled(
                        $"process-table-query:{tableName}",
                        $"Process lookup {tableName} query failed with Win32 error {result}; retaining the previous table.");
                    return false;
                }

                // The table outgrew the buffer again. Widen from the size the API just
                // reported and retry.
                size = requested;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }

        LogWarningThrottled(
            $"process-table-retry:{tableName}",
            $"Process lookup {tableName} still reported ERROR_INSUFFICIENT_BUFFER after {maxAttempts} attempts; " +
            "retaining the previous table.");
        return false;
    }

    private void LogWarningThrottled(string category, string message)
    {
        var now = Environment.TickCount64;
        if (_warningTimes.TryGetValue(category, out var last) && now - last < 5000)
        {
            return;
        }

        _warningTimes[category] = now;
        _warningLog(message);
    }

    public ProcessInfo? GetProcessInfo(int pid, bool forceRefresh = false)
    {
        if (pid == Environment.ProcessId || pid is 0 or 4)
        {
            return null;
        }

        if (forceRefresh)
        {
            _processCache.TryRemove(pid, out _);
        }

        var now = _timeProvider.GetUtcNow();
        if (_processCache.TryGetValue(pid, out var cached))
        {
            if (now <= cached.ExpiresAt)
            {
                return cached.Process;
            }

            _processCache.TryRemove(pid, out _);
        }

        try
        {
            using var process = Process.GetProcessById(pid);
            var name = process.ProcessName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                ? process.ProcessName
                : process.ProcessName + ".exe";

            var path = TryGetProcessImagePath(pid, now, out var imagePathError);
            if (path is null)
            {
                path = TryGetMainModulePath(process);
                if (path is not null)
                {
                    LogWarningThrottled(
                        "process-path-fallback",
                        $"Process image path lookup fell back to MainModule for pid={pid}. " +
                        $"QueryFullProcessImageName failed: {imagePathError}");
                }
                else if (!string.IsNullOrEmpty(imagePathError))
                {
                    LogWarningThrottled(
                        "process-path-unavailable",
                        $"Process image path is unavailable for pid={pid}; matching will use the process name only. " +
                        $"Reason: {imagePathError}");
                }
            }

            path ??= name;
            long startTimeUtcTicks = 0;
            try
            {
                startTimeUtcTicks = process.StartTime.ToUniversalTime().Ticks;
            }
            catch (Exception startTimeException)
                when (startTimeException is InvalidOperationException or Win32Exception or NotSupportedException)
            {
                LogWarningThrottled(
                    "process-start-time-unavailable",
                    $"Process start time is unavailable for pid={pid}; identity validation will rely on the process image. " +
                    $"Reason: {startTimeException.GetType().Name}: {startTimeException.Message}");
            }

            var processInfo = new ProcessInfo(pid, name, path, startTimeUtcTicks);
            _processCache[pid] = new CachedProcessInfo(processInfo, now + _processCacheTtl);
            return processInfo;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            // The process exited between the owner-table snapshot and this
            // lookup, or access is denied. Neither is fatal, but the reason
            // must not be lost when the flow later falls back to direct pass.
            LogWarningThrottled(
                "process-info-unavailable",
                $"Process metadata is unavailable for pid={pid}; the flow falls back to direct pass-through. " +
                $"Reason: {ex.GetType().Name}: {ex.Message}");
            return null;
        }
    }

    public bool ValidateProcessIdentity(int pid, long expectedStartTimeUtcTicks)
    {
        if (expectedStartTimeUtcTicks == 0)
        {
            return GetProcessInfo(pid) is not null;
        }

        if (pid == Environment.ProcessId || pid is 0 or 4)
        {
            return false;
        }

        var now = _timeProvider.GetUtcNow();
        if (_processIdentityChecks.TryGetValue(pid, out var cached)
            && now <= cached.ExpiresAt)
        {
            return cached.StartTimeUtcTicks == expectedStartTimeUtcTicks;
        }

        try
        {
            using var process = Process.GetProcessById(pid);
            var startTimeUtcTicks = process.StartTime.ToUniversalTime().Ticks;
            _processIdentityChecks[pid] = new ProcessIdentityCheck(
                startTimeUtcTicks,
                now + _processIdentityCacheTtl);
            return startTimeUtcTicks == expectedStartTimeUtcTicks;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or Win32Exception or NotSupportedException)
        {
            _processIdentityChecks.TryRemove(pid, out _);
            LogWarningThrottled(
                "process-identity-unavailable",
                $"Process identity could not be validated for pid={pid}; the flow is treated as stale. " +
                $"Reason: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    private string? TryGetProcessImagePath(int pid, DateTimeOffset now, out string? error)
    {
        error = null;
        var processHandle = OpenProcess(ProcessQueryLimitedInformation, false, pid);
        if (processHandle == IntPtr.Zero)
        {
            var openError = Marshal.GetLastWin32Error();
            error =
                $"OpenProcess({ProcessQueryLimitedInformation}) failed: " +
                $"{WinDivertErrorCatalog.SymbolFor(openError)} ({openError})";
            LogWarningThrottled(
                "process-image-open",
                $"Process image path lookup could not open pid={pid}. {error}");
            return null;
        }

        try
        {
            var builder = new StringBuilder(32768);
            var capacity = builder.Capacity;
            if (!QueryFullProcessImageName(processHandle, 0, builder, ref capacity))
            {
                var queryError = Marshal.GetLastWin32Error();
                error =
                    $"QueryFullProcessImageName failed: " +
                    $"{WinDivertErrorCatalog.SymbolFor(queryError)} ({queryError})";
                return null;
            }

            var path = builder.ToString();
            return string.IsNullOrWhiteSpace(path) ? null : path;
        }
        finally
        {
            CloseHandle(processHandle);
        }
    }

    private static string? TryGetMainModulePath(Process process)
    {
        try
        {
            var path = process.MainModule?.FileName;
            return string.IsNullOrWhiteSpace(path) ? null : path;
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or NotSupportedException)
        {
            return null;
        }
    }

    private static ushort FromNetworkOrderPort(uint port)
    {
        return (ushort)IPAddress.NetworkToHostOrder((short)(port & 0xFFFF));
    }

    private static IPAddress FromIpv4RowAddress(uint address)
    {
        return new IPAddress(BitConverter.GetBytes(address));
    }

    private delegate int QueryTableDelegate(IntPtr buffer, ref int size);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int dwOutBufLen,
        [MarshalAs(UnmanagedType.Bool)] bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern int GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int dwOutBufLen,
        [MarshalAs(UnmanagedType.Bool)] bool sort,
        int ipVersion,
        int tblClass,
        uint reserved);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(
        uint desiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandle,
        int processId);

    [DllImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", ExactSpelling = true, SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool QueryFullProcessImageName(
        IntPtr processHandle,
        int flags,
        StringBuilder exeName,
        ref int size);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public int OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] RemoteAddr;
        public uint RemoteScopeId;
        public uint RemotePort;
        public uint State;
        public int OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdpRowOwnerPid
    {
        public uint LocalAddr;
        public uint LocalPort;
        public int OwningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MibUdp6RowOwnerPid
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)]
        public byte[] LocalAddr;
        public uint LocalScopeId;
        public uint LocalPort;
        public int OwningPid;
    }

    private sealed record CachedProcessInfo(ProcessInfo Process, DateTimeOffset ExpiresAt);

    /// <summary>
    /// One immutable TCP owner table set.
    ///
    /// The four dictionaries are built together and swapped in one
    /// <see cref="Volatile.Write{T}(ref T, T)"/> so a reader either sees all four from
    /// the same refresh or none of them. Mutating shared dictionaries under a lock
    /// while readers walked them without one was the previous defect: a refresh during
    /// a lookup could throw or return half-updated ownership.
    /// </summary>
    private sealed class TcpTableSnapshot
    {
        public static readonly TcpTableSnapshot Empty = new([], [], [], []);

        public TcpTableSnapshot(
            Dictionary<TcpSessionKey, int> owners,
            Dictionary<UdpEndpointKey, int> localOwners,
            Dictionary<ushort, int> portOwners,
            Dictionary<UdpEndpointKey, int> listeners)
        {
            Owners = owners;
            LocalOwners = localOwners;
            PortOwners = portOwners;
            Listeners = listeners;
        }

        public Dictionary<TcpSessionKey, int> Owners { get; }

        public Dictionary<UdpEndpointKey, int> LocalOwners { get; }

        public Dictionary<ushort, int> PortOwners { get; }

        public Dictionary<UdpEndpointKey, int> Listeners { get; }
    }

    private sealed class UdpTableSnapshot
    {
        public static readonly UdpTableSnapshot Empty = new([]);

        public UdpTableSnapshot(Dictionary<UdpEndpointKey, int> owners)
        {
            Owners = owners;
        }

        public Dictionary<UdpEndpointKey, int> Owners { get; }
    }

    private sealed record ProcessIdentityCheck(
        long StartTimeUtcTicks,
        DateTimeOffset ExpiresAt);
}
