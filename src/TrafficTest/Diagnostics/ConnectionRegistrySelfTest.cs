using System.Net;
using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Driver-free self test for <see cref="ConnectionRegistry"/> and the telemetry
/// value codec. Covers concurrency, capacity, TTL cleanup, five-tuple reuse,
/// UDP generation changes, stats scope, pass reasons, and change draining.
/// </summary>
internal static class ConnectionRegistrySelfTest
{
    private static int _checks;
    private static int _failures;

    public static int Run()
    {
        _checks = 0;
        _failures = 0;
        Console.WriteLine("Connection registry self test");

        Run("ids are monotonic and never reused", IdsAreMonotonic);
        Run("five-tuple reuse allocates a new id", TcpTupleReuse);
        Run("UDP generation change allocates a new id", UdpGenerationChange);
        Run("UDP same generation refreshes in place", UdpSameGeneration);
        Run("pass registration merges on the flow key", PassMerges);
        Run("pass reason updates are reported as upserts", PassReasonUpdate);
        Run("stats scope distinguishes shared UDP sockets", StatsScope);
        Run("capacity limit rejects without throwing", CapacityLimit);
        Run("TTL cleanup removes idle live and pass records", TtlCleanup);
        Run("closed records keep a terminal state", ClosedRetention);
        Run("DrainChanges reports upserts and removals", DrainChanges);
        Run("drain is destructive and ordered by id", DrainIsDestructive);
        Run("concurrent registration stays consistent", Concurrency);
        Run("concurrent counters accumulate without loss", ConcurrentCounters);
        Run("byte and packet counters clamp negative input", CounterValidation);
        Run("metadata updates are visible in snapshots", MetadataUpdate);
        Run("dispose is idempotent and rejection-only", DisposedBehaviour);
        Run("relay epochs never repeat", RelayEpochs);
        Run("value codec round-trips hostile strings", ValueCodec);

        Console.WriteLine();
        if (_failures > 0)
        {
            Console.Error.WriteLine($"FAIL: {_failures} of {_checks} registry checks failed.");
            return 1;
        }

        Console.WriteLine($"PASS: {_checks} registry checks passed.");
        return 0;
    }

    private static void Run(string name, Action test)
    {
        Console.WriteLine($"  {name}");
        try
        {
            test();
        }
        catch (Exception ex)
        {
            _failures++;
            Console.Error.WriteLine($"  FAIL {name}: {ex}");
        }
    }

    private static void Check(bool condition, string message)
    {
        _checks++;
        if (condition)
        {
            return;
        }

        _failures++;
        Console.Error.WriteLine($"    FAIL {message}");
    }

    private static ConnectionRegistry NewRegistry(
        TimeProvider? timeProvider = null,
        int maxConnections = ConnectionRegistry.DefaultMaxConnections)
    {
        return new ConnectionRegistry(
            ConnectionRegistryOptions.Default with { MaxConnections = maxConnections },
            timeProvider);
    }

    private static ConnectionFlowKey Key(ushort clientPort, ConnectionTransport transport = ConnectionTransport.Tcp)
    {
        var client = IPAddress.Parse("192.0.2.10");
        var remote = IPAddress.Parse("198.51.100.20");
        return transport == ConnectionTransport.Udp
            ? ConnectionFlowKey.ForUdp(client, clientPort, remote, 443, 12, 0)
            : ConnectionFlowKey.ForTcp(client, clientPort, remote, 443, 12, 0);
    }

    private static void IdsAreMonotonic()
    {
        using var registry = NewRegistry();
        var first = registry.RegisterTcp(Key(1000));
        var second = registry.RegisterTcp(Key(1001));
        var third = registry.RegisterTcp(Key(1002));
        Check(first > 0 && second > first && third > second, "ids must increase");
        Check(registry.Count == 3, "three records expected");
        Check(
            registry.RegisterTcp(Key(1000)) > third,
            "re-registering the same tuple must allocate a fresh id");
    }

    private static void TcpTupleReuse()
    {
        using var registry = NewRegistry();
        var first = registry.RegisterTcp(Key(2000));
        registry.Close(first, "closed");
        var second = registry.RegisterTcp(Key(2000));
        Check(second != first, "reused tuple must get a new id");
        Check(registry.TryGetSnapshot(first, out var oldSnapshot) && oldSnapshot.State == ConnectionState.Closed, "old record stays closed");
        Check(registry.TryGetSnapshot(second, out var newSnapshot) && newSnapshot.IsLive, "new record is live");
        Check(registry.CloseByKey(Key(2000), "closed"), "CloseByKey resolves the current id");
    }

    private static void UdpGenerationChange()
    {
        using var registry = NewRegistry();
        var key = Key(3000, ConnectionTransport.Udp);
        var first = registry.RegisterUdpLease(key, udpGeneration: 1, processName: "udp.exe");
        var same = registry.RegisterUdpLease(key, udpGeneration: 1, processName: "udp.exe");
        Check(first == same, "same generation must reuse the id");
        var second = registry.RegisterUdpLease(key, udpGeneration: 2, processName: "udp.exe");
        Check(second != first, "generation change must allocate a new id");
        Check(
            registry.TryGetSnapshot(first, out var oldSnapshot)
            && oldSnapshot.State == ConnectionState.Closed
            && oldSnapshot.CloseReason == "generationChanged",
            "superseded lease must be closed with an explicit reason");
        Check(
            registry.TryGetSnapshot(second, out var newSnapshot)
            && newSnapshot.UdpGeneration == 2
            && newSnapshot.IsLease,
            "new lease carries the new generation");
    }

    private static void UdpSameGeneration()
    {
        using var registry = NewRegistry();
        var key = Key(3100, ConnectionTransport.Udp);
        var id = registry.RegisterUdpLease(key, 5);
        Check(registry.TouchByKey(key, "[198.51.100.20]:443"), "TouchByKey resolves the lease");
        Check(registry.TryGetSnapshot(id, out var snapshot), "lease snapshot available");
        Check(snapshot.LastRemotePeer == "[198.51.100.20]:443", "last remote peer recorded");
        Check(snapshot.State == ConnectionState.Active, "lease is active");
    }

    private static void PassMerges()
    {
        using var registry = NewRegistry();
        var key = Key(4000);
        var first = registry.RegisterPass(key, ProxiFyre.PassReason.RuleNotMatched);
        var second = registry.RegisterPass(key, ProxiFyre.PassReason.RuleNotMatched);
        var third = registry.RegisterPass(key, ProxiFyre.PassReason.RuleNotMatched);
        Check(first == second && second == third, "repeated passes merge into one record");
        Check(registry.Count == 1, "only one pass record for a five-tuple");
        Check(registry.TryGetSnapshot(first, out var snapshot), "pass snapshot available");
        Check(snapshot.Disposition == ConnectionDisposition.Passed, "disposition is passed");
        Check(snapshot.PassReason == ProxiFyre.PassReason.RuleNotMatched, "pass reason preserved");
        Check(
            snapshot.StatsScope == ConnectionStatsScope.SharedSocketAggregateUnknown,
            "pass records report shared aggregate statistics");
    }

    private static void PassReasonUpdate()
    {
        using var registry = NewRegistry();
        var key = Key(4100);
        var id = registry.RegisterPass(key, ProxiFyre.PassReason.OwnerUnavailable);
        var sameId = registry.RegisterPass(key, ProxiFyre.PassReason.RuleNotMatched);
        Check(sameId == id, "reason change keeps the record id");
        Check(registry.TryGetSnapshot(id, out var snapshot), "snapshot available");
        Check(snapshot.PassReason == ProxiFyre.PassReason.RuleNotMatched, "reason updated");

        var delta = registry.DrainChanges();
        Check(
            delta.Upserts.Any(candidate => candidate.Id == id),
            "reason change is published as an upsert");
    }

    private static void StatsScope()
    {
        using var registry = NewRegistry();
        var tcpId = registry.RegisterTcp(Key(4200));
        var udpId = registry.RegisterUdpLease(Key(4201, ConnectionTransport.Udp), 1);
        var passId = registry.RegisterPass(Key(4202), ProxiFyre.PassReason.RuleNotMatched);
        Check(
            registry.TryGetSnapshot(tcpId, out var tcp)
            && tcp.StatsScope == ConnectionStatsScope.ExactPerConnection,
            "TCP relay statistics are exact per connection");
        Check(
            registry.TryGetSnapshot(udpId, out var udp)
            && udp.StatsScope == ConnectionStatsScope.SharedSocketAggregateUnknown,
            "UDP relay statistics are shared-socket aggregate");
        Check(
            registry.TryGetSnapshot(passId, out var pass)
            && pass.StatsScope == ConnectionStatsScope.SharedSocketAggregateUnknown,
            "passed flows report no exact statistics");
    }

    private static void CapacityLimit()
    {
        using var registry = NewRegistry(maxConnections: 4);
        var accepted = 0;
        for (var index = 0; index < 10; index++)
        {
            if (registry.RegisterTcp(Key((ushort)(5000 + index))) > 0)
            {
                accepted++;
            }
        }

        Check(accepted == 4, $"capacity limit accepted {accepted} of 4");
        Check(registry.Count == 4, "registry did not exceed the capacity limit");
        Check(registry.RejectedRegistrations == 6, "rejections are counted");
    }

    private static void TtlCleanup()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        using var registry = new ConnectionRegistry(
            ConnectionRegistryOptions.Default,
            time);
        var liveId = registry.RegisterTcp(Key(6000));
        var passId = registry.RegisterPass(Key(6001), ProxiFyre.PassReason.RuleNotMatched);

        time.Advance(ConnectionRegistry.DefaultPassEntryTtl + TimeSpan.FromSeconds(1));
        var removed = registry.CleanupExpired();
        Check(removed == 1, $"expected one expired pass record, removed {removed}");
        Check(!registry.TryGetSnapshot(passId, out _), "expired pass record removed");
        Check(registry.TryGetSnapshot(liveId, out _), "live relay record retained");

        time.Advance(ConnectionRegistry.DefaultLiveIdleTtl + TimeSpan.FromSeconds(1));
        registry.CleanupExpired();
        Check(!registry.TryGetSnapshot(liveId, out _), "idle relay record expired on the live TTL");
    }

    private static void ClosedRetention()
    {
        var time = new FakeTimeProvider(DateTimeOffset.UnixEpoch);
        using var registry = new ConnectionRegistry(ConnectionRegistryOptions.Default, time);
        var id = registry.RegisterTcp(Key(6100));
        Check(registry.Close(id, "closedByClient"), "close accepted");
        Check(registry.TryGetSnapshot(id, out var snapshot), "terminal record retained");
        Check(snapshot.State == ConnectionState.Closed, "terminal state recorded");
        Check(snapshot.ClosedAt is not null, "ClosedAt is set");
        Check(snapshot.CloseReason == "closedByClient", "close reason recorded");

        time.Advance(ConnectionRegistry.DefaultClosedRetention + TimeSpan.FromSeconds(1));
        registry.CleanupExpired();
        Check(!registry.TryGetSnapshot(id, out _), "terminal record expired after retention");
    }

    private static void DrainChanges()
    {
        using var registry = NewRegistry();
        var id = registry.RegisterTcp(Key(7000));
        var delta = registry.DrainChanges();
        Check(delta.RelayEpoch == registry.RelayEpoch, "delta carries the relay epoch");
        Check(delta.Upserts.Count == 1 && delta.Upserts[0].Id == id, "new record is an upsert");
        Check(delta.Removed.Count == 0, "nothing removed");

        registry.AddUpload(id, 100);
        var counterDelta = registry.DrainChanges();
        Check(
            counterDelta.Upserts.Count == 1 && counterDelta.Upserts[0].UploadBytes == 100,
            "counter change produces an upsert");

        registry.Remove(id);
        var removeDelta = registry.DrainChanges();
        Check(removeDelta.Removed.Count == 1 && removeDelta.Removed[0] == id, "removal reported");
        Check(removeDelta.Upserts.Count == 0, "removal is not also an upsert");
    }

    private static void DrainIsDestructive()
    {
        using var registry = NewRegistry();
        var first = registry.RegisterTcp(Key(7100));
        var second = registry.RegisterTcp(Key(7101));
        var delta = registry.DrainChanges();
        Check(delta.Upserts.Count == 2, "two upserts reported");
        Check(delta.Upserts[0].Id == first && delta.Upserts[1].Id == second, "upserts ordered by id");
        var empty = registry.DrainChanges();
        Check(empty.IsEmpty, "second drain is empty");
    }

    private static void Concurrency()
    {
        using var registry = NewRegistry(maxConnections: 4096);
        var ids = new System.Collections.Concurrent.ConcurrentBag<long>();
        Parallel.For(0, 512, index =>
        {
            var key = Key((ushort)(8000 + index));
            var id = registry.RegisterTcp(key, processName: $"worker-{index}.exe");
            ids.Add(id);
            registry.AddUpload(id, 10);
            registry.AddDownload(id, 20);
        });

        Check(ids.Count == 512, "all registrations returned");
        Check(ids.Distinct().Count() == 512, "no id was reused");
        Check(registry.Count == 512, "all records retained");

        var snapshot = registry.Snapshot();
        Check(snapshot.Count == 512, "snapshot holds every record");
        Check(snapshot.All(entry => entry.UploadBytes == 10 && entry.DownloadBytes == 20), "counters consistent");
        Check(snapshot.Select(entry => entry.Id).SequenceEqual(snapshot.Select(entry => entry.Id).Order()), "snapshot ordered by id");
    }

    private static void ConcurrentCounters()
    {
        using var registry = NewRegistry();
        var id = registry.RegisterTcp(Key(8100));
        Parallel.For(0, 1000, _ =>
        {
            registry.AddUpload(id, 1);
            registry.AddDownload(id, 2);
            registry.AddPacket(id, upload: true);
        });

        Check(registry.TryGetSnapshot(id, out var snapshot), "snapshot available");
        Check(snapshot.UploadBytes == 1000, $"upload total {snapshot.UploadBytes}");
        Check(snapshot.DownloadBytes == 2000, $"download total {snapshot.DownloadBytes}");
        // AddUpload contributes one packet implicitly and the loop adds another,
        // so the expected total is two packets per iteration.
        Check(snapshot.UploadPackets == 2000, $"upload packet count {snapshot.UploadPackets}");
    }

    private static void CounterValidation()
    {
        using var registry = NewRegistry();
        var id = registry.RegisterTcp(Key(8200));
        Check(!registry.AddUpload(id, -5), "negative upload rejected");
        Check(!registry.AddDownload(id, -5), "negative download rejected");
        Check(!registry.AddUpload(id + 9999, 5), "unknown id rejected");
        Check(registry.AddUpload(id, 0, packets: 0), "zero additions accepted without change");
        Check(registry.TryGetSnapshot(id, out var snapshot), "snapshot available");
        Check(snapshot.UploadBytes == 0 && snapshot.UploadPackets == 0, "counters untouched");
        Check(!registry.Remove(id + 9999), "removing an unknown id returns false");
        Check(!registry.Update(id + 9999, ConnectionState.Closed), "updating an unknown id returns false");
    }

    private static void MetadataUpdate()
    {
        using var registry = NewRegistry();
        var id = registry.RegisterTcp(Key(8300), processName: "first.exe", processId: 1);
        Check(
            registry.UpdateMetadata(
                id,
                processName: "second.exe",
                processPath: @"C:\第二\second.exe",
                processId: 2,
                matchedPattern: "second*",
                lastRemotePeer: "[198.51.100.20]:443",
                interfaceIndex: 30,
                subInterfaceIndex: 4),
            "metadata update accepted");
        Check(registry.TryGetSnapshot(id, out var snapshot), "snapshot available");
        Check(snapshot.ProcessName == "second.exe", "process name updated");
        Check(snapshot.ProcessPath == @"C:\第二\second.exe", "process path updated");
        Check(snapshot.ProcessId == 2, "process id updated");
        Check(snapshot.MatchedPattern == "second*", "pattern updated");
        Check(snapshot.InterfaceIndex == 30 && snapshot.SubInterfaceIndex == 4, "interface updated");
        Check(!registry.UpdateMetadata(id + 9999, processName: "x"), "unknown id rejected");
    }

    private static void DisposedBehaviour()
    {
        var registry = NewRegistry();
        registry.RegisterTcp(Key(8400));
        registry.Dispose();
        var threw = false;
        try
        {
            registry.Dispose();
            Check(registry.RegisterTcp(Key(8401)) == 0, "registration after dispose returns 0");
            Check(registry.RegisterPass(Key(8402), ProxiFyre.PassReason.Unspecified) == 0, "pass after dispose returns 0");
            Check(registry.RegisterUdpLease(Key(8403, ConnectionTransport.Udp), 1) == 0, "lease after dispose returns 0");
        }
        catch (Exception ex)
        {
            threw = true;
            Console.Error.WriteLine($"      {ex.GetType().Name}: {ex.Message}");
        }

        Check(!threw, "dispose is idempotent and never throws");
    }

    private static void RelayEpochs()
    {
        var first = ConnectionRegistry.NextRelayEpoch();
        var second = ConnectionRegistry.NextRelayEpoch();
        Check(second > first, "relay epochs strictly increase");
        using var registry = NewRegistry();
        Check(registry.RelayEpoch > 0, "registry exposes a positive epoch");
    }

    private static void ValueCodec()
    {
        string[] samples =
        [
            string.Empty,
            "plain",
            "with space",
            "with=equals",
            "with:colon",
            "percent%25",
            "line\nbreak",
            "\ttab",
            "中文进程名.exe",
            @"C:\程序 文件\游戏 目录\游戏客户端 ✓.exe",
            "emoji-😀-value",
            "amp&hash#question?"
        ];

        foreach (var sample in samples)
        {
            var encoded = TelemetryValueCodec.Encode(sample);
            var valid = encoded.All(character =>
                character is >= 'A' and <= 'Z'
                or >= 'a' and <= 'z'
                or >= '0' and <= '9'
                or '-'
                or '_'
                or '.'
                or '~'
                or '%');
            Check(valid, $"encoded form of '{sample}' uses only unreserved and escape characters");
            Check(
                TelemetryValueCodec.TryDecode(encoded, out var decoded) && decoded == sample,
                $"value codec round-trips '{sample}'");
        }

        Check(!TelemetryValueCodec.TryDecode("%zz", out _), "invalid escape rejected");
        Check(!TelemetryValueCodec.TryDecode("bad%2", out _), "truncated escape rejected");
        Check(!TelemetryValueCodec.TryDecode("%FF%FF", out _), "invalid UTF-8 rejected");
        Check(!TelemetryValueCodec.TryDecode("raw space", out _), "raw space rejected");
    }

    private sealed class FakeTimeProvider : TimeProvider
    {
        private DateTimeOffset _now;

        public FakeTimeProvider(DateTimeOffset start)
        {
            _now = start;
        }

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan delta)
        {
            _now += delta;
        }
    }
}
