using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Focused diagnostic for the telemetry named-pipe channel used by the UI and
/// the injected relay module. It exercises the production server and the
/// production client against an isolated temporary pipe name and verifies the
/// framing, batching, security, and failure semantics that the console relies
/// on. No WinDivert driver and no Administrator privileges are required.
/// </summary>
internal static class TrafficTelemetryDiagnostic
{
    private static readonly TimeSpan DefaultTimeout = TimeSpan.FromSeconds(10);

    public static async Task<int> RunAsync(CancellationToken cancellationToken)
    {
        var failures = 0;
        var checks = 0;

        void Check(bool condition, string description)
        {
            checks++;
            if (condition)
            {
                Console.WriteLine($"  ok   {description}");
                return;
            }

            failures++;
            Console.Error.WriteLine($"  FAIL {description}");
        }

        Console.WriteLine($"Protocol v{TrafficTelemetryProtocol.ProtocolVersion}, pipe prefix {TrafficTelemetryProtocol.PipeName}");

        // Wire-level checks are local and instant, so they run first: a codec
        // regression is then reported before any pipe timing can obscure it.
        RunProtocolChecks(Check);

        await RunScenarioAsync("pipe security descriptor", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("summary frames", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("full snapshot first frame", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("summary latest value is retained", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("upsert and remove batches", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("sequence and epoch monotonicity", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("unicode field round-trip", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("malformed line rejection", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("single write with several frames", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("oversized line disconnect", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("reconnect sends full snapshot", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("multiple concurrent clients", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("client dispose is idempotent", Check, cancellationToken).ConfigureAwait(false);
        await RunScenarioAsync("publish without a server", Check, cancellationToken).ConfigureAwait(false);

        Console.WriteLine();
        if (failures > 0)
        {
            Console.Error.WriteLine($"FAIL: {failures} of {checks} telemetry checks failed.");
            return 1;
        }

        Console.WriteLine($"PASS: {checks} telemetry checks passed.");
        return 0;
    }

    private static async Task RunScenarioAsync(
        string name,
        Action<bool, string> check,
        CancellationToken cancellationToken)
    {
        // A cancelled run stops starting new scenarios; each scenario's own
        // waits already return false on timeout rather than hanging.
        if (cancellationToken.IsCancellationRequested)
        {
            check(false, $"{name}: run cancelled before the scenario started");
            return;
        }

        var recorder = new Recorder();
        using var server = new TrafficTelemetryServer(
            recorder.OnSnapshot,
            message => Console.WriteLine($"    [server] {message}"),
            NewPipeName(),
            recorder.OnBatch);
        try
        {
            server.Start();
        }
        catch (Exception ex)
        {
            check(false, $"{name}: server failed to start ({ex.Message})");
            return;
        }

        var scenario = new Scenario(new ScenarioContext(server, recorder, check));
        await scenario.RunAsync(name).ConfigureAwait(false);
    }

    private sealed record ScenarioContext(
        TrafficTelemetryServer Server,
        Recorder Recorder,
        Action<bool, string> Check);

    private sealed class Scenario
    {
        private readonly ScenarioContext _context;

        public Scenario(ScenarioContext context)
        {
            _context = context;
        }

        public Task RunAsync(string name) => name switch
        {
            "pipe security descriptor" => SecurityAsync(),
            "summary frames" => SummaryAsync(),
            "full snapshot first frame" => FullSnapshotAsync(),
            "summary latest value is retained" => LatestSummaryAsync(),
            "upsert and remove batches" => DeltaAsync(),
            "sequence and epoch monotonicity" => SequenceAsync(),
            "unicode field round-trip" => UnicodeAsync(),
            "malformed line rejection" => MalformedAsync(),
            "single write with several frames" => RawBatchAsync(),
            "oversized line disconnect" => OversizedAsync(),
            "reconnect sends full snapshot" => ReconnectAsync(),
            "multiple concurrent clients" => MultiClientAsync(),
            "client dispose is idempotent" => DisposeAsync(),
            "publish without a server" => NoServerAsync(),
            _ => Task.CompletedTask
        };

        private Task SecurityAsync()
        {
            using var probe = _context.Server.CreateServer();
            _context.Check(
                TrafficTelemetryServer.HasMediumIntegrityLabel(probe.SafePipeHandle),
                "pipe carries the medium integrity label");
            _context.Check(
                TrafficTelemetryServer.HasCurrentUserFullControl(probe.SafePipeHandle),
                "pipe DACL grants the current user full control");

            CheckDaclAuthenticationIsBinary();
            return Task.CompletedTask;
        }

        /// <summary>
        /// GitHub's Windows runner executes as the built-in Administrator, whose
        /// SID ends in RID 500. SDDL renders that account as the alias <c>LA</c>,
        /// so a textual DACL check reports a missing grant that is in fact
        /// present. These cases pin the binary SID comparison that replaced it.
        /// </summary>
        private void CheckDaclAuthenticationIsBinary()
        {
            var domainSid = WindowsIdentity.GetCurrent().User?.AccountDomainSid;
            var administrator = domainSid is null
                ? new SecurityIdentifier("S-1-5-21-100000000-200000000-300000000-500")
                : new SecurityIdentifier(WellKnownSidType.AccountAdministratorSid, domainSid);
            var otherUser = domainSid is null
                ? new SecurityIdentifier("S-1-5-21-100000000-200000000-300000000-501")
                : new SecurityIdentifier(WellKnownSidType.AccountGuestSid, domainSid);

            var granted = BuildDescriptor(
                $"O:BA G:BA D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{administrator.Value})");
            _context.Check(
                TrafficTelemetryServer.DaclGrantsFullControl(granted, administrator),
                "a RID-500 grant is recognised even when SDDL abbreviates it as LA");
            _context.Check(
                !TrafficTelemetryServer.DaclGrantsFullControl(granted, otherUser),
                "a grant for another user is not mistaken for the current user");

            var denied = BuildDescriptor($"D:(D;;FA;;;{administrator.Value})(A;;FA;;;{administrator.Value})");
            _context.Check(
                !TrafficTelemetryServer.DaclGrantsFullControl(denied, administrator),
                "an explicit deny for the current user overrides a later grant");
        }

        private static RawSecurityDescriptor BuildDescriptor(string sddl)
        {
            var security = new PipeSecurity();
            security.SetSecurityDescriptorSddlForm(sddl);
            var binary = security.GetSecurityDescriptorBinaryForm();
            return new RawSecurityDescriptor(binary, 0);
        }

        private async Task SummaryAsync()
        {
            using var client = CreateClient();
            client.Start();
            var snapshot = new TrafficSnapshot(100, 200, 10, 20, 60, 120, 6, 12, 40, 80, 4, 8);
            client.PublishSummary(snapshot);

            var received = await WaitForAsync(
                () => _context.Recorder.Snapshots.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(received, "summary frame reached the server");
            if (!received)
            {
                return;
            }

            var actual = _context.Recorder.Snapshots[0];
            _context.Check(
                actual.TcpUploadBytes == 60 && actual.TcpDownloadBytes == 120
                && actual.UdpUploadBytes == 40 && actual.UdpDownloadBytes == 80,
                "summary counters survive the round trip");
            var message = _context.Recorder.Messages[0];
            _context.Check(
                message.RelayEpoch > 0 && message.Sequence > 0,
                "summary preserved its relay epoch and sequence metadata");
        }

        /// <summary>
        /// Summaries are state, not events. Before a writer exists, repeated
        /// publishes must leave exactly one pending summary whose value is the
        /// last one published; no per-sample frame may accumulate.
        /// </summary>
        private Task LatestSummaryAsync()
        {
            var pipeName = $"ProxiFyre.Telemetry.Latch.{Environment.ProcessId}.{Guid.NewGuid():N}";
            using var client = new TrafficTelemetryClient(pipeName, _ => { });
            const int Published = 5000;
            for (var index = 1; index <= Published; index++)
            {
                client.PublishSummary(new TrafficSnapshot(index, index * 2, 1, 1));
            }

            var pending = client.PendingSummary;
            _context.Check(
                client.QueuedFrames == 1,
                $"5000 summaries left one queued frame ({client.QueuedFrames})");
            _context.Check(
                pending is { UploadBytes: Published, DownloadBytes: Published * 2 },
                $"queued summary holds the latest value ({pending?.UploadBytes})");
            _context.Check(
                client.LatestSummary.UploadBytes == Published,
                "latest summary is retained for the next full snapshot");
            _context.Check(
                client.DroppedFrames == 0,
                "coalescing a newer summary is not counted as a dropped frame");
            return Task.CompletedTask;
        }

        private async Task FullSnapshotAsync()
        {
            using var registry = NewRegistry();
            var id = registry.RegisterTcp(
                SampleKey(40001),
                processName: "proxi-test.exe",
                processPath: @"C:\Program Files\Proxi Fyre\proxi-test.exe",
                processId: 4242,
                matchedPattern: "proxi-*.exe",
                state: ConnectionState.Established);

            using var client = new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"),
                registry);
            client.Start();

            // Without an explicit publish, the first frame after connect must
            // already be the full snapshot.
            var received = await WaitForAsync(
                () => _context.Recorder.Batches.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(received, "full batch arrived without an explicit publish");
            if (!received)
            {
                return;
            }

            var batch = _context.Recorder.Batches[0];
            _context.Check(batch.IsFull, "first batch is flagged full");
            _context.Check(batch.Upserts.Count == 1, "full batch carries the registered connection");
            _context.Check(
                batch.Upserts.Count > 0 && batch.Upserts[0].Id == id,
                "full batch used the registered id");
            _context.Check(
                batch.Upserts.Count > 0 && batch.Upserts[0].State == ConnectionState.Established,
                "full batch preserved the connection state");
            _context.Check(
                _context.Recorder.Messages.Count > 0
                && _context.Recorder.Messages[0].RelayEpoch > 0
                && _context.Recorder.Messages[0].Sequence > 0,
                "the first full snapshot carried a typed epoch and sequence");
        }

        private async Task DeltaAsync()
        {
            using var registry = NewRegistry();
            using var client = new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"),
                registry);
            client.Start();
            var initialBatch = await WaitForAsync(
                () => _context.Recorder.Batches.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            // The registry is empty, so the connecting client must still send a
            // legal count=0 full batch that tells the reader to clear its table.
            _context.Check(initialBatch, "empty registry still produced a full batch");
            var firstBatch = _context.Recorder.Batches.FirstOrDefault();
            _context.Check(
                firstBatch.IsFull && firstBatch.Upserts.Count == 0,
                "count=0 full batch carried the empty set");

            var id = registry.RegisterTcp(SampleKey(40002), processName: "delta.exe", processId: 7);
            registry.AddUpload(id, 512);
            registry.AddDownload(id, 1024);
            _context.Check(client.PublishChanges(registry), "changed registry produced a delta");

            var upserted = await WaitForAsync(
                () => _context.Recorder.Upserts().Any(snapshot => snapshot.Id == id && snapshot.UploadBytes == 512),
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(upserted, "upsert batch carried the byte counters");

            // LastOrDefault returns a default batch when nothing matched, so the
            // emptiness check has to come first; otherwise "not full" passes on
            // a batch that never existed.
            var upsertBatch = _context.Recorder.Batches.LastOrDefault(
                batch => batch.Upserts.Any(snapshot => snapshot.Id == id));
            _context.Check(upsertBatch.Upserts is { Count: > 0 }, "delta batch was assembled");
            _context.Check(
                upsertBatch.Upserts is { Count: > 0 } && !upsertBatch.IsFull,
                "delta batch is not flagged full");

            registry.Remove(id);
            _context.Check(client.PublishChanges(registry), "removal produced a delta");

            var removed = await WaitForAsync(
                () => _context.Recorder.Removed.Contains(id),
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(removed, "remove frame carried the removed id");
        }

        private async Task SequenceAsync()
        {
            // This client owns no registry, so the frame it emits on connect
            // carries an empty summary. Waiting for it first keeps that frame
            // from carrying one of the markers published below.
            using var client = CreateClient();
            client.Start();
            var connected = await WaitForAsync(
                () => _context.Recorder.Snapshots.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(connected, "session connected before the summaries were published");
            if (!connected)
            {
                return;
            }

            // Distinct payloads keep the assertion about what the server
            // delivered instead of about Server.LastSequence, which is the
            // high-water mark across every frame of every session.
            var markers = new long[] { 10, 20, 30, 40 };
            foreach (var marker in markers)
            {
                client.PublishSummary(new TrafficSnapshot(marker, marker, 0, 0));
                var arrived = await WaitForAsync(
                    () => _context.Recorder.Snapshots.Any(snapshot => snapshot.UploadBytes == marker),
                    DefaultTimeout).ConfigureAwait(false);
                if (!arrived)
                {
                    break;
                }
            }

            var allArrived = await WaitForAsync(
                () => _context.Recorder.Snapshots
                    .Count(snapshot => Array.IndexOf(markers, snapshot.UploadBytes) >= 0)
                    >= markers.Length,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(allArrived, $"all {markers.Length} published summaries crossed the pipe");

            var observed = _context.Recorder.Snapshots
                .Select(snapshot => snapshot.UploadBytes)
                .Where(value => Array.IndexOf(markers, value) >= 0)
                .ToArray();
            _context.Check(
                observed.SequenceEqual(markers),
                $"summaries arrived once each and in publish order ({string.Join(',', observed)})");
            _context.Check(_context.Server.LastSequence > 0, "server recorded a positive sequence");
            _context.Check(_context.Server.LastEpoch > 0, "server recorded a positive relay epoch");
        }

        private async Task UnicodeAsync()
        {
            using var registry = NewRegistry();
            const string processName = "游戏客户端 ✓.exe";
            const string processPath = @"C:\程序 文件\游戏 目录\游戏客户端 ✓.exe";
            const string pattern = "游戏*=";
            var key = new ConnectionFlowKey(
                ConnectionTransport.Tcp,
                PacketView.ProtocolTcp,
                "192.0.2.10",
                50000,
                "198.51.100.20",
                443,
                12,
                3);
            var id = registry.RegisterTcp(
                key,
                processName: processName,
                processPath: processPath,
                processId: 9001,
                matchedPattern: pattern,
                state: ConnectionState.Established);
            registry.Update(id, ConnectionState.Closed, "关闭 原因:100% 完成");

            using var client = new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"),
                registry);
            client.Start();

            var received = await WaitForAsync(
                () => _context.Recorder.Upserts().Any(snapshot => snapshot.Id == id),
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(received, "unicode connection crossed the pipe");
            if (!received)
            {
                return;
            }

            var snapshot = _context.Recorder.Upserts().First(candidate => candidate.Id == id);
            _context.Check(snapshot.ProcessName == processName, "unicode process name round-tripped");
            _context.Check(snapshot.ProcessPath == processPath, "unicode process path round-tripped");
            _context.Check(snapshot.MatchedPattern == pattern, "pattern with '=' round-tripped");
            _context.Check(
                snapshot.CloseReason == "关闭 原因:100% 完成",
                "close reason with spaces, colon and percent round-tripped");
        }

        private async Task MalformedAsync()
        {
            using var stream = await ConnectRawAsync(_context.Server.PipeName).ConfigureAwait(false);
            await WriteLinesAsync(
                stream,
                [
                    "this is not a frame",
                    "v=2 kind=summary epoch=1 seq=1 up=notanumber",
                    "v=2 kind=conn epoch=1 seq=2 id=1 transport=tcp disp=relayed state=bogus"
                ]).ConfigureAwait(false);

            var counted = await WaitForAsync(
                () => _context.Server.MalformedFrames >= 3,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(counted, "all three malformed lines were counted and dropped");

            // The connection must stay usable after malformed input.
            await WriteLinesAsync(
                stream,
                [TrafficTelemetryProtocol.SerializeSummary(TrafficSnapshot.Empty, 7, 4, 0)]).ConfigureAwait(false);
            var recovered = await WaitForAsync(
                () => _context.Recorder.Snapshots.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(recovered, "a valid frame after malformed input still parsed");
        }

        private async Task RawBatchAsync()
        {
            // A single WriteAsync delivers several frames in one buffer. The
            // reader must keep the bytes after the first newline, otherwise the
            // batch header and its connection record are silently dropped.
            using var registry = NewRegistry();
            var id = registry.RegisterTcp(
                SampleKey(40004),
                processName: "raw-write.exe",
                processId: 99);
            var connection = registry.Snapshot()
                .Single(snapshot => snapshot.Id == id);
            var epoch = connection.RelayEpoch;
            using var stream = await ConnectRawAsync(_context.Server.PipeName).ConfigureAwait(false);
            await WriteLinesAsync(
                stream,
                [
                    TrafficTelemetryProtocol.SerializeSummary(
                        new TrafficSnapshot(5, 6, 0, 0),
                        epoch,
                        1,
                        1),
                    TrafficTelemetryProtocol.SerializeBatchHeader(
                        TrafficTelemetryFrameKind.Full,
                        epoch,
                        2,
                        1),
                    TrafficTelemetryProtocol.SerializeConnection(connection, epoch, 3)
                ]).ConfigureAwait(false);

            var arrived = await WaitForAsync(
                () => _context.Recorder.Batches.Count > 0,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(arrived, "all frames of one write were read");
            if (!arrived)
            {
                return;
            }

            var batch = _context.Recorder.Batches[0];
            _context.Check(batch.IsFull, "batched frames kept their full flag");
            _context.Check(
                batch.Upserts.Count == 1 && batch.Upserts[0].Id == id,
                "batched frames kept their connection record");
            _context.Check(
                batch.Upserts.Count == 1 && batch.Upserts[0].ProcessName == "raw-write.exe",
                "batched connection field survived the write");
        }

        private async Task OversizedAsync()
        {
            using var stream = await ConnectRawAsync(_context.Server.PipeName).ConfigureAwait(false);
            var oversized = new string('x', TrafficTelemetryProtocol.MaxLineChars + 1024);
            await WriteLinesAsync(stream, [oversized]).ConfigureAwait(false);

            var disconnected = await WaitForAsync(
                () => _context.Server.OversizedLines >= 1,
                DefaultTimeout).ConfigureAwait(false);
            _context.Check(disconnected, "over-long line was rejected");

            // The client sends only, so a closed server end surfaces as a write
            // failure once the broken pipe is observed.
            var closed = await WaitForDisconnectAsync(stream, DefaultTimeout).ConfigureAwait(false);
            _context.Check(closed, "server closed the offending client");
        }

        private async Task ReconnectAsync()
        {
            using var registry = NewRegistry();
            var id = registry.RegisterTcp(SampleKey(40003), processName: "reconnect.exe");
            using var client = new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"),
                registry);
            client.Start();
            await WaitForAsync(() => _context.Recorder.Batches.Count > 0, DefaultTimeout).ConfigureAwait(false);

            // Restart the server on the same pipe name to force a reconnect.
            _context.Server.Dispose();
            _context.Recorder.Reset();
            using var replacement = new TrafficTelemetryServer(
                _context.Recorder.OnSnapshot,
                message => Console.WriteLine($"    [server2] {message}"),
                _context.Server.PipeName,
                _context.Recorder.OnBatch);
            replacement.Start();

            // The relay publishes an aggregate summary every second, and an
            // idle writer discovers a closed pipe only on its next write. The
            // diagnostic keeps publishing at a comparable cadence so it
            // exercises the same path instead of waiting on a write that
            // production would have issued.
            var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(20);
            var reconnected = false;
            while (!reconnected && DateTimeOffset.UtcNow < deadline)
            {
                client.PublishSummary(new TrafficSnapshot(1, 1, 0, 0));
                reconnected = _context.Recorder.Batches.Any(
                    batch => batch.IsFull && batch.Upserts.Any(snapshot => snapshot.Id == id));
                await Task.Delay(200).ConfigureAwait(false);
            }

            _context.Check(reconnected, "reconnect re-sent the full snapshot");
        }

        private async Task MultiClientAsync()
        {
            const int clientCount = 4;
            var registries = new List<ConnectionRegistry>();
            var clients = new List<TrafficTelemetryClient>();
            try
            {
                for (var index = 0; index < clientCount; index++)
                {
                    var registry = NewRegistry();
                    registry.RegisterTcp(
                        SampleKey((ushort)(41000 + index)),
                        processName: $"client-{index}.exe",
                        processId: 100 + index);
                    registries.Add(registry);
                    var client = new TrafficTelemetryClient(
                        _context.Server.PipeName,
                        message => Console.WriteLine($"    [client {index}] {message}"),
                        registry);
                    client.Start();
                    clients.Add(client);
                }

                var allArrived = await WaitForAsync(
                    () => _context.Recorder.Batches.Count(batch => batch.IsFull) >= clientCount,
                    TimeSpan.FromSeconds(20)).ConfigureAwait(false);
                _context.Check(allArrived, $"{clientCount} concurrent clients were served");

                var names = _context.Recorder.Upserts()
                    .Select(snapshot => snapshot.ProcessName)
                    .Where(name => name.StartsWith("client-", StringComparison.Ordinal))
                    .Distinct()
                    .Count();
                _context.Check(names == clientCount, "each client's batch stayed isolated");
            }
            finally
            {
                foreach (var client in clients)
                {
                    client.Dispose();
                }

                foreach (var registry in registries)
                {
                    registry.Dispose();
                }
            }
        }

        private Task DisposeAsync()
        {
            var client = new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"));
            client.Start();
            client.Dispose();
            var threw = false;
            try
            {
                client.Dispose();
                client.PublishSummary(TrafficSnapshot.Empty);
            }
            catch (Exception ex)
            {
                threw = true;
                Console.Error.WriteLine($"    dispose threw: {ex}");
            }

            _context.Check(!threw, "second Dispose and a post-dispose publish do not throw");
            return Task.CompletedTask;
        }

        private async Task NoServerAsync()
        {
            var pipeName = $"ProxiFyre.Telemetry.Absent.{Environment.ProcessId}.{Guid.NewGuid():N}";
            var threw = false;
            var stopwatch = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                var client = new TrafficTelemetryClient(pipeName, _ => { }, queueCapacity: 16);
                client.Start();
                using var registry = NewRegistry();
                registry.RegisterTcp(SampleKey(42000));

                // Summaries coalesce into one slot; the bounded overflow path
                // is exercised by distinct registry deltas, which cannot merge.
                for (var index = 0; index < 80; index++)
                {
                    registry.RegisterTcp(
                        SampleKey((ushort)(42100 + index)),
                        processName: $"fill-{index}.exe");
                    client.PublishSummary(new TrafficSnapshot(index, index, 1, 1));
                    client.PublishChanges(registry);
                }

                _context.Check(
                    client.QueuedFrames <= 16,
                    $"an unavailable server keeps the queue bounded ({client.QueuedFrames} frames)");
                client.Dispose();
                _context.Check(client.DroppedFrames > 0, "queue overflow was counted instead of blocking");
                _context.Check(client.PendingSummary is null, "a disposed client no longer retains a pending summary");
            }
            catch (Exception ex)
            {
                threw = true;
                Console.Error.WriteLine($"    client threw: {ex}");
            }

            stopwatch.Stop();
            _context.Check(!threw, "publishing without a server never throws");
            _context.Check(
                stopwatch.Elapsed < TimeSpan.FromSeconds(5),
                $"500 publishes stayed non-blocking ({stopwatch.ElapsedMilliseconds} ms)");
            await Task.CompletedTask.ConfigureAwait(false);
        }

        private TrafficTelemetryClient CreateClient()
        {
            return new TrafficTelemetryClient(
                _context.Server.PipeName,
                message => Console.WriteLine($"    [client] {message}"));
        }
    }

    private static void RunProtocolChecks(Action<bool, string> check)
    {
        var connection = new ConnectionSnapshot(
            Id: 7,
            RelayEpoch: 99,
            Transport: ConnectionTransport.Udp,
            Disposition: ConnectionDisposition.Passed,
            State: ConnectionState.Active,
            PassReason: ProxiFyre.PassReason.RuleNotMatched,
            CloseReason: string.Empty,
            ProcessId: 1234,
            ProcessName: "测试.exe",
            ProcessPath: @"C:\测试 目录\测试.exe",
            ProcessStartTimeUtcTicks: 638000000000000000,
            MatchedPattern: "测试*",
            ClientAddress: "2001:db8::1",
            ClientPort: 5353,
            RemoteAddress: "2001:db8::2",
            RemotePort: 443,
            LastRemotePeer: "[2001:db8::2]:443",
            InterfaceIndex: 26,
            SubInterfaceIndex: 0,
            UdpGeneration: 11,
            CreatedAt: DateTimeOffset.UnixEpoch.AddSeconds(1000),
            LastActivityAt: DateTimeOffset.UnixEpoch.AddSeconds(1010),
            ClosedAt: null,
            UploadBytes: 10,
            DownloadBytes: 20,
            UploadPackets: 1,
            DownloadPackets: 2,
            StatsScope: ConnectionStatsScope.SharedSocketAggregateUnknown,
            IsLease: true);

        var line = TrafficTelemetryProtocol.SerializeConnection(connection, 99, 1);
        check(
            TrafficTelemetryProtocol.TryParseFrame(line, out var parsed)
            && parsed.Kind == TrafficTelemetryFrameKind.Connection,
            "connection frame parses back");
        check(parsed.Connection == connection, "connection frame round-trips every field");

        check(
            TrafficTelemetryProtocol.TryParse(
                TrafficTelemetryProtocol.Serialize(new TrafficSnapshot(1, 2, 3, 4), 5),
                out var legacySequence,
                out var legacySnapshot)
            && legacySequence == 5
            && legacySnapshot.UploadBytes == 1,
            "legacy v1 summary line still parses");

        check(
            TrafficTelemetryProtocol.TryParseFrame(
                TrafficTelemetryProtocol.SerializeSummary(new TrafficSnapshot(1, 2, 3, 4), 9, 6, 3),
                out var summary)
            && summary.Kind == TrafficTelemetryFrameKind.Summary
            && summary.Count == 3
            && summary.Epoch == 9,
            "summary frame carries the connection count and epoch");

        check(
            TrafficTelemetryProtocol.TryParseFrame(
                TrafficTelemetryProtocol.SerializeBatchHeader(TrafficTelemetryFrameKind.Upsert, 9, 7, 250),
                out var header)
            && header.Kind == TrafficTelemetryFrameKind.Upsert
            && header.Count == 250,
            "upsert batch header round-trips");

        var ids = Enumerable.Range(1, 300).Select(value => (long)value).ToArray();
        var removedLine = TrafficTelemetryProtocol.SerializeRemoved(9, 8, ids);
        check(
            TrafficTelemetryProtocol.TryParseFrame(removedLine, out var removedFrame)
            && removedFrame.RemovedIds.Count == TrafficTelemetryProtocol.MaxRemovedIdsPerFrame,
            "remove frame is clamped to the per-frame id limit");

        check(
            !TrafficTelemetryProtocol.TryParseFrame("v=2 kind=conn epoch=1 seq=1 id=0 transport=tcp", out _),
            "connection frame without a positive id is rejected");
        check(
            !TrafficTelemetryProtocol.TryParseFrame(
                "v=2 kind=conn epoch=1 seq=1 id=1 transport=tcp disp=relayed state=active uid=1",
                out _),
            "unknown connection token is rejected");
        check(
            !TrafficTelemetryProtocol.TryParseFrame(
                "v=2 kind=summary epoch=1 seq=1 conns=0 up=1 down=2 upRate=0 downRate=0 tcpUp=0 tcpDown=0 "
                + "tcpUpRate=0 tcpDownRate=0 udpUp=0 udpDown=0 udpUpRate=0 udpDownRate=0 extra=1",
                out _),
            "unknown summary envelope token is rejected");

        // count=0 full is the empty-set reset (relay started with no flows, or
        // stopped after closing everything) and must be legal; count=0 upsert
        // carries no information and stays rejected.
        check(
            TrafficTelemetryProtocol.TryParseFrame(
                TrafficTelemetryProtocol.SerializeBatchHeader(TrafficTelemetryFrameKind.Full, 9, 10, 0),
                out var emptyFull)
            && emptyFull.Kind == TrafficTelemetryFrameKind.Full
            && emptyFull.Count == 0,
            "count=0 full batch header is legal");
        check(
            !TrafficTelemetryProtocol.TryParseFrame(
                TrafficTelemetryProtocol.SerializeBatchHeader(TrafficTelemetryFrameKind.Upsert, 9, 11, 0),
                out _),
            "count=0 upsert batch header is rejected");

        // Remove chunking must advance the source slice, otherwise every chunk
        // repeats the first ids and drops the tail.
        var chunkedIds = Enumerable.Range(1, 600).Select(value => (long)value).ToArray();
        var chunkTail = TrafficTelemetryProtocol.SerializeRemoved(
            9,
            12,
            chunkedIds,
            startIndex: 2 * TrafficTelemetryProtocol.MaxRemovedIdsPerFrame,
            count: TrafficTelemetryProtocol.MaxRemovedIdsPerFrame);
        check(
            TrafficTelemetryProtocol.TryParseFrame(chunkTail, out var chunkFrame)
            && chunkFrame.RemovedIds.Count == 600 - (2 * TrafficTelemetryProtocol.MaxRemovedIdsPerFrame)
            && chunkFrame.RemovedIds[0] == 513
            && chunkFrame.RemovedIds[^1] == 600,
            "chunked remove frames advance their id slice");

        check(
            !TrafficTelemetryProtocol.TryParseFrame(
                new string('a', TrafficTelemetryProtocol.MaxLineChars + 1),
                out _),
            "over-long line is rejected by the protocol");
        check(
            TelemetryValueCodec.TryDecode(TelemetryValueCodec.Encode("a b=c:\n100%"), out var decoded)
            && decoded == "a b=c:\n100%",
            "value codec round-trips separators, newline and percent");
        check(
            TrafficTelemetryProtocol.SerializeConnection(connection, 99, 1).Length < TrafficTelemetryProtocol.MaxLineChars,
            "a maximal connection record stays well under the line limit");
    }

    private static ConnectionRegistry NewRegistry()
    {
        return new ConnectionRegistry(
            ConnectionRegistryOptions.Default with { MaxConnections = 512 },
            TimeProvider.System);
    }

    private static ConnectionFlowKey SampleKey(ushort clientPort)
    {
        return ConnectionFlowKey.ForTcp(
            System.Net.IPAddress.Parse("192.0.2.10"),
            clientPort,
            System.Net.IPAddress.Parse("198.51.100.20"),
            443,
            12,
            0);
    }

    private static string NewPipeName()
    {
        return $"ProxiFyre.Telemetry.Test.{Environment.ProcessId}.{Guid.NewGuid():N}";
    }

    private static async Task<NamedPipeClientStream> ConnectRawAsync(string pipeName)
    {
        var stream = new NamedPipeClientStream(".", pipeName, PipeDirection.Out, PipeOptions.Asynchronous);
        await stream.ConnectAsync(5000).ConfigureAwait(false);
        return stream;
    }

    private static async Task WriteLinesAsync(Stream stream, IReadOnlyList<string> lines)
    {
        var builder = new StringBuilder();
        foreach (var line in lines)
        {
            builder.Append(line).Append('\n');
        }

        var payload = Encoding.UTF8.GetBytes(builder.ToString());
        await stream.WriteAsync(payload).ConfigureAwait(false);
        await stream.FlushAsync().ConfigureAwait(false);
    }

    private static async Task<bool> WaitForAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            if (condition())
            {
                return true;
            }

            await Task.Delay(25).ConfigureAwait(false);
        }

        return condition();
    }

    private static async Task<bool> WaitForDisconnectAsync(Stream stream, TimeSpan timeout)
    {
        // The diagnostic client is output-only, so the server end closing is
        // observable only through a failing write.
        var deadline = DateTimeOffset.UtcNow + timeout;
        var payload = new byte[64];
        while (DateTimeOffset.UtcNow < deadline)
        {
            try
            {
                await stream.WriteAsync(payload).ConfigureAwait(false);
                await stream.FlushAsync().ConfigureAwait(false);
            }
            catch (IOException)
            {
                return true;
            }
            catch (ObjectDisposedException)
            {
                return true;
            }

            await Task.Delay(50).ConfigureAwait(false);
        }

        return false;
    }

    private sealed class Recorder
    {
        private readonly object _sync = new();
        private readonly List<TrafficSummaryMessage> _messages = [];
        private readonly List<TrafficTelemetryBatch> _batches = [];
        private readonly List<long> _removed = [];
        private readonly List<long> _sequences = [];

        public IReadOnlyList<TrafficSnapshot> Snapshots
        {
            get
            {
                lock (_sync)
                {
                    return _messages.Select(message => message.Snapshot).ToArray();
                }
            }
        }

        public IReadOnlyList<TrafficSummaryMessage> Messages
        {
            get
            {
                lock (_sync)
                {
                    return [.. _messages];
                }
            }
        }

        public IReadOnlyList<TrafficTelemetryBatch> Batches
        {
            get
            {
                lock (_sync)
                {
                    return [.. _batches];
                }
            }
        }

        public IReadOnlyList<long> Removed
        {
            get
            {
                lock (_sync)
                {
                    return [.. _removed];
                }
            }
        }

        public IReadOnlyList<long> Sequences
        {
            get
            {
                lock (_sync)
                {
                    return [.. _sequences];
                }
            }
        }

        public IReadOnlyList<ConnectionSnapshot> Upserts()
        {
            lock (_sync)
            {
                return _batches.SelectMany(batch => batch.Upserts).ToArray();
            }
        }

        public void OnSnapshot(TrafficSummaryMessage message)
        {
            lock (_sync)
            {
                _messages.Add(message);
                _sequences.Add(_sequences.Count + 1);
            }
        }

        public void OnBatch(TrafficTelemetryBatch batch)
        {
            lock (_sync)
            {
                _batches.Add(batch);
                _removed.AddRange(batch.Removed);
                _sequences.Add(_sequences.Count + 1);
            }
        }

        public void Reset()
        {
            lock (_sync)
            {
                _messages.Clear();
                _batches.Clear();
                _removed.Clear();
                _sequences.Clear();
            }
        }
    }
}
