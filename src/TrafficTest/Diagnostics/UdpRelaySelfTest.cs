using System.Net;
using System.Net.Sockets;
using ProxiFyre;

namespace TrafficTest;

internal static class UdpRelaySelfTest
{
    /// <summary>
    /// Exit code returned when the host machine cannot deliver loopback UDP even
    /// without the relay. The relay behaviour is then not exercised at all, so the
    /// run must not report success.
    /// </summary>
    internal const int EnvironmentBlockedExitCode = 2;

    public static async Task<int> RunAsync()
    {
        if (!TryPreflightLoopback(out var preflightDetail))
        {
            Console.Error.WriteLine(
                "BLOCKED: local UDP loopback delivery is unavailable before the relay is started.");
            Console.Error.WriteLine($"        preflight: {preflightDetail}");
            Console.Error.WriteLine(
                "        A successful Socket.SendTo only means the kernel accepted the datagram; it does not");
            Console.Error.WriteLine(
                "        prove delivery to a local receiving socket. Another packet-capture, WFP or NDIS filter");
            Console.Error.WriteLine(
                "        component on this machine can consume loopback UDP before it reaches the socket queue.");
            var service = WinDivertServiceDiagnostics.Inspect();
            Console.Error.WriteLine($"        windivert service: {service.Summary}");
            Console.Error.WriteLine(
                $"        windivert image: {WinDivertServiceDiagnostics.DescribePathProblem(service.ImagePath)}");
            Console.Error.WriteLine(
                "        This preflight does not open WinDivert and does not change any service or driver.");
            Console.Error.WriteLine(
                "        The UDP relay itself was not exercised; rerun this test on a host without that interference.");
            return EnvironmentBlockedExitCode;
        }

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var relayLog = new List<string>();
        using var registry = new ConnectionRegistry();
        using var relay = new UdpDirectRelay(log: relayLog.Add, connectionRegistry: registry);
        using var remoteA = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var remoteB = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var remoteC = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        using var remoteAlternate = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        remoteA.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        remoteB.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        remoteC.Bind(new IPEndPoint(IPAddress.Parse("127.0.0.2"), 0));
        remoteAlternate.Bind(new IPEndPoint(IPAddress.Loopback, 0));

        var responseSource = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var responsePayload = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);
        var crossAddressSource = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var alternateSource = new TaskCompletionSource<IPEndPoint>(TaskCreationOptions.RunContinuationsAsynchronously);
        relay.SetResponseInjector((_, remoteEndPoint, payload) =>
        {
            if (remoteEndPoint.Address.Equals(IPAddress.Parse("127.0.0.2")))
            {
                crossAddressSource.TrySetResult(remoteEndPoint);
            }
            else if (remoteEndPoint.Port == ((IPEndPoint)remoteAlternate.LocalEndPoint!).Port)
            {
                alternateSource.TrySetResult(remoteEndPoint);
            }
            else
            {
                responseSource.TrySetResult(remoteEndPoint);
                responsePayload.TrySetResult(payload.ToArray());
            }

            return true;
        });
        relay.SetOutboundBypass(_ => { }, _ => { });
        relay.Start(timeout.Token);

        try
        {
            var remoteEndPointA = (IPEndPoint)remoteA.LocalEndPoint!;
            var remoteEndPointB = (IPEndPoint)remoteB.LocalEndPoint!;
            var clientEndPoint = new IPEndPoint(IPAddress.Loopback, 40234);
            var keyA = new UdpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                clientEndPoint.Address,
                (ushort)clientEndPoint.Port,
                remoteEndPointA.Address,
                (ushort)remoteEndPointA.Port);
            var keyB = new UdpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                clientEndPoint.Address,
                (ushort)clientEndPoint.Port,
                remoteEndPointB.Address,
                (ushort)remoteEndPointB.Port);
            var targetA = new DirectRelayTarget(
                remoteEndPointA.Address,
                (ushort)remoteEndPointA.Port,
                DateTimeOffset.UtcNow,
                ClientAddress: clientEndPoint.Address,
                ClientPort: (ushort)clientEndPoint.Port,
                RequireInterfacePinning: false);
            var targetB = targetA with
            {
                RemoteAddress = remoteEndPointB.Address,
                RemotePort = (ushort)remoteEndPointB.Port
            };

            var requestPayload = "request"u8.ToArray();
            await relay.SendToRemoteAsync(
                keyA,
                targetA,
                requestPayload,
                remoteEndPointA.Address,
                (ushort)remoteEndPointA.Port).ConfigureAwait(false);

            var requestA = await ReceiveAsync(remoteA, timeout.Token).ConfigureAwait(false);
            Assert(requestA.ReceivedBytes == requestPayload.Length, "UDP request length mismatch.");
            Assert(
                requestA.Payload.AsSpan().SequenceEqual(requestPayload),
                "UDP request payload mismatch.");

            await relay.SendToRemoteAsync(
                keyB,
                targetB,
                requestPayload,
                remoteEndPointB.Address,
                (ushort)remoteEndPointB.Port).ConfigureAwait(false);
            var requestB = await ReceiveAsync(remoteB, timeout.Token).ConfigureAwait(false);
            Assert(
                requestB.RemoteEndPoint.Port == requestA.RemoteEndPoint.Port,
                "UDP relay did not preserve one external source port across remote destinations.");

            var replyPayload = "reply-from-b"u8.ToArray();
            await remoteB.SendToAsync(
                replyPayload,
                SocketFlags.None,
                requestA.RemoteEndPoint,
                timeout.Token).ConfigureAwait(false);

            var injectedSource = await responseSource.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            var injectedPayload = await responsePayload.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            Assert(injectedSource.Port == remoteEndPointB.Port, "UDP relay did not preserve the actual response source endpoint.");
            Assert(injectedPayload.SequenceEqual(replyPayload), "UDP response payload mismatch.");

            // The relay owns one external socket per client endpoint, and its own
            // outbound datagrams must be recognized as such: without that the router
            // would try to attribute the relay's traffic to an application rule.
            Assert(
                relay.IsRelayOutboundLocalEndpoint(
                    requestA.RemoteEndPoint.Address,
                    (ushort)requestA.RemoteEndPoint.Port),
                "The relay did not report its own external UDP endpoint.");

            // The reply came from remoteB, so the telemetry owner is keyB. The upload
            // counter is recorded on the relay's send thread, hence the bounded wait.
            var flowKeyB = UdpDirectRelay.CreateConnectionFlowKey(keyB);
            await WaitUntilAsync(
                () => registry.TryGetId(flowKeyB, out var idB)
                    && registry.TryGetSnapshot(idB, out var snapshotB)
                    && snapshotB.UploadPackets >= 1
                    && snapshotB.DownloadPackets >= 1,
                TimeSpan.FromSeconds(1),
                timeout.Token).ConfigureAwait(false);
            Assert(
                registry.TryGetId(flowKeyB, out var telemetryIdB)
                && registry.TryGetSnapshot(telemetryIdB, out var telemetrySnapshotB)
                && telemetrySnapshotB.UploadPackets >= 1
                && telemetrySnapshotB.DownloadPackets >= 1,
                "The UDP relay socket did not report its traffic to the connection registry.");

            var alternateReply = "reply-from-alternate-port"u8.ToArray();
            await remoteAlternate.SendToAsync(
                alternateReply,
                SocketFlags.None,
                requestA.RemoteEndPoint,
                timeout.Token).ConfigureAwait(false);
            var injectedAlternateSource = await alternateSource.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            Assert(
                injectedAlternateSource.Address.Equals(IPAddress.Loopback),
                "UDP relay did not preserve a same-address alternate response port.");

            var crossAddressReply = "reply-from-c"u8.ToArray();
            await remoteC.SendToAsync(
                crossAddressReply,
                SocketFlags.None,
                requestA.RemoteEndPoint,
                timeout.Token).ConfigureAwait(false);
            var injectedCrossAddressSource = await crossAddressSource.Task.WaitAsync(timeout.Token).ConfigureAwait(false);
            Assert(
                injectedCrossAddressSource.Address.Equals(IPAddress.Parse("127.0.0.2")),
                "UDP relay did not accept an open-policy response from a different remote address.");

            relay.Remove(keyA);
            Assert(
                !relay.TryGetTarget(keyA, out _) && relay.TryGetTarget(keyB, out _),
                "Removing one UDP target unexpectedly removed another target in the same session.");
            await relay.SendToRemoteAsync(
                keyB,
                targetB,
                requestPayload,
                remoteEndPointB.Address,
                (ushort)remoteEndPointB.Port).ConfigureAwait(false);
            var secondRequestB = await ReceiveAsync(remoteB, timeout.Token).ConfigureAwait(false);
            Assert(
                secondRequestB.RemoteEndPoint.Port == requestA.RemoteEndPoint.Port,
                "UDP relay changed the external source port after removing another target.");

            var unavailableTarget = targetA with
            {
                ClientPort = 40235,
                InterfaceIndex = 0,
                RequireInterfacePinning = true
            };
            var unavailableKey = new UdpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                unavailableTarget.ClientAddress!,
                unavailableTarget.ClientPort,
                unavailableTarget.RemoteAddress,
                unavailableTarget.RemotePort);
            Assert(
                !relay.TrySubmit(
                    unavailableKey,
                    unavailableTarget,
                    requestPayload,
                    unavailableTarget.RemoteAddress,
                    unavailableTarget.RemotePort,
                    out _),
                "UDP relay did not fail closed when the interface index was unavailable.");

            relay.ApplyConfiguration(new AppConfiguration
            {
                Apps = [],
                CoreProcessName = AppConfiguration.DefaultCoreProcessName
            });
            Assert(
                !relay.TryGetTarget(keyA, out _) && !relay.TryGetTarget(keyB, out _),
                "UDP relay did not evict existing flows after a configuration reload.");
            Assert(
                !relay.IsRelayOutboundLocalEndpoint(
                    requestA.RemoteEndPoint.Address,
                    (ushort)requestA.RemoteEndPoint.Port),
                "The relay kept reporting an evicted external UDP endpoint after configuration reload.");

            await TestIpv6UdpRelayAsync(timeout.Token).ConfigureAwait(false);

            Console.WriteLine("PASS: UDP relay preserves client flow and external ports, accepts open-policy remote endpoints, fails closed without an interface index, honors configuration reloads, reports its own external endpoints, records telemetry, and relays IPv6.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex}");
            if (relayLog.Count == 0)
            {
                Console.Error.WriteLine("relay log: (no lines recorded)");
            }
            else
            {
                Console.Error.WriteLine($"relay log ({relayLog.Count} line(s)):");
                foreach (var line in relayLog)
                {
                    Console.Error.WriteLine($"  {line}");
                }
            }

            return 1;
        }
    }

    /// <summary>
    /// Proves that this machine can deliver a loopback UDP datagram between two
    /// ordinary sockets, using neither the relay nor WinDivert. Without this the
    /// relay test cannot tell an environment-wide drop from a relay defect.
    /// </summary>
    internal static bool TryPreflightLoopback(out string detail)
    {
        try
        {
            using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            var target = (IPEndPoint)receiver.LocalEndPoint!;

            using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            sender.Bind(new IPEndPoint(IPAddress.Any, 0));
            var payload = "udp-preflight"u8.ToArray();
            var sent = sender.SendTo(payload, SocketFlags.None, target);

            var deadline = Environment.TickCount64 + 1500;
            var available = 0;
            while (Environment.TickCount64 < deadline)
            {
                if (receiver.Poll(50_000, SelectMode.SelectRead))
                {
                    available = receiver.Available;
                    break;
                }
            }

            detail = $"sent={sent} target={target} senderLocal={sender.LocalEndPoint} available={available}";
            return sent == payload.Length && available >= sent;
        }
        catch (Exception ex) when (ex is SocketException or ObjectDisposedException)
        {
            detail = $"{ex.GetType().Name}: {ex.Message}";
            return false;
        }
    }

    /// <summary>
    /// Polls <paramref name="condition"/> until it holds or the window elapses. Used
    /// for counters that a relay-owned thread updates just after the datagram is
    /// sent, so a single read can legitimately precede the accounting.
    /// </summary>
    private static async Task WaitUntilAsync(
        Func<bool> condition,
        TimeSpan window,
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + window;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (condition())
            {
                return;
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Runs one request/response round trip over IPv6 loopback. This is the only
    /// driver-free coverage of the IPv6 UDP socket path: a non-dual-mode socket, the
    /// 40-byte IP header, and an IPv6 response endpoint all differ from the IPv4 case
    /// the rest of this test exercises.
    /// </summary>
    private static async Task TestIpv6UdpRelayAsync(CancellationToken cancellationToken)
    {
        Socket remoteV6;
        try
        {
            remoteV6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp);
            remoteV6.Bind(new IPEndPoint(IPAddress.IPv6Loopback, 0));
        }
        catch (SocketException ex) when (ex.SocketErrorCode
            is SocketError.AddressFamilyNotSupported or SocketError.AddressNotAvailable)
        {
            Console.WriteLine($"SKIP: IPv6 UDP loopback is unavailable ({ex.SocketErrorCode}).");
            return;
        }

        using (remoteV6)
        {
            var relayLog = new List<string>();
            using var relay = new UdpDirectRelay(log: relayLog.Add);
            var injectedSource = new TaskCompletionSource<IPEndPoint>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            var injectedPayload = new TaskCompletionSource<byte[]>(
                TaskCreationOptions.RunContinuationsAsynchronously);
            relay.SetResponseInjector((_, remoteEndPoint, payload) =>
            {
                injectedSource.TrySetResult(remoteEndPoint);
                injectedPayload.TrySetResult(payload.ToArray());
                return true;
            });
            relay.SetOutboundBypass(_ => { }, _ => { });
            relay.Start(cancellationToken);

            var remoteEndPoint = (IPEndPoint)remoteV6.LocalEndPoint!;
            var clientEndPoint = new IPEndPoint(IPAddress.IPv6Loopback, 40236);
            var key = new UdpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                clientEndPoint.Address,
                (ushort)clientEndPoint.Port,
                remoteEndPoint.Address,
                (ushort)remoteEndPoint.Port);
            var target = new DirectRelayTarget(
                remoteEndPoint.Address,
                (ushort)remoteEndPoint.Port,
                DateTimeOffset.UtcNow,
                ClientAddress: clientEndPoint.Address,
                ClientPort: (ushort)clientEndPoint.Port,
                RequireInterfacePinning: false);

            var requestPayload = "ipv6-request"u8.ToArray();
            await relay.SendToRemoteAsync(
                key,
                target,
                requestPayload,
                remoteEndPoint.Address,
                (ushort)remoteEndPoint.Port).ConfigureAwait(false);
            var request = await ReceiveAsync(remoteV6, cancellationToken).ConfigureAwait(false);
            Assert(
                request.Payload.AsSpan().SequenceEqual(requestPayload),
                "The IPv6 UDP request payload mismatch.");

            var replyPayload = "ipv6-reply"u8.ToArray();
            await remoteV6.SendToAsync(
                replyPayload,
                SocketFlags.None,
                request.RemoteEndPoint,
                cancellationToken).ConfigureAwait(false);
            var responseSource = await injectedSource.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            var responsePayload = await injectedPayload.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            Assert(
                responseSource.Equals(remoteEndPoint) && responseSource.AddressFamily == AddressFamily.InterNetworkV6,
                $"The IPv6 UDP response source was {responseSource} instead of {remoteEndPoint}.");
            Assert(
                responsePayload.SequenceEqual(replyPayload),
                "The IPv6 UDP response payload mismatch.");
        }
    }

    private static async Task<(byte[] Payload, IPEndPoint RemoteEndPoint, int ReceivedBytes)> ReceiveAsync(
        Socket socket,
        CancellationToken cancellationToken)
    {
        var buffer = new byte[128];
        // ReceiveFromAsync requires the source template to match the socket family;
        // an IPv4 wildcard endpoint makes the call fail with AddressFamilyNotSupported
        // on an IPv6 socket.
        EndPoint source = new IPEndPoint(
            socket.AddressFamily == AddressFamily.InterNetworkV6 ? IPAddress.IPv6Any : IPAddress.Any,
            0);
        var result = await socket.ReceiveFromAsync(
            buffer,
            SocketFlags.None,
            source,
            cancellationToken).ConfigureAwait(false);
        return (
            buffer.AsSpan(0, result.ReceivedBytes).ToArray(),
            (IPEndPoint)result.RemoteEndPoint,
            result.ReceivedBytes);
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}
