using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using ProxiFyre;

namespace TrafficTest;

internal static class TcpRelaySelfTest
{
    public static async Task<int> RunAsync()
    {
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var injections = new List<TcpSegment>();
        var injectionLock = new object();

        using var relay = new TcpDirectRelay();
        relay.SetPacketInjector((_, segment) =>
        {
            lock (injectionLock)
            {
                injections.Add(segment);
            }

            return true;
        });
        relay.SetOutboundBypass(_ => { }, _ => { });
        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(timeout.Token);
        relay.Start(relayCancellation.Token);

        Socket? serverSocket = null;
        try
        {
            const ushort clientPort = 40123;
            const uint clientInitialSequence = 1000;
            var target = new DirectRelayTarget(
                IPAddress.Loopback,
                (ushort)serverPort,
                DateTimeOffset.UtcNow,
                ClientAddress: IPAddress.Loopback,
                ClientPort: clientPort,
                RequireInterfacePinning: false);
            var flowKey = new TcpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                IPAddress.Loopback,
                IPAddress.Loopback,
                clientPort,
                (ushort)serverPort);
            var acceptedTask = listener.AcceptSocketAsync(timeout.Token).AsTask();
            relay.RegisterSyn(
                flowKey,
                new TcpClientKey(IPAddress.Loopback, clientPort),
                target,
                clientInitialSequence,
                65535,
                timeout.Token);

            serverSocket = await acceptedTask.ConfigureAwait(false);
            var synAck = await WaitForAsync(
                injections,
                injectionLock,
                segment => (segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                    == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck),
                timeout.Token).ConfigureAwait(false);
            Assert(synAck.AcknowledgmentNumber == clientInitialSequence + 1, "TCP SYN-ACK acknowledgement is incorrect.");
            Assert(synAck.Payload.Length == 0, "TCP SYN-ACK unexpectedly contains payload.");
            Assert(synAck.Options.Length >= 4, "TCP SYN-ACK did not advertise MSS.");

            var serverInitialSequence = synAck.SequenceNumber;
            var clientNextSequence = clientInitialSequence + 1u;
            relay.TryGetConnection(flowKey, out var connection);
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverInitialSequence + 1u,
                PacketView.TcpFlagAck,
                0,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverInitialSequence + 1000u,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            Assert(!connection.IsClosed, "TCP relay closed after an ACK for unsent data.");

            connection.SendClientSegment(new TcpSegment(
                clientInitialSequence,
                serverInitialSequence + 1u,
                PacketView.TcpFlagRst | PacketView.TcpFlagAck,
                0,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            Assert(!connection.IsClosed, "TCP relay accepted an out-of-window stale RST.");

            var clientPayload = "hello"u8.ToArray();
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverInitialSequence + 1u,
                PacketView.TcpFlagPsh | PacketView.TcpFlagAck,
                0,
                0,
                clientPayload,
                ReadOnlyMemory<byte>.Empty));
            var receivedClientPayload = new byte[clientPayload.Length];
            await ReadExactAsync(serverSocket, receivedClientPayload, timeout.Token).ConfigureAwait(false);
            Assert(receivedClientPayload.SequenceEqual(clientPayload), "Client payload was not forwarded to the test server.");
            await WaitForAsync(
                injections,
                injectionLock,
                segment => segment.AcknowledgmentNumber == clientNextSequence + (uint)clientPayload.Length
                    && (segment.Flags & PacketView.TcpFlagAck) != 0,
                timeout.Token).ConfigureAwait(false);

            var serverPayload = "world"u8.ToArray();
            var clientDataEnd = clientNextSequence + (uint)clientPayload.Length;
            await serverSocket.SendAsync(serverPayload, SocketFlags.None, timeout.Token).ConfigureAwait(false);
            await Task.Delay(250, timeout.Token).ConfigureAwait(false);
            lock (injectionLock)
            {
                Assert(
                    !injections.Any(segment => segment.Payload.Span.SequenceEqual(serverPayload)),
                    "TCP relay sent data despite a zero client receive window.");
            }

            connection.SendClientSegment(new TcpSegment(
                clientDataEnd,
                serverInitialSequence + 1u,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            var serverData = await WaitForAsync(
                injections,
                injectionLock,
                segment => segment.Payload.Span.SequenceEqual(serverPayload),
                timeout.Token).ConfigureAwait(false);

            for (var i = 0; i < 3; i++)
            {
                connection.SendClientSegment(new TcpSegment(
                    clientDataEnd,
                    serverInitialSequence + 1u,
                    PacketView.TcpFlagAck,
                    65535,
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    ReadOnlyMemory<byte>.Empty));
            }

            await WaitUntilAsync(
                () =>
                {
                    lock (injectionLock)
                    {
                        return injections.Count(segment => segment.Payload.Span.SequenceEqual(serverPayload)) >= 2;
                    }
                },
                timeout.Token).ConfigureAwait(false);

            while (serverSocket.Available > 0)
            {
                var discard = new byte[Math.Min(serverSocket.Available, 1024)];
                _ = await serverSocket.ReceiveAsync(discard, SocketFlags.None, timeout.Token).ConfigureAwait(false);
            }

            connection.SendClientSegment(new TcpSegment(
                clientDataEnd,
                serverData.SequenceNumber + (uint)serverData.Payload.Length,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            var clientFinSequence = clientDataEnd;
            connection.SendClientSegment(new TcpSegment(
                clientFinSequence,
                serverInitialSequence + 1u + (uint)serverPayload.Length,
                PacketView.TcpFlagFin | PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            await WaitForAsync(
                injections,
                injectionLock,
                segment => segment.AcknowledgmentNumber == clientFinSequence + 1
                    && (segment.Flags & PacketView.TcpFlagAck) != 0,
                timeout.Token).ConfigureAwait(false);
            await TestUnavailableSourceAddressFallbackAsync(timeout.Token).ConfigureAwait(false);
            await TestOutboundFlowCleanupAfterConnectFailureAsync(timeout.Token).ConfigureAwait(false);
            await TestTcpSequenceWraparoundAsync(timeout.Token).ConfigureAwait(false);
            await TestPureAckDoesNotAmplifyAsync(timeout.Token).ConfigureAwait(false);
            await TestIpv6TcpRelayAsync(timeout.Token).ConfigureAwait(false);
            Console.WriteLine("PASS: TCP relay handshake, bidirectional data, ACK/retransmission, client FIN transition, local-address fallback, failed-connect cleanup, sequence wraparound, no pure-ACK amplification, and IPv6 relay.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex}");
            return 1;
        }
        finally
        {
            serverSocket?.Dispose();
            listener.Stop();
        }
    }

    /// <summary>
    /// Proves that outbound TCP sequence numbers are tracked in 64 bits.
    ///
    /// The remote initial sequence is chosen so the first data segment starts four
    /// bytes below the 32-bit boundary and straddles it. A 32-bit accumulator wraps
    /// to a small value there and the segment is then rewritten or dropped; the
    /// 64-bit accumulator keeps counting and only the wire value is truncated.
    /// </summary>
    private static async Task TestTcpSequenceWraparoundAsync(CancellationToken cancellationToken)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var synAckReceived = new TaskCompletionSource<TcpSegment>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var serverDataSegments = new List<TcpSegment>();
        var serverDataLock = new object();

        using var relay = new TcpDirectRelay(log: _ => { });
        relay.SetPacketInjector((_, segment) =>
        {
            if ((segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
            {
                synAckReceived.TrySetResult(segment);
            }
            else if (segment.Payload.Length > 0)
            {
                lock (serverDataLock)
                {
                    serverDataSegments.Add(segment);
                }
            }

            return true;
        });
        relay.SetOutboundBypass(_ => { }, _ => { });

        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        relay.Start(relayCancellation.Token);

        Socket? serverSocket = null;
        try
        {
            const ushort clientPort = 40231;
            const uint clientInitialSequence = 4000;
            const uint remoteInitialSequence = uint.MaxValue - 4;
            var target = new DirectRelayTarget(
                IPAddress.Loopback,
                (ushort)serverPort,
                DateTimeOffset.UtcNow,
                ClientAddress: IPAddress.Loopback,
                ClientPort: clientPort,
                RequireInterfacePinning: false);
            var flowKey = new TcpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                IPAddress.Loopback,
                IPAddress.Loopback,
                clientPort,
                (ushort)serverPort);

            var acceptedTask = listener.AcceptSocketAsync(cancellationToken).AsTask();
            relay.RegisterSyn(
                flowKey,
                new TcpClientKey(IPAddress.Loopback, clientPort),
                target,
                clientInitialSequence,
                65535,
                cancellationToken,
                clientMss: 536,
                remoteInitialSequenceOverride: remoteInitialSequence);

            serverSocket = await acceptedTask.ConfigureAwait(false);
            var synAck = await synAckReceived.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            Assert(
                synAck.SequenceNumber == remoteInitialSequence,
                $"The SYN-ACK did not carry the overridden initial sequence: {synAck.SequenceNumber:x8}.");
            Assert(
                synAck.AcknowledgmentNumber == clientInitialSequence + 1,
                "The wraparound SYN-ACK acknowledgement is incorrect.");

            var clientNextSequence = clientInitialSequence + 1u;
            var firstServerSequence = unchecked(synAck.SequenceNumber + 1u);
            relay.TryGetConnection(flowKey, out var connection);
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                firstServerSequence,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            var spanPayload = "wrap-across-zero"u8.ToArray();
            await serverSocket.SendAsync(spanPayload, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            var spanningSegment = await WaitForServerPayloadAsync(
                serverDataSegments,
                serverDataLock,
                payload => payload.Span.SequenceEqual(spanPayload),
                cancellationToken).ConfigureAwait(false);
            Assert(
                spanningSegment.SequenceNumber == firstServerSequence,
                $"The segment that straddles the 32-bit boundary used sequence {spanningSegment.SequenceNumber:x8} " +
                $"instead of {firstServerSequence:x8}.");

            var afterBoundarySequence = unchecked(firstServerSequence + (uint)spanPayload.Length);
            Assert(
                afterBoundarySequence == 12u,
                $"The wraparound probe arithmetic is wrong: expected 0x0C, got {afterBoundarySequence:x8}.");
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                afterBoundarySequence,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            var afterWrapPayload = "after-wrap"u8.ToArray();
            await serverSocket.SendAsync(afterWrapPayload, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            var afterWrapSegment = await WaitForServerPayloadAsync(
                serverDataSegments,
                serverDataLock,
                payload => payload.Span.SequenceEqual(afterWrapPayload),
                cancellationToken).ConfigureAwait(false);
            Assert(
                afterWrapSegment.SequenceNumber == afterBoundarySequence,
                $"The post-wraparound segment used sequence {afterWrapSegment.SequenceNumber:x8} " +
                $"instead of {afterBoundarySequence:x8}.");

            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                unchecked(afterBoundarySequence + (uint)afterWrapPayload.Length),
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            Assert(
                !connection.IsClosed,
                "The TCP relay closed a connection whose sequence space wrapped.");
        }
        finally
        {
            serverSocket?.Dispose();
            listener.Stop();
        }
    }

    /// <summary>
    /// A pure ACK that acknowledges exactly what was already acknowledged needs no
    /// reply. Answering it doubled the injected packet count in each direction, so
    /// this asserts the ACK is absorbed without producing an injection.
    /// </summary>
    private static async Task TestPureAckDoesNotAmplifyAsync(CancellationToken cancellationToken)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var synAckReceived = new TaskCompletionSource<TcpSegment>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var injectionCount = 0;

        using var relay = new TcpDirectRelay(log: _ => { });
        relay.SetPacketInjector((_, segment) =>
        {
            if ((segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
            {
                synAckReceived.TrySetResult(segment);
            }

            Interlocked.Increment(ref injectionCount);
            return true;
        });
        relay.SetOutboundBypass(_ => { }, _ => { });

        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        relay.Start(relayCancellation.Token);

        Socket? serverSocket = null;
        try
        {
            const ushort clientPort = 40232;
            const uint clientInitialSequence = 5000;
            var target = new DirectRelayTarget(
                IPAddress.Loopback,
                (ushort)serverPort,
                DateTimeOffset.UtcNow,
                ClientAddress: IPAddress.Loopback,
                ClientPort: clientPort,
                RequireInterfacePinning: false);
            var flowKey = new TcpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                IPAddress.Loopback,
                IPAddress.Loopback,
                clientPort,
                (ushort)serverPort);

            var acceptedTask = listener.AcceptSocketAsync(cancellationToken).AsTask();
            relay.RegisterSyn(
                flowKey,
                new TcpClientKey(IPAddress.Loopback, clientPort),
                target,
                clientInitialSequence,
                65535,
                cancellationToken);

            serverSocket = await acceptedTask.ConfigureAwait(false);
            var synAck = await synAckReceived.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            var clientNextSequence = clientInitialSequence + 1u;
            var serverNextSequence = synAck.SequenceNumber + 1u;
            relay.TryGetConnection(flowKey, out var connection);
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverNextSequence,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            // Let the handshake acknowledgement settle before the baseline is read.
            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            var baseline = Volatile.Read(ref injectionCount);

            for (var index = 0; index < 10; index++)
            {
                connection.SendClientSegment(new TcpSegment(
                    clientNextSequence,
                    serverNextSequence,
                    PacketView.TcpFlagAck,
                    65535,
                    0,
                    ReadOnlyMemory<byte>.Empty,
                    ReadOnlyMemory<byte>.Empty));
            }

            await Task.Delay(150, cancellationToken).ConfigureAwait(false);
            var afterPureAcks = Volatile.Read(ref injectionCount);
            Assert(
                afterPureAcks == baseline,
                $"Ten pure ACKs produced {afterPureAcks - baseline} injected segment(s); they must produce none.");
        }
        finally
        {
            serverSocket?.Dispose();
            listener.Stop();
        }
    }

    /// <summary>
    /// Runs the relay over IPv6 loopback. This covers the family-dependent pieces
    /// the IPv4 test cannot reach: the IPv6 socket, the 1220-byte MSS floor, and the
    /// 40-byte IP header used when sizing segments.
    /// </summary>
    private static async Task TestIpv6TcpRelayAsync(CancellationToken cancellationToken)
    {
        var listener = new TcpListener(IPAddress.IPv6Loopback, 0);
        try
        {
            listener.Start();
        }
        catch (SocketException ex) when (ex.SocketErrorCode
            is SocketError.AddressFamilyNotSupported or SocketError.AddressNotAvailable)
        {
            listener.Stop();
            Console.WriteLine($"SKIP: IPv6 TCP loopback is unavailable ({ex.SocketErrorCode}).");
            return;
        }

        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var synAckReceived = new TaskCompletionSource<TcpSegment>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var serverDataSegments = new List<TcpSegment>();
        var serverDataLock = new object();
        var finAcknowledged = new TaskCompletionSource<bool>(
            TaskCreationOptions.RunContinuationsAsynchronously);

        using var relay = new TcpDirectRelay(log: _ => { });
        relay.SetPacketInjector((_, segment) =>
        {
            if ((segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
            {
                synAckReceived.TrySetResult(segment);
            }
            else if (segment.Payload.Length > 0)
            {
                lock (serverDataLock)
                {
                    serverDataSegments.Add(segment);
                }
            }
            else if ((segment.Flags & PacketView.TcpFlagAck) != 0)
            {
                finAcknowledged.TrySetResult(true);
            }

            return true;
        });
        relay.SetOutboundBypass(_ => { }, _ => { });

        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        relay.Start(relayCancellation.Token);

        Socket? serverSocket = null;
        try
        {
            const ushort clientPort = 40233;
            const uint clientInitialSequence = 6000;
            const ushort clientMss = 1440;
            var target = new DirectRelayTarget(
                IPAddress.IPv6Loopback,
                (ushort)serverPort,
                DateTimeOffset.UtcNow,
                ClientAddress: IPAddress.IPv6Loopback,
                ClientPort: clientPort,
                RequireInterfacePinning: false);
            var flowKey = new TcpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                IPAddress.IPv6Loopback,
                IPAddress.IPv6Loopback,
                clientPort,
                (ushort)serverPort);

            var acceptedTask = listener.AcceptSocketAsync(cancellationToken).AsTask();
            relay.RegisterSyn(
                flowKey,
                new TcpClientKey(IPAddress.IPv6Loopback, clientPort),
                target,
                clientInitialSequence,
                65535,
                cancellationToken,
                clientMss: clientMss);

            serverSocket = await acceptedTask.ConfigureAwait(false);
            var synAck = await synAckReceived.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            Assert(
                synAck.AcknowledgmentNumber == clientInitialSequence + 1,
                "The IPv6 SYN-ACK acknowledgement is incorrect.");
            Assert(
                synAck.Options.Length >= 4 && synAck.Options.Span[0] == 2 && synAck.Options.Span[1] == 4,
                "The IPv6 SYN-ACK did not advertise an MSS option.");
            var advertisedMss = BinaryPrimitives.ReadUInt16BigEndian(synAck.Options.Span.Slice(2, 2));
            Assert(
                advertisedMss >= PacketView.DefaultIpv6TcpMss && advertisedMss <= clientMss,
                $"The IPv6 SYN-ACK advertised MSS {advertisedMss}, outside [{PacketView.DefaultIpv6TcpMss}, {clientMss}].");

            var clientNextSequence = clientInitialSequence + 1u;
            var serverNextSequence = synAck.SequenceNumber + 1u;
            relay.TryGetConnection(flowKey, out var connection);
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverNextSequence,
                PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));

            var clientPayload = "ipv6-hello"u8.ToArray();
            connection.SendClientSegment(new TcpSegment(
                clientNextSequence,
                serverNextSequence,
                PacketView.TcpFlagPsh | PacketView.TcpFlagAck,
                65535,
                0,
                clientPayload,
                ReadOnlyMemory<byte>.Empty));
            var receivedClientPayload = new byte[clientPayload.Length];
            await ReadExactAsync(serverSocket, receivedClientPayload, cancellationToken).ConfigureAwait(false);
            Assert(
                receivedClientPayload.SequenceEqual(clientPayload),
                "The IPv6 client payload was not forwarded to the test server.");

            var clientDataEnd = clientNextSequence + (uint)clientPayload.Length;
            var serverPayload = "ipv6-world"u8.ToArray();
            await serverSocket.SendAsync(serverPayload, SocketFlags.None, cancellationToken).ConfigureAwait(false);
            var serverSegment = await WaitForServerPayloadAsync(
                serverDataSegments,
                serverDataLock,
                payload => payload.Span.SequenceEqual(serverPayload),
                cancellationToken).ConfigureAwait(false);
            Assert(
                serverSegment.SequenceNumber == serverNextSequence,
                "The IPv6 server payload used an unexpected sequence number.");

            connection.SendClientSegment(new TcpSegment(
                clientDataEnd,
                serverSegment.SequenceNumber + (uint)serverPayload.Length,
                PacketView.TcpFlagFin | PacketView.TcpFlagAck,
                65535,
                0,
                ReadOnlyMemory<byte>.Empty,
                ReadOnlyMemory<byte>.Empty));
            await finAcknowledged.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
        }
        finally
        {
            serverSocket?.Dispose();
            listener.Stop();
        }
    }

    private static async Task<TcpSegment> WaitForServerPayloadAsync(
        List<TcpSegment> segments,
        object segmentsLock,
        Func<ReadOnlyMemory<byte>, bool> predicate,
        CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (segmentsLock)
            {
                var match = segments.FirstOrDefault(segment => predicate(segment.Payload));
                if (match != default)
                {
                    return match;
                }
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException("Timed out waiting for a server payload to reach the client.");
    }

    private static async Task TestUnavailableSourceAddressFallbackAsync(CancellationToken cancellationToken)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var serverPort = ((IPEndPoint)listener.LocalEndpoint).Port;
        var synAckReceived = new TaskCompletionSource<TcpSegment>(
            TaskCreationOptions.RunContinuationsAsynchronously);
        var registeredFlows = new List<RelayOutboundFlow>();
        var logLines = new List<string>();
        var registeredFlowLock = new object();
        var logLock = new object();
        const int interfaceIndex = 19;
        var unavailableSourceAddress = FindUnavailableIpv4Address();

        using var relay = new TcpDirectRelay(
            log: message =>
            {
                lock (logLock)
                {
                    logLines.Add(message);
                }
            },
            detailedLogging: true);
        relay.SetPacketInjector((_, segment) =>
        {
            if ((segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
            {
                synAckReceived.TrySetResult(segment);
            }

            return true;
        });
        relay.SetOutboundBypass(
            flow =>
            {
                lock (registeredFlowLock)
                {
                    registeredFlows.Add(flow);
                }
            },
            _ => { });

        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        relay.Start(relayCancellation.Token);

        Socket? serverSocket = null;
        try
        {
            const ushort clientPort = 40223;
            const uint clientInitialSequence = 2000;
            var target = new DirectRelayTarget(
                IPAddress.Loopback,
                (ushort)serverPort,
                DateTimeOffset.UtcNow,
                ClientAddress: unavailableSourceAddress,
                ClientPort: clientPort,
                InterfaceIndex: interfaceIndex);
            var attempts = TcpDirectRelay.TcpRelayConnection.CreateConnectAttempts(
                target,
                AddressFamily.InterNetwork);
            Assert(attempts.Count == 3, "TCP fallback did not plan all three connection attempts.");
            Assert(
                attempts[0].BindEndPoint.Address.Equals(unavailableSourceAddress)
                && attempts[0].PinInterface,
                "TCP fallback did not try the captured source address with interface pinning first.");
            Assert(
                attempts[1].BindEndPoint.Address.Equals(unavailableSourceAddress)
                && !attempts[1].PinInterface,
                "TCP fallback did not try the captured source address without interface pinning second.");
            Assert(
                attempts[2].BindEndPoint.Address.Equals(IPAddress.Any)
                && !attempts[2].PinInterface,
                "TCP fallback did not use the wildcard address last.");

            var flowKey = new TcpRelayKey(
                interfaceIndex: 0,
                subInterfaceIndex: 0,
                unavailableSourceAddress,
                IPAddress.Loopback,
                clientPort,
                (ushort)serverPort);

            var acceptedTask = listener.AcceptSocketAsync(cancellationToken).AsTask();
            relay.RegisterSyn(
                flowKey,
                new TcpClientKey(unavailableSourceAddress, clientPort),
                target,
                clientInitialSequence,
                65535,
                cancellationToken);

            serverSocket = await acceptedTask.ConfigureAwait(false);
            var synAck = await synAckReceived.Task
                .WaitAsync(TimeSpan.FromSeconds(5), cancellationToken)
                .ConfigureAwait(false);
            Assert(
                synAck.AcknowledgmentNumber == clientInitialSequence + 1,
                "TCP fallback SYN-ACK acknowledgement is incorrect.");

            lock (registeredFlowLock)
            {
                Assert(
                    registeredFlows.Any(flow =>
                        flow.RemoteAddress.Equals(IPAddress.Loopback)
                        && flow.RemotePort == serverPort
                        && !flow.LocalAddress.Equals(IPAddress.Any)),
                    "TCP relay did not register the actual local endpoint after address fallback.");
            }

            lock (logLock)
            {
                Assert(
                    logLines.Any(line => line.Contains("pinInterface=True", StringComparison.Ordinal)),
                    "TCP fallback did not report the source-address/interface attempt.");
                Assert(
                    logLines.Any(line => line.Contains("pinInterface=False", StringComparison.Ordinal)),
                    "TCP fallback did not report the source-address-only attempt.");
            }
        }
        finally
        {
            serverSocket?.Dispose();
            listener.Stop();
        }
    }

    private static async Task TestOutboundFlowCleanupAfterConnectFailureAsync(CancellationToken cancellationToken)
    {
        var portProbe = new TcpListener(IPAddress.Loopback, 0);
        portProbe.Start();
        var closedPort = ((IPEndPoint)portProbe.LocalEndpoint).Port;
        portProbe.Stop();

        var registeredCount = 0;
        var unregisteredCount = 0;
        using var relay = new TcpDirectRelay(log: _ => { });
        relay.SetPacketInjector((_, _) => true);
        relay.SetOutboundBypass(
            _ => Interlocked.Increment(ref registeredCount),
            _ =>
            {
                Interlocked.Increment(ref unregisteredCount);
                throw new InvalidOperationException("Simulated outbound bypass cleanup failure.");
            });

        using var relayCancellation = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        relay.Start(relayCancellation.Token);

        const ushort clientPort = 40224;
        var clientAddress = IPAddress.Loopback;
        var target = new DirectRelayTarget(
            IPAddress.Loopback,
            (ushort)closedPort,
            DateTimeOffset.UtcNow,
            ClientAddress: clientAddress,
            ClientPort: clientPort,
            RequireInterfacePinning: false);
        var flowKey = new TcpRelayKey(
            interfaceIndex: 0,
            subInterfaceIndex: 0,
            clientAddress,
            IPAddress.Loopback,
            clientPort,
            (ushort)closedPort);

        relay.RegisterSyn(
            flowKey,
            new TcpClientKey(clientAddress, clientPort),
            target,
            3000,
            65535,
            cancellationToken);

        await WaitUntilAsync(
            () => Volatile.Read(ref registeredCount) == 1
                && Volatile.Read(ref unregisteredCount) == 1
                && relay.ConnectionCount == 0,
            cancellationToken).ConfigureAwait(false);
        Assert(
            TcpRelayConnectionErrorsAreClassified(),
            "TCP outbound address error classification is incorrect.");
    }

    private static bool TcpRelayConnectionErrorsAreClassified()
    {
        return TcpDirectRelay.TcpRelayConnection.IsRetryableOutboundAddressError(SocketError.AddressNotAvailable)
            && TcpDirectRelay.TcpRelayConnection.IsRetryableOutboundAddressError(SocketError.NetworkUnreachable)
            && !TcpDirectRelay.TcpRelayConnection.IsRetryableOutboundAddressError(SocketError.ConnectionRefused);
    }

    private static IPAddress FindUnavailableIpv4Address()
    {
        var localAddresses = NetworkInterface.GetAllNetworkInterfaces()
            .SelectMany(networkInterface => networkInterface.GetIPProperties().UnicastAddresses)
            .Select(unicast => unicast.Address)
            .Where(address => address.AddressFamily == AddressFamily.InterNetwork)
            .ToHashSet();

        for (var host = 1; host < 255; host++)
        {
            var candidate = IPAddress.Parse($"192.0.2.{host}");
            if (!localAddresses.Contains(candidate))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException("Could not find an unavailable TEST-NET-1 source address.");
    }

    private static async Task<TcpSegment> WaitForAsync(
        List<TcpSegment> injections,
        object injectionLock,
        Func<TcpSegment, bool> predicate,
        CancellationToken cancellationToken,
        Func<string>? diagnostic = null)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (injectionLock)
            {
                var match = injections.FirstOrDefault(predicate);
                if (match != default)
                {
                    return match;
                }
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            diagnostic is null
                ? "Timed out waiting for an injected TCP segment."
                : $"Timed out waiting for an injected TCP segment. {diagnostic()}");
    }

    private static async Task ReadExactAsync(Socket socket, byte[] buffer, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await socket.ReceiveAsync(buffer.AsMemory(offset), SocketFlags.None, cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new IOException("Remote stream closed before all expected bytes arrived.");
            }

            offset += read;
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(5);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (condition())
            {
                return;
            }

            await Task.Delay(10, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException("Timed out waiting for the TCP relay condition.");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }
}
