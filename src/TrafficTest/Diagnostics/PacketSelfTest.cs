using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using ProxiFyre;

namespace TrafficTest;

internal static class PacketSelfTest
{
    public static int Run()
    {
        try
        {
            TestUdpParsingAndDeclaredLength();
            TestMulticastDetection();
            TestVlanParsing();
            TestTcpOptionsAndUrgentPointer();
            TestWinDivertPacketBuilders();
            TestWinDivertTcpPacketBuilder();
            TestWinDivertUdpErrorBuilder();
            TestWinDivertUdpFragmentation();
            TestTrafficCounterBreakdown();
            TestWinDivertAddressLayout();
            TestUuPatchProfileCatalog();
            TestUuPatchPersistence();
            TestDisabledApplicationPersistence();
            TestModuleMessageProtocol();
            TestCoreLoggerLevels();
            TestTcpRelayKeyInterfaceIsolation();
            TestNetworkInterfaceIndexResolution();
            TestWinDivertServiceDiagnostics();
            TestWinDivertNativeLoad();
            TestWinDivertFlowAddressAndFilterAbi();
            TestIpv4AndIpv6PacketParsingEdgeCases();
            TestIpv6AddressNormalizationAndFamilyGuards();
            TestWinDivertFlowTrackerEndpointLifecycle();
            TestRuntimeModuleCopy();
            Console.WriteLine("PASS: packet parsing, multicast detection, VLAN, TCP fields, WinDivert layouts/builders, TCP/UDP traffic counters, UU patch profiles/config, interface indexes, native WinDivert load, FLOW/NETWORK filter ABI, IPv4/IPv6 parse statuses and MSS, address normalization and dual-stack fallback, flow endpoint lifecycle, and runtime module copies.");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"FAIL: {ex}");
            return 1;
        }
    }

    private static void TestUdpParsingAndDeclaredLength()
    {
        var payload = "udp-payload"u8.ToArray();
        var packet = BuildIpv4Packet(
            IPAddress.Parse("192.0.2.10"),
            IPAddress.Parse("198.51.100.20"),
            PacketView.ProtocolUdp,
            12345,
            53,
            payload,
            declaredTransportLength: 8 + payload.Length);

        Assert(PacketView.TryParse(packet, packet.Length, out var view), "IPv4 UDP packet did not parse.");
        Assert(view.SourcePort == 12345, "UDP source port mismatch.");
        Assert(view.DestinationPort == 53, "UDP destination port mismatch.");
        Assert(view.UdpLength == 8 + payload.Length, "UDP declared length mismatch.");
        Assert(view.UdpPayload.SequenceEqual(payload), "UDP payload should use the declared UDP length.");
    }

    private static void TestTrafficCounterBreakdown()
    {
        var counter = new TrafficCounter();
        counter.AddTcpUpload(1000);
        counter.AddTcpDownload(2000);
        counter.AddUdpUpload(3000);
        counter.AddUdpDownload(4000);
        counter.AddTcpUpload(-1);
        counter.AddUdpDownload(0);

        var totals = counter.Read();
        Assert(
            totals.UploadBytes == 4000 && totals.DownloadBytes == 6000,
            "TCP/UDP upload and download totals mismatch.");
        Assert(
            totals.TcpUploadBytes == 1000 && totals.TcpDownloadBytes == 2000
            && totals.UdpUploadBytes == 3000 && totals.UdpDownloadBytes == 4000,
            "Per-transport cumulative counters mismatch.");

        var sampler = new TrafficRateSampler(counter, TimeProvider.System);
        var first = sampler.SampleAt(totals, TimeSpan.Zero);
        Assert(
            first.UploadBytes == 4000 && first.DownloadBytes == 6000,
            "The first sample must report the cumulative totals.");
        Assert(
            first.UploadBytesPerSecond == 0 && first.DownloadBytesPerSecond == 0
            && first.TcpUploadBytesPerSecond == 0 && first.UdpDownloadBytesPerSecond == 0,
            "The first sample has no earlier baseline and must not invent rates.");

        counter.AddTcpUpload(500);
        counter.AddUdpDownload(1000);
        var halfSecond = sampler.SampleAt(counter.Read(), TimeSpan.FromSeconds(0.5));
        Assert(halfSecond.TcpUploadBytesPerSecond == 1000, "TCP upload rate over 0.5s mismatch.");
        Assert(halfSecond.UdpDownloadBytesPerSecond == 2000, "UDP download rate over 0.5s mismatch.");
        Assert(halfSecond.UploadBytesPerSecond == 1000, "Aggregate upload rate over 0.5s mismatch.");

        counter.AddTcpUpload(4000);
        var twoSeconds = sampler.SampleAt(counter.Read(), TimeSpan.FromSeconds(2));
        Assert(twoSeconds.TcpUploadBytesPerSecond == 2000, "TCP upload rate over 2s mismatch.");
        Assert(twoSeconds.DownloadBytesPerSecond == 0, "An unchanged download total must not report a rate.");

        // A clock that does not advance (or moves backwards) yields no rate for
        // that sample, but the baseline still moves forward so later intervals
        // are not measured from an outdated counter value.
        counter.AddTcpUpload(900);
        var noInterval = sampler.SampleAt(counter.Read(), TimeSpan.Zero);
        Assert(
            noInterval.UploadBytesPerSecond == 0 && noInterval.TcpUploadBytesPerSecond == 0,
            "A zero interval must not produce a rate.");
        counter.AddTcpUpload(1000);
        var afterGap = sampler.SampleAt(counter.Read(), TimeSpan.FromSeconds(1));
        Assert(afterGap.TcpUploadBytesPerSecond == 1000, "Rate after a zero interval must use the refreshed baseline.");

        var backwards = sampler.SampleAt(counter.Read(), TimeSpan.FromSeconds(-1));
        Assert(backwards.UploadBytesPerSecond == 0, "A backwards interval must not produce a negative rate.");

        // One channel resetting must not corrupt the other channel's rate.
        var reset = new TrafficTotals(
            TcpUploadBytes: 100,
            TcpDownloadBytes: twoSeconds.TcpDownloadBytes,
            UdpUploadBytes: twoSeconds.UdpUploadBytes,
            UdpDownloadBytes: twoSeconds.UdpDownloadBytes + 500);
        var resetSample = sampler.SampleAt(reset, TimeSpan.FromSeconds(1));
        Assert(
            resetSample.TcpUploadBytesPerSecond == 0,
            "A counter rollback must report zero instead of a negative rate.");
        Assert(resetSample.UdpDownloadBytesPerSecond == 500, "One channel's rollback affected another channel.");

        // Concurrent producers must not lose a delta.
        var concurrent = new TrafficCounter();
        const int producerCount = 8;
        const int addsPerProducer = 1000;
        Parallel.For(0, producerCount, _ =>
        {
            for (var index = 0; index < addsPerProducer; index++)
            {
                concurrent.AddTcpUpload(3);
            }
        });
        Assert(
            concurrent.Read().TcpUploadBytes == producerCount * addsPerProducer * 3L,
            "Concurrent atomic adds lost a byte count.");
    }

    private static void TestVlanParsing()
    {
        var payload = "vlan"u8.ToArray();
        var basePacket = BuildIpv4Packet(
            IPAddress.Parse("192.0.2.11"),
            IPAddress.Parse("198.51.100.21"),
            PacketView.ProtocolUdp,
            1000,
            2000,
            payload);
        var vlanPacket = new byte[basePacket.Length + 4];
        basePacket.AsSpan(0, 12).CopyTo(vlanPacket);
        BinaryPrimitives.WriteUInt16BigEndian(vlanPacket.AsSpan(12, 2), PacketView.EtherTypeVlan);
        BinaryPrimitives.WriteUInt16BigEndian(vlanPacket.AsSpan(14, 2), 0x1234);
        BinaryPrimitives.WriteUInt16BigEndian(vlanPacket.AsSpan(16, 2), PacketView.EtherTypeIpv4);
        basePacket.AsSpan(14).CopyTo(vlanPacket.AsSpan(18));

        Assert(PacketView.TryParse(vlanPacket, vlanPacket.Length, out var view), "VLAN IPv4 packet did not parse.");
        Assert(view.LinkHeaderLength == 18, "VLAN link header length mismatch.");
        Assert(view.UdpPayload.SequenceEqual(payload), "VLAN UDP payload mismatch.");
    }

    private static void TestMulticastDetection()
    {
        var ipv4Packet = BuildIpv4Packet(
            IPAddress.Parse("192.0.2.60"),
            IPAddress.Parse("224.0.0.251"),
            PacketView.ProtocolUdp,
            5353,
            5353,
            "mdns"u8.ToArray());
        Assert(PacketView.TryParse(ipv4Packet, ipv4Packet.Length, out var ipv4View), "IPv4 multicast packet did not parse.");
        Assert(ipv4View.IsNetworkLayerBroadcastOrMulticast(), "IPv4 multicast destination was not detected.");

        var ipv6Packet = BuildIpv6Packet(
            IPAddress.Parse("2001:db8::60"),
            IPAddress.Parse("ff02::fb"),
            PacketView.ProtocolUdp,
            5353,
            5353,
            "mdns"u8.ToArray());
        Assert(PacketView.TryParse(ipv6Packet, ipv6Packet.Length, out var ipv6View), "IPv6 multicast packet did not parse.");
        Assert(ipv6View.IsNetworkLayerBroadcastOrMulticast(), "IPv6 multicast destination was not detected.");
    }

    private static void TestTcpOptionsAndUrgentPointer()
    {
        var packet = BuildIpv4Packet(
            IPAddress.Parse("192.0.2.12"),
            IPAddress.Parse("198.51.100.22"),
            PacketView.ProtocolTcp,
            8080,
            443,
            [],
            tcpOptions: [2, 4, 0x05, 0xB4],
            tcpFlags: PacketView.TcpFlagUrg | PacketView.TcpFlagAck,
            urgentPointer: 7);

        Assert(PacketView.TryParse(packet, packet.Length, out var view), "IPv4 TCP packet did not parse.");
        Assert(view.TcpOptions.SequenceEqual(new byte[] { 2, 4, 0x05, 0xB4 }), "TCP options mismatch.");
        Assert(view.TcpUrgentPointer == 7, "TCP urgent pointer mismatch.");
        Assert((view.TcpFlags & PacketView.TcpFlagUrg) != 0, "TCP URG flag mismatch.");
    }

    private static void TestWinDivertPacketBuilders()
    {
        var payload = "windivert-udp"u8.ToArray();
        AssertWinDivertUdpPacket(
            WinDivertPacketBuilder.BuildUdpResponse(
                IPAddress.Parse("198.51.100.20"),
                443,
                IPAddress.Parse("192.0.2.10"),
                50000,
                payload),
            payload);
        AssertWinDivertUdpPacket(
            WinDivertPacketBuilder.BuildUdpResponse(
                IPAddress.Parse("2001:db8::20"),
                443,
                IPAddress.Parse("2001:db8::10"),
                50000,
                payload),
            payload);
        AssertThrows<ArgumentOutOfRangeException>(
            () => WinDivertPacketBuilder.BuildUdpResponse(
                IPAddress.Parse("198.51.100.20"),
                443,
                IPAddress.Parse("192.0.2.10"),
                50000,
                new byte[65508]),
            "Oversized IPv4 UDP payload was accepted.");
        AssertThrows<ArgumentOutOfRangeException>(
            () => WinDivertPacketBuilder.BuildUdpResponse(
                IPAddress.Parse("2001:db8::20"),
                443,
                IPAddress.Parse("2001:db8::10"),
                50000,
                new byte[65528]),
            "Oversized IPv6 UDP payload was accepted.");
    }

    private static void AssertWinDivertUdpPacket(
        byte[] ipPacket,
        byte[] expectedPayload)
    {
        Assert(PacketView.TryParseIp(ipPacket, ipPacket.Length, out var view), "WinDivert UDP packet did not parse.");
        Assert(view.SourcePort == 443 && view.DestinationPort == 50000, "WinDivert UDP packet ports mismatch.");
        Assert(view.UdpPayload.SequenceEqual(expectedPayload), "WinDivert UDP packet payload mismatch.");
    }

    private static void TestWinDivertAddressLayout()
    {
        Assert(Marshal.SizeOf<WinDivertAddress>() == 80, "WinDivert address layout must be 80 bytes.");
        var address = WinDivertAddress.CreateInbound(
            interfaceIndex: 17,
            subInterfaceIndex: 3,
            ipv6: true);
        Assert(address.Layer == WinDivertLayer.Network, "WinDivert address layer mismatch.");
        Assert(address.Event == WinDivertEvent.NetworkPacket, "WinDivert address event mismatch.");
        Assert(!address.IsOutbound, "WinDivert inbound address was marked outbound.");
        Assert(address.IsIpv6, "WinDivert IPv6 flag mismatch.");
        Assert(address.NetworkInterfaceIndex == 17, "WinDivert interface index mismatch.");
        Assert(address.NetworkSubInterfaceIndex == 3, "WinDivert sub-interface index mismatch.");
    }

    private static void TestWinDivertTcpPacketBuilder()
    {
        var sourceAddress = IPAddress.Parse("202.89.233.101");
        var destinationAddress = IPAddress.Parse("192.168.31.43");
        var segment = new TcpSegment(
            SequenceNumber: 0x8A4B2C1D,
            AcknowledgmentNumber: 0x27D5F3C8,
            PacketView.TcpFlagSyn | PacketView.TcpFlagAck,
            Window: 65535,
            UrgentPointer: 0,
            Payload: ReadOnlyMemory<byte>.Empty,
            Options: new byte[] { 2, 4, 0x05, 0xB4 });

        var packet = WinDivertPacketBuilder.BuildTcpSegment(
            sourceAddress,
            sourcePort: 443,
            destinationAddress,
            destinationPort: 55544,
            segment);
        Assert(PacketView.TryParseIp(packet, packet.Length, out var view), "WinDivert TCP packet did not parse.");
        Assert(view.SourcePort == 443 && view.DestinationPort == 55544, "WinDivert TCP ports mismatch.");
        Assert(view.TcpFlags == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck), "WinDivert TCP flags mismatch.");
        Assert(view.TcpSequenceNumber == segment.SequenceNumber, "WinDivert TCP sequence mismatch.");
        Assert(view.TcpAcknowledgmentNumber == segment.AcknowledgmentNumber, "WinDivert TCP acknowledgement mismatch.");
        Assert(ComputeChecksum(packet.AsSpan(0, 20)) == 0, "WinDivert IPv4 header checksum is invalid.");
        Assert(
            ComputeTransportChecksum(
                sourceAddress,
                destinationAddress,
                PacketView.ProtocolTcp,
                packet.AsSpan(20)) == 0,
            "WinDivert TCP checksum is invalid.");

        var sourceV6 = IPAddress.Parse("2001:db8::20");
        var destinationV6 = IPAddress.Parse("2001:db8::10");
        var packetV6 = WinDivertPacketBuilder.BuildTcpSegment(
            sourceV6,
            sourcePort: 443,
            destinationV6,
            destinationPort: 55544,
            segment);
        Assert(
            PacketView.TryParseIp(packetV6, packetV6.Length, out var viewV6),
            "WinDivert IPv6 TCP packet did not parse.");
        Assert(
            viewV6.TcpFlags == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck),
            "WinDivert IPv6 TCP flags mismatch.");
        Assert(
            ComputeTransportChecksum(
                sourceV6,
                destinationV6,
                PacketView.ProtocolTcp,
                packetV6.AsSpan(40)) == 0,
            "WinDivert IPv6 TCP checksum is invalid.");
    }

    private static void TestUuPatchProfileCatalog()
    {
        var repositoryRoot = RepositoryPaths.FindRepositoryRoot(AppContext.BaseDirectory);
        var catalogPath = Path.Combine(repositoryRoot, "src", "Shared", "UuPatchProfiles.json");
        var profiles = UuPatchCatalog.Load(catalogPath);
        Assert(profiles.Count == 1, "UU patch profile catalog should only contain the current supported profile.");

        var current = profiles.Single(profile => profile.Key == "uu-5247");
        Assert(current.Version == "9.9.9.99", "Current UU patch profile version mismatch.");
        Assert(current.Targets.Count == 7, "Current UU patch profile target count mismatch.");
        Assert(
            current.Targets.All(target => target.Signature is not null),
            "Current UU patch profile must provide a dynamic function signature for every target.");
        Assert(
            current.Targets.All(target =>
                target.OriginalBytes.Length == target.PatchedBytes.Length
                && target.OriginalBytes.Length > 0),
            "UU patch profile contains invalid target bytes.");

        var installedDll = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            "Netease",
            "UU",
            "5247",
            "local_proxy.dll");
        if (File.Exists(installedDll))
        {
            Assert(
                UuPatchLocator.TryResolve(
                    profiles,
                    installedDll,
                    "UNKNOWN-UU-HASH",
                    out var resolvedProfile,
                    out var resolvedTargets,
                    out var resolutionError),
                $"UU dynamic signature resolution failed: {resolutionError}");
            Assert(
                resolvedProfile?.Key == "uu-5247" && resolvedTargets.Count == current.Targets.Count,
                "UU dynamic signature resolution selected the wrong profile or target count.");
        }
    }

    private static void TestWinDivertUdpErrorBuilder()
    {
        var payload = "udp-error"u8.ToArray();
        var remoteV4 = IPAddress.Parse("198.51.100.20");
        var clientV4 = IPAddress.Parse("192.0.2.10");
        var packetV4 = WinDivertPacketBuilder.BuildUdpError(
            remoteV4,
            443,
            clientV4,
            50000,
            payload,
            SocketError.ConnectionRefused);
        Assert(packetV4[9] == 1, "IPv4 UDP error packet is not ICMP.");
        Assert(packetV4[20] == 3 && packetV4[21] == 3, "IPv4 UDP error type/code mismatch.");
        Assert(ComputeChecksum(packetV4.AsSpan(0, 20)) == 0, "IPv4 UDP error header checksum is invalid.");
        Assert(ComputeChecksum(packetV4.AsSpan(20)) == 0, "IPv4 UDP error ICMP checksum is invalid.");
        Assert(
            BinaryPrimitives.ReadUInt16BigEndian(packetV4.AsSpan(30, 2)) == 20 + 8 + payload.Length,
            "IPv4 UDP error quoted IP total length must describe the original packet.");
        Assert(
            BinaryPrimitives.ReadUInt16BigEndian(packetV4.AsSpan(52, 2)) == 8 + payload.Length,
            "IPv4 UDP error quoted UDP length must describe the original packet.");

        var remoteV6 = IPAddress.Parse("2001:db8::20");
        var clientV6 = IPAddress.Parse("2001:db8::10");
        var packetV6 = WinDivertPacketBuilder.BuildUdpError(
            remoteV6,
            443,
            clientV6,
            50000,
            payload,
            SocketError.ConnectionRefused);
        Assert(packetV6[6] == 58, "IPv6 UDP error packet is not ICMPv6.");
        Assert(packetV6[40] == 1 && packetV6[41] == 4, "IPv6 UDP error type/code mismatch.");
        Assert(
            ComputeTransportChecksum(
                remoteV6,
                clientV6,
                protocol: 58,
                packetV6.AsSpan(40)) == 0,
            "IPv6 UDP error ICMP checksum is invalid.");
        Assert(
            BinaryPrimitives.ReadUInt16BigEndian(packetV6.AsSpan(52, 2)) == 8 + payload.Length,
            "IPv6 UDP error quoted payload length must describe the original packet.");
        Assert(
            BinaryPrimitives.ReadUInt16BigEndian(packetV6.AsSpan(92, 2)) == 8 + payload.Length,
            "IPv6 UDP error quoted UDP length must describe the original packet.");
    }

    private static void TestWinDivertUdpFragmentation()
    {
        var payload = new byte[4000];
        Random.Shared.NextBytes(payload);
        var fragmentsV4 = WinDivertPacketBuilder.BuildUdpFragments(
            IPAddress.Parse("198.51.100.20"),
            443,
            IPAddress.Parse("192.0.2.10"),
            50000,
            payload,
            mtu: 1500);
        Assert(fragmentsV4.Count > 1, "IPv4 UDP response was not fragmented.");
        Assert(fragmentsV4.All(packet => packet.Length <= 1500), "IPv4 UDP fragment exceeds MTU.");
        Assert(
            (BinaryPrimitives.ReadUInt16BigEndian(fragmentsV4[0].AsSpan(6, 2)) & 0x2000) != 0,
            "IPv4 first UDP fragment does not set MF.");
        Assert(
            (BinaryPrimitives.ReadUInt16BigEndian(fragmentsV4[^1].AsSpan(6, 2)) & 0x2000) == 0,
            "IPv4 last UDP fragment unexpectedly sets MF.");

        var fragmentsV6 = WinDivertPacketBuilder.BuildUdpFragments(
            IPAddress.Parse("2001:db8::20"),
            443,
            IPAddress.Parse("2001:db8::10"),
            50000,
            payload,
            mtu: 1500);
        Assert(fragmentsV6.Count > 1, "IPv6 UDP response was not fragmented.");
        Assert(fragmentsV6.All(packet => packet.Length <= 1500), "IPv6 UDP fragment exceeds MTU.");
        Assert(fragmentsV6.All(packet => packet[6] == 44), "IPv6 UDP fragment header is missing.");
        Assert(
            (BinaryPrimitives.ReadUInt16BigEndian(fragmentsV6[^1].AsSpan(42, 2)) & 1) == 0,
            "IPv6 last UDP fragment unexpectedly sets more-fragments.");
    }

    private static void TestUuPatchPersistence()
    {
        var directory = Directory.CreateTempSubdirectory("proxifyre-uu-config-");
        try
        {
            var configPath = Path.Combine(directory.FullName, "app-config.json");
            AppConfiguration.SaveApps(
                configPath,
                ["steamwebhelper.exe"],
                "steamwebhelper.exe",
                enableUuWhitelistPatch: true);
            Assert(
                AppConfiguration.Load(configPath).EnableUuWhitelistPatch,
                "UU whitelist patch setting did not persist in app-config.json.");

            AppConfiguration.SaveApps(
                configPath,
                ["steamwebhelper.exe"],
                "steamwebhelper.exe",
                enableUuWhitelistPatch: false);
            Assert(
                !AppConfiguration.Load(configPath).EnableUuWhitelistPatch,
                "UU whitelist patch setting could not be disabled.");
            Assert(
                !new ConfigurationStore(configPath).GetUuWhitelistPatchEnabled(),
                "Disabled UU whitelist patch setting incorrectly reported as enabled.");

            var store = new ConfigurationStore(configPath);
            store.SaveDetailedLogging(true);
            Assert(
                AppConfiguration.Load(configPath).Detailed,
                "Detailed logging setting did not persist in app-config.json.");
            var detailedState = new DetailedLoggingState(false);
            Assert(!detailedState.Enabled, "Detailed logging state should default to disabled.");
            detailedState.Update(true);
            Assert(detailedState.Enabled, "Detailed logging state did not update in real time.");
            store.SaveUuWhitelistPatch(false);
            Assert(
                AppConfiguration.Load(configPath).Detailed,
                "Saving another setting unexpectedly cleared detailed logging.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static void TestDisabledApplicationPersistence()
    {
        var directory = Directory.CreateTempSubdirectory("proxifyre-disabled-apps-");
        try
        {
            var configPath = Path.Combine(directory.FullName, "app-config.json");
            AppConfiguration.SaveApps(
                configPath,
                ["enabled.exe"],
                "steamwebhelper.exe",
                disabledApps: ["disabled.exe"]);

            var loaded = AppConfiguration.Load(configPath);
            Assert(loaded.Apps.SequenceEqual(["enabled.exe"]), "Enabled application list did not round-trip.");
            Assert(
                loaded.DisabledApps.SequenceEqual(["disabled.exe"]),
                "Disabled application list did not round-trip.");
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static void TestModuleMessageProtocol()
    {
        var payload = ModuleMessageProtocol.BuildCommand(
            "RUN",
            configPath: @"C:\config.json",
            logPath: @"C:\core.log",
            replyHwnd: 123,
            detailed: true,
            telemetryPipeName: "telemetry",
            nativeDirectory: @"C:\native",
            networkHandle: 456,
            flowHandle: 789,
            sessionToken: "A1B2C3");
        Assert(
            ModuleMessageProtocol.TryParse(payload, out var values),
            "Module command payload did not parse.");
        Assert(values["command"] == "RUN", "Module command name mismatch.");
        Assert(values["sessionToken"] == "A1B2C3", "Module session token mismatch.");
        Assert(ModuleMessageProtocol.GetHandle(values, "networkHandle") == new nint(456), "Module network handle mismatch.");
        Assert(ModuleMessageProtocol.GetHandle(values, "flowHandle") == new nint(789), "Module flow handle mismatch.");
        Assert(values["nativeDirectory"] == @"C:\native", "Module native directory mismatch.");

        var attachPayload = ModuleMessageProtocol.BuildCommand(
            "ATTACH",
            replyHwnd: 321,
            sessionToken: "D4E5F6");
        Assert(
            ModuleMessageProtocol.TryParse(attachPayload, out var attachValues),
            "Module ATTACH payload did not parse.");
        Assert(attachValues["command"] == "ATTACH", "Module ATTACH command mismatch.");
        Assert(
            ModuleMessageProtocol.GetReplyHwnd(attachValues) == new nint(321),
            "Module ATTACH reply window mismatch.");
    }

    private static void TestTcpRelayKeyInterfaceIsolation()
    {
        var localAddress = IPAddress.Parse("192.0.2.10");
        var remoteAddress = IPAddress.Parse("198.51.100.20");
        var first = new TcpRelayKey(
            interfaceIndex: 17,
            subInterfaceIndex: 1,
            localAddress,
            remoteAddress,
            clientPort: 50000,
            remotePort: 443);
        var second = new TcpRelayKey(
            interfaceIndex: 17,
            subInterfaceIndex: 2,
            localAddress,
            remoteAddress,
            clientPort: 50000,
            remotePort: 443);
        Assert(first != second, "TCP relay keys must distinguish sub-interface indexes.");
    }

    private static void TestCoreLoggerLevels()
    {
        var directory = Directory.CreateTempSubdirectory("proxifyre-log-levels-");
        try
        {
            var logPath = Path.Combine(directory.FullName, "core.log");
            using (var logger = CoreLogger.Create(logPath))
            {
                logger.Warning("fallback warning", LogCategories.Relay);
                logger.Info("中文及换行\ntest", LogCategories.Network, "detail\nline");
            }

            var lines = File.ReadAllLines(logPath);
            var logText = File.ReadAllText(logPath);
            Assert(
                lines.Any(line => line.Contains("[WARN] [" + LogCategories.Relay + "] fallback warning", StringComparison.Ordinal)),
                "CoreLogger warning level did not persist as a structured [WARN] record.");
            Assert(
                lines.Any(line => line.Contains("[INFO] [" + LogCategories.Network + "] 中文及换行 test", StringComparison.Ordinal)),
                "CoreLogger must keep UTF-8 text and fold line breaks into one message line.");
            Assert(
                logText.Contains("detail" + Environment.NewLine + "line", StringComparison.Ordinal)
                    || logText.Contains("detail\nline", StringComparison.Ordinal),
                "CoreLogger must persist the multiline detail block verbatim. Actual log: " + logText);
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static void TestNetworkInterfaceIndexResolution()
    {
        var resolved = 0;
        var resolvedByDeviceId = 0;
        foreach (var networkInterface in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (!NetworkInterfaceIndexResolver.TryGetIndex(networkInterface, out var index))
            {
                continue;
            }

            Assert(index > 0, $"Network interface '{networkInterface.Name}' returned an invalid index.");
            resolved++;

            foreach (var unicast in networkInterface.GetIPProperties().UnicastAddresses)
            {
                if (unicast.Address.Equals(IPAddress.Any)
                    || unicast.Address.Equals(IPAddress.IPv6Any)
                    || unicast.Address.IsIPv6LinkLocal
                    || IsAutomaticPrivateAddress(unicast.Address))
                {
                    continue;
                }

                Assert(
                    NetworkInterfaceIndexResolver.FindInterfaceIndexForLocalAddress(unicast.Address) == index,
                    $"Local address '{unicast.Address}' for '{networkInterface.Name}' resolved to the wrong interface.");
            }

            var adapterDeviceName = $@"\DEVICE\{networkInterface.Id}";
            var resolvedIndex = NetworkInterfaceIndexResolver.FindAdapterIndex(adapterDeviceName, Array.Empty<byte>());
            if (resolvedIndex <= 0)
            {
                continue;
            }

            Assert(
                resolvedIndex == index,
                $"Network adapter device ID for '{networkInterface.Name}' resolved to the wrong interface index.");
            resolvedByDeviceId++;
        }

        Assert(resolved > 0, "No Windows network interface index could be resolved.");
        Assert(resolvedByDeviceId > 0, "No network adapter device ID could be resolved through NetworkInterface.Id.");
    }

    private static void TestRuntimeModuleCopy()
    {
        var root = Directory.CreateTempSubdirectory("proxifyre-runtime-copy-");
        try
        {
            var sourceDirectory = Path.Combine(root.FullName, "source");
            var runtimeDirectory = Path.Combine(root.FullName, "runtime");
            Directory.CreateDirectory(sourceDirectory);

            var sourceDll = Path.Combine(sourceDirectory, "ProxiFyre.Module.dll");
            var firstContent = Enumerable.Range(0, 4096).Select(value => (byte)value).ToArray();
            File.WriteAllBytes(sourceDll, firstContent);

            var firstCopy = AotModuleController.PrepareRuntimeCopy(
                sourceDll,
                runtimeDirectory,
                "ProxiFyre.Module.dll");
            var firstHash = Convert.ToHexString(SHA256.HashData(firstContent));
            Assert(
                Path.GetFileName(firstCopy).Equals(
                    $"ProxiFyre.Module.{firstHash}.dll",
                    StringComparison.OrdinalIgnoreCase),
                "Runtime module copy does not use its SHA-256 content hash.");
            Assert(File.ReadAllBytes(firstCopy).SequenceEqual(firstContent), "Runtime module copy content mismatch.");

            var repeatedCopy = AotModuleController.PrepareRuntimeCopy(
                sourceDll,
                runtimeDirectory,
                "ProxiFyre.Module.dll");
            Assert(
                repeatedCopy.Equals(firstCopy, StringComparison.OrdinalIgnoreCase),
                "Identical runtime module content produced a different copy.");
            Assert(
                Directory.EnumerateFiles(runtimeDirectory, "ProxiFyre.Module*.dll").Count() == 1,
                "Identical runtime module content left duplicate DLL copies.");

            var secondContent = firstContent.ToArray();
            secondContent[0] ^= 0xFF;
            File.WriteAllBytes(sourceDll, secondContent);

            var secondCopy = AotModuleController.PrepareRuntimeCopy(
                sourceDll,
                runtimeDirectory,
                "ProxiFyre.Module.dll");
            Assert(!secondCopy.Equals(firstCopy, StringComparison.OrdinalIgnoreCase), "Changed runtime module content reused the old copy.");
            Assert(File.ReadAllBytes(secondCopy).SequenceEqual(secondContent), "Updated runtime module copy content mismatch.");
            Assert(
                Directory.EnumerateFiles(runtimeDirectory, "ProxiFyre.Module*.dll").Count() == 1,
                "Stale runtime module copy was not cleaned up.");
        }
        finally
        {
            Directory.Delete(root.FullName, recursive: true);
        }
    }

    private static byte[] BuildIpv4Packet(
        IPAddress source,
        IPAddress destination,
        byte protocol,
        ushort sourcePort,
        ushort destinationPort,
        byte[] payload,
        int? declaredTransportLength = null,
        byte[]? tcpOptions = null,
        byte tcpFlags = 0,
        ushort urgentPointer = 0)
    {
        var transportOptions = tcpOptions ?? [];
        var transportHeaderLength = protocol == PacketView.ProtocolTcp ? 20 + transportOptions.Length : 8;
        var declaredLength = declaredTransportLength ?? transportHeaderLength + payload.Length;
        var transportLength = declaredTransportLength is null
            ? declaredLength
            : declaredLength + 4;
        var packet = new byte[14 + 20 + transportLength];
        packet.AsSpan(0, 6).Fill(0x10);
        packet.AsSpan(6, 6).Fill(0x20);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(12, 2), PacketView.EtherTypeIpv4);
        var ip = packet.AsSpan(14, 20);
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(2, 2), (ushort)(20 + transportLength));
        ip[8] = 64;
        ip[9] = protocol;
        source.GetAddressBytes().CopyTo(ip.Slice(12, 4));
        destination.GetAddressBytes().CopyTo(ip.Slice(16, 4));
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(10, 2), ComputeChecksum(ip));
        var transport = packet.AsSpan(34);
        BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(2, 2), destinationPort);
        if (protocol == PacketView.ProtocolUdp)
        {
            BinaryPrimitives.WriteUInt16BigEndian(
                transport.Slice(4, 2),
                (ushort)declaredLength);
        }
        else
        {
            transport[12] = (byte)((transportHeaderLength / 4) << 4);
            transport[13] = tcpFlags;
            BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(14, 2), 65535);
            BinaryPrimitives.WriteUInt16BigEndian(transport.Slice(18, 2), urgentPointer);
            transportOptions.CopyTo(transport.Slice(20));
        }

        payload.CopyTo(transport.Slice(transportHeaderLength));
        return packet;
    }

    private static byte[] BuildIpv6Packet(
        IPAddress source,
        IPAddress destination,
        byte protocol,
        ushort sourcePort,
        ushort destinationPort,
        byte[] payload)
    {
        var packet = new byte[14 + 40 + 8 + payload.Length];
        packet.AsSpan(0, 6).Fill(0x30);
        packet.AsSpan(6, 6).Fill(0x40);
        BinaryPrimitives.WriteUInt16BigEndian(packet.AsSpan(12, 2), PacketView.EtherTypeIpv6);
        var ip = packet.AsSpan(14, 40);
        ip[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(4, 2), (ushort)(8 + payload.Length));
        ip[6] = protocol;
        ip[7] = 64;
        source.GetAddressBytes().CopyTo(ip.Slice(8, 16));
        destination.GetAddressBytes().CopyTo(ip.Slice(24, 16));
        var udp = packet.AsSpan(54);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(4, 2), (ushort)(8 + payload.Length));
        payload.CopyTo(udp.Slice(8));
        return packet;
    }

    private static ushort ComputeChecksum(ReadOnlySpan<byte> data)
    {
        uint sum = 0;
        for (var i = 0; i + 1 < data.Length; i += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(i, 2));
        }

        if ((data.Length & 1) != 0)
        {
            sum += (uint)(data[^1] << 8);
        }

        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }

    private static ushort ComputeTransportChecksum(
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        byte protocol,
        ReadOnlySpan<byte> transport)
    {
        var pseudoHeader = new byte[
            sourceAddress.GetAddressBytes().Length
            + destinationAddress.GetAddressBytes().Length
            + 4
            + transport.Length];
        var offset = 0;
        sourceAddress.GetAddressBytes().CopyTo(pseudoHeader, offset);
        offset += sourceAddress.GetAddressBytes().Length;
        destinationAddress.GetAddressBytes().CopyTo(pseudoHeader, offset);
        offset += destinationAddress.GetAddressBytes().Length;
        pseudoHeader[offset + 1] = protocol;
        BinaryPrimitives.WriteUInt16BigEndian(
            pseudoHeader.AsSpan(offset + 2, 2),
            (ushort)transport.Length);
        transport.CopyTo(pseudoHeader.AsSpan(offset + 4));
        return ComputeChecksum(pseudoHeader);
    }

    /// <summary>
    /// Offline coverage for the SCM ImagePath parser and the foreign-instance
    /// check. Both are pure functions, so these assertions never read, create or
    /// modify a real service; the host's actual service state stays out of the
    /// test outcome.
    /// </summary>
    private static void TestWinDivertServiceDiagnostics()
    {
        // The NT object-manager prefix SCM stores for kernel drivers is not a
        // file system path; leaving it in place makes File.Exists report a false
        // miss and used to surface as "ImagePath is not readable".
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath(null) is null,
            "A null service ImagePath must normalize to null.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath("   ") is null,
            "A blank service ImagePath must normalize to null.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath(@"\??\C:\Tools\App\WinDivert64.sys")
                == @"C:\Tools\App\WinDivert64.sys",
            "The \\??\\ NT prefix must be stripped from a service ImagePath.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath(@"\\?\C:\Tools\App\WinDivert64.sys")
                == @"C:\Tools\App\WinDivert64.sys",
            "An extended-length path prefix must be stripped from a service ImagePath.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath("\"C:\\Path With Spaces\\WinDivert64.sys\" /flag")
                == @"C:\Path With Spaces\WinDivert64.sys",
            "A quoted service ImagePath must drop the quotes and trailing arguments.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath(@"C:\Path With Spaces\WinDivert64.sys /flag")
                == @"C:\Path With Spaces\WinDivert64.sys",
            "An unquoted service ImagePath must keep spaces before .sys and drop trailing arguments.");
        Assert(
            WinDivertServiceDiagnostics.NormalizeImagePath(@"C:\Tools\App\WinDivert64.SYS") == @"C:\Tools\App\WinDivert64.SYS",
            "A case-insensitive .sys extension must not be truncated or dropped.");

        var packageDirectory = @"C:\Tools\ProxiFyre";
        var localImage = @"\??\C:\Tools\ProxiFyre\WinDivert64.sys";

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(false, false, null, null, 5, "access denied"),
                packageDirectory).Status == DiagnosticStatus.Skipped,
            "An unavailable service query must skip the foreign-instance check, not warn about it.");

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(true, false, null, null, 1060, null),
                packageDirectory).Status == DiagnosticStatus.Skipped,
            "A machine with no registered WinDivert service cannot already be owned by another instance.");

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(true, true, @"C:\Other\WinDivert64.sys", "stopped", null, null),
                packageDirectory).Status == DiagnosticStatus.Skipped,
            "A registered but stopped service is not an active foreign instance.");

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(true, true, localImage, "running(pid=1234)", null, null),
                packageDirectory).Status == DiagnosticStatus.Pass,
            "A running service that already uses this package's driver must pass, not warn.");

        var foreign = WinDivertNative.ForeignInstanceCheck(
            new WinDivertServiceState(
                true,
                true,
                @"\??\C:\Users\someone\AppData\Local\easytier-gui\WinDivert64.sys",
                "running(pid=5868)",
                null,
                null),
            packageDirectory);
        Assert(
            foreign.Status == DiagnosticStatus.Warn,
            $"A running service owned by another installation must warn, got {foreign.Status}.");
        Assert(
            foreign.Summary.Contains("another location", StringComparison.OrdinalIgnoreCase),
            "The foreign-instance warning must name the other location.");
        Assert(
            foreign.Detail is not null
                && foreign.Detail.Contains(@"C:\Tools\ProxiFyre\WinDivert64.sys", StringComparison.OrdinalIgnoreCase),
            "The foreign-instance warning must state the driver this package expected.");
        Assert(
            foreign.Remediation is not null
                && foreign.Remediation.Contains("does not prove", StringComparison.OrdinalIgnoreCase),
            "The foreign-instance warning must not claim the other product is blocking traffic.");

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(true, true, null, "running(pid=1)", null, null),
                packageDirectory).Status == DiagnosticStatus.Warn,
            "A running service whose ImagePath is unreadable must warn; it cannot be assumed to be this package.");

        Assert(
            WinDivertNative.ForeignInstanceCheck(
                new WinDivertServiceState(true, true, localImage, "running(pid=1234)", null, null),
                null).Status == DiagnosticStatus.Skipped,
            "Without this package's native directory the ownership comparison cannot be decided.");
    }

    /// <summary>
    /// Proves the shipped WinDivert.dll actually loads through the same path the
    /// relay uses, and that the Win32 export used to identify it exists under
    /// the name the P/Invoke asks for. The previous coverage only hashed the
    /// assets and built packets, so a wrong native entry point passed the test
    /// suite and failed on the first real startup. No driver handle is opened
    /// here: WinDivertOpen is never reached, and the service is not touched.
    /// </summary>
    private static void TestWinDivertNativeLoad()
    {
        if (!NativeLibrary.TryLoad("kernel32.dll", out var kernel32))
        {
            throw new InvalidOperationException("kernel32.dll could not be loaded for the export check.");
        }

        try
        {
            Assert(
                NativeLibrary.TryGetExport(kernel32, "GetModuleFileNameW", out _),
                "kernel32.dll must export GetModuleFileNameW.");
            Assert(
                !NativeLibrary.TryGetExport(kernel32, "GetModuleFileNameNative", out _),
                "GetModuleFileNameNative is not a kernel32 export; a declaration that resolves it is wrong.");
        }
        finally
        {
            NativeLibrary.Free(kernel32);
        }

        var baseDirectory = AppContext.BaseDirectory;
        var expectedPath = Path.GetFullPath(Path.Combine(baseDirectory, WinDivertNative.NativeDllFileName));
        Assert(
            File.Exists(expectedPath),
            $"The self-test directory must contain {WinDivertNative.NativeDllFileName}: {expectedPath}");

        string loadedPath;
        try
        {
            loadedPath = WinDivertNative.EnsureLoaded(baseDirectory);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"The shipped WinDivert.dll could not be loaded through the relay path: {ex.GetType().Name}: {ex.Message}",
                ex);
        }

        Assert(
            Path.GetFullPath(loadedPath).Equals(expectedPath, StringComparison.OrdinalIgnoreCase),
            $"The loader path query returned '{loadedPath}' instead of the loaded '{expectedPath}'.");
        Assert(
            Path.TrimEndingDirectorySeparator(Path.GetFullPath(WinDivertNative.NativeDirectory!)).Equals(
                Path.TrimEndingDirectorySeparator(Path.GetFullPath(baseDirectory)),
                StringComparison.OrdinalIgnoreCase),
            "The validated native directory must be the directory that was loaded.");

        // probeOpen: false keeps WinDivertOpen out of the test entirely. The
        // report still has to attribute the load and the hashes correctly.
        WinDivertDiagnosticReport report;
        try
        {
            report = WinDivertNative.Inspect(baseDirectory, probeOpen: false);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                $"The read-only diagnostic failed instead of reporting a check: {ex.GetType().Name}: {ex.Message}",
                ex);
        }

        var nativeLoad = report.Checks.SingleOrDefault(check => check.Code == "native.load");
        Assert(nativeLoad is not null, "The diagnostic must contain a native.load check.");
        Assert(
            nativeLoad!.Status == DiagnosticStatus.Pass,
            $"native.load must pass for the shipped DLL, got {nativeLoad.Status}: {nativeLoad.Summary}");
        Assert(
            report.NativeDll is { Exists: true, HashMatches: true },
            "The diagnostic must verify the WinDivert.dll hash.");
        Assert(
            report.DriverSys is { Exists: true, HashMatches: true },
            "The diagnostic must verify the WinDivert64.sys hash.");
        Assert(
            report.Checks.All(check => !check.Code.StartsWith("driver.open", StringComparison.Ordinal)),
            "A no-probe diagnostic must not report an opened driver handle.");
        Assert(
            !report.HasFailure,
            $"A no-probe diagnostic on a complete package must have no failing check, got: {report.PrimaryFailure}");
    }

    /// <summary>
    /// Asserts the FLOW and NETWORK address encodings against the shipped DLL's own
    /// filter evaluator, which is also the only thing that proves the four-argument
    /// <c>WinDivertHelperEvalFilter</c> ABI declared here is correct.
    ///
    /// The synthetic NETWORK addresses leave the driver-populated loopback bit clear,
    /// so this covers the <c>outbound</c> and <c>tcp or udp</c> predicates but not
    /// <c>!loopback</c>: only a real capture can set that bit.
    /// </summary>
    private static void TestWinDivertFlowAddressAndFilterAbi()
    {
        Assert(
            WinDivertNative.TryCompileFilter(
                WinDivertProfile.NetworkCaptureFilter,
                WinDivertLayer.Network,
                out var networkError),
            $"The NETWORK capture filter did not compile: {networkError}");
        Assert(
            WinDivertNative.TryCompileFilter(
                WinDivertProfile.FlowCaptureFilter,
                WinDivertLayer.Flow,
                out var flowError),
            $"The FLOW capture filter did not compile: {flowError}");
        Assert(
            !WinDivertNative.TryCompileFilter(
                "this is not a filter",
                WinDivertLayer.Network,
                out var invalidFilterError)
            && !string.IsNullOrWhiteSpace(invalidFilterError),
            "A syntactically invalid filter was accepted without an error message.");

        var localV4 = IPAddress.Parse("192.0.2.10");
        var remoteV4 = IPAddress.Parse("198.51.100.20");
        var outboundFlow = WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowEstablished,
            outbound: true,
            processId: 1234,
            localV4,
            localPort: 50000,
            remoteV4,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 42);
        Assert(
            outboundFlow.LocalAddress.Equals(localV4)
            && outboundFlow.RemoteAddress.Equals(remoteV4),
            "FLOW address encoding does not round-trip IPv4 endpoints.");
        Assert(!outboundFlow.IsIpv6, "An IPv4 FLOW address was marked IPv6.");
        Assert(outboundFlow.EndpointId == 42, "FLOW endpoint id was not preserved.");
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.FlowCaptureFilter,
                ReadOnlySpan<byte>.Empty,
                in outboundFlow,
                out var outboundMatched,
                out var outboundError)
            && outboundMatched
            && outboundError is null,
            $"An outbound IPv4 TCP FLOW event did not match the capture filter: {outboundError}");

        var inboundFlow = WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowEstablished,
            outbound: false,
            processId: 1234,
            localV4,
            localPort: 50000,
            remoteV4,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 42);
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.FlowCaptureFilter,
                ReadOnlySpan<byte>.Empty,
                in inboundFlow,
                out var inboundMatched,
                out var inboundError)
            && !inboundMatched
            && inboundError is null,
            $"An inbound FLOW event matched the outbound-only capture filter: {inboundError}");

        var icmpFlow = WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowEstablished,
            outbound: true,
            processId: 1234,
            localV4,
            localPort: 50000,
            remoteV4,
            remotePort: 443,
            protocol: 1,
            endpointId: 42);
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.FlowCaptureFilter,
                ReadOnlySpan<byte>.Empty,
                in icmpFlow,
                out var icmpMatched,
                out var icmpError)
            && !icmpMatched
            && icmpError is null,
            $"An ICMP FLOW event matched the TCP/UDP capture filter: {icmpError}");

        var localV6 = IPAddress.Parse("2001:db8::10");
        var remoteV6 = IPAddress.Parse("2001:db8::20");
        var ipv6Flow = WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowDeleted,
            outbound: true,
            processId: 5678,
            localV6,
            localPort: 50001,
            remoteV6,
            remotePort: 53,
            PacketView.ProtocolUdp,
            endpointId: 99);
        Assert(
            ipv6Flow.LocalAddress.Equals(localV6)
            && ipv6Flow.RemoteAddress.Equals(remoteV6),
            "FLOW address encoding does not round-trip IPv6 endpoints.");
        Assert(ipv6Flow.IsIpv6, "An IPv6 FLOW address lost its family bit.");
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.FlowCaptureFilter,
                ReadOnlySpan<byte>.Empty,
                in ipv6Flow,
                out var ipv6Matched,
                out var ipv6Error)
            && ipv6Matched
            && ipv6Error is null,
            $"An outbound IPv6 UDP FLOW event did not match the capture filter: {ipv6Error}");

        AssertThrows<ArgumentException>(
            () => WinDivertAddress.CreateFlow(
                WinDivertEvent.FlowEstablished,
                outbound: true,
                processId: 1,
                localV4,
                localPort: 50000,
                remoteV6,
                remotePort: 443,
                PacketView.ProtocolTcp),
            "A cross-family FLOW address pair was accepted.");

        var tcpSegment = new TcpSegment(
            SequenceNumber: 1,
            AcknowledgmentNumber: 1,
            PacketView.TcpFlagAck,
            Window: 65535,
            UrgentPointer: 0,
            Payload: ReadOnlyMemory<byte>.Empty,
            Options: ReadOnlyMemory<byte>.Empty);
        var IPv4TcpPacket = WinDivertPacketBuilder.BuildTcpSegment(
            localV4,
            sourcePort: 50000,
            remoteV4,
            destinationPort: 443,
            tcpSegment);
        var outboundNetwork = WinDivertAddress.CreateNetwork(
            interfaceIndex: 1,
            subInterfaceIndex: 0,
            outbound: true,
            ipv6: false);
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.NetworkCaptureFilter,
                IPv4TcpPacket,
                in outboundNetwork,
                out var networkMatched,
                out var networkEvalError)
            && networkMatched
            && networkEvalError is null,
            $"An outbound IPv4 TCP packet did not match the NETWORK capture filter: {networkEvalError}");

        var inboundNetwork = WinDivertAddress.CreateNetwork(
            interfaceIndex: 1,
            subInterfaceIndex: 0,
            outbound: false,
            ipv6: false);
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.NetworkCaptureFilter,
                IPv4TcpPacket,
                in inboundNetwork,
                out var inboundNetworkMatched,
                out var inboundNetworkError)
            && !inboundNetworkMatched
            && inboundNetworkError is null,
            $"An inbound NETWORK packet matched the outbound-only capture filter: {inboundNetworkError}");

        var IPv6UdpPacket = WinDivertPacketBuilder.BuildUdpResponse(
            remoteV6,
            443,
            localV6,
            50000,
            "filter-abi"u8);
        var outboundNetworkV6 = WinDivertAddress.CreateNetwork(
            interfaceIndex: 1,
            subInterfaceIndex: 0,
            outbound: true,
            ipv6: true);
        Assert(
            WinDivertNative.TryEvalFilter(
                WinDivertProfile.NetworkCaptureFilter,
                IPv6UdpPacket,
                in outboundNetworkV6,
                out var networkV6Matched,
                out var networkV6Error)
            && networkV6Matched
            && networkV6Error is null,
            $"An outbound IPv6 UDP packet did not match the NETWORK capture filter: {networkV6Error}");
    }

    /// <summary>
    /// Covers the parse outcomes the router distinguishes: a fragment and a
    /// non-TCP/UDP protocol pass through silently, a malformed header is worth a
    /// warning, and an IPv6 extension-header chain is followed to the transport
    /// header instead of assuming a 40-byte header.
    /// </summary>
    private static void TestIpv4AndIpv6PacketParsingEdgeCases()
    {
        var localV4 = IPAddress.Parse("192.0.2.10");
        var remoteV4 = IPAddress.Parse("198.51.100.20");

        var fragmented = new byte[20 + 8];
        fragmented[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(fragmented.AsSpan(2, 2), (ushort)fragmented.Length);
        // MF set: the transport header of this datagram is spread across fragments.
        BinaryPrimitives.WriteUInt16BigEndian(fragmented.AsSpan(6, 2), 0x2000);
        fragmented[8] = 64;
        fragmented[9] = PacketView.ProtocolUdp;
        localV4.GetAddressBytes().CopyTo(fragmented, 12);
        remoteV4.GetAddressBytes().CopyTo(fragmented, 16);
        Assert(
            !PacketView.TryParseIp(fragmented, fragmented.Length, out _, out var fragmentStatus)
            && fragmentStatus == PacketParseStatus.Fragmented,
            $"An IPv4 fragment was not classified as Fragmented, got {fragmentStatus}.");

        var icmp = new byte[20 + 8];
        icmp[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(icmp.AsSpan(2, 2), (ushort)icmp.Length);
        icmp[8] = 64;
        icmp[9] = 1;
        localV4.GetAddressBytes().CopyTo(icmp, 12);
        remoteV4.GetAddressBytes().CopyTo(icmp, 16);
        Assert(
            !PacketView.TryParseIp(icmp, icmp.Length, out _, out var icmpStatus)
            && icmpStatus == PacketParseStatus.UnsupportedProtocol,
            $"An IPv4 ICMP packet was not classified as UnsupportedProtocol, got {icmpStatus}.");

        Assert(
            !PacketView.TryParseIp(new byte[19], 19, out _, out var shortStatus)
            && shortStatus == PacketParseStatus.Malformed,
            $"A sub-header packet was not classified as Malformed, got {shortStatus}.");
        Assert(
            !PacketView.TryParseIp(icmp, icmp.Length + 20, out _, out var oversizeStatus)
            && oversizeStatus == PacketParseStatus.Malformed,
            $"A packet whose declared length exceeds the buffer was not Malformed, got {oversizeStatus}.");

        var localV6 = IPAddress.Parse("2001:db8::10");
        var remoteV6 = IPAddress.Parse("2001:db8::20");
        var udpPayload = "ipv6-chain"u8.ToArray();
        // Hop-by-Hop (8) + Destination Options (8) + AH (12) precede the 8-byte UDP header.
        const int extensionChainLength = 8 + 8 + 12;
        var chained = new byte[40 + extensionChainLength + 8 + udpPayload.Length];
        chained[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(
            chained.AsSpan(4, 2),
            (ushort)(extensionChainLength + 8 + udpPayload.Length));
        chained[6] = 0;
        chained[7] = 64;
        localV6.GetAddressBytes().CopyTo(chained, 8);
        remoteV6.GetAddressBytes().CopyTo(chained, 24);
        chained[40] = 60;
        chained[41] = 0;
        chained[48] = 51;
        chained[49] = 0;
        chained[56] = PacketView.ProtocolUdp;
        chained[57] = 1;
        const int udpOffset = 40 + extensionChainLength;
        BinaryPrimitives.WriteUInt16BigEndian(chained.AsSpan(udpOffset, 2), 5353);
        BinaryPrimitives.WriteUInt16BigEndian(chained.AsSpan(udpOffset + 2, 2), 53);
        BinaryPrimitives.WriteUInt16BigEndian(
            chained.AsSpan(udpOffset + 4, 2),
            (ushort)(8 + udpPayload.Length));
        udpPayload.CopyTo(chained.AsSpan(udpOffset + 8));

        Assert(
            PacketView.TryParseIp(chained, chained.Length, out var chainedView, out var chainedStatus)
            && chainedStatus == PacketParseStatus.Parsed,
            $"An IPv6 packet with an extension-header chain did not parse, got {chainedStatus}.");
        Assert(
            chainedView.IpHeaderLength == 40 + extensionChainLength,
            $"IPv6 extension-header length mismatch: {chainedView.IpHeaderLength}.");
        Assert(
            chainedView.SourcePort == 5353
            && chainedView.DestinationPort == 53
            && chainedView.UdpPayload.SequenceEqual(udpPayload),
            "IPv6 extension-header traversal did not reach the UDP header.");

        var fragmentV6 = new byte[40 + 8 + 8];
        fragmentV6[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(fragmentV6.AsSpan(4, 2), 16);
        fragmentV6[6] = 44;
        fragmentV6[7] = 64;
        localV6.GetAddressBytes().CopyTo(fragmentV6, 8);
        remoteV6.GetAddressBytes().CopyTo(fragmentV6, 24);
        Assert(
            !PacketView.TryParseIp(fragmentV6, fragmentV6.Length, out _, out var fragmentV6Status)
            && fragmentV6Status == PacketParseStatus.Fragmented,
            $"An IPv6 fragment was not classified as Fragmented, got {fragmentV6Status}.");

        fragmentV6[6] = 58;
        Assert(
            !PacketView.TryParseIp(fragmentV6, fragmentV6.Length, out _, out var icmpV6Status)
            && icmpV6Status == PacketParseStatus.UnsupportedProtocol,
            $"An ICMPv6 packet was not classified as UnsupportedProtocol, got {icmpV6Status}.");

        AssertBroadcast(
            BuildIpv4Packet(localV4, IPAddress.Parse("255.255.255.255"), PacketView.ProtocolUdp, 1, 2, "bcast"u8.ToArray()),
            expected: true,
            "IPv4 limited broadcast");
        AssertBroadcast(
            BuildIpv4Packet(localV4, IPAddress.Parse("224.0.0.251"), PacketView.ProtocolUdp, 1, 2, "mcast"u8.ToArray()),
            expected: true,
            "IPv4 multicast");
        AssertBroadcast(
            BuildIpv6Packet(localV6, IPAddress.Parse("ff02::fb"), PacketView.ProtocolUdp, 1, 2, "mcast"u8.ToArray()),
            expected: true,
            "IPv6 multicast");
        AssertBroadcast(
            BuildIpv4Packet(localV4, remoteV4, PacketView.ProtocolUdp, 1, 2, "ucast"u8.ToArray()),
            expected: false,
            "IPv4 unicast");
        AssertBroadcast(
            BuildIpv6Packet(localV6, remoteV6, PacketView.ProtocolUdp, 1, 2, "ucast"u8.ToArray()),
            expected: false,
            "IPv6 unicast");

        var plainIpv4Tcp = BuildIpv4Packet(
            localV4,
            remoteV4,
            PacketView.ProtocolTcp,
            8080,
            443,
            []);
        Assert(
            PacketView.TryParse(plainIpv4Tcp, plainIpv4Tcp.Length, out var plainView)
            && plainView.GetEffectiveTcpMss() == PacketView.DefaultIpv4TcpMss,
            "An IPv4 SYN without an MSS option did not fall back to 536.");

        var plainIpv6Tcp = WinDivertPacketBuilder.BuildTcpSegment(
            localV6,
            sourcePort: 8080,
            remoteV6,
            destinationPort: 443,
            new TcpSegment(0, 0, PacketView.TcpFlagSyn, 65535, 0, ReadOnlyMemory<byte>.Empty, ReadOnlyMemory<byte>.Empty));
        Assert(
            PacketView.TryParseIp(plainIpv6Tcp, plainIpv6Tcp.Length, out var plainViewV6)
            && plainViewV6.GetEffectiveTcpMss() == PacketView.DefaultIpv6TcpMss,
            "An IPv6 SYN without an MSS option did not fall back to 1220.");

        var largeMssPacket = BuildIpv4Packet(
            localV4,
            remoteV4,
            PacketView.ProtocolTcp,
            8080,
            443,
            [],
            tcpOptions: [2, 4, 0x05, 0xA0],
            tcpFlags: PacketView.TcpFlagSyn);
        Assert(
            PacketView.TryParse(largeMssPacket, largeMssPacket.Length, out var largeMssView)
            && largeMssView.GetEffectiveTcpMss() == 1440,
            "An advertised MSS of 1440 was not adopted.");

        var tinyMssPacket = BuildIpv4Packet(
            localV4,
            remoteV4,
            PacketView.ProtocolTcp,
            8080,
            443,
            [],
            tcpOptions: [2, 4, 0x00, 0x64],
            tcpFlags: PacketView.TcpFlagSyn);
        Assert(
            PacketView.TryParse(tinyMssPacket, tinyMssPacket.Length, out var tinyMssView)
            && tinyMssView.GetEffectiveTcpMss() == PacketView.DefaultIpv4TcpMss,
            "An unusably small advertised MSS was honoured instead of replaced by 536.");

        const int nextHopMtu = 1380;
        var mtuProbePayload = "pmtu"u8.ToArray();
        var icmpV4 = WinDivertPacketBuilder.BuildUdpError(
            remoteV4,
            443,
            localV4,
            50000,
            mtuProbePayload,
            SocketError.MessageSize,
            nextHopMtu: nextHopMtu);
        Assert(icmpV4[20] == 3 && icmpV4[21] == 4, "IPv4 MTU probe did not emit ICMP type 3 code 4.");
        Assert(
            BinaryPrimitives.ReadUInt16BigEndian(icmpV4.AsSpan(26, 2)) == nextHopMtu,
            "IPv4 fragmentation-needed message did not carry the next-hop MTU.");

        var icmpV6 = WinDivertPacketBuilder.BuildUdpError(
            remoteV6,
            443,
            localV6,
            50000,
            mtuProbePayload,
            SocketError.MessageSize,
            nextHopMtu: nextHopMtu);
        Assert(icmpV6[40] == 2 && icmpV6[41] == 0, "IPv6 MTU probe did not emit ICMPv6 type 2 code 0.");
        Assert(
            BinaryPrimitives.ReadUInt32BigEndian(icmpV6.AsSpan(44, 4)) == nextHopMtu,
            "IPv6 packet-too-big message did not carry the next-hop MTU.");

        // The quote is truncated to 8 bytes but the quoted header still reports the
        // original length, which exceeds ushort for a maximum-size datagram.
        var oversizedQuote = new byte[65000];
        _ = WinDivertPacketBuilder.BuildUdpError(
            remoteV4,
            443,
            localV4,
            50000,
            oversizedQuote,
            SocketError.MessageSize,
            nextHopMtu: nextHopMtu);
        _ = WinDivertPacketBuilder.BuildUdpError(
            remoteV6,
            443,
            localV6,
            50000,
            oversizedQuote,
            SocketError.MessageSize,
            nextHopMtu: nextHopMtu);
    }

    private static void AssertBroadcast(byte[] frame, bool expected, string description)
    {
        Assert(
            PacketView.TryParse(frame, frame.Length, out var view),
            $"The {description} probe packet did not parse.");
        Assert(
            view.IsNetworkLayerBroadcastOrMulticast() == expected,
            $"{description} destination detection mismatch.");
    }

    /// <summary>
    /// Covers the address normalizations every key comparison depends on: a scope id
    /// that only the owner table carries, an IPv4-mapped IPv6 form the driver reports
    /// for IPv4 flows, and the family guard that stops a cross-family write.
    /// </summary>
    private static void TestIpv6AddressNormalizationAndFamilyGuards()
    {
        var scoped = IPAddress.Parse("fe80::1%12");
        Assert(scoped.ScopeId == 12, "The scoped probe address did not carry its scope id.");
        Assert(
            NetworkAddress.Normalize(scoped).ScopeId == 0,
            "Normalization did not strip the IPv6 scope id.");
        Assert(
            new UdpEndpointKey(scoped, 53) == new UdpEndpointKey(IPAddress.Parse("fe80::1"), 53),
            "A scoped and an unscoped link-local endpoint did not compare equal.");

        var mapped = IPAddress.Parse("::ffff:192.0.2.5");
        var normalizedMapped = NetworkAddress.Normalize(mapped);
        Assert(
            normalizedMapped.AddressFamily == AddressFamily.InterNetwork
            && normalizedMapped.Equals(IPAddress.Parse("192.0.2.5")),
            "An IPv4-mapped IPv6 address was not normalized to IPv4.");

        Assert(
            !NetworkAddress.TryNormalizeForFamily(
                IPAddress.Parse("2001:db8::1"),
                AddressFamily.InterNetwork,
                out var rejected),
            "A genuine IPv6 address was accepted for an IPv4 header.");
        Assert(
            rejected.Equals(IPAddress.None),
            "A rejected address did not come back as IPAddress.None.");
        Assert(
            NetworkAddress.TryNormalizeForFamily(
                mapped,
                AddressFamily.InterNetwork,
                out var accepted)
            && accepted.Equals(IPAddress.Parse("192.0.2.5")),
            "An IPv4-mapped address was not accepted for an IPv4 header.");

        var owners = new Dictionary<UdpEndpointKey, int>
        {
            [new UdpEndpointKey(IPAddress.Parse("192.0.2.1"), 53)] = 111,
            [new UdpEndpointKey(IPAddress.IPv6Any, 53)] = 222,
            [new UdpEndpointKey(IPAddress.IPv6Any, 9000)] = 333
        };
        Assert(
            ProcessLookup.TryResolveUdpOwnerFromTable(
                owners,
                new UdpEndpointKey(IPAddress.Parse("192.0.2.1"), 53),
                out var exactPid)
            && exactPid == 111,
            "The exact UDP endpoint did not resolve to its owner.");
        Assert(
            ProcessLookup.TryResolveUdpOwnerFromTable(
                owners,
                new UdpEndpointKey(IPAddress.Parse("192.0.2.9"), 53),
                out var dualStackPid)
            && dualStackPid == 222,
            "An IPv4 datagram on a dual-stack :: socket did not resolve through the IPv6 wildcard row.");
        Assert(
            ProcessLookup.TryResolveUdpOwnerFromTable(
                owners,
                new UdpEndpointKey(IPAddress.Parse("192.0.2.9"), 9000),
                out var dualStackPortPid)
            && dualStackPortPid == 333,
            "The IPv6 wildcard fallback ignored the port.");
    }

    /// <summary>
    /// Drives the FLOW lifecycle directly, without a driver handle, to prove that a
    /// late DELETED for an earlier connection on the same 5-tuple does not evict the
    /// owner of the connection that replaced it.
    /// </summary>
    private static void TestWinDivertFlowTrackerEndpointLifecycle()
    {
        using var tracker = new WinDivertFlowTracker(
            new ProcessLookup(),
            _ => { },
            handle: null,
            allowInProcessOpen: false);
        tracker.Start();
        Assert(
            !tracker.IsAvailable,
            "A tracker opened without a brokered handle must report itself unavailable.");

        var processId = (uint)Environment.ProcessId;
        var localAddress = IPAddress.Parse("192.0.2.10");
        var remoteAddress = IPAddress.Parse("198.51.100.20");
        var key = new WinDivertFlowKey(
            PacketView.ProtocolTcp,
            localAddress,
            50000,
            remoteAddress,
            443);

        tracker.HandleFlowEvent(WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowEstablished,
            outbound: true,
            processId,
            localAddress,
            localPort: 50000,
            remoteAddress,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 100));
        Assert(
            tracker.TryGetProcessId(key, out var firstOwner) && firstOwner == processId,
            "An established FLOW event did not record its owner.");
        Assert(tracker.TrackedFlowCount == 1, "Exactly one flow should be tracked after the first event.");

        // A rapid reconnect reuses the 5-tuple under a new endpoint id.
        tracker.HandleFlowEvent(WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowEstablished,
            outbound: true,
            processId,
            localAddress,
            localPort: 50000,
            remoteAddress,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 200));
        tracker.HandleFlowEvent(WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowDeleted,
            outbound: true,
            processId,
            localAddress,
            localPort: 50000,
            remoteAddress,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 100));
        Assert(
            tracker.TryGetProcessId(key, out var survivorOwner) && survivorOwner == processId,
            "A late DELETED for the previous endpoint evicted the current flow owner.");
        Assert(
            tracker.TrackedFlowCount == 1,
            "A late DELETED for the previous endpoint changed the tracked flow count.");

        tracker.HandleFlowEvent(WinDivertAddress.CreateFlow(
            WinDivertEvent.FlowDeleted,
            outbound: true,
            processId,
            localAddress,
            localPort: 50000,
            remoteAddress,
            remotePort: 443,
            PacketView.ProtocolTcp,
            endpointId: 200));
        Assert(
            !tracker.TryGetProcessId(key, out _),
            "A DELETED matching the tracked endpoint did not remove the flow.");
        Assert(tracker.TrackedFlowCount == 0, "No flow should remain tracked after its DELETED event.");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition)
        {
            throw new InvalidOperationException(message);
        }
    }

    private static bool IsAutomaticPrivateAddress(IPAddress address)
    {
        if (address.AddressFamily != AddressFamily.InterNetwork)
        {
            return false;
        }

        var bytes = address.GetAddressBytes();
        return bytes[0] == 169 && bytes[1] == 254;
    }

    private static void AssertThrows<TException>(Action action, string message)
        where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }

        throw new InvalidOperationException(message);
    }
}
