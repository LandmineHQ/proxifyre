using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace ProxiFyre;

/// <summary>
/// Builds the IP packets the relay injects back into the stack.
///
/// Every method here constructs a complete packet from nothing: header, transport
/// header, checksum. The relay injects at the NETWORK layer, so the kernel does not
/// recompute anything the way it would for a locally generated socket send; a
/// wrong checksum reaches the peer as a dropped packet with no local error. All
/// lengths are clamped before they are narrowed so a large UDP payload produces a
/// rejected packet instead of an <see cref="OverflowException"/> deep in the receive
/// loop.
/// </summary>
internal static class WinDivertPacketBuilder
{
    private const int Ipv4HeaderLength = 20;
    private const int Ipv6HeaderLength = 40;
    private const int UdpHeaderLength = 8;
    private const int MaxIpv4PacketLength = ushort.MaxValue;
    private const int MaxIpv6PayloadLength = ushort.MaxValue;
    private const int MaxIpv4UdpPayload = 65507;
    private const int MaxIpv6UdpPayload = 65527;

    public static byte[] BuildUdpResponse(
        IPAddress sourceAddress,
        ushort sourcePort,
        IPAddress destinationAddress,
        ushort destinationPort,
        ReadOnlySpan<byte> payload)
    {
        var (source, destination) = NormalizeSameFamily(sourceAddress, destinationAddress);
        var maxPayloadLength = source.AddressFamily == AddressFamily.InterNetwork
            ? MaxIpv4UdpPayload
            : MaxIpv6UdpPayload;
        if (payload.Length > maxPayloadLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                payload.Length,
                $"UDP payload exceeds the {maxPayloadLength}-byte limit for {source.AddressFamily}.");
        }

        var packet = new byte[GetIpHeaderLength(source.AddressFamily) + UdpHeaderLength + payload.Length];
        var ipHeaderLength = source.AddressFamily == AddressFamily.InterNetwork
            ? WriteIpv4Header(packet, source, destination, PacketView.ProtocolUdp)
            : WriteIpv6Header(packet, source, destination, PacketView.ProtocolUdp);
        WriteUdpDatagram(packet.AsSpan(ipHeaderLength), sourcePort, destinationPort, payload);
        WriteUdpChecksum(packet.AsSpan(ipHeaderLength), source, destination);
        return packet;
    }

    public static IReadOnlyList<byte[]> BuildUdpFragments(
        IPAddress sourceAddress,
        ushort sourcePort,
        IPAddress destinationAddress,
        ushort destinationPort,
        ReadOnlySpan<byte> payload,
        int mtu)
    {
        var (source, destination) = NormalizeSameFamily(sourceAddress, destinationAddress);
        var maxPayloadLength = source.AddressFamily == AddressFamily.InterNetwork
            ? MaxIpv4UdpPayload
            : MaxIpv6UdpPayload;
        if (payload.Length > maxPayloadLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(payload),
                payload.Length,
                $"UDP payload exceeds the {maxPayloadLength}-byte limit for {source.AddressFamily}.");
        }

        if (mtu <= 0)
        {
            mtu = 1500;
        }

        var ipHeaderLength = GetIpHeaderLength(source.AddressFamily);
        if (ipHeaderLength + UdpHeaderLength + payload.Length <= mtu)
        {
            return [BuildUdpResponse(source, sourcePort, destination, destinationPort, payload)];
        }

        // The checksum covers the reassembled datagram, so it is computed once over
        // the whole UDP datagram and then split; per-fragment checksums would be
        // wrong for every fragment.
        var udp = new byte[UdpHeaderLength + payload.Length];
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(0, 2), sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.AsSpan(4, 2), checked((ushort)udp.Length));
        payload.CopyTo(udp.AsSpan(UdpHeaderLength));
        WriteUdpChecksum(udp, source, destination);

        return source.AddressFamily == AddressFamily.InterNetwork
            ? BuildIpv4UdpFragments(source, destination, udp, mtu)
            : BuildIpv6UdpFragments(source, destination, udp, mtu);
    }

    public static byte[] BuildTcpSegment(
        IPAddress sourceAddress,
        ushort sourcePort,
        IPAddress destinationAddress,
        ushort destinationPort,
        TcpSegment segment)
    {
        var (source, destination) = NormalizeSameFamily(sourceAddress, destinationAddress);
        if (segment.Options.Length % 4 != 0 || segment.Options.Length > 40)
        {
            throw new ArgumentOutOfRangeException(
                nameof(segment),
                "TCP options must be 4-byte aligned and no longer than 40 bytes.");
        }

        var tcpHeaderLength = 20 + segment.Options.Length;
        var tcpLength = tcpHeaderLength + segment.Payload.Length;
        if (source.AddressFamily == AddressFamily.InterNetwork)
        {
            if (Ipv4HeaderLength + tcpLength > MaxIpv4PacketLength)
            {
                throw new ArgumentOutOfRangeException(nameof(segment), "TCP segment exceeds the IPv4 packet limit.");
            }
        }
        else if (tcpLength > MaxIpv6PayloadLength)
        {
            throw new ArgumentOutOfRangeException(nameof(segment), "TCP segment exceeds the IPv6 packet limit.");
        }

        var ipHeaderLength = GetIpHeaderLength(source.AddressFamily);
        var packet = new byte[ipHeaderLength + tcpLength];
        if (source.AddressFamily == AddressFamily.InterNetwork)
        {
            WriteIpv4Header(packet, source, destination, PacketView.ProtocolTcp);
        }
        else
        {
            WriteIpv6Header(packet, source, destination, PacketView.ProtocolTcp);
        }

        var tcp = packet.AsSpan(ipHeaderLength);
        WriteTcpHeader(tcp, sourcePort, destinationPort, tcpHeaderLength, segment);
        BinaryPrimitives.WriteUInt16BigEndian(
            tcp.Slice(16, 2),
            ComputeTransportChecksum(source, destination, PacketView.ProtocolTcp, tcp));
        return packet;
    }

    /// <summary>
    /// Builds the ICMP error the relay synthesizes when the remote socket reports a
    /// failure, quoting the original UDP datagram.
    ///
    /// <paramref name="nextHopMtu"/> only appears in the "fragmentation needed" /
    /// "packet too big" forms. It defaults to the IPv6 minimum link MTU; callers that
    /// know the capture adapter's MTU pass it so a path-MTU-discovery response
    /// carries a usable value instead of zero.
    /// </summary>
    public static byte[] BuildUdpError(
        IPAddress remoteAddress,
        ushort remotePort,
        IPAddress clientAddress,
        ushort clientPort,
        ReadOnlySpan<byte> originalPayload,
        SocketError socketError,
        int nextHopMtu = 1280)
    {
        var (remote, client) = NormalizeSameFamily(remoteAddress, clientAddress);
        return remote.AddressFamily == AddressFamily.InterNetwork
            ? BuildIpv4UdpError(remote, remotePort, client, clientPort, originalPayload, socketError, nextHopMtu)
            : BuildIpv6UdpError(remote, remotePort, client, clientPort, originalPayload, socketError, nextHopMtu);
    }

    private static IReadOnlyList<byte[]> BuildIpv4UdpFragments(
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        ReadOnlySpan<byte> udp,
        int mtu)
    {
        var maximumFragmentData = Math.Max(8, (mtu - Ipv4HeaderLength) & ~7);
        var identification = (ushort)RandomNumberGenerator.GetInt32(1, ushort.MaxValue);
        var fragments = new List<byte[]>();
        var offset = 0;
        while (offset < udp.Length)
        {
            var fragmentDataLength = Math.Min(maximumFragmentData, udp.Length - offset);
            var moreFragments = offset + fragmentDataLength < udp.Length;
            var packet = new byte[Ipv4HeaderLength + fragmentDataLength];
            var ip = packet.AsSpan(0, Ipv4HeaderLength);
            ip[0] = 0x45;
            BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(2, 2), (ushort)packet.Length);
            BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(4, 2), identification);
            BinaryPrimitives.WriteUInt16BigEndian(
                ip.Slice(6, 2),
                (ushort)(((offset / 8) & 0x1FFF) | (moreFragments ? 0x2000 : 0)));
            ip[8] = 64;
            ip[9] = PacketView.ProtocolUdp;
            WriteAddress(ip.Slice(12, 4), sourceAddress);
            WriteAddress(ip.Slice(16, 4), destinationAddress);
            BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(10, 2), ComputeOnesComplement(ip));
            udp.Slice(offset, fragmentDataLength).CopyTo(packet.AsSpan(Ipv4HeaderLength));
            fragments.Add(packet);
            offset += fragmentDataLength;
        }

        return fragments;
    }

    private static IReadOnlyList<byte[]> BuildIpv6UdpFragments(
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        ReadOnlySpan<byte> udp,
        int mtu)
    {
        var maximumFragmentData = Math.Max(8, (mtu - Ipv6HeaderLength - 8) & ~7);
        Span<byte> identificationBytes = stackalloc byte[4];
        RandomNumberGenerator.Fill(identificationBytes);
        var identification = BinaryPrimitives.ReadUInt32BigEndian(identificationBytes);
        var fragments = new List<byte[]>();
        var offset = 0;
        while (offset < udp.Length)
        {
            var fragmentDataLength = Math.Min(maximumFragmentData, udp.Length - offset);
            var moreFragments = offset + fragmentDataLength < udp.Length;
            var packet = new byte[Ipv6HeaderLength + 8 + fragmentDataLength];
            var ip = packet.AsSpan(0, Ipv6HeaderLength);
            ip[0] = 0x60;
            BinaryPrimitives.WriteUInt16BigEndian(
                ip.Slice(4, 2),
                (ushort)(8 + fragmentDataLength));
            ip[6] = 44;
            ip[7] = 64;
            WriteAddress(ip.Slice(8, 16), sourceAddress);
            WriteAddress(ip.Slice(24, 16), destinationAddress);
            var fragment = packet.AsSpan(Ipv6HeaderLength, 8);
            fragment[0] = PacketView.ProtocolUdp;
            BinaryPrimitives.WriteUInt16BigEndian(
                fragment.Slice(2, 2),
                (ushort)(((offset / 8) << 3) | (moreFragments ? 1 : 0)));
            BinaryPrimitives.WriteUInt32BigEndian(fragment.Slice(4, 4), identification);
            udp.Slice(offset, fragmentDataLength).CopyTo(packet.AsSpan(Ipv6HeaderLength + 8));
            fragments.Add(packet);
            offset += fragmentDataLength;
        }

        return fragments;
    }

    private static byte[] BuildIpv4UdpError(
        IPAddress remoteAddress,
        ushort remotePort,
        IPAddress clientAddress,
        ushort clientPort,
        ReadOnlySpan<byte> originalPayload,
        SocketError socketError,
        int nextHopMtu)
    {
        var (icmpType, icmpCode) = MapIpv4Icmp(socketError);
        var icmp = BuildIpv4IcmpError(
            clientAddress,
            clientPort,
            remoteAddress,
            remotePort,
            originalPayload,
            icmpType,
            icmpCode,
            nextHopMtu);

        var packet = new byte[Ipv4HeaderLength + icmp.Length];
        var ip = packet.AsSpan(0, Ipv4HeaderLength);
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(2, 2), (ushort)packet.Length);
        ip[8] = 64;
        ip[9] = 1;
        WriteAddress(ip.Slice(12, 4), remoteAddress);
        WriteAddress(ip.Slice(16, 4), clientAddress);
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(10, 2), ComputeOnesComplement(ip));
        icmp.CopyTo(packet, Ipv4HeaderLength);
        return packet;
    }

    /// <summary>
    /// Assembles an ICMPv4 error message: the 8-byte ICMP header, the quoted IPv4
    /// header, and the first 8 bytes of the original UDP datagram.
    ///
    /// The quoted IPv4 header's total length must describe the <em>original</em>
    /// datagram, not the truncated quote, because the receiving stack uses it to
    /// identify the socket the error belongs to.
    /// </summary>
    private static byte[] BuildIpv4IcmpError(
        IPAddress clientAddress,
        ushort clientPort,
        IPAddress remoteAddress,
        ushort remotePort,
        ReadOnlySpan<byte> originalPayload,
        byte icmpType,
        byte icmpCode,
        int nextHopMtu)
    {
        var quoteLength = Math.Min(8, originalPayload.Length);
        var quotedUdpLength = UdpHeaderLength + originalPayload.Length;
        // The full original length can exceed ushort for a maximum-size datagram with
        // a big payload; clamping keeps the header well-formed instead of throwing
        // while building an error path.
        var quotedIpLength = Math.Min(Ipv4HeaderLength + quotedUdpLength, ushort.MaxValue);

        var original = new byte[Ipv4HeaderLength + UdpHeaderLength + quoteLength];
        var originalIp = original.AsSpan(0, Ipv4HeaderLength);
        originalIp[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(originalIp.Slice(2, 2), (ushort)quotedIpLength);
        originalIp[8] = 64;
        originalIp[9] = PacketView.ProtocolUdp;
        WriteAddress(originalIp.Slice(12, 4), clientAddress);
        WriteAddress(originalIp.Slice(16, 4), remoteAddress);
        BinaryPrimitives.WriteUInt16BigEndian(originalIp.Slice(10, 2), ComputeOnesComplement(originalIp));

        var originalUdp = original.AsSpan(Ipv4HeaderLength);
        BinaryPrimitives.WriteUInt16BigEndian(originalUdp[..2], clientPort);
        BinaryPrimitives.WriteUInt16BigEndian(originalUdp.Slice(2, 2), remotePort);
        BinaryPrimitives.WriteUInt16BigEndian(
            originalUdp.Slice(4, 2),
            (ushort)Math.Min(quotedUdpLength, ushort.MaxValue));
        originalPayload[..quoteLength].CopyTo(originalUdp[UdpHeaderLength..]);

        var icmp = new byte[8 + original.Length];
        icmp[0] = icmpType;
        icmp[1] = icmpCode;
        // The "unused" field of a fragmentation-needed message carries the next-hop
        // MTU; for every other type it must be zero.
        if (icmpType == 3 && icmpCode == 4)
        {
            BinaryPrimitives.WriteUInt16BigEndian(
                icmp.AsSpan(6, 2),
                (ushort)Math.Clamp(nextHopMtu, 576, ushort.MaxValue));
        }

        original.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(
            icmp.AsSpan(2, 2),
            ComputeOnesComplement(icmp));
        return icmp;
    }

    private static byte[] BuildIpv6UdpError(
        IPAddress remoteAddress,
        ushort remotePort,
        IPAddress clientAddress,
        ushort clientPort,
        ReadOnlySpan<byte> originalPayload,
        SocketError socketError,
        int nextHopMtu)
    {
        var (icmpType, icmpCode) = MapIpv6Icmp(socketError);
        var icmp = BuildIpv6IcmpError(
            clientAddress,
            clientPort,
            remoteAddress,
            remotePort,
            originalPayload,
            icmpType,
            icmpCode,
            nextHopMtu);

        var packet = new byte[Ipv6HeaderLength + icmp.Length];
        var ip = packet.AsSpan(0, Ipv6HeaderLength);
        ip[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(4, 2), (ushort)icmp.Length);
        ip[6] = 58;
        ip[7] = 64;
        WriteAddress(ip.Slice(8, 16), remoteAddress);
        WriteAddress(ip.Slice(24, 16), clientAddress);
        icmp.CopyTo(packet, Ipv6HeaderLength);
        return packet;
    }

    private static byte[] BuildIpv6IcmpError(
        IPAddress clientAddress,
        ushort clientPort,
        IPAddress remoteAddress,
        ushort remotePort,
        ReadOnlySpan<byte> originalPayload,
        byte icmpType,
        byte icmpCode,
        int nextHopMtu)
    {
        var quoteLength = Math.Min(8, originalPayload.Length);
        var quotedUdpLength = UdpHeaderLength + originalPayload.Length;
        var quotedPayloadLength = Math.Min(quotedUdpLength, ushort.MaxValue);

        var original = new byte[Ipv6HeaderLength + UdpHeaderLength + quoteLength];
        var originalIp = original.AsSpan(0, Ipv6HeaderLength);
        originalIp[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(originalIp.Slice(4, 2), (ushort)quotedPayloadLength);
        originalIp[6] = PacketView.ProtocolUdp;
        originalIp[7] = 64;
        WriteAddress(originalIp.Slice(8, 16), clientAddress);
        WriteAddress(originalIp.Slice(24, 16), remoteAddress);
        var originalUdp = original.AsSpan(Ipv6HeaderLength);
        BinaryPrimitives.WriteUInt16BigEndian(originalUdp[..2], clientPort);
        BinaryPrimitives.WriteUInt16BigEndian(originalUdp.Slice(2, 2), remotePort);
        BinaryPrimitives.WriteUInt16BigEndian(
            originalUdp.Slice(4, 2),
            (ushort)Math.Min(quotedUdpLength, ushort.MaxValue));
        originalPayload[..quoteLength].CopyTo(originalUdp[UdpHeaderLength..]);

        var icmp = new byte[8 + original.Length];
        icmp[0] = icmpType;
        icmp[1] = icmpCode;
        // Packet Too Big carries the MTU in the 4 bytes after the checksum.
        if (icmpType == 2 && icmpCode == 0)
        {
            BinaryPrimitives.WriteUInt32BigEndian(
                icmp.AsSpan(4, 4),
                (uint)Math.Clamp(nextHopMtu, 1280, ushort.MaxValue));
        }

        original.CopyTo(icmp, 8);
        BinaryPrimitives.WriteUInt16BigEndian(
            icmp.AsSpan(2, 2),
            ComputeTransportChecksum(remoteAddress, clientAddress, protocol: 58, icmp));
        return icmp;
    }

    private static (byte Type, byte Code) MapIpv4Icmp(SocketError socketError)
    {
        return socketError switch
        {
            SocketError.NetworkUnreachable => (3, 0),
            SocketError.HostUnreachable => (3, 1),
            SocketError.ConnectionRefused => (3, 3),
            SocketError.MessageSize => (3, 4),
            _ => (3, 3)
        };
    }

    private static (byte Type, byte Code) MapIpv6Icmp(SocketError socketError)
    {
        return socketError switch
        {
            SocketError.MessageSize => (2, 0),
            SocketError.NetworkUnreachable => (1, 0),
            SocketError.HostUnreachable => (1, 3),
            SocketError.ConnectionRefused => (1, 4),
            _ => (1, 4)
        };
    }

    private static int GetIpHeaderLength(AddressFamily addressFamily)
    {
        return addressFamily == AddressFamily.InterNetwork ? Ipv4HeaderLength : Ipv6HeaderLength;
    }

    /// <summary>
    /// Normalizes both addresses and requires them to share one family.
    ///
    /// An IPv4-mapped IPv6 address and its IPv4 form describe the same peer, so the
    /// pair is accepted; genuinely different families cannot be encoded in one
    /// packet and are rejected here rather than producing a header with the wrong
    /// address length.
    /// </summary>
    private static (IPAddress Source, IPAddress Destination) NormalizeSameFamily(
        IPAddress sourceAddress,
        IPAddress destinationAddress)
    {
        var source = NetworkAddress.Normalize(sourceAddress);
        var destination = NetworkAddress.Normalize(destinationAddress);
        if (source.AddressFamily != destination.AddressFamily)
        {
            throw new InvalidOperationException(
                $"Source {source} and destination {destination} address families do not match.");
        }

        return (source, destination);
    }

    private static int WriteIpv4Header(
        byte[] packet,
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        byte protocol)
    {
        var ip = packet.AsSpan(0, Ipv4HeaderLength);
        ip.Clear();
        ip[0] = 0x45;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(2, 2), (ushort)packet.Length);
        ip[8] = 64;
        ip[9] = protocol;
        WriteAddress(ip.Slice(12, 4), sourceAddress);
        WriteAddress(ip.Slice(16, 4), destinationAddress);
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(10, 2), ComputeOnesComplement(ip));
        return Ipv4HeaderLength;
    }

    private static int WriteIpv6Header(
        byte[] packet,
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        byte nextHeader)
    {
        var ip = packet.AsSpan(0, Ipv6HeaderLength);
        ip.Clear();
        ip[0] = 0x60;
        BinaryPrimitives.WriteUInt16BigEndian(ip.Slice(4, 2), (ushort)(packet.Length - Ipv6HeaderLength));
        ip[6] = nextHeader;
        ip[7] = 64;
        WriteAddress(ip.Slice(8, 16), sourceAddress);
        WriteAddress(ip.Slice(24, 16), destinationAddress);
        return Ipv6HeaderLength;
    }

    private static void WriteUdpDatagram(
        Span<byte> udp,
        ushort sourcePort,
        ushort destinationPort,
        ReadOnlySpan<byte> payload)
    {
        BinaryPrimitives.WriteUInt16BigEndian(udp[..2], sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt16BigEndian(udp.Slice(4, 2), (ushort)udp.Length);
        udp.Slice(6, 2).Clear();
        payload.CopyTo(udp[UdpHeaderLength..]);
    }

    private static void WriteUdpChecksum(
        Span<byte> udp,
        IPAddress sourceAddress,
        IPAddress destinationAddress)
    {
        var checksum = ComputeTransportChecksum(
            sourceAddress,
            destinationAddress,
            PacketView.ProtocolUdp,
            udp);
        // A computed zero is transmitted as 0xFFFF: zero means "no checksum" in UDP,
        // and a real checksum that happens to fold to zero must not be reported as
        // absent.
        BinaryPrimitives.WriteUInt16BigEndian(
            udp.Slice(6, 2),
            checksum == 0 ? (ushort)0xFFFF : checksum);
    }

    private static void WriteAddress(Span<byte> destination, IPAddress address)
    {
        if (!address.TryWriteBytes(destination, out var written) || written != destination.Length)
        {
            throw new ArgumentException(
                $"Cannot encode {address} into {destination.Length} bytes.",
                nameof(address));
        }
    }

    private static void WriteTcpHeader(
        Span<byte> tcp,
        ushort sourcePort,
        ushort destinationPort,
        int headerLength,
        TcpSegment segment)
    {
        BinaryPrimitives.WriteUInt16BigEndian(tcp[..2], sourcePort);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(2, 2), destinationPort);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(4, 4), segment.SequenceNumber);
        BinaryPrimitives.WriteUInt32BigEndian(tcp.Slice(8, 4), segment.AcknowledgmentNumber);
        tcp[12] = (byte)((headerLength / 4) << 4);
        tcp[13] = segment.Flags;
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(14, 2), segment.Window);
        BinaryPrimitives.WriteUInt16BigEndian(tcp.Slice(18, 2), segment.UrgentPointer);
        segment.Options.Span.CopyTo(tcp.Slice(20));
        segment.Payload.Span.CopyTo(tcp.Slice(headerLength));
    }

    private static ushort ComputeTransportChecksum(
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        byte protocol,
        ReadOnlySpan<byte> transport)
    {
        uint sum = 0;
        Span<byte> source = stackalloc byte[16];
        Span<byte> destination = stackalloc byte[16];
        if (!sourceAddress.TryWriteBytes(source, out var sourceLength)
            || !destinationAddress.TryWriteBytes(destination, out var destinationLength))
        {
            throw new ArgumentException("The address family is not supported.");
        }

        sum = AddChecksumBytes(sum, source[..sourceLength]);
        sum = AddChecksumBytes(sum, destination[..destinationLength]);
        if (sourceAddress.AddressFamily == AddressFamily.InterNetwork)
        {
            sum += protocol;
            sum += (uint)transport.Length;
        }
        else
        {
            sum += (uint)(transport.Length >> 16);
            sum += (uint)(transport.Length & 0xFFFF);
            sum += protocol;
        }

        sum = AddChecksumBytes(sum, transport);
        return FoldChecksum(sum);
    }

    private static ushort ComputeOnesComplement(ReadOnlySpan<byte> data)
    {
        return FoldChecksum(AddChecksumBytes(0, data));
    }

    private static uint AddChecksumBytes(uint sum, ReadOnlySpan<byte> data)
    {
        var offset = 0;
        for (; offset + 1 < data.Length; offset += 2)
        {
            sum += BinaryPrimitives.ReadUInt16BigEndian(data.Slice(offset, 2));
        }

        if (offset < data.Length)
        {
            sum += (uint)(data[offset] << 8);
        }

        return sum;
    }

    private static ushort FoldChecksum(uint sum)
    {
        while ((sum >> 16) != 0)
        {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }

        return (ushort)~sum;
    }
}
