using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

/// <summary>
/// Why <see cref="PacketView"/> did or did not accept a captured packet.
///
/// The router needs to tell three very different outcomes apart. A fragmented
/// datagram and a non-TCP/UDP protocol are normal traffic that the relay simply
/// does not handle, so they pass through silently. A malformed header is worth a
/// warning, because it means either the capture is corrupt or the parser is wrong.
/// Collapsing all three into one <c>false</c> is what made the old router log
/// "packet parsing failed" for ordinary ICMP and fragmented traffic.
/// </summary>
internal enum PacketParseStatus
{
    /// <summary>The packet is a complete TCP or UDP datagram and was parsed.</summary>
    Parsed,

    /// <summary>An IPv4 or IPv6 fragment; only the first fragment carries ports.</summary>
    Fragmented,

    /// <summary>A well-formed packet whose transport protocol is not TCP or UDP.</summary>
    UnsupportedProtocol,

    /// <summary>A truncated, inconsistent, or otherwise unparseable header.</summary>
    Malformed
}

/// <summary>
/// A parsed view over one captured IP packet.
///
/// The view is a <c>ref struct</c> over the capture buffer: it never copies the
/// packet, so every property must stay allocation-free on the hot path. Addresses
/// are materialized only when a caller asks for <see cref="SourceAddress"/> or
/// <see cref="DestinationAddress"/>; the per-packet fast path uses
/// <see cref="IsNetworkLayerBroadcastOrMulticast"/> and the port/length properties,
/// which read bytes directly.
/// </summary>
internal ref struct PacketView
{
    public const int EthernetHeaderLength = 14;
    public const ushort EtherTypeIpv4 = 0x0800;
    public const ushort EtherTypeIpv6 = 0x86DD;
    public const ushort EtherTypeVlan = 0x8100;
    public const ushort EtherTypeProviderVlan = 0x88A8;
    public const byte ProtocolTcp = 6;
    public const byte ProtocolUdp = 17;
    public const byte TcpFlagFin = 0x01;
    public const byte TcpFlagSyn = 0x02;
    public const byte TcpFlagRst = 0x04;
    public const byte TcpFlagPsh = 0x08;
    public const byte TcpFlagAck = 0x10;
    public const byte TcpFlagUrg = 0x20;

    /// <summary>
    /// The MSS assumed when a SYN carries no MSS option. RFC 9293 requires every
    /// host to accept 536-byte IPv4 segments, and 1220 is the IPv6 equivalent
    /// (1280 minimum MTU minus 60 bytes of headers).
    /// </summary>
    public const ushort DefaultIpv4TcpMss = 536;

    public const ushort DefaultIpv6TcpMss = 1220;

    /// <summary>Bounds IPv6 extension-header traversal so a malformed chain cannot spin.</summary>
    private const int MaxIpv6ExtensionHeaders = 16;

    private const byte Ipv6NextHopByHop = 0;
    private const byte Ipv6NextRouting = 43;
    private const byte Ipv6NextFragment = 44;
    private const byte Ipv6NextEsp = 50;
    private const byte Ipv6NextAh = 51;
    private const byte Ipv6NextNoNext = 59;
    private const byte Ipv6NextDestination = 60;

    private readonly Span<byte> _frame;
    private readonly int _linkHeaderLength;
    private readonly int _sourceAddressOffset;
    private readonly int _destinationAddressOffset;
    private readonly int _addressLength;

    private PacketView(
        Span<byte> frame,
        int packetLength,
        AddressFamily addressFamily,
        byte protocol,
        int ipOffset,
        int ipHeaderLength,
        int transportOffset,
        int transportLength,
        int linkHeaderLength,
        int sourceAddressOffset,
        int destinationAddressOffset,
        int addressLength)
    {
        _frame = frame;
        _linkHeaderLength = linkHeaderLength;
        _addressLength = addressLength;
        PacketLength = packetLength;
        AddressFamily = addressFamily;
        Protocol = protocol;
        IpOffset = ipOffset;
        IpHeaderLength = ipHeaderLength;
        TransportOffset = transportOffset;
        TransportLength = transportLength;
        _sourceAddressOffset = sourceAddressOffset;
        _destinationAddressOffset = destinationAddressOffset;
    }

    public int PacketLength { get; }

    public AddressFamily AddressFamily { get; }

    public byte Protocol { get; }

    public int IpOffset { get; }

    /// <summary>
    /// The full IP header length: 20-60 bytes for IPv4, and 40 bytes plus every
    /// IPv6 extension header that precedes the transport header.
    /// </summary>
    public int IpHeaderLength { get; }

    public int LinkHeaderLength => _linkHeaderLength;

    public int TransportOffset { get; }

    public int TransportLength { get; }

    public bool IsTcp => Protocol == ProtocolTcp;

    public bool IsUdp => Protocol == ProtocolUdp;

    public IPAddress SourceAddress
    {
        get => ReadAddress(_sourceAddressOffset);
        set => WriteAddress(_sourceAddressOffset, value);
    }

    public IPAddress DestinationAddress
    {
        get => ReadAddress(_destinationAddressOffset);
        set => WriteAddress(_destinationAddressOffset, value);
    }

    public ushort SourcePort
    {
        get => BinaryPrimitives.ReadUInt16BigEndian(_frame.Slice(TransportOffset, 2));
        set => BinaryPrimitives.WriteUInt16BigEndian(_frame.Slice(TransportOffset, 2), value);
    }

    public ushort DestinationPort
    {
        get => BinaryPrimitives.ReadUInt16BigEndian(_frame.Slice(TransportOffset + 2, 2));
        set => BinaryPrimitives.WriteUInt16BigEndian(_frame.Slice(TransportOffset + 2, 2), value);
    }

    public byte TcpFlags => IsTcp ? _frame[TransportOffset + 13] : (byte)0;

    public uint TcpSequenceNumber => IsTcp ? BinaryPrimitives.ReadUInt32BigEndian(_frame.Slice(TransportOffset + 4, 4)) : 0;

    public uint TcpAcknowledgmentNumber => IsTcp ? BinaryPrimitives.ReadUInt32BigEndian(_frame.Slice(TransportOffset + 8, 4)) : 0;

    public ushort TcpWindow => IsTcp ? BinaryPrimitives.ReadUInt16BigEndian(_frame.Slice(TransportOffset + 14, 2)) : (ushort)0;

    public ushort TcpUrgentPointer => IsTcp ? BinaryPrimitives.ReadUInt16BigEndian(_frame.Slice(TransportOffset + 18, 2)) : (ushort)0;

    public int TcpHeaderLength => IsTcp ? (_frame[TransportOffset + 12] >> 4) * 4 : 0;

    public int TcpPayloadLength => IsTcp ? Math.Max(0, TransportLength - TcpHeaderLength) : 0;

    public ReadOnlySpan<byte> TcpOptions => IsTcp && TcpHeaderLength > 20
        ? _frame.Slice(TransportOffset + 20, TcpHeaderLength - 20)
        : [];

    public ushort UdpLength => IsUdp && TransportLength >= 8
        ? BinaryPrimitives.ReadUInt16BigEndian(_frame.Slice(TransportOffset + 4, 2))
        : (ushort)0;

    public bool IsSynOnly => IsTcp && (TcpFlags & (TcpFlagSyn | TcpFlagAck)) == TcpFlagSyn;

    public bool IsInitialSyn => IsTcp
        && (TcpFlags & TcpFlagSyn) != 0
        && (TcpFlags & (TcpFlagAck | TcpFlagFin | TcpFlagRst)) == 0;

    public bool IsClosing => IsTcp && (TcpFlags & (TcpFlagFin | TcpFlagRst)) != 0;

    public TcpSessionKey Session => new(SourceAddress, DestinationAddress, SourcePort, DestinationPort);

    public UdpEndpointKey UdpEndpoint => new(SourceAddress, SourcePort);

    public TcpClientKey ClientKey => new(SourceAddress, SourcePort);

    public ReadOnlySpan<byte> TcpPayload
    {
        get
        {
            if (!IsTcp || TcpPayloadLength <= 0)
            {
                return [];
            }

            return _frame.Slice(TransportOffset + TcpHeaderLength, TcpPayloadLength);
        }
    }

    public ReadOnlySpan<byte> UdpPayload
    {
        get
        {
            var udpLength = UdpLength;
            if (!IsUdp || udpLength < 8 || udpLength > TransportLength)
            {
                return [];
            }

            return _frame.Slice(TransportOffset + 8, udpLength - 8);
        }
    }

    public static bool TryParse(Span<byte> frame, int packetLength, out PacketView packet)
    {
        return TryParse(frame, packetLength, out packet, out _);
    }

    public static bool TryParse(
        Span<byte> frame,
        int packetLength,
        out PacketView packet,
        out PacketParseStatus status)
    {
        packet = default;

        if (packetLength < EthernetHeaderLength + 20 || frame.Length < packetLength)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        var etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(12, 2));
        var linkHeaderLength = EthernetHeaderLength;
        while (etherType is EtherTypeVlan or EtherTypeProviderVlan)
        {
            if (packetLength < linkHeaderLength + 4)
            {
                status = PacketParseStatus.Malformed;
                return false;
            }

            etherType = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(linkHeaderLength + 2, 2));
            linkHeaderLength += 4;
        }

        return etherType switch
        {
            EtherTypeIpv4 => TryParseIpv4(frame, packetLength, linkHeaderLength, out packet, out status),
            EtherTypeIpv6 => TryParseIpv6(frame, packetLength, linkHeaderLength, out packet, out status),
            _ => Fail(PacketParseStatus.UnsupportedProtocol, out status)
        };
    }

    public static bool TryParseIp(Span<byte> packetBytes, int packetLength, out PacketView packet)
    {
        return TryParseIp(packetBytes, packetLength, out packet, out _);
    }

    /// <summary>
    /// Parses a bare IP packet, i.e. one with no link-layer header. This is the
    /// shape WinDivert hands the relay at the NETWORK layer.
    /// </summary>
    public static bool TryParseIp(
        Span<byte> packetBytes,
        int packetLength,
        out PacketView packet,
        out PacketParseStatus status)
    {
        packet = default;
        if (packetLength < 20 || packetBytes.Length < packetLength)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        return (packetBytes[0] >> 4) switch
        {
            4 => TryParseIpv4(packetBytes, packetLength, ipOffset: 0, out packet, out status),
            6 => TryParseIpv6(packetBytes, packetLength, ipOffset: 0, out packet, out status),
            _ => Fail(PacketParseStatus.UnsupportedProtocol, out status)
        };
    }

    public byte[] GetLinkHeader()
    {
        return _frame.Slice(0, _linkHeaderLength).ToArray();
    }

    public byte[] GetCapturedFrame()
    {
        return _frame.Slice(0, PacketLength).ToArray();
    }

    public bool IsLinkLayerBroadcastOrMulticast()
    {
        return _linkHeaderLength > 0
            && _frame.Length >= 1
            && (_frame[0] & 0x01) != 0;
    }

    /// <summary>
    /// Reports whether the destination is an IPv4 multicast, IPv4 limited-broadcast,
    /// or IPv6 multicast address.
    ///
    /// This runs for every captured UDP packet before any relay work, so it reads
    /// the destination bytes in place. The previous implementation allocated an
    /// <see cref="IPAddress"/> plus a byte array per call to inspect one octet.
    /// </summary>
    public bool IsNetworkLayerBroadcastOrMulticast()
    {
        if (_addressLength == 4)
        {
            var offset = _destinationAddressOffset;
            var first = _frame[offset];
            if (first is >= 224 and <= 239)
            {
                return true;
            }

            return _frame[offset] == 0xFF
                && _frame[offset + 1] == 0xFF
                && _frame[offset + 2] == 0xFF
                && _frame[offset + 3] == 0xFF;
        }

        // IPv6 multicast is ff00::/8.
        return _frame[_destinationAddressOffset] == 0xFF;
    }

    /// <summary>
    /// Reads the MSS value a peer advertised in its SYN options.
    /// </summary>
    public bool TryGetTcpMss(out ushort mss)
    {
        mss = 0;
        if (!IsTcp)
        {
            return false;
        }

        var options = TcpOptions;
        var index = 0;
        while (index < options.Length)
        {
            var kind = options[index];
            if (kind == 0)
            {
                // End of option list.
                return false;
            }

            if (kind == 1)
            {
                // No-op padding.
                index++;
                continue;
            }

            if (index + 1 >= options.Length)
            {
                return false;
            }

            var length = options[index + 1];
            if (length < 2 || index + length > options.Length)
            {
                return false;
            }

            if (kind == 2 && length == 4)
            {
                mss = BinaryPrimitives.ReadUInt16BigEndian(options.Slice(index + 2, 2));
                return mss > 0;
            }

            index += length;
        }

        return false;
    }

    /// <summary>
    /// The MSS to use for segments sent toward the peer: its advertised value when
    /// present, otherwise the minimum every host must accept for this family.
    /// </summary>
    public ushort GetEffectiveTcpMss()
    {
        // A peer is allowed to advertise any MSS, including a value far below what a
        // sane link supports. Honouring a 1-byte MSS would fragment every segment into
        // single-byte sends, so anything below the family minimum is treated as
        // "no usable option" and replaced with the default.
        if (TryGetTcpMss(out var mss) && mss >= DefaultIpv4TcpMss)
        {
            return mss;
        }

        return AddressFamily == AddressFamily.InterNetwork
            ? DefaultIpv4TcpMss
            : DefaultIpv6TcpMss;
    }

    public byte[] GetEthernetSource()
    {
        return _frame.Slice(6, 6).ToArray();
    }

    public byte[] GetEthernetDestination()
    {
        return _frame.Slice(0, 6).ToArray();
    }

    private static bool Fail(PacketParseStatus reason, out PacketParseStatus status)
    {
        status = reason;
        return false;
    }

    private static bool TryParseIpv4(
        Span<byte> frame,
        int packetLength,
        int ipOffset,
        out PacketView packet,
        out PacketParseStatus status)
    {
        packet = default;
        if (packetLength < ipOffset + 20)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        var version = frame[ipOffset] >> 4;
        var ipHeaderLength = (frame[ipOffset] & 0x0F) * 4;
        if (version != 4 || ipHeaderLength < 20 || packetLength < ipOffset + ipHeaderLength)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        var totalLength = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(ipOffset + 2, 2));
        if (totalLength < ipHeaderLength || packetLength < ipOffset + totalLength)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        // Bit 0 of the flags/fragment word is MF; bits 3-15 are the fragment offset.
        // Either one means the transport header is absent or partial, so ports and
        // payload cannot be read. That is ordinary traffic, not a parse failure.
        var fragment = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(ipOffset + 6, 2));
        if ((fragment & 0x3FFF) != 0)
        {
            status = PacketParseStatus.Fragmented;
            return false;
        }

        var protocol = frame[ipOffset + 9];
        if (protocol is not (ProtocolTcp or ProtocolUdp))
        {
            status = PacketParseStatus.UnsupportedProtocol;
            return false;
        }

        var transportOffset = ipOffset + ipHeaderLength;
        var transportLength = totalLength - ipHeaderLength;
        if (!ValidateTransport(frame, transportOffset, transportLength, protocol))
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        packet = new PacketView(
            frame,
            ipOffset + totalLength,
            AddressFamily.InterNetwork,
            protocol,
            ipOffset,
            ipHeaderLength,
            transportOffset,
            transportLength,
            ipOffset,
            ipOffset + 12,
            ipOffset + 16,
            addressLength: 4);
        status = PacketParseStatus.Parsed;
        return true;
    }

    private static bool TryParseIpv6(
        Span<byte> frame,
        int packetLength,
        int ipOffset,
        out PacketView packet,
        out PacketParseStatus status)
    {
        packet = default;
        if (packetLength < ipOffset + 40 || frame[ipOffset] >> 4 != 6)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        var payloadLength = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(ipOffset + 4, 2));
        var ipv6PacketLength = 40 + payloadLength;
        if (packetLength < ipOffset + ipv6PacketLength)
        {
            status = PacketParseStatus.Malformed;
            return false;
        }

        var nextHeader = frame[ipOffset + 6];
        var currentOffset = ipOffset + 40;
        var bytesRemaining = (int)payloadLength;

        for (var headerCount = 0; ; headerCount++)
        {
            if (headerCount > MaxIpv6ExtensionHeaders)
            {
                status = PacketParseStatus.Malformed;
                return false;
            }

            if (nextHeader is ProtocolTcp or ProtocolUdp)
            {
                if (!ValidateTransport(frame, currentOffset, bytesRemaining, nextHeader))
                {
                    status = PacketParseStatus.Malformed;
                    return false;
                }

                packet = new PacketView(
                    frame,
                    ipOffset + ipv6PacketLength,
                    AddressFamily.InterNetworkV6,
                    nextHeader,
                    ipOffset,
                    currentOffset - ipOffset,
                    currentOffset,
                    bytesRemaining,
                    ipOffset,
                    ipOffset + 8,
                    ipOffset + 24,
                    addressLength: 16);
                status = PacketParseStatus.Parsed;
                return true;
            }

            if (nextHeader == Ipv6NextFragment)
            {
                // A fragment header means this datagram is not a complete one; the
                // first fragment still carries the transport header but the rest do
                // not, so the relay treats the whole datagram as pass-through.
                status = PacketParseStatus.Fragmented;
                return false;
            }

            if (nextHeader is Ipv6NextEsp or Ipv6NextNoNext)
            {
                // ESP encrypts everything after its header and No-Next-Header has no
                // payload: neither can carry a readable TCP or UDP header.
                status = PacketParseStatus.UnsupportedProtocol;
                return false;
            }

            if (nextHeader is not (Ipv6NextHopByHop or Ipv6NextRouting or Ipv6NextDestination or Ipv6NextAh))
            {
                // ICMPv6 and every other next header: well-formed, just not ours.
                status = PacketParseStatus.UnsupportedProtocol;
                return false;
            }

            if (bytesRemaining < 8)
            {
                status = PacketParseStatus.Malformed;
                return false;
            }

            // AH measures its length in 4-byte units excluding the first 8 bytes; the
            // other extension headers measure in 8-byte units excluding the first 8.
            var extensionLength = nextHeader == Ipv6NextAh
                ? (frame[currentOffset + 1] + 2) * 4
                : (frame[currentOffset + 1] + 1) * 8;
            // An AH header has a fixed 12-byte minimum (RFC 4302); a smaller value is a
            // malformed header, not a short option chain.
            var minimumExtensionLength = nextHeader == Ipv6NextAh ? 12 : 8;
            if (extensionLength < minimumExtensionLength || bytesRemaining < extensionLength)
            {
                status = PacketParseStatus.Malformed;
                return false;
            }

            nextHeader = frame[currentOffset];
            currentOffset += extensionLength;
            bytesRemaining -= extensionLength;
        }
    }

    private static bool ValidateTransport(Span<byte> frame, int transportOffset, int transportLength, byte protocol)
    {
        if (protocol == ProtocolTcp)
        {
            if (transportLength < 20 || frame.Length < transportOffset + 20)
            {
                return false;
            }

            var tcpHeaderLength = (frame[transportOffset + 12] >> 4) * 4;
            return tcpHeaderLength >= 20 && transportLength >= tcpHeaderLength;
        }

        if (protocol == ProtocolUdp)
        {
            if (transportLength < 8 || frame.Length < transportOffset + 8)
            {
                return false;
            }

            var udpLength = BinaryPrimitives.ReadUInt16BigEndian(frame.Slice(transportOffset + 4, 2));
            return udpLength >= 8 && udpLength <= transportLength;
        }

        return false;
    }

    private IPAddress ReadAddress(int offset)
    {
        return new IPAddress(_frame.Slice(offset, _addressLength));
    }

    private void WriteAddress(int offset, IPAddress address)
    {
        if (!NetworkAddress.TryNormalizeForFamily(address, AddressFamily, out var normalized))
        {
            // Writing the other family would corrupt the header and every checksum
            // computed over it, so the caller's mistake must surface here rather than
            // as a silently malformed packet on the wire.
            throw new ArgumentException(
                $"Cannot write {address} into an {AddressFamily} packet header.",
                nameof(address));
        }

        Span<byte> bytes = stackalloc byte[16];
        if (!normalized.TryWriteBytes(bytes, out var written) || written != _addressLength)
        {
            throw new ArgumentException(
                $"Cannot encode {address} into {_addressLength} address bytes.",
                nameof(address));
        }

        bytes[.._addressLength].CopyTo(_frame.Slice(offset, _addressLength));
    }
}
