using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;

namespace ProxiFyre;

internal enum WinDivertLayer
{
    Network = 0,
    Forward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

internal enum WinDivertEvent
{
    NetworkPacket = 0,
    FlowEstablished = 1,
    FlowDeleted = 2,
    SocketBind = 3,
    SocketConnect = 4,
    SocketListen = 5,
    SocketAccept = 6,
    SocketClose = 7,
    ReflectOpen = 8,
    ReflectClose = 9
}

/// <summary>
/// The <c>WINDIVERT_ADDRESS</c> union for the NETWORK and FLOW layers.
///
/// Field offsets are fixed by the driver's public header and are asserted by
/// <c>TestWinDivertAddressLayout</c> through the DLL's own filter evaluator, so a
/// mistake here fails the self test instead of silently disabling attribution.
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
internal struct WinDivertAddress
{
    private const uint LayerMask = 0x000000FF;
    private const int LayerShift = 0;
    private const uint EventMask = 0x0000FF00;
    private const int EventShift = 8;
    private const uint SniffedBit = 1u << 16;
    private const uint OutboundBit = 1u << 17;
    private const uint LoopbackBit = 1u << 18;
    private const uint ImpostorBit = 1u << 19;
    private const uint Ipv6Bit = 1u << 20;
    private const uint IpChecksumBit = 1u << 21;
    private const uint TcpChecksumBit = 1u << 22;
    private const uint UdpChecksumBit = 1u << 23;

    [FieldOffset(0)]
    private long _timestamp;

    [FieldOffset(8)]
    private uint _flags;

    [FieldOffset(12)]
    private uint _reserved2;

    [FieldOffset(16)]
    private uint _networkInterfaceIndex;

    [FieldOffset(20)]
    private uint _networkSubInterfaceIndex;

    [FieldOffset(16)]
    private ulong _endpointId;

    [FieldOffset(24)]
    private ulong _parentEndpointId;

    [FieldOffset(32)]
    private uint _processId;

    [FieldOffset(36)]
    private uint _localAddress0;

    [FieldOffset(40)]
    private uint _localAddress1;

    [FieldOffset(44)]
    private uint _localAddress2;

    [FieldOffset(48)]
    private uint _localAddress3;

    [FieldOffset(52)]
    private uint _remoteAddress0;

    [FieldOffset(56)]
    private uint _remoteAddress1;

    [FieldOffset(60)]
    private uint _remoteAddress2;

    [FieldOffset(64)]
    private uint _remoteAddress3;

    [FieldOffset(68)]
    private ushort _localPort;

    [FieldOffset(70)]
    private ushort _remotePort;

    [FieldOffset(72)]
    private byte _protocol;

    // The union is 80 bytes; the trailing bytes belong to the SOCKET and REFLECT
    // members and are never read here. They exist because WinDivertRecv fills a
    // fixed-size structure and a shorter declaration would overflow the stack.

    public WinDivertLayer Layer => (WinDivertLayer)(_flags & LayerMask);

    public WinDivertEvent Event => (WinDivertEvent)((_flags & EventMask) >> EventShift);

    public bool IsSniffed => (_flags & SniffedBit) != 0;

    public bool IsOutbound
    {
        get => (_flags & OutboundBit) != 0;
        set => _flags = value ? _flags | OutboundBit : _flags & ~OutboundBit;
    }

    public bool IsLoopback => (_flags & LoopbackBit) != 0;

    public bool IsImpostor
    {
        get => (_flags & ImpostorBit) != 0;
        set => _flags = value ? _flags | ImpostorBit : _flags & ~ImpostorBit;
    }

    public bool IsIpv6 => (_flags & Ipv6Bit) != 0;

    /// <summary>The driver already computed the IPv4 header checksum.</summary>
    public bool HasIpChecksum
    {
        get => (_flags & IpChecksumBit) != 0;
        set => _flags = value ? _flags | IpChecksumBit : _flags & ~IpChecksumBit;
    }

    public bool HasTcpChecksum
    {
        get => (_flags & TcpChecksumBit) != 0;
        set => _flags = value ? _flags | TcpChecksumBit : _flags & ~TcpChecksumBit;
    }

    public bool HasUdpChecksum
    {
        get => (_flags & UdpChecksumBit) != 0;
        set => _flags = value ? _flags | UdpChecksumBit : _flags & ~UdpChecksumBit;
    }

    public long Timestamp => _timestamp;

    public uint NetworkInterfaceIndex
    {
        get => _networkInterfaceIndex;
        set => _networkInterfaceIndex = value;
    }

    public uint NetworkSubInterfaceIndex
    {
        get => _networkSubInterfaceIndex;
        set => _networkSubInterfaceIndex = value;
    }

    public ulong EndpointId => _endpointId;

    public ulong ParentEndpointId => _parentEndpointId;

    public uint ProcessId => _processId;

    public IPAddress LocalAddress => ReadFlowAddress(
        _localAddress0,
        _localAddress1,
        _localAddress2,
        _localAddress3,
        IsIpv6);

    public IPAddress RemoteAddress => ReadFlowAddress(
        _remoteAddress0,
        _remoteAddress1,
        _remoteAddress2,
        _remoteAddress3,
        IsIpv6);

    public ushort LocalPort => _localPort;

    public ushort RemotePort => _remotePort;

    public byte Protocol => _protocol;

    /// <summary>
    /// Builds the address used when injecting an inbound packet, i.e. one that
    /// the stack must treat as arriving from the network on the captured
    /// interface.
    /// </summary>
    public static WinDivertAddress CreateInbound(
        uint interfaceIndex,
        uint subInterfaceIndex,
        bool ipv6,
        bool ipChecksum = false,
        bool tcpChecksum = false,
        bool udpChecksum = false)
    {
        var address = new WinDivertAddress
        {
            _flags = (uint)WinDivertLayer.Network
                | ((uint)WinDivertEvent.NetworkPacket << EventShift)
                | (ipv6 ? Ipv6Bit : 0),
            _networkInterfaceIndex = interfaceIndex,
            _networkSubInterfaceIndex = subInterfaceIndex
        };
        address.HasIpChecksum = ipChecksum;
        address.HasTcpChecksum = tcpChecksum;
        address.HasUdpChecksum = udpChecksum;
        return address;
    }

    /// <summary>
    /// Builds a NETWORK-layer address for a captured outbound packet. Used by
    /// self tests that need a fully populated address without a driver handle.
    /// </summary>
    internal static WinDivertAddress CreateNetwork(
        uint interfaceIndex,
        uint subInterfaceIndex,
        bool outbound,
        bool ipv6)
    {
        var address = new WinDivertAddress
        {
            _flags = (uint)WinDivertLayer.Network
                | ((uint)WinDivertEvent.NetworkPacket << EventShift)
                | (ipv6 ? Ipv6Bit : 0),
            _networkInterfaceIndex = interfaceIndex,
            _networkSubInterfaceIndex = subInterfaceIndex
        };
        address.IsOutbound = outbound;
        return address;
    }

    /// <summary>
    /// Builds a FLOW-layer address for a lifecycle event. The address fields use
    /// the driver's own representation, which <see cref="ReadFlowAddress"/>
    /// documents; the factory exists so a test can assert that representation
    /// against the DLL's filter evaluator.
    /// </summary>
    internal static WinDivertAddress CreateFlow(
        WinDivertEvent flowEvent,
        bool outbound,
        uint processId,
        IPAddress localAddress,
        ushort localPort,
        IPAddress remoteAddress,
        ushort remotePort,
        byte protocol,
        ulong endpointId = 0)
    {
        var local = NetworkAddress.Normalize(localAddress);
        var remote = NetworkAddress.Normalize(remoteAddress);
        if (local.AddressFamily != remote.AddressFamily)
        {
            // A cross-family flow cannot be keyed or encoded: the driver has one
            // address-family bit per flow entry, so mixing families would produce an
            // address that no NETWORK packet could ever match.
            throw new ArgumentException(
                $"A flow address pair must share one address family; got {local} and {remote}.",
                nameof(remoteAddress));
        }

        var ipv6 = local.AddressFamily == AddressFamily.InterNetworkV6;
        WriteFlowAddress(
            local,
            out var local0,
            out var local1,
            out var local2,
            out var local3);
        WriteFlowAddress(
            remote,
            out var remote0,
            out var remote1,
            out var remote2,
            out var remote3);

        var address = new WinDivertAddress
        {
            _flags = (uint)WinDivertLayer.Flow
                | ((uint)flowEvent << EventShift)
                | (ipv6 ? Ipv6Bit : 0),
            _endpointId = endpointId,
            _processId = processId,
            _localAddress0 = local0,
            _localAddress1 = local1,
            _localAddress2 = local2,
            _localAddress3 = local3,
            _remoteAddress0 = remote0,
            _remoteAddress1 = remote1,
            _remoteAddress2 = remote2,
            _remoteAddress3 = remote3,
            _localPort = localPort,
            _remotePort = remotePort,
            _protocol = protocol
        };
        address.IsOutbound = outbound;
        return address;
    }

    /// <summary>
    /// Writes one address in the driver's FLOW representation: four
    /// host-order 32-bit words where word 0 holds the <em>least</em> significant
    /// 32 bits of the 128-bit value.
    ///
    /// For IPv6 this is the big-endian byte string read four bytes at a time from
    /// the last group backwards; for IPv4 the driver stores
    /// <c>0xFFFF</c> in word 1 and the address in word 0, which is the IPv4-mapped
    /// IPv6 form (<c>::ffff:a.b.c.d</c>). Both cases are covered by writing the
    /// mapped IPv6 bytes and taking the words in reverse order. This ordering was
    /// confirmed against <c>WinDivertHelperEvalFilter</c>, not inferred.
    /// </summary>
    private static void WriteFlowAddress(
        IPAddress address,
        out uint word0,
        out uint word1,
        out uint word2,
        out uint word3)
    {
        Span<byte> bytes = stackalloc byte[16];
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            // ::ffff:a.b.c.d — the driver's own IPv4 representation.
            bytes[10] = 0xFF;
            bytes[11] = 0xFF;
            address.TryWriteBytes(bytes[12..], out _);
        }
        else
        {
            address.TryWriteBytes(bytes, out _);
        }

        word3 = BinaryPrimitives.ReadUInt32BigEndian(bytes[..4]);
        word2 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(4, 4));
        word1 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(8, 4));
        word0 = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(12, 4));
    }

    /// <summary>
    /// Reads a FLOW-layer address back out of the driver representation.
    ///
    /// The words are written big-endian in reverse order because word 0 is the
    /// least significant group. An IPv4 flow yields <c>::ffff:a.b.c.d</c>, which
    /// <see cref="NetworkAddress.Normalize"/> collapses to <c>a.b.c.d</c> so the
    /// result compares equal to the addresses parsed from the NETWORK packet.
    /// </summary>
    private static IPAddress ReadFlowAddress(
        uint word0,
        uint word1,
        uint word2,
        uint word3,
        bool isIpv6)
    {
        if (!isIpv6 && word2 == 0 && word3 == 0 && (word1 == 0x0000FFFFu || word1 == 0u))
        {
            // The driver stores an IPv4 flow address as ::ffff:a.b.c.d: word 1 is
            // the 0xFFFF marker and word 0 is the address itself. Decoding the four
            // bytes directly avoids normalizing a 16-byte mapped value per flow
            // event. A zero word 1 is the all-zero address, which the driver also
            // produces for an unpopulated flow entry.
            Span<byte> ipv4 = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32BigEndian(ipv4, word0);
            return new IPAddress(ipv4);
        }

        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(bytes[..4], word3);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.Slice(4, 4), word2);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.Slice(8, 4), word1);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.Slice(12, 4), word0);
        return NetworkAddress.Normalize(new IPAddress(bytes));
    }
}
