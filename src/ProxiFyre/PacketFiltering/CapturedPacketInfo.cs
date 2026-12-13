using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

/// <summary>
/// The per-packet facts the capture path needs, extracted exactly once.
///
/// <see cref="PacketView"/> is a <c>ref struct</c> over the capture buffer, which
/// means it cannot cross an <c>await</c>, cannot be stored in a field, and cannot be
/// passed to code that is not itself a <c>ref struct</c> method. The old router
/// therefore re-read the same fields at every branch, and each
/// <c>SourceAddress</c> or <c>DestinationAddress</c> read allocated a new
/// <see cref="IPAddress"/>. This snapshot makes the reads explicit and bounded:
/// two addresses and the derived keys are built once, and every downstream
/// decision uses them.
///
/// The derived keys are built here too, from the same normalized addresses, so a
/// key used for the relay cache and a flow key used for attribution can never
/// disagree about a scope id or an IPv4-mapped form.
/// </summary>
internal readonly struct CapturedPacketInfo
{
    private CapturedPacketInfo(
        AddressFamily addressFamily,
        byte protocol,
        IPAddress sourceAddress,
        IPAddress destinationAddress,
        ushort sourcePort,
        ushort destinationPort,
        uint interfaceIndex,
        uint subInterfaceIndex,
        bool isInitialSyn,
        bool isBroadcastOrMulticast,
        byte tcpFlags,
        uint tcpSequenceNumber,
        uint tcpAcknowledgmentNumber,
        ushort tcpWindow,
        ushort tcpUrgentPointer,
        int tcpPayloadLength,
        ushort clientTcpMss,
        WinDivertFlowKey flowKey,
        TcpRelayKey tcpSession,
        UdpEndpointKey udpEndpoint)
    {
        AddressFamily = addressFamily;
        Protocol = protocol;
        SourceAddress = sourceAddress;
        DestinationAddress = destinationAddress;
        SourcePort = sourcePort;
        DestinationPort = destinationPort;
        InterfaceIndex = interfaceIndex;
        SubInterfaceIndex = subInterfaceIndex;
        IsInitialSyn = isInitialSyn;
        IsBroadcastOrMulticast = isBroadcastOrMulticast;
        TcpFlags = tcpFlags;
        TcpSequenceNumber = tcpSequenceNumber;
        TcpAcknowledgmentNumber = tcpAcknowledgmentNumber;
        TcpWindow = tcpWindow;
        TcpUrgentPointer = tcpUrgentPointer;
        TcpPayloadLength = tcpPayloadLength;
        ClientTcpMss = clientTcpMss;
        FlowKey = flowKey;
        TcpSession = tcpSession;
        UdpEndpoint = udpEndpoint;
    }

    public AddressFamily AddressFamily { get; }

    public byte Protocol { get; }

    public IPAddress SourceAddress { get; }

    public IPAddress DestinationAddress { get; }

    public ushort SourcePort { get; }

    public ushort DestinationPort { get; }

    public uint InterfaceIndex { get; }

    public uint SubInterfaceIndex { get; }

    public bool IsTcp => Protocol == PacketView.ProtocolTcp;

    public bool IsUdp => Protocol == PacketView.ProtocolUdp;

    public bool IsInitialSyn { get; }

    public bool IsBroadcastOrMulticast { get; }

    public byte TcpFlags { get; }

    public uint TcpSequenceNumber { get; }

    public uint TcpAcknowledgmentNumber { get; }

    public ushort TcpWindow { get; }

    public ushort TcpUrgentPointer { get; }

    public int TcpPayloadLength { get; }

    /// <summary>The MSS the client advertised, or the family default.</summary>
    public ushort ClientTcpMss { get; }

    /// <summary>Attribution key: transport protocol plus the client's 5-tuple.</summary>
    public WinDivertFlowKey FlowKey { get; }

    /// <summary>Relay cache key: the client 5-tuple plus the capture interface pair.</summary>
    public TcpRelayKey TcpSession { get; }

    public UdpEndpointKey UdpEndpoint { get; }

    public static CapturedPacketInfo Create(
        PacketView packet,
        uint interfaceIndex,
        uint subInterfaceIndex)
    {
        var sourceAddress = NetworkAddress.Normalize(packet.SourceAddress);
        var destinationAddress = NetworkAddress.Normalize(packet.DestinationAddress);
        var sourcePort = packet.SourcePort;
        var destinationPort = packet.DestinationPort;
        return new CapturedPacketInfo(
            packet.AddressFamily,
            packet.Protocol,
            sourceAddress,
            destinationAddress,
            sourcePort,
            destinationPort,
            interfaceIndex,
            subInterfaceIndex,
            packet.IsInitialSyn,
            packet.IsNetworkLayerBroadcastOrMulticast(),
            packet.TcpFlags,
            packet.TcpSequenceNumber,
            packet.TcpAcknowledgmentNumber,
            packet.TcpWindow,
            packet.TcpUrgentPointer,
            packet.TcpPayloadLength,
            packet.IsTcp ? packet.GetEffectiveTcpMss() : (ushort)0,
            new WinDivertFlowKey(packet.Protocol, sourceAddress, sourcePort, destinationAddress, destinationPort),
            new TcpRelayKey(
                interfaceIndex,
                subInterfaceIndex,
                sourceAddress,
                destinationAddress,
                sourcePort,
                destinationPort),
            new UdpEndpointKey(sourceAddress, sourcePort));
    }
}
