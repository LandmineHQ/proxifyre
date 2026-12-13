using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

internal static class NetworkAddress
{
    /// <summary>
    /// Collapses an address to the form the capture path produces, so a key built
    /// from a socket table row compares equal to a key built from a captured
    /// packet.
    ///
    /// Two conversions are needed. IPv4-mapped IPv6 (<c>::ffff:a.b.c.d</c>) becomes
    /// IPv4, because the driver reports IPv4 flows that way. A scoped IPv6 address
    /// loses its scope id, because the IP Helper table carries a scope id per row
    /// while the wire packet has none; keeping it makes every link-local lookup
    /// miss.
    /// </summary>
    public static IPAddress Normalize(IPAddress address)
    {
        if (address.AddressFamily == AddressFamily.InterNetwork)
        {
            return address;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            return address.MapToIPv4();
        }

        if (address.ScopeId != 0)
        {
            Span<byte> bytes = stackalloc byte[16];
            return address.TryWriteBytes(bytes, out _) ? new IPAddress(bytes) : address;
        }

        return address;
    }

    /// <summary>
    /// Normalizes <paramref name="address"/> and reports whether the result belongs
    /// to <paramref name="expectedFamily"/>.
    ///
    /// A relay target's socket family is fixed when the socket is created, so an
    /// address of the other family cannot be sent on it. Failing here keeps the
    /// caller from silently relying on an implicit mapping that the packet builder
    /// and the injector would disagree about.
    /// </summary>
    public static bool TryNormalizeForFamily(
        IPAddress address,
        AddressFamily expectedFamily,
        out IPAddress normalized)
    {
        normalized = Normalize(address);
        if (normalized.AddressFamily == expectedFamily)
        {
            return true;
        }

        normalized = IPAddress.None;
        return false;
    }
}

internal readonly record struct TcpSessionKey
{
    public TcpSessionKey(IPAddress localAddress, IPAddress remoteAddress, ushort localPort, ushort remotePort)
    {
        LocalAddress = NetworkAddress.Normalize(localAddress);
        RemoteAddress = NetworkAddress.Normalize(remoteAddress);
        LocalPort = localPort;
        RemotePort = remotePort;
    }

    public IPAddress LocalAddress { get; }

    public IPAddress RemoteAddress { get; }

    public ushort LocalPort { get; }

    public ushort RemotePort { get; }

    public override string ToString()
    {
        return $"{LocalAddress}:{LocalPort} -> {RemoteAddress}:{RemotePort}";
    }
}

/// <summary>
/// One local UDP endpoint: the address and port a socket is bound to.
///
/// <see cref="NetworkAddress.Normalize"/> is applied here rather than at the call
/// sites because this key is matched against owner-table rows, which carry a scope
/// id, and against captured packets, which do not.
/// </summary>
internal readonly record struct UdpEndpointKey
{
    public UdpEndpointKey(IPAddress localAddress, ushort localPort)
    {
        LocalAddress = NetworkAddress.Normalize(localAddress);
        LocalPort = localPort;
    }

    public IPAddress LocalAddress { get; }

    public ushort LocalPort { get; }

    public override string ToString()
    {
        return $"{LocalAddress}:{LocalPort}";
    }
}

internal readonly record struct UdpRelayKey
{
    public UdpRelayKey(
        uint interfaceIndex,
        uint subInterfaceIndex,
        IPAddress clientAddress,
        ushort clientPort,
        IPAddress remoteAddress,
        ushort remotePort,
        uint processId = 0)
    {
        InterfaceIndex = interfaceIndex;
        SubInterfaceIndex = subInterfaceIndex;
        ClientAddress = NetworkAddress.Normalize(clientAddress);
        ClientPort = clientPort;
        RemoteAddress = NetworkAddress.Normalize(remoteAddress);
        RemotePort = remotePort;
        ProcessId = processId;
    }

    public uint InterfaceIndex { get; }

    public uint SubInterfaceIndex { get; }

    public IPAddress ClientAddress { get; }

    public ushort ClientPort { get; }

    public IPAddress RemoteAddress { get; }

    public ushort RemotePort { get; }

    public uint ProcessId { get; }

    public override string ToString()
    {
        return $"{ClientAddress}:{ClientPort} -> {RemoteAddress}:{RemotePort} if={InterfaceIndex}/{SubInterfaceIndex}";
    }
}

/// <summary>
/// One bound relay-side UDP socket: the client endpoint it serves on one captured
/// interface. Two clients that share an address and port on different interfaces,
/// or in different processes, get different sockets.
/// </summary>
internal readonly record struct UdpRelaySessionKey
{
    public UdpRelaySessionKey(
        uint interfaceIndex,
        uint subInterfaceIndex,
        IPAddress clientAddress,
        ushort clientPort,
        uint processId = 0)
    {
        InterfaceIndex = interfaceIndex;
        SubInterfaceIndex = subInterfaceIndex;
        ClientAddress = NetworkAddress.Normalize(clientAddress);
        ClientPort = clientPort;
        ProcessId = processId;
    }

    public uint InterfaceIndex { get; }

    public uint SubInterfaceIndex { get; }

    public IPAddress ClientAddress { get; }

    public ushort ClientPort { get; }

    public uint ProcessId { get; }

    public static UdpRelaySessionKey FromRelayKey(UdpRelayKey key)
    {
        return new UdpRelaySessionKey(
            key.InterfaceIndex,
            key.SubInterfaceIndex,
            key.ClientAddress,
            key.ClientPort,
            key.ProcessId);
    }

    public override string ToString()
    {
        return $"{ClientAddress}:{ClientPort} if={InterfaceIndex}/{SubInterfaceIndex}";
    }
}

internal readonly record struct TcpClientKey
{
    public TcpClientKey(IPAddress clientAddress, ushort clientPort)
    {
        ClientAddress = NetworkAddress.Normalize(clientAddress);
        ClientPort = clientPort;
    }

    public IPAddress ClientAddress { get; }

    public ushort ClientPort { get; }
}

/// <summary>
/// Identifies one relayed TCP connection.
///
/// The interface pair is part of the identity: the same client 5-tuple can appear
/// on two adapters at once (a VPN and the physical link, or two VLANs on one NIC),
/// and a key that ignored the interface would let one connection's segments be
/// accepted as the other's.
/// </summary>
internal readonly record struct TcpRelayKey
{
    public TcpRelayKey(
        uint interfaceIndex,
        uint subInterfaceIndex,
        IPAddress clientAddress,
        IPAddress remoteAddress,
        ushort clientPort,
        ushort remotePort)
    {
        InterfaceIndex = interfaceIndex;
        SubInterfaceIndex = subInterfaceIndex;
        ClientAddress = NetworkAddress.Normalize(clientAddress);
        RemoteAddress = NetworkAddress.Normalize(remoteAddress);
        ClientPort = clientPort;
        RemotePort = remotePort;
    }

    public uint InterfaceIndex { get; }

    public uint SubInterfaceIndex { get; }

    public IPAddress ClientAddress { get; }

    public IPAddress RemoteAddress { get; }

    public ushort ClientPort { get; }

    public ushort RemotePort { get; }

    public override string ToString()
    {
        return $"{ClientAddress}:{ClientPort} -> {RemoteAddress}:{RemotePort} if={InterfaceIndex}/{SubInterfaceIndex}";
    }
}

/// <summary>
/// A flow the relay itself owns. Used to keep the relay's own outbound packets
/// from being captured, attributed and relayed again.
/// </summary>
internal readonly record struct RelayOutboundFlow
{
    public RelayOutboundFlow(
        uint interfaceIndex,
        uint subInterfaceIndex,
        byte protocol,
        IPAddress localAddress,
        IPAddress remoteAddress,
        ushort localPort,
        ushort remotePort,
        uint processId = 0)
    {
        InterfaceIndex = interfaceIndex;
        SubInterfaceIndex = subInterfaceIndex;
        Protocol = protocol;
        LocalAddress = NetworkAddress.Normalize(localAddress);
        RemoteAddress = NetworkAddress.Normalize(remoteAddress);
        LocalPort = localPort;
        RemotePort = remotePort;
        ProcessId = processId;
    }

    public uint InterfaceIndex { get; }

    public uint SubInterfaceIndex { get; }

    public byte Protocol { get; }

    public IPAddress LocalAddress { get; }

    public IPAddress RemoteAddress { get; }

    public ushort LocalPort { get; }

    public ushort RemotePort { get; }

    public uint ProcessId { get; }

    public override string ToString()
    {
        var protocol = Protocol == PacketView.ProtocolTcp
            ? "TCP"
            : Protocol == PacketView.ProtocolUdp ? "UDP" : Protocol.ToString();
        return $"{protocol} local={LocalAddress}:{LocalPort} -> {RemoteAddress}:{RemotePort} " +
            $"if={InterfaceIndex}/{SubInterfaceIndex}";
    }
}

/// <summary>
/// Everything the relay needs to open a remote socket for one captured packet.
///
/// <see cref="RequireInterfacePinning"/> is true for every real capture path: a
/// UDP or TCP flow must leave through the adapter it was captured on, never
/// through whatever the default route happens to be. Only loopback self tests,
/// which have no meaningful interface index, set it to false.
/// </summary>
internal sealed record DirectRelayTarget(
    IPAddress RemoteAddress,
    ushort RemotePort,
    DateTimeOffset CreatedAt,
    int ProcessId = 0,
    string ProcessName = "",
    string ProcessPath = "",
    string MatchedPattern = "",
    IPAddress? ClientAddress = null,
    ushort ClientPort = 0,
    int AdapterMtu = 1500,
    int InterfaceIndex = 0,
    uint SubInterfaceIndex = 0,
    long ProcessStartTimeUtcTicks = 0,
    bool RequireInterfacePinning = true)
{
    public string AppLabel => ProcessId > 0
        ? $"{ProcessName} pid={ProcessId} pattern={MatchedPattern}"
        : "unknown-app";

    public string RemoteEndpoint => $"{NetworkAddress.Normalize(RemoteAddress)}:{RemotePort}";

    public string ClientEndpoint => ClientAddress is null
        ? "unknown-client"
        : $"{NetworkAddress.Normalize(ClientAddress)}:{ClientPort}";

    public override string ToString() => $"{NetworkAddress.Normalize(RemoteAddress)}:{RemotePort}";
}
