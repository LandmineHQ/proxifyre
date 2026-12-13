using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

/// <summary>
/// Injects relay-built packets back into the stack as inbound traffic.
///
/// Every packet here is a complete IP datagram with its checksums already
/// computed, so the address carries the driver's "checksum valid" bits. Without
/// those bits the driver recomputes the transport checksum over what it can see,
/// which is wrong for a fragmented datagram (only the first fragment has a UDP
/// header) and for an ICMP error that quotes another datagram.
/// </summary>
internal sealed class WinDivertPacketInjector
{
    private readonly WinDivertHandle _handle;
    private readonly Action<string> _log;
    private readonly Action<string> _warningLog;
    private readonly DetailedLoggingState _detailedLogging;
    private long _tcpSendSucceeded;
    private long _tcpSendFailed;
    private long _udpSendSucceeded;
    private long _udpSendFailed;

    public WinDivertPacketInjector(
        WinDivertHandle handle,
        Action<string> log,
        bool detailedLogging,
        DetailedLoggingState? detailedLoggingState = null,
        Action<string>? warningLog = null)
    {
        _handle = handle;
        _log = log;
        _warningLog = warningLog ?? log;
        _detailedLogging = detailedLoggingState ?? new DetailedLoggingState(detailedLogging);
    }

    public long TcpSendSucceeded => Interlocked.Read(ref _tcpSendSucceeded);

    public long TcpSendFailed => Interlocked.Read(ref _tcpSendFailed);

    public long UdpSendSucceeded => Interlocked.Read(ref _udpSendSucceeded);

    public long UdpSendFailed => Interlocked.Read(ref _udpSendFailed);

    public bool InjectTcpSegment(DirectRelayTarget target, TcpSegment segment)
    {
        if (!TryGetEndpoints(
                target,
                out var clientAddress,
                out var remoteAddress,
                out var interfaceIndex,
                out var subInterfaceIndex))
        {
            if (_detailedLogging.Enabled)
            {
                _warningLog(
                    $"WinDivert TCP injection could not resolve endpoints for {target.ClientEndpoint} <- {target.RemoteEndpoint}: " +
                    $"client=null?{target.ClientAddress is null}, clientPort={target.ClientPort}, remotePort={target.RemotePort}, " +
                    $"interfaceIndex={target.InterfaceIndex}. The injected segment was dropped.");
            }

            return false;
        }

        try
        {
            var packet = WinDivertPacketBuilder.BuildTcpSegment(
                remoteAddress,
                target.RemotePort,
                clientAddress,
                target.ClientPort,
                segment);
            var ipv6 = remoteAddress.AddressFamily == AddressFamily.InterNetworkV6;
            var address = WinDivertAddress.CreateInbound(
                interfaceIndex,
                subInterfaceIndex,
                ipv6,
                ipChecksum: !ipv6,
                tcpChecksum: true);
            if (!WinDivertNative.TrySend(_handle, packet, address, out var error))
            {
                Interlocked.Increment(ref _tcpSendFailed);
                _warningLog(
                    $"WinDivert TCP injection failed for {target.ClientEndpoint} <- {target.RemoteEndpoint}: " +
                    $"{WinDivertErrorCatalog.SymbolFor(error)}: {new System.ComponentModel.Win32Exception(error).Message}");
                return false;
            }

            Interlocked.Increment(ref _tcpSendSucceeded);
            if (_detailedLogging.Enabled
                && (segment.Flags & (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
                    == (PacketView.TcpFlagSyn | PacketView.TcpFlagAck))
            {
                _log(
                    $"WinDivert injected SYN-ACK {target.RemoteEndpoint} -> {target.ClientEndpoint} seq={segment.SequenceNumber} ack={segment.AcknowledgmentNumber} interface={interfaceIndex}.");
            }

            return true;
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _tcpSendFailed);
            _warningLog(
                $"WinDivert TCP injection failed for {target.ClientEndpoint} <- {target.RemoteEndpoint}: " +
                $"{ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    public bool InjectUdpResponse(
        DirectRelayTarget target,
        IPEndPoint remoteEndPoint,
        ReadOnlyMemory<byte> payload)
    {
        if (!TryGetEndpoints(
                target,
                out var clientAddress,
                out _,
                out var interfaceIndex,
                out var subInterfaceIndex))
        {
            return false;
        }

        if (!NetworkAddress.TryNormalizeForFamily(
                remoteEndPoint.Address,
                clientAddress.AddressFamily,
                out var sourceAddress))
        {
            _warningLog(
                $"WinDivert UDP injection refused a cross-family response for {target.ClientEndpoint}: " +
                $"remote={remoteEndPoint.Address} ({remoteEndPoint.Address.AddressFamily}) does not match " +
                $"client={clientAddress} ({clientAddress.AddressFamily}).");
            return false;
        }

        try
        {
            var packets = WinDivertPacketBuilder.BuildUdpFragments(
                sourceAddress,
                (ushort)remoteEndPoint.Port,
                clientAddress,
                target.ClientPort,
                payload.Span,
                target.AdapterMtu);
            var ipv6 = clientAddress.AddressFamily == AddressFamily.InterNetworkV6;
            // The UDP checksum was computed over the whole datagram before it was
            // split. It is valid for the first fragment only: the later fragments carry
            // no UDP header, so advertising "UDP checksum valid" on them would tell the
            // driver to accept a header they do not have.
            var address = WinDivertAddress.CreateInbound(
                interfaceIndex,
                subInterfaceIndex,
                ipv6,
                ipChecksum: !ipv6,
                udpChecksum: packets.Count == 1);
            foreach (var packet in packets)
            {
                if (!WinDivertNative.TrySend(_handle, packet, address, out var error))
                {
                    Interlocked.Increment(ref _udpSendFailed);
                    _warningLog(
                        $"WinDivert UDP injection failed for {target.ClientEndpoint} <- {remoteEndPoint}: " +
                        $"{WinDivertErrorCatalog.SymbolFor(error)}: {new System.ComponentModel.Win32Exception(error).Message}");
                    return false;
                }
            }

            Interlocked.Increment(ref _udpSendSucceeded);
            return true;
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _udpSendFailed);
            _warningLog(
                $"WinDivert UDP injection failed for {target.ClientEndpoint} <- {remoteEndPoint}: " +
                $"{ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    /// <summary>
    /// Injects one UDP datagram from an explicit endpoint pair.
    ///
    /// This exists for responses that are not tied to a relay target's socket, such
    /// as the DNS interceptor's synthesized answer, which replies to the client from
    /// the DNS server's own address and port.
    /// </summary>
    public bool InjectUdpPacket(
        IPAddress sourceAddress,
        ushort sourcePort,
        IPAddress destinationAddress,
        ushort destinationPort,
        uint interfaceIndex,
        uint subInterfaceIndex,
        ReadOnlySpan<byte> payload,
        int adapterMtu = 1500)
    {
        var destination = NetworkAddress.Normalize(destinationAddress);
        if (!NetworkAddress.TryNormalizeForFamily(
                sourceAddress,
                destination.AddressFamily,
                out var source))
        {
            _warningLog(
                $"WinDivert UDP injection refused a cross-family datagram: source={sourceAddress} " +
                $"({sourceAddress.AddressFamily}), destination={destinationAddress} ({destinationAddress.AddressFamily}).");
            return false;
        }

        if (interfaceIndex == 0)
        {
            _warningLog(
                $"WinDivert UDP injection refused {source}:{sourcePort} -> {destination}:{destinationPort} " +
                "because no capture interface index was supplied.");
            return false;
        }

        try
        {
            var packets = WinDivertPacketBuilder.BuildUdpFragments(
                source,
                sourcePort,
                destination,
                destinationPort,
                payload,
                adapterMtu);
            var ipv6 = destination.AddressFamily == AddressFamily.InterNetworkV6;
            var address = WinDivertAddress.CreateInbound(
                interfaceIndex,
                subInterfaceIndex,
                ipv6,
                ipChecksum: !ipv6,
                udpChecksum: packets.Count == 1);
            foreach (var packet in packets)
            {
                if (!WinDivertNative.TrySend(_handle, packet, address, out var error))
                {
                    Interlocked.Increment(ref _udpSendFailed);
                    _warningLog(
                        $"WinDivert UDP injection failed for {destination}:{destinationPort} <- {source}:{sourcePort}: " +
                        $"{WinDivertErrorCatalog.SymbolFor(error)}: {new System.ComponentModel.Win32Exception(error).Message}");
                    return false;
                }
            }

            Interlocked.Increment(ref _udpSendSucceeded);
            return true;
        }
        catch (Exception ex)
        {
            Interlocked.Increment(ref _udpSendFailed);
            _warningLog(
                $"WinDivert UDP injection failed for {destination}:{destinationPort} <- {source}:{sourcePort}: " +
                $"{ex.GetType().Name}: {ex.Message}");
            return false;
        }
    }

    public void InjectUdpError(
        DirectRelayTarget target,
        IPEndPoint remoteEndPoint,
        ReadOnlyMemory<byte> originalPayload,
        SocketError socketError)
    {
        if (!TryGetEndpoints(
                target,
                out var clientAddress,
                out _,
                out var interfaceIndex,
                out var subInterfaceIndex))
        {
            return;
        }

        if (!NetworkAddress.TryNormalizeForFamily(
                remoteEndPoint.Address,
                clientAddress.AddressFamily,
                out var remoteAddress))
        {
            _warningLog(
                $"WinDivert UDP error injection refused a cross-family quote for {target.ClientEndpoint}: " +
                $"remote={remoteEndPoint.Address} ({remoteEndPoint.Address.AddressFamily}) does not match " +
                $"client={clientAddress} ({clientAddress.AddressFamily}).");
            return;
        }

        try
        {
            var packet = WinDivertPacketBuilder.BuildUdpError(
                remoteAddress,
                (ushort)remoteEndPoint.Port,
                clientAddress,
                target.ClientPort,
                originalPayload.Span,
                socketError,
                target.AdapterMtu);
            var ipv6 = clientAddress.AddressFamily == AddressFamily.InterNetworkV6;
            // An ICMP error is not TCP or UDP, so only the IPv4 header checksum bit
            // applies; IPv6 has no header checksum at all.
            var address = WinDivertAddress.CreateInbound(
                interfaceIndex,
                subInterfaceIndex,
                ipv6,
                ipChecksum: !ipv6);
            if (!WinDivertNative.TrySend(_handle, packet, address, out var error))
            {
                _warningLog(
                    $"WinDivert UDP error injection failed for {target.ClientEndpoint} <- {remoteEndPoint}: " +
                    $"{WinDivertErrorCatalog.SymbolFor(error)}: {new System.ComponentModel.Win32Exception(error).Message}");
            }
        }
        catch (Exception ex)
        {
            _warningLog(
                $"WinDivert UDP error injection failed for {target.ClientEndpoint} <- {remoteEndPoint}: " +
                $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private bool TryGetEndpoints(
        DirectRelayTarget target,
        out IPAddress clientAddress,
        out IPAddress remoteAddress,
        out uint interfaceIndex,
        out uint subInterfaceIndex)
    {
        clientAddress = IPAddress.None;
        remoteAddress = IPAddress.None;
        subInterfaceIndex = target.SubInterfaceIndex;
        interfaceIndex = target.InterfaceIndex > 0
            ? (uint)target.InterfaceIndex
            : 0;
        if (target.ClientAddress is null
            || target.ClientPort == 0
            || target.RemotePort == 0)
        {
            return false;
        }

        clientAddress = NetworkAddress.Normalize(target.ClientAddress);
        remoteAddress = NetworkAddress.Normalize(target.RemoteAddress);
        if (clientAddress.AddressFamily != remoteAddress.AddressFamily)
        {
            return false;
        }

        if (interfaceIndex == 0)
        {
            var resolved = NetworkInterfaceIndexResolver.FindBestInterfaceIndex(remoteAddress);
            interfaceIndex = resolved > 0 ? (uint)resolved : 0;
            if (interfaceIndex > 0)
            {
                _warningLog(
                    $"WinDivert packet injection fell back to best-interface lookup for {clientAddress} -> {remoteAddress}: interfaceIndex={interfaceIndex}.");
            }
        }

        return interfaceIndex > 0;
    }
}
