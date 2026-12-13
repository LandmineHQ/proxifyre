using System.Net;
using System.Net.Sockets;

namespace ProxiFyre;

/// <summary>
/// Pins an outbound socket to one interface index.
///
/// This is the single place that knows the two different encodings Windows uses
/// for the unicast-interface option: IPv4 expects the index in network byte
/// order, IPv6 expects host byte order. Getting that backwards silently binds to
/// the wrong adapter, which on a multi-homed host is indistinguishable from "the
/// relay ignores the captured interface". Both constants are the numeric values
/// of <c>IP_UNICAST_IF</c> and <c>IPV6_UNICAST_IF</c>; the managed
/// <see cref="SocketOptionName"/> enumeration does not expose them.
/// </summary>
internal static class SocketInterfacePinning
{
    private const SocketOptionName UnicastInterfaceOption = (SocketOptionName)31;

    /// <summary>
    /// Binds future outbound datagrams and connections on <paramref name="socket"/>
    /// to <paramref name="interfaceIndex"/>.
    /// </summary>
    /// <exception cref="ArgumentNullException"><paramref name="socket"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">The index is not positive.</exception>
    /// <exception cref="NotSupportedException">The family has no unicast-interface option.</exception>
    public static void PinOutboundInterface(
        Socket socket,
        int interfaceIndex,
        AddressFamily addressFamily)
    {
        ArgumentNullException.ThrowIfNull(socket);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(interfaceIndex);

        switch (addressFamily)
        {
            case AddressFamily.InterNetwork:
                // IP_UNICAST_IF takes the interface index in network byte order.
                socket.SetSocketOption(
                    SocketOptionLevel.IP,
                    UnicastInterfaceOption,
                    IPAddress.HostToNetworkOrder(interfaceIndex));
                return;

            case AddressFamily.InterNetworkV6:
                // IPV6_UNICAST_IF takes the interface index in host byte order.
                socket.SetSocketOption(
                    SocketOptionLevel.IPv6,
                    UnicastInterfaceOption,
                    interfaceIndex);
                return;

            default:
                throw new NotSupportedException(
                    $"Pinning an outbound interface is not defined for {addressFamily}.");
        }
    }
}
