using System.Buffers.Binary;
using System.Net;
using System.Text;

namespace ProxiFyre;

/// <summary>
/// Answers DNS queries for names of the form <c>fakeip-a.b.c.d</c> locally, so a
/// rule can be exercised against an address that never leaves the machine.
///
/// The handler takes the already-parsed <see cref="CapturedPacketInfo"/> rather than
/// a <see cref="PacketView"/>: it runs on the processing thread, after the router
/// has decided the packet is a UDP datagram from a matched process, and the payload
/// arrives as a separate span so this type stays independent of the capture buffer's
/// <c>ref struct</c> lifetime.
/// </summary>
internal static class WinDivertDnsSpoofHandler
{
    private const ushort DnsTypeA = 1;
    private const ushort DnsTypeAaaa = 28;

    private static long _lastLogTick;

    public static bool TryHandle(
        in CapturedPacketInfo info,
        ReadOnlySpan<byte> udpPayload,
        ProcessInfo process,
        WinDivertPacketInjector injector,
        Action<string> log)
    {
        if (!info.IsUdp
            || info.DestinationPort is not (53 or 5353)
            || udpPayload.Length < 12)
        {
            return false;
        }

        var flags = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(2, 2));
        var questionCount = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(4, 2));
        if (questionCount == 0 || (flags & 0x8000) != 0)
        {
            return false;
        }

        var offset = 12;
        var domain = new StringBuilder();
        while (offset < udpPayload.Length)
        {
            var length = udpPayload[offset];
            if (length == 0)
            {
                offset++;
                break;
            }

            if ((length & 0xC0) != 0
                || length > 63
                || offset + 1 + length > udpPayload.Length)
            {
                return false;
            }

            if (domain.Length > 0)
            {
                domain.Append('.');
            }

            domain.Append(Encoding.ASCII.GetString(udpPayload.Slice(offset + 1, length)));
            offset += 1 + length;
        }

        if (offset + 4 > udpPayload.Length)
        {
            return false;
        }

        var queryType = BinaryPrimitives.ReadUInt16BigEndian(udpPayload.Slice(offset, 2));
        offset += 4;
        var queryDomain = domain.ToString();
        if ((queryType is not (DnsTypeA or DnsTypeAaaa))
            || !queryDomain.StartsWith("fakeip-", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var firstDot = queryDomain.IndexOf('.');
        if (firstDot < 0)
        {
            return false;
        }

        var parts = queryDomain[..firstDot].Split('-');
        if (parts.Length != 5
            || !IPAddress.TryParse(
                $"{parts[1]}.{parts[2]}.{parts[3]}.{parts[4]}",
                out var fakeIp))
        {
            return false;
        }

        var response = BuildResponse(udpPayload, queryType, offset, fakeIp);
        if (!injector.InjectUdpPacket(
                info.DestinationAddress,
                info.DestinationPort,
                info.SourceAddress,
                info.SourcePort,
                info.InterfaceIndex,
                info.SubInterfaceIndex,
                response))
        {
            return false;
        }

        var now = Environment.TickCount64;
        var last = Interlocked.Read(ref _lastLogTick);
        if (now - last >= 1000
            && Interlocked.CompareExchange(ref _lastLogTick, now, last) == last)
        {
            log(
                $"[DNS SPOOF] {queryDomain} type={queryType} -> {fakeIp} processId={process.ProcessId}");
        }

        return true;
    }

    private static byte[] BuildResponse(
        ReadOnlySpan<byte> query,
        ushort queryType,
        int questionEnd,
        IPAddress fakeIp)
    {
        var questionLength = questionEnd - 12;
        var addressLength = queryType == DnsTypeA ? 4 : 16;
        var response = new byte[12 + questionLength + 12 + addressLength];
        BinaryPrimitives.WriteUInt16BigEndian(
            response.AsSpan(0, 2),
            BinaryPrimitives.ReadUInt16BigEndian(query[..2]));
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6, 2), 1);
        query.Slice(12, questionLength).CopyTo(response.AsSpan(12));

        var answerOffset = 12 + questionLength;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset, 2), 0xC00C);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 2, 2), queryType);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 4, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(answerOffset + 6, 4), 60);
        BinaryPrimitives.WriteUInt16BigEndian(
            response.AsSpan(answerOffset + 10, 2),
            (ushort)addressLength);

        var answer = response.AsSpan(answerOffset + 12, addressLength);
        if (queryType == DnsTypeA)
        {
            if (!fakeIp.TryWriteBytes(answer, out _))
            {
                return [];
            }

            return response;
        }

        // AAAA answers carry the IPv4 value in its IPv4-mapped form, so a client that
        // asked for AAAA still reaches the same synthesized address.
        Span<byte> mapped = stackalloc byte[16];
        mapped.Clear();
        mapped[10] = 0xFF;
        mapped[11] = 0xFF;
        if (!fakeIp.TryWriteBytes(mapped[12..], out _))
        {
            return [];
        }

        mapped.CopyTo(answer);
        return response;
    }
}
