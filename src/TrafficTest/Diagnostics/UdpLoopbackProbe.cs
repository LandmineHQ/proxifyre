using System.Net;
using System.Net.Sockets;

namespace TrafficTest;

/// <summary>
/// Read-only loopback UDP probe used to separate an environment-wide datagram
/// drop from a relay defect. It creates ordinary sockets, sends one datagram and
/// reports both readiness APIs plus an actual receive, so a readiness check that
/// disagrees with the socket queue is visible instead of inferred. It never
/// opens WinDivert, never touches the relay, and never changes any service.
/// </summary>
internal static class UdpLoopbackProbe
{
    private const int Attempts = 3;

    public static int Run()
    {
        var failed = 0;
        Console.WriteLine($"runtime={Environment.Version} pid={Environment.ProcessId}");
        for (var attempt = 1; attempt <= Attempts; attempt++)
        {
            if (!RunOnce(attempt, out var detail))
            {
                failed++;
            }

            Console.WriteLine($"  {detail}");
        }

        Console.WriteLine();
        if (failed > 0)
        {
            Console.Error.WriteLine(
                $"BLOCKED: {failed} of {Attempts} loopback UDP attempts delivered no datagram.");
            return 2;
        }

        Console.WriteLine($"PASS: all {Attempts} loopback UDP attempts delivered their datagram.");
        return 0;
    }

    private static bool RunOnce(int attempt, out string detail)
    {
        using var receiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        receiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
        var target = (IPEndPoint)receiver.LocalEndPoint!;

        using var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
        sender.Bind(new IPEndPoint(IPAddress.Any, 0));
        var payload = "udp-probe"u8.ToArray();
        var sent = sender.SendTo(payload, SocketFlags.None, target);

        // Measure readiness exactly the way the relay preflight does, then read
        // the datagram so the queue state is observed rather than inferred.
        var polled = false;
        var available = 0;
        var deadline = Environment.TickCount64 + 1500;
        while (Environment.TickCount64 < deadline)
        {
            if (receiver.Poll(50_000, SelectMode.SelectRead))
            {
                polled = true;
                available = receiver.Available;
                break;
            }
        }

        var drained = -1;
        if (polled || receiver.Available > 0)
        {
            var buffer = new byte[64];
            try
            {
                drained = receiver.Receive(buffer);
            }
            catch (SocketException ex)
            {
                drained = -ex.ErrorCode;
            }
        }
        else
        {
            drained = 0;
        }

        var ok = sent == payload.Length && drained == payload.Length;
        detail =
            $"{(ok ? "ok  " : "FAIL")} attempt={attempt} sent={sent} polled={polled} available={available} "
            + $"drained={drained} target={target} senderLocal={sender.LocalEndPoint}";
        return ok;
    }
}
