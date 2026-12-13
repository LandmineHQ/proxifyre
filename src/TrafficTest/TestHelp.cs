namespace TrafficTest;

internal static class TestHelp
{
    public static bool TryRun(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length == 0)
        {
            Print();
            return true;
        }

        if (!IsHelp(args[0]))
        {
            return false;
        }

        Print(args.Length > 1 ? args[1] : null);
        return true;
    }

    public static void Print(string? topic = null)
    {
        switch (topic?.Trim().ToLowerInvariant())
        {
            case "tcp":
                PrintTcp();
                break;
            case "udp":
                PrintUdp();
                break;
            case "uu":
                PrintProcessDiagnostic("UU", "uu.exe");
                break;
            case "steam":
                PrintProcessDiagnostic("Steam", "steamwebhelper.exe");
                break;
            case "traffic-telemetry":
                PrintTrafficTelemetry();
                break;
            case "packet-selftest":
                Console.WriteLine("Packet self-test:");
                Console.WriteLine("  proxifyre.ps1 test packet-selftest");
                Console.WriteLine("  Verifies packet parsing, VLAN, TCP options/URG, WinDivert layout, packet builders, and that the shipped WinDivert.dll loads with the expected Win32 path export.");
                break;
            case "module-selftest":
                Console.WriteLine("Module control pipeline self-test:");
                Console.WriteLine("  proxifyre.ps1 test module-selftest");
                Console.WriteLine("  Verifies session authorization, command dispatch, RUN/STOP/RELOAD/ATTACH phases,");
                Console.WriteLine("  lifecycle gate handoff, and log routing (no driver or Administrator required).");
                break;
            case "host-selftest":
                Console.WriteLine("Host orchestration self-test:");
                Console.WriteLine("  proxifyre.ps1 test host-selftest");
                Console.WriteLine("  Verifies command framing, RUN brokered-handle ownership, target ranking, heartbeat");
                Console.WriteLine("  thresholds, event decoding and message-client disposal (no driver or Administrator required).");
                break;
            case "udp-selftest":
                Console.WriteLine("UDP relay self-test:");
                Console.WriteLine("  proxifyre.ps1 test udp-selftest");
                Console.WriteLine("  Verifies UDP flow forwarding, same-address alternate ports, and source rejection on loopback.");
                break;
            case "udp-loopback-probe":
                Console.WriteLine("Loopback UDP probe:");
                Console.WriteLine("  proxifyre.ps1 test udp-loopback-probe");
                Console.WriteLine("  Sends one datagram between ordinary sockets and reports both readiness APIs plus an actual receive.");
                break;
            case "ui-selftest":
                Console.WriteLine("UI self-test:");
                Console.WriteLine("  proxifyre.ps1 test ui-selftest");
                Console.WriteLine("  Verifies the relay state machine, connection store adapters and log projection,");
                Console.WriteLine("  then loads the real App.xaml theme, MainWindow and every XAML control on an STA");
                Console.WriteLine("  thread so a broken resource URI fails here instead of at launch (no driver).");
                break;
            case "connection-selftest":
            case "connection-registry-selftest":
                Console.WriteLine("Connection registry self-test:");
                Console.WriteLine("  proxifyre.ps1 test connection-selftest");
                Console.WriteLine("  Verifies ids, epoch/generation, caps, TTL, pass merging, close reasons and delta draining (no driver).");
                break;
            case "leigod-redirect":
                Console.WriteLine("Leigod redirect demo help.");
                break;
            case "":
            case null:
                PrintOverview();
                break;
            default:
                Console.Error.WriteLine($"Unknown help topic '{topic}'.");
                Console.WriteLine();
                PrintOverview();
                break;
        }
    }

    private static void PrintOverview()
    {
        Console.WriteLine("TrafficTest usage:");
        Console.WriteLine("  proxifyre.ps1 test <tcp|udp|uu|steam|leigod-redirect|traffic-telemetry|packet-selftest|tcp-selftest|udp-selftest|module-selftest|host-selftest|connection-selftest|ui-selftest> [-Detailed] [-- <test args>]");
        Console.WriteLine();
        Console.WriteLine("Modes:");
        Console.WriteLine("  tcp              HTTPS curl relay diagnostic");
        Console.WriteLine("  udp              UDP STUN relay diagnostic");
        Console.WriteLine("  uu               UU process ports and connections");
        Console.WriteLine("  steam            Steam WebHelper process ports and connections");
        Console.WriteLine("  leigod-redirect  Leigod WinDivert redirect test and demo");
        Console.WriteLine("  traffic-telemetry  Verify the telemetry named-pipe channel (no driver required)");
        Console.WriteLine("  packet-selftest  Verify packet parsing, WinDivert layout, and packet builders (no driver required)");
        Console.WriteLine("  module-selftest  Verify module authorization, command phases, lifecycle gate and log routing (no driver required)");
        Console.WriteLine("  host-selftest    Verify host command framing, RUN handle ownership, heartbeat and event decoding (no driver required)");
        Console.WriteLine("  tcp-selftest  Verify TCP relay handshake, payload, ACK, retransmission, and close state (no driver required)");
        Console.WriteLine("  windivert-probe  Open the signed WinDivert network/flow handles (Administrator required)");
        Console.WriteLine("  windivert-tcp-probe  Verify synthetic TCP SYN-ACK injection with a real socket (Administrator required)");
        Console.WriteLine("  windivert-tcp-probe-cross  Verify synthetic SYN-ACK injection into a separate client process (Administrator required)");
        Console.WriteLine("  windivert-bypass-probe  Verify non-target HTTP/UDP pass-through while WinDivert is active (Administrator required)");
        Console.WriteLine("  udp-selftest     Verify UDP forwarding, same-address alternate ports, and source rejection (no driver required)");
        Console.WriteLine("  connection-selftest  Verify connection ids, epoch/generation, caps, TTL and delta draining (no driver required)");
        Console.WriteLine("  ui-selftest      Verify relay state machine, connection store adapters, log projection and real XAML startup (no driver required)");
        Console.WriteLine();
        Console.WriteLine("More help:");
        Console.WriteLine("  proxifyre.ps1 test help tcp");
        Console.WriteLine("  proxifyre.ps1 test help udp");
        Console.WriteLine("  proxifyre.ps1 test help uu");
        Console.WriteLine("  proxifyre.ps1 test help steam");
    }

    private static void PrintTcp()
    {
        Console.WriteLine("TCP test:");
        Console.WriteLine("  proxifyre.ps1 test tcp [-Detailed] [-- --url <url> --ipv4|--ipv6]");
        Console.WriteLine("  Starts a WPF test host renamed to steamwebhelper.exe and injects the AOT module into that PID.");
        Console.WriteLine();
        Console.WriteLine("Args:");
        Console.WriteLine("  --url <url>          Target URL. Defaults to https://www.bing.com/.");
        Console.WriteLine("  --ipv4               Force IPv4. Default.");
        Console.WriteLine("  --ipv6               Force IPv6.");
        Console.WriteLine("  --curl-option <arg>  Append one curl argument; can be repeated.");
    }

    private static void PrintUdp()
    {
        Console.WriteLine("UDP test:");
        Console.WriteLine("  proxifyre.ps1 test udp [-Detailed] [-- --stun-host <host> --stun-port <port> --iterations <n> --ipv4|--ipv6]");
        Console.WriteLine("  Starts a WPF test host renamed to steamwebhelper.exe and injects the AOT module into that PID.");
        Console.WriteLine();
        Console.WriteLine("Args:");
        Console.WriteLine("  --stun-host <host>   STUN host. Defaults to stun.l.google.com.");
        Console.WriteLine("  --stun-port <port>   STUN port. Defaults to 19302.");
        Console.WriteLine("  --timeout-ms <ms>    STUN response timeout. Defaults to 1500.");
        Console.WriteLine("  --iterations <n>     Number of separate UDP flows to measure. Defaults to 1.");
        Console.WriteLine("  --ipv4               Force IPv4. Default.");
        Console.WriteLine("  --ipv6               Force IPv6.");
    }

    private static void PrintTrafficTelemetry()
    {
        Console.WriteLine("Traffic telemetry test:");
        Console.WriteLine("  proxifyre.ps1 test traffic-telemetry");
        Console.WriteLine("  Starts the UI-side telemetry pipe server, connects as a client, publishes 3 snapshots,");
        Console.WriteLine("  and verifies the UI callback receives them. Requires no driver or Administrator.");
    }

    private static void PrintProcessDiagnostic(string label, string defaultProcessName)
    {
        Console.WriteLine($"{label} process diagnostic:");
        Console.WriteLine($"  proxifyre.ps1 test {label.ToLowerInvariant()} [-- --process-name <name> --duration-ms <ms> --json]");
        Console.WriteLine();
        Console.WriteLine("Args:");
        Console.WriteLine($"  --process-name <name>  Process name. Defaults to {defaultProcessName}.");
        Console.WriteLine("  --duration-ms <ms>     Sampling duration. Defaults to 1000.");
        Console.WriteLine("  --interval-ms <ms>     Sampling interval. Defaults to 250.");
        Console.WriteLine("  --json                 Print JSON.");

    }
    private static bool IsHelp(string value)
    {
        return value.Equals("help", StringComparison.OrdinalIgnoreCase)
            || value.Equals("--help", StringComparison.OrdinalIgnoreCase)
            || value.Equals("-h", StringComparison.OrdinalIgnoreCase)
            || value.Equals("/?", StringComparison.OrdinalIgnoreCase);
    }
}
