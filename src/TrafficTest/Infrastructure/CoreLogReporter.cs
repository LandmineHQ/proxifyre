namespace TrafficTest;

internal static class CoreLogReporter
{
    public static async Task WaitForLogLineAsync(string logPath, string text, TimeSpan timeout, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (File.Exists(logPath) && ReadAllTextShared(logPath).Contains(text, StringComparison.Ordinal))
            {
                return;
            }

            await Task.Delay(200, cancellationToken);
        }

        throw new TimeoutException($"Timed out waiting for log line: {text}");
    }

    public static void PrintLogSummary(string logPath, bool includeRelevantLines)
    {
        if (!File.Exists(logPath))
        {
            Console.WriteLine("No core log found.");
            return;
        }

        var lines = ReadAllLinesShared(logPath);
        Console.WriteLine("core log summary:");
        PrintCounts(lines, ["APP TCP CONNECT", "APP UDP CONNECT"]);

        // Count by the structured level token rather than by substrings such as
        // "failed": the WARN/ERROR prefix survives message edits and cannot
        // report a successful recovery as a failure.
        var warnCount = lines.Count(static line => line.Contains(" [WARN] ", StringComparison.Ordinal));
        var errorCount = lines.Count(static line => line.Contains(" [ERROR] ", StringComparison.Ordinal));
        Console.WriteLine($"  WARN: {warnCount}");
        Console.WriteLine($"  ERROR: {errorCount}");

        var errorPatterns = new[]
        {
            "WinDivert TCP relay",
            "WinDivert UDP relay",
            "WinDivert receive failed",
            "DIRECT UDP send failed",
            "UDP relay remote receive failed"
        };
        PrintNonZeroCounts(lines, errorPatterns);

        var detailedPatterns = new[]
        {
            "TCP APP MATCH",
            "PASS RELAY TCP OUT",
            "PASS RELAY TCP IN",
            "DIRECT TCP CONNECT",
            "DIRECT TCP SEND",
            "DIRECT TCP RECV",
            "RESTORE TCP RECV",
            "APP TCP CONNECT",
            "APP UDP CONNECT",
            "UDP APP MATCH",
            "DIRECT UDP CAPTURE",
            "DIRECT UDP SEND",
            "DIRECT UDP RECV",
            "RESTORE UDP RECV"
        };
        if (includeRelevantLines || detailedPatterns.Any(pattern => Count(lines, pattern) > 0))
        {
            Console.WriteLine("detailed packet counters:");
            PrintCounts(lines, detailedPatterns);
        }

        if (includeRelevantLines)
        {
            Console.WriteLine("last relevant log lines:");
            foreach (var line in lines
                         .Where(IsRelevant)
                         .TakeLast(80))
            {
                Console.WriteLine(line);
            }
        }
    }

    private static string ReadAllTextShared(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var reader = new StreamReader(stream);
        return reader.ReadToEnd();
    }

    private static string[] ReadAllLinesShared(string path)
    {
        return ReadAllTextShared(path)
            .Split(["\r\n", "\n"], StringSplitOptions.None);
    }

    private static bool IsRelevant(string line)
    {
        return line.Contains("APP TCP CONNECT", StringComparison.Ordinal)
            || line.Contains("APP UDP CONNECT", StringComparison.Ordinal)
            || line.Contains("TCP APP MATCH", StringComparison.Ordinal)
            || line.Contains("RESTORE TCP", StringComparison.Ordinal)
            || line.Contains("PASS RELAY TCP", StringComparison.Ordinal)
            || line.Contains("DIRECT TCP", StringComparison.Ordinal)
            || line.Contains("WinDivert", StringComparison.Ordinal)
            || line.Contains("UDP APP MATCH", StringComparison.Ordinal)
            || line.Contains("RESTORE UDP", StringComparison.Ordinal)
            || line.Contains("DIRECT UDP", StringComparison.Ordinal)
            || line.Contains("UDP relay", StringComparison.Ordinal)
            || line.Contains(" [WARN] ", StringComparison.Ordinal)
            || line.Contains(" [ERROR] ", StringComparison.Ordinal)
            || line.Contains("No direct target", StringComparison.Ordinal)
            || line.Contains("SendPacket", StringComparison.Ordinal);
    }

    private static void PrintCounts(IReadOnlyCollection<string> lines, IEnumerable<string> patterns)
    {
        foreach (var pattern in patterns)
        {
            Console.WriteLine($"  {pattern}: {Count(lines, pattern)}");
        }
    }

    private static void PrintNonZeroCounts(IReadOnlyCollection<string> lines, IEnumerable<string> patterns)
    {
        foreach (var pattern in patterns)
        {
            var count = Count(lines, pattern);
            if (count > 0)
            {
                Console.WriteLine($"  {pattern}: {count}");
            }
        }
    }

    private static int Count(IEnumerable<string> lines, string pattern)
    {
        return lines.Count(line => line.Contains(pattern, StringComparison.Ordinal));
    }
}
