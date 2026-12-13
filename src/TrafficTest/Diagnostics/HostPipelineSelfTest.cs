using System.Diagnostics;
using System.Text;
using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Driver-free self test for the host side of module orchestration: command
/// payload assembly, the RUN handle-ownership matrix, target ranking, heartbeat
/// thresholds and reconnection, event decoding, and the message-client dispose
/// path that used to deadlock on its own thread.
///
/// The handle broker and the command transport are faked, so no WinDivert
/// driver, elevated process, or real injection is involved. A real STA message
/// window is created for the dispose and channel tests because that is the code
/// under test.
/// </summary>
internal static class HostPipelineSelfTest
{
    private static int _checks;
    private static int _failures;
    private static string _workDirectory = string.Empty;

    public static int Run()
    {
        _checks = 0;
        _failures = 0;
        _workDirectory = Path.Combine(
            Path.GetTempPath(),
            "proxifyre-host-selftest-" + Guid.NewGuid().ToString("N"));

        Console.WriteLine("Host orchestration self test");
        Directory.CreateDirectory(_workDirectory);

        try
        {
            Run("command payload carries the full host context", CommandPayloadCarriesContext);
            Run("command payload omits zero handles", CommandPayloadOmitsZeroHandles);
            Run("channel refuses to send without a module window", ChannelRefusesWithoutWindow);
            Run("RUN re-attaches without brokering when already running", RunReAttachesWhenRelayRunning);
            Run("RUN keeps no handles open on acceptance", RunAcceptedKeepsHandles);
            Run("RUN closes the new handle set when already running", RunAlreadyRunningClosesHandles);
            Run("RUN retains handles when the reply times out", RunTimeoutRetainsHandles);
            Run("RUN closes handles on a rejected reply", RunRejectedClosesHandles);
            Run("RUN closes handles on a retry-later reply", RunRetryLaterClosesHandles);
            Run("RUN closes handles on a non-timeout transport failure", RunTransportFailureClosesHandles);
            Run("RUN closes handles when the send throws", RunThrowClosesHandles);
            Run("RUN reports a broker failure with target and native directory", RunBrokerFailureIsActionable);
            Run("RUN timeout while already running is not a start", RunTimeoutWhileRunningIsUnknown);
            Run("target ranking prefers a message-pumping window", TargetRankingPrefersVisibleWindow);
            Run("target ranking breaks ties by process id", TargetRankingBreaksTiesByPid);
            Run("selecting a non-minimum pid is logged", TargetSelectionLogsSkippedPid);
            Run("target resolution rejects an empty candidate list", TargetResolutionRejectsEmptyList);
            Run("module events update only what they carry", ModuleEventUpdatesOnlyExplicitFields);
            Run("a relocated window reconnects without reporting a loss", HeartbeatReconnectSuppressesLoss);
            Run("two failed heartbeats report one loss", HeartbeatThresholdReportsOnce);
            Run("further failures do not repeat the loss", HeartbeatLossIsLatched);
            Run("a successful heartbeat re-arms the loss report", HeartbeatSuccessRearmsLoss);
            Run("an exited process drops the target", HeartbeatProcessExitDropsTarget);
            Run("a heartbeat without a target is a no-op", HeartbeatWithoutTargetIsNoOp);
            Run("event payload decodes a valid frame", EventPayloadDecodesValidFrame);
            Run("event payload rejects a wrong token or bad length", EventPayloadRejectsInvalidFrames);
            Run("event payload distinguishes missing running from false", EventPayloadDistinguishesMissingRunning);
            Run("close is only posted from a different thread", CloseThreadDecisionIsThreadAware);
            Run("message client disposes from another thread within the budget", MessageClientDisposesOffThread);
            Run("oversized payload is refused before encoding", OversizedPayloadIsRefused);
        }
        finally
        {
            TryDeleteDirectory(_workDirectory);
        }

        Console.WriteLine();
        if (_failures > 0)
        {
            Console.Error.WriteLine($"FAIL: {_failures} of {_checks} host orchestration checks failed.");
            return 1;
        }

        Console.WriteLine($"PASS: {_checks} host orchestration checks passed.");
        return 0;
    }

    private static void Run(string name, Action test)
    {
        Console.WriteLine($"  {name}");
        try
        {
            test();
        }
        catch (Exception ex)
        {
            _failures++;
            Console.Error.WriteLine($"  FAIL {name}: {ex}");
        }
    }

    private static void Check(bool condition, string message)
    {
        _checks++;
        if (condition)
        {
            return;
        }

        _failures++;
        Console.Error.WriteLine($"    FAIL {message}");
    }

    // ----- command payload ------------------------------------------------

    private static ModuleHostCommandContext CreateContext(nint replyWindow = 0x1234)
    {
        return new ModuleHostCommandContext(
            replyWindow,
            "session-token-1",
            @"C:\tmp\app-config.json",
            @"C:\tmp\proxifyre-core.log",
            Detailed: true,
            TelemetryPipeName: "proxifyre-telemetry",
            NativeDirectory: @"C:\tmp\native");
    }

    private static void CommandPayloadCarriesContext()
    {
        var payload = ModuleCommandChannel.BuildPayload(CreateContext(), "RUN", 0x111, 0x222);

        Check(ModuleMessageProtocol.TryParse(payload, out var values), "payload must parse");
        Check(values["command"] == "RUN", $"expected command RUN, got {values.GetValueOrDefault("command")}");
        Check(values["configPath"] == @"C:\tmp\app-config.json", "config path must be present");
        Check(values["logPath"] == @"C:\tmp\proxifyre-core.log", "log path must be present");
        Check(values["sessionToken"] == "session-token-1", "session token must be present");
        Check(values["detailed"] == "1", "detailed flag must serialize as 1");
        Check(values["telemetryPipeName"] == "proxifyre-telemetry", "telemetry pipe must be present");
        Check(values["nativeDirectory"] == @"C:\tmp\native", "native directory must be present");
        Check(values["replyHwnd"] == "4660", $"reply window must be the context window, got {values.GetValueOrDefault("replyHwnd")}");
        Check(values["networkHandle"] == "273", $"network handle must be forwarded, got {values.GetValueOrDefault("networkHandle")}");
        Check(values["flowHandle"] == "546", $"flow handle must be forwarded, got {values.GetValueOrDefault("flowHandle")}");
    }

    private static void CommandPayloadOmitsZeroHandles()
    {
        var payload = ModuleCommandChannel.BuildPayload(CreateContext(), "HEARTBEAT");

        Check(ModuleMessageProtocol.TryParse(payload, out var values), "payload must parse");
        Check(!values.ContainsKey("networkHandle"), "a zero network handle must be omitted");
        Check(!values.ContainsKey("flowHandle"), "a zero flow handle must be omitted");
        Check(values["command"] == "HEARTBEAT", "command must still be present");
    }

    private static void ChannelRefusesWithoutWindow()
    {
        using var client = new ModuleMessageClient(_ => { }, "channel-token", null);
        using var channel = new ModuleCommandChannel(client, () => CreateContext(client.WindowHandle));

        var thrown = false;
        try
        {
            channel.Send(nint.Zero, "payload", TimeSpan.FromMilliseconds(50));
        }
        catch (InvalidOperationException ex)
        {
            thrown = ex.Message == ModuleCommandChannel.NotReadyMessage;
        }

        Check(thrown, "sending without a module window must throw the documented not-ready error");
    }

    // ----- RUN handle ownership -------------------------------------------

    private static ModuleTargetProcess CreateTarget(int processId = 4321)
    {
        return new ModuleTargetProcess(processId, "steamwebhelper.exe", @"C:\games\steamwebhelper.exe");
    }

    private static ModuleRunCommandService CreateRunService(
        FakeHandleBroker broker,
        ListSink sink,
        string? nativeDirectory = @"C:\tmp\native")
    {
        return new ModuleRunCommandService(broker, sink.Log, sink.Warning, () => nativeDirectory);
    }

    private static void RunReAttachesWhenRelayRunning()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = RecordingSender.Sent(ModuleCommandResponses.Accepted);

        var result = service.Execute(CreateTarget(), relayRunning: true, sender.Send);

        Check(result == ModuleStartResult.Started, $"expected Started, got {result}");
        Check(broker.OpenCalls == 0, $"a running relay must not broker new handles, opened {broker.OpenCalls}");
        Check(broker.CloseCalls == 0, $"a running relay must not close handles, closed {broker.CloseCalls}");
        Check(sender.Commands.Count == 1 && sender.Commands[0] == "RUN", "exactly one RUN must be sent");
        Check(sender.NetworkHandles[0] == nint.Zero && sender.FlowHandles[0] == nint.Zero,
            "the re-attach RUN must carry no handles");
    }

    private static void RunAcceptedKeepsHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = RecordingSender.Sent(ModuleCommandResponses.Accepted);

        var result = service.Execute(CreateTarget(), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.Started, $"expected Started, got {result}");
        Check(broker.OpenCalls == 1, $"expected one broker open, got {broker.OpenCalls}");
        Check(broker.CloseCalls == 0, $"the target now owns the handles, closed {broker.CloseCalls}");
        Check(sender.NetworkHandles[0] == FakeHandleBroker.NetworkHandle, "the network handle must be forwarded");
        Check(sender.FlowHandles[0] == FakeHandleBroker.FlowHandle, "the flow handle must be forwarded");
    }

    private static void RunAlreadyRunningClosesHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = RecordingSender.Sent(ModuleCommandResponses.AlreadyRunning);

        var result = service.Execute(CreateTarget(5555), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.Started, $"an existing relay is still a start, got {result}");
        Check(broker.CloseCalls == 1, $"the unused duplicate pair must be closed exactly once, closed {broker.CloseCalls}");
        Check(broker.ClosedTargets.Count == 1 && broker.ClosedTargets[0] == 5555,
            "the closed handle set must belong to the requested target");
    }

    private static void RunTimeoutRetainsHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = new RecordingSender(new ModuleCommandSendResult(false, nint.Zero, ModuleHostConstants.ErrorTimeout));

        var result = service.Execute(CreateTarget(), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.OutcomeUnknown, $"expected OutcomeUnknown, got {result}");
        Check(broker.CloseCalls == 0,
            $"a timed-out RUN may already own the handles and must not close them, closed {broker.CloseCalls}");
        Check(sink.Warnings.Any(w => w.Contains("保留 brokered handles", StringComparison.Ordinal)),
            "the retained handle set must be explained in the warning log");
    }

    private static void RunRejectedClosesHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = RecordingSender.Sent(ModuleCommandResponses.Rejected);

        var result = service.Execute(CreateTarget(), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.Canceled, $"expected Canceled, got {result}");
        Check(broker.CloseCalls == 1, $"a rejected RUN must close the handle set once, closed {broker.CloseCalls}");
    }

    private static void RunRetryLaterClosesHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = RecordingSender.Sent(ModuleCommandResponses.RetryLater);

        var result = service.Execute(CreateTarget(), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.Canceled, $"a retry-later reply is not a start, got {result}");
        Check(broker.CloseCalls == 1, $"the unused handle set must be closed once, closed {broker.CloseCalls}");
    }

    private static void RunTransportFailureClosesHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = new RecordingSender(new ModuleCommandSendResult(false, nint.Zero, 5));

        var result = service.Execute(CreateTarget(), relayRunning: false, sender.Send);

        Check(result == ModuleStartResult.Canceled, $"expected Canceled, got {result}");
        Check(broker.CloseCalls == 1, $"a non-timeout transport failure must close the handles, closed {broker.CloseCalls}");
    }

    private static void RunThrowClosesHandles()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = new RecordingSender(new ModuleCommandSendResult(true, ModuleCommandResponses.Accepted, 0))
        {
            ThrowOnSend = new IOException("transport died")
        };

        var caught = false;
        try
        {
            service.Execute(CreateTarget(), relayRunning: false, sender.Send);
        }
        catch (IOException)
        {
            caught = true;
        }

        Check(caught, "the original transport exception must propagate");
        Check(broker.CloseCalls == 1, $"an unsent handle set must be closed exactly once, closed {broker.CloseCalls}");
    }

    private static void RunBrokerFailureIsActionable()
    {
        var broker = new FakeHandleBroker
        {
            OpenException = new InvalidOperationException("WinDivert open failed: 5 access denied")
        };
        var sink = new ListSink();
        var service = CreateRunService(broker, sink, @"C:\staged\native");
        var sender = RecordingSender.Sent(ModuleCommandResponses.Accepted);
        var target = CreateTarget(7777);

        InvalidOperationException? failure = null;
        try
        {
            service.Execute(target, relayRunning: false, sender.Send);
        }
        catch (InvalidOperationException ex)
        {
            failure = ex;
        }

        Check(failure is not null, "a broker failure must surface as an actionable error");
        Check(failure!.Message.Contains(target.ProcessName, StringComparison.Ordinal), "the message must name the target process");
        Check(failure.Message.Contains("7777", StringComparison.Ordinal), "the message must include the target pid");
        Check(failure.Message.Contains(@"C:\staged\native", StringComparison.Ordinal), "the message must include the staged native directory");
        Check(failure.Message.Contains("access denied", StringComparison.Ordinal), "the message must carry the underlying cause");
        Check(broker.CloseCalls == 0, "a never-opened handle set must not be closed");
        Check(sender.Commands.Count == 0, "no RUN may be sent when brokering failed");
    }

    private static void RunTimeoutWhileRunningIsUnknown()
    {
        var broker = new FakeHandleBroker();
        var sink = new ListSink();
        var service = CreateRunService(broker, sink);
        var sender = new RecordingSender(new ModuleCommandSendResult(false, nint.Zero, ModuleHostConstants.ErrorTimeout));

        var result = service.Execute(CreateTarget(), relayRunning: true, sender.Send);

        Check(result == ModuleStartResult.OutcomeUnknown, $"expected OutcomeUnknown, got {result}");
        Check(sink.Warnings.Any(w => w.Contains("不把超时当作启动成功", StringComparison.Ordinal)),
            "the re-attach timeout must be explained rather than reported as a start");
        Check(broker.OpenCalls == 0 && broker.CloseCalls == 0, "no handle must be touched on the re-attach path");
    }

    // ----- target selection -----------------------------------------------

    private static void TargetRankingPrefersVisibleWindow()
    {
        var visible = new HookTargetSummary(1, 0, 0, 1);
        var hidden = new HookTargetSummary(0, 1, 0, 1);
        var lowPriority = new HookTargetSummary(0, 0, 1, 1);
        var threadsOnly = new HookTargetSummary(0, 0, 0, 1);
        var nothing = new HookTargetSummary(0, 0, 0, 0);

        Check(visible.Rank < hidden.Rank, "a visible window must outrank a hidden one");
        Check(hidden.Rank < lowPriority.Rank, "a hidden window must outrank a low-priority one");
        Check(lowPriority.Rank < threadsOnly.Rank, "a low-priority window must outrank a bare thread");
        Check(threadsOnly.Rank < nothing.Rank, "any thread must outrank a process with none");

        var candidates = new[]
        {
            new ModuleTargetProcess(10, "app.exe", null),
            new ModuleTargetProcess(11, "app.exe", null)
        };
        var summaries = new Dictionary<int, HookTargetSummary>
        {
            [10] = nothing,
            [11] = visible
        };

        var selected = ModuleTargetSelector.SelectPreferred(
            candidates,
            pid => summaries[pid],
            null);

        Check(selected.ProcessId == 11, $"expected the pumpable process 11, got {selected.ProcessId}");
    }

    private static void TargetRankingBreaksTiesByPid()
    {
        var candidates = new[]
        {
            new ModuleTargetProcess(30, "app.exe", null),
            new ModuleTargetProcess(20, "app.exe", null),
            new ModuleTargetProcess(25, "app.exe", null)
        };
        var summary = new HookTargetSummary(1, 0, 0, 1);
        var sink = new ListSink();

        var selected = ModuleTargetSelector.SelectPreferred(candidates, _ => summary, sink.Warning);

        Check(selected.ProcessId == 20, $"expected the lowest pid among equals, got {selected.ProcessId}");
        Check(sink.Warnings.Count == 0, "choosing the lowest pid needs no warning");
    }

    private static void TargetSelectionLogsSkippedPid()
    {
        var candidates = new[]
        {
            new ModuleTargetProcess(40, "app.exe", null),
            new ModuleTargetProcess(41, "app.exe", null)
        };
        var summaries = new Dictionary<int, HookTargetSummary>
        {
            [40] = new HookTargetSummary(0, 0, 0, 0),
            [41] = new HookTargetSummary(1, 0, 0, 1)
        };
        var sink = new ListSink();

        var selected = ModuleTargetSelector.SelectPreferred(candidates, pid => summaries[pid], sink.Warning);

        Check(selected.ProcessId == 41, "the pumpable process must win");
        Check(sink.Warnings.Count == 1, $"exactly one skip warning is expected, got {sink.Warnings.Count}");
        Check(sink.Warnings[0].Contains("skipped pid=40", StringComparison.Ordinal), "the skipped pid must be named");
        Check(sink.Warnings[0].Contains("selected pid=41", StringComparison.Ordinal), "the selected pid must be named");
    }

    private static void TargetResolutionRejectsEmptyList()
    {
        var thrown = false;
        try
        {
            ModuleTargetSelector.Resolve(null, @"C:\games\steamwebhelper.exe", [], null);
        }
        catch (InvalidOperationException ex)
        {
            thrown = ex.Message.Contains("steamwebhelper.exe", StringComparison.Ordinal);
        }

        Check(thrown, "an empty candidate list must report the normalized configured process name");

        var explicitTarget = CreateTarget(999);
        var resolved = ModuleTargetSelector.Resolve(explicitTarget, "ignored.exe", [], null);
        Check(resolved.ProcessId == 999, "an explicit target must bypass discovery entirely");
    }

    // ----- connection and heartbeat --------------------------------------

    private static void ModuleEventUpdatesOnlyExplicitFields()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(100), 0x5555);
        connection.SetRelayRunning(true);

        connection.ApplyEvent(new ModuleEvent("log", "no state here", null, null));
        Check(connection.RelayRunning, "a diagnostic log event must not stop the relay");
        Check(connection.TargetProcess?.ProcessId == 100, "a diagnostic log event must not change the target");

        connection.ApplyEvent(new ModuleEvent("stopped", "relay stopped", false, null));
        Check(!connection.RelayRunning, "an explicit false must stop the relay");
        Check(connection.TargetProcess?.ProcessId == 100, "stopping must keep the target for display");

        connection.ApplyEvent(new ModuleEvent("started", "relay started", true, 250));
        Check(connection.RelayRunning, "an explicit true must start the relay");
        Check(connection.TargetProcess?.ProcessId == 250, "an explicit pid must replace the target pid");
        Check(connection.ModuleWindow == 0x5555, "the module window must survive an event");
    }

    private static ModuleHostHeartbeatMonitor CreateMonitor(
        ModuleHostConnection connection,
        ListSink sink,
        Func<nint, bool> sendHeartbeat,
        Func<int, nint>? locateWindow = null,
        Func<int, bool>? isProcessAlive = null)
    {
        return new ModuleHostHeartbeatMonitor(
            connection,
            locateWindow ?? (_ => nint.Zero),
            sendHeartbeat,
            isProcessAlive ?? (_ => true),
            evt => sink.Events.Add(evt),
            sink.Log,
            sink.Warning);
    }

    private static void HeartbeatReconnectSuppressesLoss()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(200), 0x1111);
        connection.SetRelayRunning(true);
        var sink = new ListSink();

        var attempts = 0;
        var monitor = CreateMonitor(
            connection,
            sink,
            _ =>
            {
                attempts++;
                return attempts > 1;
            },
            locateWindow: _ => 0x2222);

        monitor.CheckOnce();

        Check(sink.Events.Count == 0, $"a recovered heartbeat must not report a loss, got {sink.Events.Count} events");
        Check(connection.RelayRunning, "the relay must still be considered running");
        Check(connection.ModuleWindow == 0x2222, "the relocated window must replace the old one");
        Check(sink.Logs.Any(l => l.Contains("Reconnected", StringComparison.Ordinal)), "the reconnect must be logged");
    }

    private static void HeartbeatThresholdReportsOnce()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(300), 0x1111);
        connection.SetRelayRunning(true);
        var sink = new ListSink();
        var monitor = CreateMonitor(connection, sink, _ => false);

        monitor.CheckOnce();
        Check(sink.Events.Count == 0, "one failed round is not a disconnect");

        monitor.CheckOnce();
        Check(sink.Events.Count == 1, $"two failed rounds must report exactly one loss, got {sink.Events.Count}");
        Check(sink.Events[0].EventName == "lost", $"expected a lost event, got {sink.Events[0].EventName}");
        Check(sink.Events[0].Running == false, "a lost event must carry running=false");
        Check(sink.Events[0].ProcessId == 300, "a lost event must carry the target pid");
        Check(!connection.RelayRunning, "a reported loss must clear the running flag");
        Check(sink.Warnings.Any(w => w.Contains("after 2 attempts", StringComparison.Ordinal)),
            "the loss warning must state how many attempts failed");
    }

    private static void HeartbeatLossIsLatched()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(301), 0x1111);
        var sink = new ListSink();
        var monitor = CreateMonitor(connection, sink, _ => false);

        monitor.CheckOnce();
        monitor.CheckOnce();
        monitor.CheckOnce();
        monitor.CheckOnce();

        Check(sink.Events.Count == 1, $"a sustained outage must not spam loss events, got {sink.Events.Count}");
    }

    private static void HeartbeatSuccessRearmsLoss()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(302), 0x1111);
        var sink = new ListSink();
        var healthy = false;
        var monitor = CreateMonitor(connection, sink, _ => healthy);

        monitor.CheckOnce();
        monitor.CheckOnce();
        Check(sink.Events.Count == 1, "the first outage must be reported");

        healthy = true;
        monitor.CheckOnce();
        Check(sink.Events.Count == 1, "a successful round must not add an event");

        healthy = false;
        monitor.CheckOnce();
        monitor.CheckOnce();
        Check(sink.Events.Count == 2, $"a second outage must be reported again, got {sink.Events.Count}");
    }

    private static void HeartbeatProcessExitDropsTarget()
    {
        var connection = new ModuleHostConnection();
        connection.Attach(CreateTarget(400), 0x1111);
        connection.SetRelayRunning(true);
        var sink = new ListSink();
        var monitor = CreateMonitor(connection, sink, _ => true, isProcessAlive: _ => false);

        monitor.CheckOnce();

        Check(sink.Events.Count == 1, $"an exited process must report one loss, got {sink.Events.Count}");
        Check(sink.Events[0].EventName == "lost", "the exit must be reported as lost");
        Check(sink.Events[0].ProcessId == 400, "the exit event must carry the dead pid");
        Check(connection.TargetProcess is null, "the target must be dropped after the process exits");
    }

    private static void HeartbeatWithoutTargetIsNoOp()
    {
        var connection = new ModuleHostConnection();
        var sink = new ListSink();
        var monitor = CreateMonitor(connection, sink, _ => true);

        monitor.CheckOnce();

        Check(sink.Events.Count == 0, "a heartbeat without a target must not emit events");
        Check(sink.Warnings.Count == 0, "a heartbeat without a target must not warn");
    }

    // ----- event decoding -------------------------------------------------

    private static byte[] EncodeEvent(string payload)
    {
        return Encoding.Unicode.GetBytes(payload + '\0');
    }

    private static void EventPayloadDecodesValidFrame()
    {
        const string token = "event-token";
        var payload = ModuleMessageProtocol.BuildEvent("started", "relay is up", running: true, pid: 8123, sessionToken: token);

        Check(
            ModuleMessageClient.TryDecodeEventPayload(EncodeEvent(payload), token, out var moduleEvent),
            "a valid frame must decode");
        Check(moduleEvent.EventName == "started", $"expected started, got {moduleEvent.EventName}");
        Check(moduleEvent.Text == "relay is up", $"expected the decoded text, got '{moduleEvent.Text}'");
        Check(moduleEvent.Running == true, "the running flag must survive");
        Check(moduleEvent.ProcessId == 8123, $"expected pid 8123, got {moduleEvent.ProcessId}");
    }

    private static void EventPayloadRejectsInvalidFrames()
    {
        const string token = "event-token";
        var payload = ModuleMessageProtocol.BuildEvent("started", "text", running: true, pid: 1, sessionToken: token);

        Check(
            !ModuleMessageClient.TryDecodeEventPayload(EncodeEvent(payload), "other-token", out _),
            "a frame from another session must be rejected");
        Check(
            !ModuleMessageClient.TryDecodeEventPayload(EncodeEvent(payload)[..^1], token, out _),
            "an odd byte count must be rejected");
        Check(
            !ModuleMessageClient.TryDecodeEventPayload([0x41, 0x00], token, out _),
            "a terminator-only frame must be rejected");
        Check(
            !ModuleMessageClient.TryDecodeEventPayload([], token, out _),
            "an empty frame must be rejected");
        Check(
            !ModuleMessageClient.TryDecodeEventPayload(new byte[ModuleMessageProtocol.MaxPayloadBytes + 2], token, out _),
            "an oversized frame must be rejected");
    }

    private static void EventPayloadDistinguishesMissingRunning()
    {
        const string token = "event-token";
        var payload = ModuleMessageProtocol.BuildEvent("log", "just a line", sessionToken: token);

        Check(
            ModuleMessageClient.TryDecodeEventPayload(EncodeEvent(payload), token, out var moduleEvent),
            "an event without a running flag must still decode");
        Check(moduleEvent.Running is null, "a missing running flag must stay null, not become false");
        Check(moduleEvent.EventName == "log", "the event name must default to the encoded value");
    }

    // ----- message client lifecycle ---------------------------------------

    private static void CloseThreadDecisionIsThreadAware()
    {
        Check(!ModuleMessageClient.CanSendCloseFromCurrentThread(10, 10),
            "disposing from the message thread must not use the blocking close handshake");
        Check(ModuleMessageClient.CanSendCloseFromCurrentThread(10, 11),
            "disposing from another thread may post the close message");
        Check(!ModuleMessageClient.CanSendCloseFromCurrentThread(0, 11),
            "an unknown owner thread must not be treated as a live target");
    }

    private static void MessageClientDisposesOffThread()
    {
        var client = new ModuleMessageClient(_ => { }, "dispose-token", null);
        Check(client.WindowHandle != nint.Zero, "the client must create a reply window");

        var stopwatch = Stopwatch.StartNew();
        var disposal = Task.Run(client.Dispose);
        var completed = disposal.Wait(TimeSpan.FromSeconds(5));
        stopwatch.Stop();

        Check(completed, "disposing from another thread must not block indefinitely");
        Check(stopwatch.Elapsed < TimeSpan.FromSeconds(2), $"dispose took {stopwatch.Elapsed.TotalMilliseconds:F0} ms");

        // Second dispose must be a no-op rather than a second window teardown.
        client.Dispose();
        Check(true, "a repeated dispose must not throw");
    }

    private static void OversizedPayloadIsRefused()
    {
        var payload = new string('x', ModuleMessageProtocol.MaxPayloadBytes);
        var result = ModuleMessageClient.SendCopyData(0x1, 0x2, ModuleMessageProtocol.CommandDataId, payload);

        Check(!result.Delivered, "an oversized payload must not be reported as delivered");
        Check(result.Win32Error == 122, $"expected Win32 error 122, got {result.Win32Error}");
    }

    // ----- helpers --------------------------------------------------------

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (Exception)
        {
            // A leftover temporary directory must not fail the self test.
        }
    }

    private sealed class ListSink
    {
        public List<string> Logs { get; } = [];

        public List<string> Warnings { get; } = [];

        public List<ModuleEvent> Events { get; } = [];

        public void Log(string message) => Logs.Add(message);

        public void Warning(string message) => Warnings.Add(message);
    }

    private sealed class FakeHandleBroker : IModuleHandleBroker
    {
        public static readonly nint NetworkHandle = 0x101;
        public static readonly nint FlowHandle = 0x202;

        public int OpenCalls { get; private set; }

        public int CloseCalls { get; private set; }

        public List<int> ClosedTargets { get; } = [];

        public Exception? OpenException { get; init; }

        public BrokeredWinDivertHandles OpenForTarget(int processId, Action<string>? warningLog)
        {
            OpenCalls++;
            if (OpenException is not null)
            {
                throw OpenException;
            }

            return new BrokeredWinDivertHandles(NetworkHandle, FlowHandle);
        }

        public void CloseForTarget(int processId, BrokeredWinDivertHandles handles, Action<string>? warningLog)
        {
            CloseCalls++;
            ClosedTargets.Add(processId);
        }
    }

    private sealed class RecordingSender
    {
        private readonly ModuleCommandSendResult _result;

        public RecordingSender(ModuleCommandSendResult result)
        {
            _result = result;
        }

        /// <summary>Convenience for a delivered reply with the given response code.</summary>
        public static RecordingSender Sent(int response)
        {
            return new RecordingSender(new ModuleCommandSendResult(true, response, 0));
        }

        public List<string> Commands { get; } = [];

        public List<nint> NetworkHandles { get; } = [];

        public List<nint> FlowHandles { get; } = [];

        public Exception? ThrowOnSend { get; init; }

        public ModuleCommandSendResult Send(string command, nint networkHandle, nint flowHandle)
        {
            Commands.Add(command);
            NetworkHandles.Add(networkHandle);
            FlowHandles.Add(flowHandle);

            if (ThrowOnSend is not null)
            {
                throw ThrowOnSend;
            }

            return _result;
        }
    }
}
