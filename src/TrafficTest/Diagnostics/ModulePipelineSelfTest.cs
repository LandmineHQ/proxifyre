using System.Text.Json;
using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Driver-free self test for the injected module control pipeline: session
/// authorization, command dispatch, relay generation lifecycle, the stop/RUN
/// gate handoff and log routing. The relay engine itself is faked, so no
/// WinDivert handle, driver or target process is involved.
/// </summary>
internal static class ModulePipelineSelfTest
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
            "proxifyre-module-selftest-" + Guid.NewGuid().ToString("N"));

        Console.WriteLine("Module control pipeline self test");
        Directory.CreateDirectory(_workDirectory);

        try
        {
            Run("protocol round-trips a command frame", ProtocolCommandRoundTrip);
            Run("protocol rejects out-of-range payload byte counts", ProtocolPayloadBounds);
            Run("unauthenticated command is rejected without touching heartbeat", RejectsUnauthenticated);
            Run("bootstrap requires a trusted same-session sender", BootstrapRequiresTrustedSender);
            Run("a live controller blocks token takeover", TakeoverBlockedWhileReplyWindowLives);
            Run("token takeover is allowed once the old controller is gone", TakeoverAfterReplyWindowDies);
            Run("an established token keeps its endpoint", EndpointStableForKnownToken);
            Run("an authenticated unknown command reports an error", UnknownCommandReportsError);
            Run("ATTACH reflects stopped, stopping and faulted phases", AttachReportsPhase);
            Run("RUN without configPath is rejected", RunWithoutConfigPathRejected);
            Run("RELOAD falls back to the last RUN configuration", ReloadFallsBackToLastRunConfig);
            Run("a second RUN reloads instead of creating a generation", SecondRunReloads);
            Run("a failed start is disposed and a later RUN succeeds", FailedStartIsRecoverable);
            Run("STOP disposes the generation exactly once", StopDisposesOnce);
            Run("RUN reports RetryLater while a stop is in progress", RunDuringStopRetriesLater);
            Run("RUN succeeds after the stop completes", RunSucceedsAfterStopCompletes);
            Run("ObserveHealth faults an unhealthy generation without blocking", ObserveHealthFaultsGeneration);
            Run("relay session dispose is idempotent", SessionDisposeIsIdempotent);
            Run("log router rate-limits info but not warnings", LogRouterRateLimitsInfo);
            Run("log router absorbs a failing event sink", LogRouterAbsorbsSinkFailure);
        }
        finally
        {
            TryDeleteDirectory(_workDirectory);
        }

        Console.WriteLine();
        if (_failures > 0)
        {
            Console.Error.WriteLine($"FAIL: {_failures} of {_checks} module pipeline checks failed.");
            return 1;
        }

        Console.WriteLine($"PASS: {_checks} module pipeline checks passed.");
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

    // ----- protocol -------------------------------------------------------

    private static void ProtocolCommandRoundTrip()
    {
        var payload = ModuleMessageProtocol.BuildCommand(
            "PING",
            configPath: @"C:\tmp\app-config.json",
            sessionToken: "token-a",
            replyHwnd: 0x2001);

        Check(ModuleMessageProtocol.TryParseCommand(payload, out var request), "PING frame must parse");
        Check(request.Kind == ModuleCommandKind.Ping, $"expected Ping, got {request.Kind}");
        Check(request.Parameters["sessionToken"] == "token-a", "session token must survive the round trip");

        var unknown = ModuleMessageProtocol.BuildCommand("BOGUS", sessionToken: "token-a");
        Check(ModuleMessageProtocol.TryParseCommand(unknown, out var unknownRequest), "unknown frame must decode");
        Check(unknownRequest.Kind == ModuleCommandKind.Unknown, "unknown commands must not be guessed into a known kind");

        Check(!ModuleMessageProtocol.TryParseCommand("no separator here", out _), "malformed frames must not decode");
    }

    private static void ProtocolPayloadBounds()
    {
        Check(!ModuleMessageProtocol.IsValidPayloadByteCount(0), "zero bytes must be rejected");
        Check(!ModuleMessageProtocol.IsValidPayloadByteCount(2), "a terminator-only payload must be rejected");
        Check(!ModuleMessageProtocol.IsValidPayloadByteCount(3), "odd byte count must be rejected");
        Check(ModuleMessageProtocol.IsValidPayloadByteCount(4), "a two character frame must be accepted");
        Check(!ModuleMessageProtocol.IsValidPayloadByteCount(ModuleMessageProtocol.MaxPayloadBytes + 2), "oversized payload must be rejected");
        Check(ModuleMessageProtocol.IsValidPayloadByteCount(ModuleMessageProtocol.MaxPayloadBytes), "the ceiling itself must be accepted");
    }

    // ----- authorization --------------------------------------------------

    private static void RejectsUnauthenticated()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        var response = harness.Dispatcher.Handle(ModuleMessageProtocol.BuildCommand("STOP"), SenderWindow);

        Check(response == ModuleCommandResponses.Rejected, $"expected Rejected, got {response}");
        Check(authorizer.LastHeartbeatMilliseconds == 0, "a rejected command must not refresh the heartbeat");
        Check(authorizer.ReplyWindow == 0, "a rejected command must not bind a reply window");
    }

    private static void BootstrapRequiresTrustedSender()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        identity.Names[SenderProcessId] = "evil.exe";
        var rejected = harness.Dispatcher.Handle(Attach("token-a"), SenderWindow);
        Check(rejected == ModuleCommandResponses.Rejected, "an untrusted process must not bootstrap the session");
        Check(authorizer.SessionToken is null, "no token may be recorded for an untrusted sender");

        identity.Names[SenderProcessId] = "TrafficTest.exe";
        var accepted = harness.Dispatcher.Handle(Attach("token-a"), SenderWindow);
        Check(accepted == ModuleCommandResponses.Accepted, $"a trusted sender must be accepted, got {accepted}");
        Check(authorizer.SessionToken == "token-a", "the accepted token must be recorded");
    }

    private static void TakeoverBlockedWhileReplyWindowLives()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "first attach must be accepted");

        var response = harness.Dispatcher.Handle(Attach("token-b"), SenderWindow);
        Check(response == ModuleCommandResponses.Rejected, "a second token must not take over a live controller");
        Check(authorizer.SessionToken == "token-a", "the original token must win");
    }

    private static void TakeoverAfterReplyWindowDies()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "first attach must be accepted");

        identity.LiveWindows.Clear();
        var response = harness.Dispatcher.Handle(Attach("token-b"), SenderWindow);
        Check(response == ModuleCommandResponses.Accepted, $"takeover after the controller died must be accepted, got {response}");
        Check(authorizer.SessionToken == "token-b", "the new token must be recorded");
    }

    private static void EndpointStableForKnownToken()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");
        var before = authorizer.Endpoint;

        var response = harness.Dispatcher.Handle(ModuleMessageProtocol.BuildCommand("PING", sessionToken: "token-a"), SenderWindow);
        Check(response == ModuleCommandResponses.Accepted, $"PING must be accepted, got {response}");

        var after = authorizer.Endpoint;
        Check(after.Token == before.Token, "the endpoint token must not change");
        Check(after.Window == before.Window, "the endpoint window must not change");
    }

    private static void UnknownCommandReportsError()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");

        var response = harness.Dispatcher.Handle(ModuleMessageProtocol.BuildCommand("BOGUS", sessionToken: "token-a"), SenderWindow);
        Check(response == ModuleCommandResponses.Rejected, $"an unknown command must be rejected, got {response}");
        Check(harness.Events.Has("error"), "an unknown command must raise an error event");
    }

    private static void AttachReportsPhase()
    {
        // Stopped phase.
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using (var harness = new Harness(identity, authorizer))
        {
            Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");
            Check(harness.Events.Has("stopped"), "a stopped relay must answer ATTACH with stopped");
        }

        // Stopping phase: block disposal so the phase stays observable.
        identity = NewIdentity();
        var stoppingAuthorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using (var harness = new Harness(identity, stoppingAuthorizer))
        {
            var generation = new FakeGeneration { DisposeBlock = new ManualResetEventSlim(false) };
            harness.EnqueueGeneration(generation);

            var run = harness.Session.Run(harness.Options, harness.Log);
            Check(run.Outcome == ModuleRelayRunOutcome.Started, $"RUN must start, got {run.Outcome}. {run.Detail}");
            Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");
            harness.Events.Clear();

            harness.Session.RequestStop("test stop");
            var response = harness.Dispatcher.Handle(Attach("token-a"), SenderWindow);
            Check(response == ModuleCommandResponses.Accepted, "attach during a stop must still be accepted");
            Check(harness.Events.Has("status"), "a stopping relay must answer ATTACH with status");
            Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Stopping, "the phase must be Stopping while disposal is blocked");

            generation.DisposeBlock.Set();
            WaitForPhase(harness.Session, ModuleRelayPhase.Stopped);
        }

        // Faulted phase.
        identity = NewIdentity();
        var faultedAuthorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using (var harness = new Harness(identity, faultedAuthorizer))
        {
            var generation = new FakeGeneration();
            harness.EnqueueGeneration(generation);
            Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "RUN must start");

            generation.IsHealthy = false;
            generation.Fault = new InvalidOperationException("simulated router failure");
            harness.Session.ObserveHealth();
            WaitForPhase(harness.Session, ModuleRelayPhase.Faulted);

            Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");
            Check(harness.Events.Has("error"), "a faulted relay must answer ATTACH with an error");
            Check(!harness.Events.Has("stopped"), "a fault must not be reported as an operator stop");
        }
    }

    // ----- dispatch -------------------------------------------------------

    private static void RunWithoutConfigPathRejected()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");

        var response = harness.Dispatcher.Handle(
            ModuleMessageProtocol.BuildCommand("RUN", sessionToken: "token-a"),
            SenderWindow);

        Check(response == ModuleCommandResponses.Rejected, $"RUN without configPath must be rejected, got {response}");
        Check(harness.Events.Has("error"), "a rejected RUN must explain itself");
        Check(harness.Factory.CreateCount == 0, "a rejected RUN must not create a generation");
    }

    private static void ReloadFallsBackToLastRunConfig()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        harness.EnqueueGeneration(new FakeGeneration());

        Check(harness.Dispatcher.Handle(Attach("token-a"), SenderWindow) == ModuleCommandResponses.Accepted, "attach must be accepted");

        var run = harness.Dispatcher.Handle(
            ModuleMessageProtocol.BuildCommand("RUN", configPath: harness.ConfigPath, logPath: harness.LogPath, sessionToken: "token-a"),
            SenderWindow);
        Check(run == ModuleCommandResponses.Accepted, $"RUN must be accepted, got {run}");
        harness.Events.Clear();

        var reload = harness.Dispatcher.Handle(
            ModuleMessageProtocol.BuildCommand("RELOAD", sessionToken: "token-a"),
            SenderWindow);

        Check(reload == ModuleCommandResponses.Accepted, $"RELOAD must reuse the last RUN config, got {reload}");
        Check(harness.Events.Has("reloaded"), "a successful reload must be reported");
        Check(!harness.Events.Any(e => e.Name == "error" && e.Text.Contains("configPath is unknown", StringComparison.OrdinalIgnoreCase)),
            "RELOAD must not fall into the unknown configPath branch");
    }

    // ----- session lifecycle ---------------------------------------------

    private static void SecondRunReloads()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        var generation = new FakeGeneration();
        harness.EnqueueGeneration(generation);

        var first = harness.Session.Run(harness.Options, harness.Log);
        Check(first.Outcome == ModuleRelayRunOutcome.Started, $"the first RUN must start, got {first.Outcome}");

        var second = harness.Session.Run(harness.Options, harness.Log);
        Check(second.Outcome == ModuleRelayRunOutcome.AlreadyRunning, $"the second RUN must reload, got {second.Outcome}");
        Check(harness.Factory.CreateCount == 1, $"only one generation may exist, factory created {harness.Factory.CreateCount}");
        Check(generation.ReloadCount == 1, $"the running generation must receive one reload, got {generation.ReloadCount}");
    }

    private static void FailedStartIsRecoverable()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);

        var failing = new FakeGeneration { StartException = new InvalidOperationException("simulated start failure") };
        harness.EnqueueGeneration(failing);

        var failed = harness.Session.Run(harness.Options, harness.Log);
        Check(failed.Outcome == ModuleRelayRunOutcome.Failed, $"a failing start must fail, got {failed.Outcome}");
        Check(failing.DisposeCount == 1, $"the failed generation must be disposed once, got {failing.DisposeCount}");
        Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Stopped, "a failed start must leave the session stopped");

        harness.EnqueueGeneration(new FakeGeneration());
        var retry = harness.Session.Run(harness.Options, harness.Log);
        Check(retry.Outcome == ModuleRelayRunOutcome.Started, $"a RUN after a failed start must succeed, got {retry.Outcome}. {retry.Detail}");
    }

    private static void StopDisposesOnce()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        var generation = new FakeGeneration();
        harness.EnqueueGeneration(generation);

        Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "RUN must start");

        Check(harness.Session.RequestStop("first stop"), "the first stop must be accepted");
        var second = harness.Session.RequestStop("second stop");
        Check(generation.DisposeCount == 1, $"the generation must be disposed once, got {generation.DisposeCount}");
        Check(!second, "a repeated stop on an idle session must report nothing to stop");
        Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Stopped, "the session must end stopped");
    }

    private static void RunDuringStopRetriesLater()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        var generation = new FakeGeneration { DisposeBlock = new ManualResetEventSlim(false) };
        harness.EnqueueGeneration(generation);
        harness.EnqueueGeneration(new FakeGeneration());

        Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "RUN must start");
        Check(harness.Session.RequestStop("stop for the retry test"), "the stop must be accepted");

        var during = harness.Session.Run(harness.Options, harness.Log);
        Check(during.Outcome == ModuleRelayRunOutcome.RetryLater, $"RUN during a stop must report RetryLater, got {during.Outcome}");
        Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Stopping, "the phase must stay Stopping");
        Check(harness.Factory.CreateCount == 1, "a retried RUN must not create a generation");

        generation.DisposeBlock.Set();
        WaitForPhase(harness.Session, ModuleRelayPhase.Stopped);
    }

    private static void RunSucceedsAfterStopCompletes()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        var first = new FakeGeneration { DisposeBlock = new ManualResetEventSlim(false) };
        var second = new FakeGeneration();
        harness.EnqueueGeneration(first);
        harness.EnqueueGeneration(second);

        Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "the first RUN must start");
        Check(harness.Session.RequestStop("stop before the recovery"), "the stop must be accepted");
        first.DisposeBlock.Set();

        // The gate is released by the background stop task after disposal, so
        // poll instead of assuming an exact ordering between the completion
        // signal and the semaphore release.
        var deadline = DateTime.UtcNow.AddSeconds(5);
        ModuleRelayRunResult recovered = default;
        var started = false;
        while (DateTime.UtcNow < deadline)
        {
            recovered = harness.Session.Run(harness.Options, harness.Log);
            if (recovered.Outcome == ModuleRelayRunOutcome.Started)
            {
                started = true;
                break;
            }

            if (recovered.Outcome != ModuleRelayRunOutcome.RetryLater)
            {
                break;
            }

            Thread.Sleep(20);
        }

        Check(started, $"RUN must succeed once the stop finished, got {recovered.Outcome}. {recovered.Detail}");
        Check(first.DisposeCount == 1, $"the stopped generation must be disposed once, got {first.DisposeCount}");
        Check(second.StartCount == 1, $"the recovered generation must be started once, got {second.StartCount}");
        Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Running, "the recovered session must be running");
    }

    private static void ObserveHealthFaultsGeneration()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        using var harness = new Harness(identity, authorizer);
        var generation = new FakeGeneration();
        harness.EnqueueGeneration(generation);

        Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "RUN must start");

        var fault = new InvalidOperationException("simulated router failure");
        generation.IsHealthy = false;
        generation.Fault = fault;

        var watch = System.Diagnostics.Stopwatch.StartNew();
        harness.Session.ObserveHealth();
        watch.Stop();
        Check(watch.ElapsedMilliseconds < 500, $"ObserveHealth must not block, took {watch.ElapsedMilliseconds} ms");

        WaitForPhase(harness.Session, ModuleRelayPhase.Faulted);
        var snapshot = harness.Session.Snapshot();
        Check(ReferenceEquals(snapshot.Fault, fault), "the reported fault must be the engine fault");

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline && generation.DisposeCount == 0)
        {
            Thread.Sleep(20);
        }

        Check(generation.DisposeCount == 1, $"the faulted generation must be disposed once, got {generation.DisposeCount}");
    }

    private static void SessionDisposeIsIdempotent()
    {
        var identity = NewIdentity();
        var authorizer = new ModuleSessionAuthorizer(identity, TimeProvider.System);
        var harness = new Harness(identity, authorizer);
        try
        {
            var generation = new FakeGeneration();
            harness.EnqueueGeneration(generation);
            Check(harness.Session.Run(harness.Options, harness.Log).Outcome == ModuleRelayRunOutcome.Started, "RUN must start");

            harness.Session.Dispose();
            harness.Session.Dispose();

            Check(generation.DisposeCount == 1, $"dispose must run once, got {generation.DisposeCount}");
            Check(harness.Session.Snapshot().Phase == ModuleRelayPhase.Stopped, "a disposed session must report stopped");
        }
        finally
        {
            harness.Dispose();
        }
    }

    // ----- logging --------------------------------------------------------

    private static void LogRouterRateLimitsInfo()
    {
        var events = new FakeEventSink();
        using var router = new ModuleLogRouter(events);
        router.UseLogFile(NewLogPath());

        router.Info("first info");
        router.Info("second info");

        Check(events.Count("log") == 1, $"routine info must be rate limited, forwarded {events.Count("log")}");

        router.Warning("a warning");
        router.Error("an error");

        Check(events.Count("warning") == 1, "warnings must be forwarded immediately");
        Check(events.Count("error") == 1, "errors must be forwarded immediately");
    }

    private static void LogRouterAbsorbsSinkFailure()
    {
        using var router = new ModuleLogRouter(new ThrowingEventSink());
        router.UseLogFile(NewLogPath());

        var threw = false;
        try
        {
            router.Info("info");
            router.Warning("warning");
            router.Error("error");
        }
        catch (Exception ex)
        {
            threw = true;
            Console.Error.WriteLine($"    unexpected: {ex}");
        }

        Check(!threw, "a failing event sink must not escape into relay control flow");
    }

    // ----- helpers --------------------------------------------------------

    private const nint SenderWindow = 0x1001;
    private const nint ReplyWindow = 0x2001;
    private const int SenderProcessId = 4242;

    private static FakeSenderIdentity NewIdentity()
    {
        var identity = new FakeSenderIdentity();
        identity.WindowPids[SenderWindow] = SenderProcessId;
        identity.WindowPids[ReplyWindow] = SenderProcessId;
        identity.LiveWindows.Add(SenderWindow);
        identity.LiveWindows.Add(ReplyWindow);
        identity.Names[SenderProcessId] = "TrafficTest.exe";
        identity.LiveProcesses.Add(SenderProcessId);
        identity.SameSession.Add(SenderProcessId);
        return identity;
    }

    private static string Attach(string token)
    {
        return ModuleMessageProtocol.BuildCommand("ATTACH", sessionToken: token, replyHwnd: ReplyWindow);
    }

    private static string NewLogPath()
    {
        return Path.Combine(_workDirectory, $"module-{Guid.NewGuid():N}.log");
    }

    private static void WaitForPhase(ModuleRelaySession session, ModuleRelayPhase expected)
    {
        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (DateTime.UtcNow < deadline)
        {
            if (session.Snapshot().Phase == expected)
            {
                return;
            }

            Thread.Sleep(10);
        }
    }

    private static void TryDeleteDirectory(string directory)
    {
        try
        {
            if (Directory.Exists(directory))
            {
                Directory.Delete(directory, recursive: true);
            }
        }
        catch
        {
            // A still-open log sink keeps the directory alive; the temp folder
            // is reclaimed by the operating system.
        }
    }

    private sealed class Harness : IDisposable
    {
        private readonly ModuleRelaySession _session;

        public Harness(FakeSenderIdentity identity, ModuleSessionAuthorizer authorizer)
        {
            Identity = identity;
            Authorizer = authorizer;
            Events = new FakeEventSink();
            Factory = new FakeFactory();
            Session = _session = new ModuleRelaySession(Factory, new ListDiagnostics(), Events);
            Log = new ModuleLogRouter(Events);
            Log.UseLogFile(LogPath);
            Dispatcher = new ModuleCommandDispatcher(authorizer, _session, Log, Events);
            ConfigPath = Path.Combine(_workDirectory, $"config-{Guid.NewGuid():N}.json");
            File.WriteAllText(
                ConfigPath,
                JsonSerializer.Serialize(new { coreProcessName = "TrafficTest.exe", apps = Array.Empty<string>() }));
            Check(
                ModuleRunOptions.TryCreate(
                    new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
                    {
                        ["configPath"] = ConfigPath,
                        ["logPath"] = LogPath
                    },
                    out var options,
                    out var error),
                $"RUN options must be constructible: {error}");
            Options = options;
        }

        public FakeSenderIdentity Identity { get; }

        public ModuleSessionAuthorizer Authorizer { get; }

        public FakeEventSink Events { get; }

        public FakeFactory Factory { get; }

        public ModuleRelaySession Session { get; }

        public ModuleLogRouter Log { get; }

        public ModuleCommandDispatcher Dispatcher { get; }

        public string ConfigPath { get; }

        public string LogPath { get; } = NewLogPath();

        public ModuleRunOptions Options { get; }

        public void EnqueueGeneration(IModuleRelayGeneration generation)
        {
            Factory.Enqueue(generation);
        }

        public void Dispose()
        {
            _session.Dispose();
            Log.Dispose();
        }
    }

    private sealed class FakeSenderIdentity : IModuleSenderIdentity
    {
        public Dictionary<nint, int> WindowPids { get; } = [];

        public HashSet<nint> LiveWindows { get; } = [];

        public Dictionary<int, string> Names { get; } = [];

        public HashSet<int> LiveProcesses { get; } = [];

        public HashSet<int> SameSession { get; } = [];

        public int GetProcessId(nint window)
        {
            return WindowPids.TryGetValue(window, out var processId) ? processId : 0;
        }

        public bool IsWindowAlive(nint window)
        {
            return LiveWindows.Contains(window);
        }

        public bool IsProcessAlive(int processId)
        {
            return LiveProcesses.Contains(processId);
        }

        public string? GetProcessName(int processId)
        {
            return Names.TryGetValue(processId, out var name) ? name : null;
        }

        public bool IsSameSession(int processId)
        {
            return SameSession.Contains(processId);
        }
    }

    private sealed class FakeEventSink : IModuleEventSink
    {
        private readonly List<(string Name, string Text, bool? Running, int? ProcessId)> _events = [];
        private readonly object _sync = new();

        public void Send(string eventName, string text, bool? running, int? processId)
        {
            lock (_sync)
            {
                _events.Add((eventName, text, running, processId));
            }
        }

        public IReadOnlyList<(string Name, string Text, bool? Running, int? ProcessId)> Snapshot()
        {
            lock (_sync)
            {
                return _events.ToArray();
            }
        }

        public bool Any(Func<(string Name, string Text, bool? Running, int? ProcessId), bool> predicate)
        {
            lock (_sync)
            {
                return _events.Any(predicate);
            }
        }

        public bool Has(string eventName)
        {
            return Any(e => e.Name == eventName);
        }

        public int Count(string eventName)
        {
            return Snapshot().Count(e => e.Name == eventName);
        }

        public void Clear()
        {
            lock (_sync)
            {
                _events.Clear();
            }
        }
    }

    private sealed class ThrowingEventSink : IModuleEventSink
    {
        public void Send(string eventName, string text, bool? running, int? processId)
        {
            throw new InvalidOperationException("simulated transport failure");
        }
    }

    private sealed class ListDiagnostics : IModuleRelayDiagnostics
    {
        public List<string> Infos { get; } = [];

        public List<string> Warnings { get; } = [];

        public List<string> Errors { get; } = [];

        public void Info(string message)
        {
            Infos.Add(message);
        }

        public void Warning(string message)
        {
            Warnings.Add(message);
        }

        public void Error(string message)
        {
            Errors.Add(message);
        }
    }

    private sealed class FakeFactory : IModuleRelayFactory
    {
        private readonly Queue<IModuleRelayGeneration> _pending = new();

        public int CreateCount { get; private set; }

        public void Enqueue(IModuleRelayGeneration generation)
        {
            _pending.Enqueue(generation);
        }

        public IModuleRelayGeneration Create(
            ModuleRunOptions options,
            AppConfiguration configuration,
            IModuleRelayDiagnostics diagnostics)
        {
            CreateCount++;
            if (_pending.Count == 0)
            {
                throw new InvalidOperationException("The self test did not queue another relay generation.");
            }

            return _pending.Dequeue();
        }
    }

    private sealed class FakeGeneration : IModuleRelayGeneration
    {
        private int _startCount;
        private int _disposeCount;

        public Exception? Fault { get; set; }

        public bool IsHealthy { get; set; } = true;

        public Exception? StartException { get; set; }

        public ManualResetEventSlim? DisposeBlock { get; set; }

        public bool ReloadResult { get; set; } = true;

        public int ReloadCount { get; private set; }

        public int StartCount => Volatile.Read(ref _startCount);

        public int DisposeCount => Volatile.Read(ref _disposeCount);

        public void Start()
        {
            Interlocked.Increment(ref _startCount);
            if (StartException is { } failure)
            {
                throw failure;
            }
        }

        public bool Reload(AppConfiguration configuration)
        {
            ReloadCount++;
            return ReloadResult;
        }

        public void Dispose()
        {
            Interlocked.Increment(ref _disposeCount);
            DisposeBlock?.Wait();
        }
    }
}
