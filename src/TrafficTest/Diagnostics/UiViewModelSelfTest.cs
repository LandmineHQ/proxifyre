using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Driver-free coverage for the console view models. Everything here runs on a
/// plain console thread: no WinDivert handle, no Administrator rights, no WPF
/// dispatcher and no network. It verifies the relay state machine, the
/// connection store adapters and the log projection against the real types the
/// UI uses, so a break in those contracts fails the self test rather than only
/// the packaged UI.
/// </summary>
internal static class UiViewModelSelfTest
{
    public static async Task<int> RunAsync()
    {
        var failures = 0;

        failures += await RelayStartSucceedsAsync().ConfigureAwait(false);
        failures += await RelayReentrancyIsRejectedAsync().ConfigureAwait(false);
        failures += await RelayCancelWindowAsync().ConfigureAwait(false);
        failures += await RelayCancelAfterCommitIsRefusedAsync().ConfigureAwait(false);
        failures += await RelayFaultKeepsDetailAsync().ConfigureAwait(false);
        failures += await RelayStopSucceedsAsync().ConfigureAwait(false);
        failures += await RelayStopWithoutModuleEventStaysStoppingAsync().ConfigureAwait(false);
        failures += await RelayStopFailureFaultsAsync().ConfigureAwait(false);
        failures += await RelayRunningReentryAndLateOutcomeAsync().ConfigureAwait(false);
        failures += await RelayUnknownResolvesOnRealStoppedAsync().ConfigureAwait(false);
        failures += RelayUnwiredHandlersStayDisabled();
        failures += ConnectionStoreApplyFull();
        failures += ConnectionStoreUpsertAndRemove();
        failures += ConnectionStoreEpochRestart();
        failures += ConnectionStoreStaleness();
        failures += ConnectionStoreSummaryOnly();
        failures += ConnectionStoreRejectsLateSummary();
        failures += ConnectionStoreSummaryEpochRestart();
        failures += ConnectionStoreSummaryOnlyStaleness();
        failures += ConnectionStoreClearResetsSummary();
        failures += TrafficSummaryViewModelSharesStore();
        failures += ConnectionRowPresentation();
        failures += ConnectionsViewModelFiltering();
        failures += LogProjectionParsing();
        failures += LogFiltering();
        failures += OverviewAlerts();

        Console.WriteLine();
        if (failures == 0)
        {
            Console.WriteLine("PASS: UI view model self-test completed with no failures.");
            return 0;
        }

        Console.Error.WriteLine($"FAIL: {failures} UI view model check(s) failed.");
        return 1;
    }

    private static async Task<int> RelayStartSucceedsAsync()
    {
        const string name = "relay start reaches Running";
        var relay = new RelayControlViewModel();
        var phases = new List<RelayStartPhase>();
        await relay.StartAsync((token, progress) =>
        {
            progress.Report(RelayStartPhase.Validating);
            progress.Report(RelayStartPhase.Injecting);
            progress.Report(RelayStartPhase.Starting);
            phases.AddRange([RelayStartPhase.Validating, RelayStartPhase.Injecting, RelayStartPhase.Starting]);
            return Task.FromResult(RelayStartOutcome.Started());
        }).ConfigureAwait(false);

        return Check(
            name,
            relay.State == RelayState.Running
                && relay.StateText == "运行中"
                && relay.StateTone == "running"
                && !relay.IsBusy
                && !relay.CanCancel
                && phases.Count == 3,
            $"state={relay.State} text={relay.StateText} busy={relay.IsBusy} canCancel={relay.CanCancel} phases={phases.Count}");
    }

    private static async Task<int> RelayReentrancyIsRejectedAsync()
    {
        const string name = "second StartAsync returns without invoking the delegate";
        var relay = new RelayControlViewModel();
        var gate = new TaskCompletionSource();
        var invocations = 0;

        var first = relay.StartAsync(async (token, progress) =>
        {
            Interlocked.Increment(ref invocations);
            progress.Report(RelayStartPhase.Validating);
            await gate.Task.ConfigureAwait(false);
            return RelayStartOutcome.Started();
        });

        // Second call must return immediately and must not run the delegate.
        var second = relay.StartAsync((token, progress) =>
        {
            Interlocked.Increment(ref invocations);
            return Task.FromResult(RelayStartOutcome.Started());
        });
        await second.ConfigureAwait(false);

        var reentrantRejected = invocations == 1 && relay.IsBusy;

        gate.SetResult();
        await first.ConfigureAwait(false);

        return Check(
            name,
            reentrantRejected && invocations == 1 && relay.State == RelayState.Running,
            $"invocations={invocations} reentrantRejected={reentrantRejected} state={relay.State}");
    }

    private static async Task<int> RelayCancelWindowAsync()
    {
        const string name = "cancellation is accepted in Validating/Injecting";
        var relay = new RelayControlViewModel();
        var cancelAccepted = false;

        var task = relay.StartAsync(async (token, progress) =>
        {
            progress.Report(RelayStartPhase.Injecting);
            // Wait for the observer to ask for cancellation at this phase.
            for (var i = 0; i < 100 && !token.IsCancellationRequested; i++)
            {
                await Task.Delay(10).ConfigureAwait(false);
            }

            token.ThrowIfCancellationRequested();
            return RelayStartOutcome.Started();
        });

        for (var i = 0; i < 100 && !relay.CanCancel; i++)
        {
            await Task.Delay(10).ConfigureAwait(false);
        }

        if (relay.CanCancel)
        {
            cancelAccepted = relay.RequestCancellation();
        }

        await task.ConfigureAwait(false);

        return Check(
            name,
            cancelAccepted
                && relay.State == RelayState.Canceled
                && !relay.IsBusy
                && relay.StateText == "已取消",
            $"accepted={cancelAccepted} state={relay.State} busy={relay.IsBusy}");
    }

    private static async Task<int> RelayCancelAfterCommitIsRefusedAsync()
    {
        const string name = "cancellation is refused once Starting/Running";
        var relay = new RelayControlViewModel();
        var gate = new TaskCompletionSource();
        var refusal = false;

        var task = relay.StartAsync(async (token, progress) =>
        {
            progress.Report(RelayStartPhase.Starting);
            await gate.Task.ConfigureAwait(false);
            return RelayStartOutcome.Started();
        });

        for (var i = 0; i < 100 && relay.State != RelayState.Starting; i++)
        {
            await Task.Delay(10).ConfigureAwait(false);
        }

        var canCancelAtStarting = relay.CanCancel;
        refusal = !relay.RequestCancellation();
        var logged = relay.Messages.Any(line => line.Contains("不可取消", StringComparison.Ordinal));

        gate.SetResult();
        await task.ConfigureAwait(false);

        return Check(
            name,
            !canCancelAtStarting
                && refusal
                && logged
                && relay.State == RelayState.Running,
            $"canCancelAtStarting={canCancelAtStarting} refused={refusal} logged={logged} state={relay.State}");
    }

    private static async Task<int> RelayFaultKeepsDetailAsync()
    {
        const string name = "Faulted keeps summary and full detail";
        var relay = new RelayControlViewModel();
        var thrown = new InvalidOperationException("注入失败：WH_GETMESSAGE 未触发");

        await relay.StartAsync((token, progress) =>
        {
            progress.Report(RelayStartPhase.Injecting);
            throw thrown;
        }).ConfigureAwait(false);

        return Check(
            name,
            relay.State == RelayState.Faulted
                && relay.HasError
                && relay.ErrorSummary == thrown.Message
                && relay.ErrorDetail.Contains(nameof(InvalidOperationException), StringComparison.Ordinal)
                && relay.FaultedAt is not null
                && !relay.IsBusy
                && relay.StateTone == "error",
            $"state={relay.State} summary='{relay.ErrorSummary}' hasDetail={relay.HasErrorDetail}");
    }

    private static async Task<int> RelayStopSucceedsAsync()
    {
        // The host stop delegate returns only after the module's stopped event,
        // which arrives through NotifyModuleStopped. The state machine must not
        // report Idle on delegate return alone, because that would claim a stop
        // the module never confirmed.
        const string name = "StopAsync waits for the module stopped event, then reaches Idle";
        var relay = new RelayControlViewModel();
        await relay.StartAsync((token, progress) => Task.FromResult(RelayStartOutcome.Started()))
            .ConfigureAwait(false);

        var stopped = false;
        await relay.StopAsync(() =>
        {
            stopped = true;
            return Task.CompletedTask;
        }).ConfigureAwait(false);

        var waitingForModule = relay.State == RelayState.Stopping
            && !relay.IsBusy
            && !relay.CanStop
            && !relay.CanStart;

        relay.NotifyModuleStopped("stop confirmed");

        return Check(
            name,
            stopped
                && waitingForModule
                && relay.State == RelayState.Idle
                && relay.StateText == "未运行"
                && !relay.IsBusy
                && !relay.CanStop,
            $"stopped={stopped} waitingForModule={waitingForModule} state={relay.State} busy={relay.IsBusy}");
    }

    private static async Task<int> RelayStopWithoutModuleEventStaysStoppingAsync()
    {
        const string name = "StopAsync without a module event keeps Stopping instead of claiming Idle";
        var relay = new RelayControlViewModel();
        await relay.StartAsync((token, progress) => Task.FromResult(RelayStartOutcome.Started()))
            .ConfigureAwait(false);

        await relay.StopAsync(() => Task.CompletedTask).ConfigureAwait(false);

        return Check(
            name,
            relay.State == RelayState.Stopping
                && relay.StateText == "正在停止"
                && !relay.HasError
                && relay.Messages.Any(line => line.Contains("等待模组", StringComparison.Ordinal)),
            $"state={relay.State} error={relay.ErrorSummary}");
    }

    private static async Task<int> RelayStopFailureFaultsAsync()
    {
        const string name = "StopAsync failure transitions to Faulted";
        var relay = new RelayControlViewModel();
        await relay.StartAsync((token, progress) => Task.FromResult(RelayStartOutcome.Started()))
            .ConfigureAwait(false);

        await relay.StopAsync(() => throw new IOException("STOP 命令超时")).ConfigureAwait(false);

        return Check(
            name,
            relay.State == RelayState.Faulted
                && relay.ErrorSummary.Contains("STOP", StringComparison.Ordinal)
                && !relay.IsBusy,
            $"state={relay.State} summary='{relay.ErrorSummary}'");
    }

    private static async Task<int> RelayRunningReentryAndLateOutcomeAsync()
    {
        const string name = "Running is idempotent, refuses restart, and survives a late Started";
        var relay = new RelayControlViewModel();
        var startCalls = 0;

        relay.SetHandlers(
            (token, progress) =>
            {
                startCalls++;
                return Task.FromResult(RelayStartOutcome.Started());
            },
            () => Task.CompletedTask);

        relay.NotifyModuleRunning(4321);
        var firstRunning = relay.State == RelayState.Running && relay.CanStop;

        // A repeated running snapshot (periodic status, ATTACH replay) must be
        // idempotent: no state transition, no transcript noise, no fault reset.
        var stateRaises = 0;
        relay.PropertyChanged += (_, args) =>
        {
            if (args.PropertyName == nameof(RelayControlViewModel.State))
            {
                stateRaises++;
            }
        };
        relay.NotifyModuleRunning(4321);
        var repeatedIsSilent = stateRaises == 0 && relay.State == RelayState.Running;

        // Running already owns the transition: a start request must not reach
        // the delegate and must not move the state back to Validating.
        await relay.StartRegisteredAsync().ConfigureAwait(false);
        var restartRefused = startCalls == 0 && relay.State == RelayState.Running;

        relay.NotifyModuleStopped("idle again");
        var idleAfterStop = relay.State == RelayState.Idle;

        // stopped can arrive while the RUN command is still in flight. That
        // terminal event is authoritative, so the late Started must not revive
        // Running and must not clear the confirmed stop.
        var gate = new TaskCompletionSource();
        var pending = relay.StartAsync(async (token, progress) =>
        {
            progress.Report(RelayStartPhase.Starting);
            await gate.Task.ConfigureAwait(false);
            return RelayStartOutcome.Started();
        });

        for (var i = 0; i < 100 && relay.State != RelayState.Starting; i++)
        {
            await Task.Delay(10).ConfigureAwait(false);
        }

        relay.NotifyModuleStopped("stopped before RUN returned");
        gate.SetResult();
        await pending.ConfigureAwait(false);

        return Check(
            name,
            firstRunning
                && repeatedIsSilent
                && restartRefused
                && idleAfterStop
                && relay.State == RelayState.Idle
                && !relay.HasError,
            $"firstRunning={firstRunning} repeatedIsSilent={repeatedIsSilent} restartRefused={restartRefused} "
                + $"idleAfterStop={idleAfterStop} state={relay.State} error='{relay.ErrorSummary}'");
    }

    private static async Task<int> RelayUnknownResolvesOnRealStoppedAsync()
    {
        const string name = "an unknown RUN outcome stays Faulted until a real stopped event";
        var relay = new RelayControlViewModel();
        relay.SetHandlers(
            (token, progress) => Task.FromResult(RelayStartOutcome.Unknown("RUN 结果未知", "timeout=1460")),
            () => Task.CompletedTask);

        await relay.StartRegisteredAsync().ConfigureAwait(false);

        // An unconfirmed RUN is neither success nor a clean failure: it must
        // stay Faulted with the timeout detail and stay stoppable, otherwise the
        // user has no way out of the unknown state.
        var faultedWithDetail = relay.State == RelayState.Faulted
            && relay.HasError
            && relay.ErrorDetail == "timeout=1460"
            && relay.CanStop
            && relay.CanStart;

        await relay.StopAsync(() =>
        {
            relay.NotifyModuleStopped("module confirmed stop");
            return Task.CompletedTask;
        }).ConfigureAwait(false);

        return Check(
            name,
            faultedWithDetail
                && relay.State == RelayState.Idle
                && !relay.HasError
                && !relay.IsBusy
                && relay.CanStart,
            $"faultedWithDetail={faultedWithDetail} state={relay.State} summary='{relay.ErrorSummary}'");
    }

    private static int RelayUnwiredHandlersStayDisabled()
    {
        const string name = "start/stop stay disabled until the host wires handlers";
        var relay = new RelayControlViewModel();
        var beforeWired = !relay.CanStart && !relay.CanStop && relay.HasStartHandler == false;

        relay.SetHandlers(
            (token, progress) => Task.FromResult(RelayStartOutcome.Started()),
            () => Task.CompletedTask);
        var afterWired = relay.CanStart && !relay.CanStop && relay.HasStartHandler && relay.HasStopHandler;

        return Check(
            name,
            beforeWired && afterWired,
            $"beforeWired={beforeWired} afterWired={afterWired}");
    }

    private static int ConnectionStoreApplyFull()
    {
        const string name = "store ApplyFull adds rows and replaces the set";
        var store = new ConnectionTelemetryStore();
        var first = BuildSnapshot(1, 100, ConnectionTransport.Tcp);
        var second = BuildSnapshot(2, 101, ConnectionTransport.Udp);

        store.ApplyFull([first, second], epoch: 7);
        var afterFirst = store.Count == 2 && store.LiveCount == 2 && store.Epoch == 7;

        var third = BuildSnapshot(3, 102, ConnectionTransport.Tcp);
        store.ApplyFull([third], epoch: 7);
        var afterSecond = store.Count == 1 && store.Rows[0].Id == 3;

        return Check(
            name,
            afterFirst && afterSecond,
            $"afterFirst={afterFirst} afterSecond={afterSecond} count={store.Count}");
    }

    private static int ConnectionStoreUpsertAndRemove()
    {
        const string name = "store upsert updates in place and removes by id";
        var store = new ConnectionTelemetryStore();
        store.ApplyFull([BuildSnapshot(1, 100, ConnectionTransport.Tcp)], epoch: 3);
        var original = store.Rows[0];

        var updated = BuildSnapshot(1, 4096, ConnectionTransport.Tcp) with { State = ConnectionState.Established };
        store.ApplyUpsert([updated], [], epoch: 3);

        var sameInstance = ReferenceEquals(original, store.Rows[0]);
        var bytesUpdated = store.Rows[0].Snapshot.UploadBytes == 4096
            && store.Rows[0].StateText == "Established";

        store.ApplyRemove([1], epoch: 3);
        var removed = store.Count == 0;

        return Check(
            name,
            sameInstance && bytesUpdated && removed,
            $"sameInstance={sameInstance} bytesUpdated={bytesUpdated} removed={removed}");
    }

    private static int ConnectionStoreEpochRestart()
    {
        const string name = "store drops stale epochs and clears on a new epoch";
        var store = new ConnectionTelemetryStore();
        store.ApplyFull([BuildSnapshot(1, 10, ConnectionTransport.Tcp)], epoch: 5);
        store.ApplyFull([BuildSnapshot(2, 10, ConnectionTransport.Tcp)], epoch: 4);
        var staleIgnored = store.Count == 1 && store.Rows[0].Id == 1 && store.Epoch == 5;

        store.ApplyFull([BuildSnapshot(9, 10, ConnectionTransport.Tcp)], epoch: 6);
        var newEpochCleared = store.Count == 1 && store.Rows[0].Id == 9 && store.Epoch == 6;

        return Check(
            name,
            staleIgnored && newEpochCleared,
            $"staleIgnored={staleIgnored} newEpochCleared={newEpochCleared}");
    }

    private static int ConnectionStoreStaleness()
    {
        const string name = "store reports an empty store as not stale";
        var store = new ConnectionTelemetryStore();
        var emptyNotStale = !store.RefreshStaleness() && !store.IsStale;

        store.ApplyFull([BuildSnapshot(1, 1, ConnectionTransport.Tcp)], epoch: 1);
        var freshNotStale = !store.RefreshStaleness();

        return Check(
            name,
            emptyNotStale && freshNotStale,
            $"emptyNotStale={emptyNotStale} freshNotStale={freshNotStale}");
    }

    private static int ConnectionStoreSummaryOnly()
    {
        const string name = "summary without rows drives every traffic projection";
        var now = DateTimeOffset.UnixEpoch;
        var store = new ConnectionTelemetryStore(clock: () => now);
        var relay = new RelayControlViewModel();
        var overview = new SessionOverviewViewModel(relay, store);
        var connections = new ConnectionsViewModel(store);
        var traffic = new TrafficSummaryViewModel(store);

        var emptyIsHonest = !store.HasSummary
            && overview.UploadText == "等待遥测"
            && connections.SummaryText == "尚未收到连接遥测。"
            && !traffic.HasSummary
            && !store.IsStale;

        var snapshot = new TrafficSnapshot(4096, 8192, 1024, 2048, 4096, 8192, 1024, 2048, 0, 0, 0, 0);
        store.ApplySummary(new TrafficSummaryMessage(snapshot, RelayEpoch: 7, Sequence: 1, ConnectionCount: 0));

        var summaryIsShown = store.HasSummary
            && store.Count == 0
            && store.Epoch == 7
            && overview.ConnectionText == "已收到遥测 · 当前无连接记录"
            && overview.UploadText == $"{ByteFormat.FormatRate(1024)} · {ByteFormat.Format(4096)}"
            && connections.SummaryText.Contains(ByteFormat.FormatRate(2048), StringComparison.Ordinal)
            && connections.SummaryText.Contains("当前无连接记录", StringComparison.Ordinal)
            && traffic.UploadText.Contains(ByteFormat.FormatRate(1024), StringComparison.Ordinal)
            && traffic.DownloadText.Contains(ByteFormat.FormatRate(2048), StringComparison.Ordinal)
            && traffic.TooltipText.Contains("TCP", StringComparison.Ordinal);

        return Check(
            name,
            emptyIsHonest && summaryIsShown,
            $"emptyIsHonest={emptyIsHonest} summaryIsShown={summaryIsShown} overview='{overview.UploadText}' summary='{connections.SummaryText}'");
    }

    private static int ConnectionStoreRejectsLateSummary()
    {
        const string name = "a late summary sequence is rejected without refreshing freshness";
        var now = DateTimeOffset.UnixEpoch;
        var store = new ConnectionTelemetryStore(clock: () => now);
        store.ApplySummary(new TrafficSnapshot(500, 0, 0, 0), epoch: 7, sequence: 5);
        var firstUpdate = store.LastUpdateAt;

        now = now.AddSeconds(2);
        store.ApplySummary(new TrafficSnapshot(100, 0, 0, 0), epoch: 7, sequence: 4);
        var rejected = store.Summary.UploadBytes == 500 && store.LastUpdateAt == firstUpdate;

        store.ApplySummary(new TrafficSnapshot(600, 0, 0, 0), epoch: 7, sequence: 6);
        var accepted = store.Summary.UploadBytes == 600 && store.LastUpdateAt == now;

        return Check(
            name,
            rejected && accepted,
            $"rejected={rejected} accepted={accepted} upload={store.Summary.UploadBytes} lastUpdate={store.LastUpdateAt:O}");
    }

    private static int ConnectionStoreSummaryEpochRestart()
    {
        const string name = "a newer epoch clears rows and late old-epoch state cannot resurrect";
        var store = new ConnectionTelemetryStore();
        store.ApplySummary(new TrafficSnapshot(700, 0, 0, 0), epoch: 7, sequence: 1);
        store.ApplyFull([BuildSnapshot(1, 700, ConnectionTransport.Tcp)], epoch: 7);
        var beforeRestart = store.Count == 1 && store.Summary.UploadBytes == 700;

        store.ApplySummary(new TrafficSnapshot(800, 0, 0, 0), epoch: 8, sequence: 1);
        var restarted = store.Epoch == 8 && store.Count == 0
            && store.Summary.UploadBytes == 800 && store.HasSummary;

        store.ApplyFull([BuildSnapshot(2, 700, ConnectionTransport.Tcp)], epoch: 7);
        store.ApplySummary(new TrafficSnapshot(900, 0, 0, 0), epoch: 7, sequence: 9);
        var lateRejected = store.Epoch == 8 && store.Count == 0 && store.Summary.UploadBytes == 800;

        return Check(
            name,
            beforeRestart && restarted && lateRejected,
            $"beforeRestart={beforeRestart} restarted={restarted} lateRejected={lateRejected} epoch={store.Epoch} count={store.Count} upload={store.Summary.UploadBytes}");
    }

    private static int ConnectionStoreSummaryOnlyStaleness()
    {
        const string name = "summary-only telemetry becomes stale and a new summary recovers";
        var now = DateTimeOffset.UnixEpoch;
        var store = new ConnectionTelemetryStore(clock: () => now);
        var emptyNotStale = !store.RefreshStaleness();

        store.ApplySummary(new TrafficSnapshot(1, 1, 1, 1), epoch: 4, sequence: 1);
        var fresh = !store.RefreshStaleness() && !store.IsStale;

        now = now.Add(ConnectionTelemetryStore.StaleAfter).AddSeconds(1);
        var stale = store.RefreshStaleness() && store.IsStale;

        store.ApplySummary(new TrafficSnapshot(2, 2, 2, 2), epoch: 4, sequence: 2);
        var recovered = !store.IsStale && store.Summary.UploadBytes == 2;

        return Check(
            name,
            emptyNotStale && fresh && stale && recovered,
            $"emptyNotStale={emptyNotStale} fresh={fresh} stale={stale} recovered={recovered}");
    }

    private static int ConnectionStoreClearResetsSummary()
    {
        const string name = "Clear removes rows, summary and freshness together";
        var store = new ConnectionTelemetryStore();
        store.ApplySummary(new TrafficSnapshot(10, 20, 1, 2), epoch: 3, sequence: 1);
        store.ApplyFull([BuildSnapshot(1, 10, ConnectionTransport.Tcp)], epoch: 3);
        var traffic = new TrafficSummaryViewModel(store);
        var overview = new SessionOverviewViewModel(new RelayControlViewModel(), store);

        store.Clear();

        var cleared = !store.HasSummary
            && store.Summary == TrafficSnapshot.Empty
            && store.Count == 0
            && store.Epoch == 0
            && store.LastUpdateAt is null
            && !store.IsStale
            && !traffic.HasSummary
            && traffic.UploadText == "↑ 等待遥测"
            && overview.ConnectionText == "尚未收到连接遥测"
            && overview.UploadText == "等待遥测";

        return Check(
            name,
            cleared,
            $"cleared={cleared} hasSummary={store.HasSummary} epoch={store.Epoch} traffic='{traffic.UploadText}'");
    }

    private static int TrafficSummaryViewModelSharesStore()
    {
        const string name = "status bar, overview and connections read one summary";
        var store = new ConnectionTelemetryStore();
        store.ApplyFull([BuildSnapshot(1, 4096, ConnectionTransport.Tcp)], epoch: 5);
        var snapshot = new TrafficSnapshot(
            UploadBytes: 4096,
            DownloadBytes: 8192,
            UploadBytesPerSecond: 2048,
            DownloadBytesPerSecond: 4096,
            TcpUploadBytes: 4096,
            TcpDownloadBytes: 8192,
            TcpUploadBytesPerSecond: 2048,
            TcpDownloadBytesPerSecond: 4096,
            UdpUploadBytes: 0,
            UdpDownloadBytes: 0,
            UdpUploadBytesPerSecond: 0,
            UdpDownloadBytesPerSecond: 0);
        store.ApplySummary(new TrafficSummaryMessage(snapshot, RelayEpoch: 5, Sequence: 1, ConnectionCount: 1));

        var traffic = new TrafficSummaryViewModel(store);
        var overview = new SessionOverviewViewModel(new RelayControlViewModel(), store);
        var connections = new ConnectionsViewModel(store);

        var shared = traffic.UploadText.Contains(ByteFormat.FormatRate(2048), StringComparison.Ordinal)
            && overview.UploadText == $"{ByteFormat.FormatRate(2048)} · {ByteFormat.Format(4096)}"
            && connections.SummaryText.Contains(ByteFormat.FormatRate(4096), StringComparison.Ordinal)
            && traffic.TooltipText.Contains(ByteFormat.FormatRate(2048), StringComparison.Ordinal);

        return Check(
            name,
            shared,
            $"traffic='{traffic.UploadText}' overview='{overview.UploadText}' connections='{connections.SummaryText}'");
    }

    private static int ConnectionRowPresentation()
    {
        const string name = "row renders UDP lease, pass reason and stats scope";
        var udp = BuildSnapshot(1, 512, ConnectionTransport.Udp) with
        {
            State = ConnectionState.Active,
            IsLease = true,
            UdpGeneration = 42,
            LastRemotePeer = "203.0.113.9:443",
            StatsScope = ConnectionStatsScope.SharedSocketAggregateUnknown
        };
        var row = new ConnectionRow(udp);

        var leaseText = row.StateText == "UDP lease";
        var generation = row.UdpGenerationText == "generation 42";
        var approximate = row.IsStatsScopeApproximate
            && row.StatsScopeText.Contains("共享 socket", StringComparison.Ordinal);

        var passed = BuildSnapshot(2, 0, ConnectionTransport.Tcp) with
        {
            Disposition = ConnectionDisposition.Passed,
            PassReason = PassReason.OwnerUnavailable
        };
        var passedRow = new ConnectionRow(passed);
        var passReasonShown = passedRow.DispositionText.Contains("无法确定所属进程", StringComparison.Ordinal);

        var closed = passedRow.IsTerminal == false;

        return Check(
            name,
            leaseText && generation && approximate && passReasonShown && closed,
            $"lease={leaseText} generation={generation} approximate={approximate} passReason={passReasonShown}");
    }

    private static int ConnectionsViewModelFiltering()
    {
        const string name = "connections filter and search project the store";
        var store = new ConnectionTelemetryStore();
        store.ApplyFull(
            [
                BuildSnapshot(1, 10, ConnectionTransport.Tcp) with
                {
                    ProcessName = "game.exe",
                    ProcessPath = @"C:\\Games\\game.exe"
                },
                BuildSnapshot(2, 10, ConnectionTransport.Udp) with
                {
                    ProcessName = "voice.exe",
                    ProcessPath = @"C:\\Voice\\voice.exe"
                },
                BuildSnapshot(3, 10, ConnectionTransport.Tcp) with
                {
                    ProcessName = "game.exe",
                    ProcessPath = @"C:\\Games\\game.exe",
                    Disposition = ConnectionDisposition.Passed,
                    PassReason = PassReason.RuleNotMatched
                }
            ],
            epoch: 2);

        var viewModel = new ConnectionsViewModel(store);
        var allCount = viewModel.View.Cast<object>().Count();

        viewModel.Filter = ConnectionFilter.Udp;
        var udpCount = viewModel.View.Cast<object>().Count();

        viewModel.Filter = ConnectionFilter.All;
        viewModel.SearchText = "voice";
        var searchCount = viewModel.View.Cast<object>().Count();

        viewModel.SearchText = string.Empty;
        viewModel.ClearClosed();
        var noClosed = viewModel.ClosedCount == 0;

        return Check(
            name,
            allCount == 3 && udpCount == 1 && searchCount == 1 && noClosed,
            $"all={allCount} udp={udpCount} search={searchCount} noClosed={noClosed}");
    }

    private static int LogProjectionParsing()
    {
        const string name = "log lines parse level, category and message";
        var bracketed = new LogLine("12:00:01  [WARN] module warning: flow handle degraded");
        var structured = new LogLine(new LogRecord(
            DateTimeOffset.Now,
            LogLevel.Error,
            LogCategories.Relay,
            "relay",
            "synthetic injection failed",
            "at ProxiFyre.Relay.TcpDirectRelay.Send()"));
        var plain = new LogLine("unstructured line");

        return Check(
            name,
            bracketed.TimestampText == "12:00:01"
                && bracketed.Level == LogLevel.Warn
                && bracketed.LevelText == "WARN"
                && bracketed.Message == "module warning: flow handle degraded"
                && structured.Level == LogLevel.Error
                && structured.Category == "relay"
                && structured.Detail is not null
                && plain.Level == LogLevel.Info
                && plain.Message == "unstructured line",
            $"bracket={bracketed.Level}/{bracketed.Message} structured={structured.Level}/{structured.Category} plain={plain.Message}");
    }

    private static int LogFiltering()
    {
        const string name = "log projection filters by level, category and text";
        var source = new System.Collections.ObjectModel.ObservableCollection<string>
        {
            "10:00:00  [INFO] loaded 3 app rule(s).",
            "10:00:01  [WARN] interface resolution fallback",
            "10:00:02  [ERROR] WinDivert handle open failed",
            "10:00:03  [TRACE] packet 1"
        };
        var logs = new LogsViewModel(source);
        var allVisible = logs.VisibleCount == 4;

        logs.SelectedLevel = logs.LevelChoices.First(choice => choice.Label == "Warn 及以上");
        var warnPlus = logs.VisibleCount == 2;

        logs.SelectedLevel = logs.LevelChoices.First(choice => choice.Label == "仅 Error");
        var errorOnly = logs.VisibleCount == 1;

        logs.SelectedLevel = logs.LevelChoices[0];
        logs.SearchText = "interfaces";
        var noMatch = logs.VisibleCount == 0;

        logs.SearchText = "fallback";
        var oneMatch = logs.VisibleCount == 1;

        logs.ClearFilters();
        var cleared = logs.VisibleCount == 4;

        source.Add("10:00:04  [WARN] another warning");
        var appended = logs.VisibleCount == 5 && logs.WarnCount == 2;

        logs.Append(LogLevel.Warn, "structured warning", LogCategories.Relay);
        var structuredAppended = logs.VisibleCount == 6 && logs.WarnCount == 3;

        var alerts = logs.GetRecentAlerts();
        var alertsAreWarnings = alerts.Count > 0
            && alerts.All(alert => alert.Level is LogLevel.Warn or LogLevel.Error);

        return Check(
            name,
            allVisible && warnPlus && errorOnly && noMatch && oneMatch && cleared
                && appended && structuredAppended && alertsAreWarnings,
            $"all={allVisible} warn+={warnPlus} errorOnly={errorOnly} noMatch={noMatch} "
            + $"oneMatch={oneMatch} cleared={cleared} appended={appended} structured={structuredAppended}");
    }

    private static int OverviewAlerts()
    {
        const string name = "overview keeps the newest warnings and errors";
        var source = new System.Collections.ObjectModel.ObservableCollection<string>
        {
            "10:00:00  [INFO] started",
            "10:00:01  [WARN] first warning",
            "10:00:02  [WARN] second warning",
            "10:00:03  [ERROR] fatal"
        };
        var logs = new LogsViewModel(source);
        var store = new ConnectionTelemetryStore();
        var relay = new RelayControlViewModel();
        var overview = new SessionOverviewViewModel(relay, store);

        overview.SetAlerts(logs.GetRecentAlerts());
        var count = overview.Alerts.Count;
        var summary = overview.AlertSummary;
        var ruleText = overview.RuleText;

        overview.SetRuleCounts(enabledCount: 2, totalCount: 3);
        var rulesUpdated = overview.RuleText.Contains("2", StringComparison.Ordinal)
            && overview.RuleText.Contains("3", StringComparison.Ordinal);

        overview.SetLicenseKey("ABCD1234EFGH5678");
        var masked = overview.LicenseKeyDisplay != "ABCD1234EFGH5678"
            && overview.LicenseKeyDisplay.Contains('…');

        return Check(
            name,
            count == 3
                && summary.Contains("WARN", StringComparison.Ordinal)
                && rulesUpdated
                && masked
                && ruleText.Length > 0,
            $"alerts={count} summary='{summary}' rulesUpdated={rulesUpdated} masked={masked}");
    }

    private static ConnectionSnapshot BuildSnapshot(long id, long uploadBytes, ConnectionTransport transport)
    {
        var now = DateTimeOffset.Now;
        return new ConnectionSnapshot(
            Id: id,
            RelayEpoch: 1,
            Transport: transport,
            Disposition: ConnectionDisposition.Relayed,
            State: transport == ConnectionTransport.Udp ? ConnectionState.Active : ConnectionState.Established,
            ProcessId: 4242,
            ProcessName: "game.exe",
            ProcessPath: @"C:\Games\game.exe",
            MatchedPattern: @"C:\Games\game.exe",
            ClientAddress: "10.0.0.5",
            ClientPort: 51000,
            RemoteAddress: "203.0.113.1",
            RemotePort: 443,
            InterfaceIndex: 12,
            UdpGeneration: transport == ConnectionTransport.Udp ? 1 : 0,
            CreatedAt: now.AddMinutes(-1),
            LastActivityAt: now,
            UploadBytes: uploadBytes,
            DownloadBytes: uploadBytes * 2,
            UploadPackets: 4,
            DownloadPackets: 8,
            IsLease: transport == ConnectionTransport.Udp);
    }

    private static int Check(string name, bool passed, string detail)
    {
        if (passed)
        {
            Console.WriteLine($"  PASS  {name}");
            return 0;
        }

        Console.Error.WriteLine($"  FAIL  {name}");
        Console.Error.WriteLine($"        {detail}");
        return 1;
    }
}
