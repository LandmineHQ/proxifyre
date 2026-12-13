using System.Collections.ObjectModel;

namespace ProxiFyre;

/// <summary>
/// Ordered phases reported by the host start delegate. The order is
/// meaningful: cancellation is only legal before <see cref="RelayStartPhase.Starting"/>
/// because that is the point where the injected module receives RUN and the
/// brokered WinDivert handles may already have been consumed.
/// </summary>
internal enum RelayStartPhase
{
    Validating = 0,
    Injecting = 1,
    Starting = 2,
    Running = 3
}

internal enum RelayStartOutcomeKind
{
    Started,
    Canceled,
    Failed,
    /// <summary>RUN may have consumed brokered handles, but no terminal module event was observed.</summary>
    Unknown
}

/// <summary>
/// Result of a start attempt. <see cref="Message"/> is user-facing and
/// <see cref="Detail"/> keeps the full exception text for the diagnostics pane.
/// </summary>
internal sealed record RelayStartOutcome(
    RelayStartOutcomeKind Kind,
    string? Message = null,
    string? Detail = null)
{
    public static RelayStartOutcome Started() => new(RelayStartOutcomeKind.Started);

    public static RelayStartOutcome Canceled(string? message = null) =>
        new(RelayStartOutcomeKind.Canceled, message);

    public static RelayStartOutcome Failed(string message, string? detail = null) =>
        new(RelayStartOutcomeKind.Failed, message, detail);

    public static RelayStartOutcome Unknown(string message, string? detail = null) =>
        new(RelayStartOutcomeKind.Unknown, message, detail);
}

internal enum RelayState
{
    Idle,
    Validating,
    Injecting,
    Starting,
    Running,
    Stopping,
    Faulted,
    Canceled
}

/// <summary>
/// Single owner of the relay lifecycle state shown in the UI. The real start
/// and stop work stays in the host window; this type only enforces the state
/// machine, rejects re-entrant calls, and exposes the narrow cancellation
/// window that exists before the module receives RUN.
///
/// All transitions happen under <see cref="_gate"/>, and property change
/// notifications are marshalled back to the UI dispatcher so a background
/// <c>IProgress</c> callback cannot touch bound state off-thread.
/// </summary>
internal sealed class RelayControlViewModel : ObservableObject
{
    private const int MaxMessages = 200;

    private readonly object _gate = new();
    private readonly Action<Action> _dispatch;
    private readonly ObservableCollection<string> _messages = [];

    private RelayState _state = RelayState.Idle;
    private bool _isBusy;
    private bool _canCancel;
    private bool _hasStartHandler;
    private bool _hasStopHandler;
    private bool _stopping;
    private bool _hasTerminalModuleEvent;
    private CancellationTokenSource? _cancellation;
    private Func<CancellationToken, IProgress<RelayStartPhase>, Task<RelayStartOutcome>>? _startHandler;
    private Func<Task>? _stopHandler;
    private string _errorSummary = string.Empty;
    private string _errorDetail = string.Empty;
    private DateTimeOffset? _faultedAt;

    /// <param name="dispatch">
    /// Marshals an action onto the UI thread. A null value means "already on
    /// the UI thread", which is what the driver-free self test passes.
    /// </param>
    public RelayControlViewModel(Action<Action>? dispatch = null)
    {
        _dispatch = dispatch ?? (action => action());
    }

    public RelayState State
    {
        get
        {
            lock (_gate)
            {
                return _state;
            }
        }
    }

    /// <summary>True while a start or stop transition owns the state machine.</summary>
    public bool IsBusy
    {
        get
        {
            lock (_gate)
            {
                return _isBusy;
            }
        }
    }

    /// <summary>
    /// True only during Validating/Injecting. Once the RUN command is issued
    /// the cancel request can no longer be honoured, so the button disables.
    /// </summary>
    public bool CanCancel
    {
        get
        {
            lock (_gate)
            {
                return _canCancel;
            }
        }
    }

    public bool CanStart
    {
        get
        {
            lock (_gate)
            {
                return _hasStartHandler && !_isBusy
                    && _state is RelayState.Idle or RelayState.Faulted or RelayState.Canceled;
            }
        }
    }

    public bool CanStop
    {
        get
        {
            lock (_gate)
            {
                return _hasStopHandler && !_isBusy && !_stopping
                    && _state is RelayState.Running or RelayState.Starting or RelayState.Faulted;
            }
        }
    }

    public string StateText => State switch
    {
        RelayState.Idle => "未运行",
        RelayState.Validating => "正在验证",
        RelayState.Injecting => "正在注入",
        RelayState.Starting => "正在启动",
        RelayState.Running => "运行中",
        RelayState.Stopping => "正在停止",
        RelayState.Faulted => "故障",
        _ => "已取消"
    };

    /// <summary>
    /// Maps the state to one of the console tone keys understood by
    /// <see cref="UiConverters"/>: neutral, running, busy, warning, error.
    /// </summary>
    public string StateTone => State switch
    {
        RelayState.Running => "running",
        RelayState.Validating or RelayState.Injecting or RelayState.Starting or RelayState.Stopping => "busy",
        RelayState.Canceled => "warning",
        RelayState.Faulted => "error",
        _ => "neutral"
    };

    public string ErrorSummary
    {
        get
        {
            lock (_gate)
            {
                return _errorSummary;
            }
        }

        private set
        {
            lock (_gate)
            {
                if (_errorSummary == value)
                {
                    return;
                }

                _errorSummary = value;
            }

            Raise(nameof(ErrorSummary));
            Raise(nameof(HasError));
        }
    }

    public string ErrorDetail
    {
        get
        {
            lock (_gate)
            {
                return _errorDetail;
            }
        }

        private set
        {
            lock (_gate)
            {
                if (_errorDetail == value)
                {
                    return;
                }

                _errorDetail = value;
            }

            Raise(nameof(ErrorDetail));
            Raise(nameof(HasErrorDetail));
        }
    }

    public bool HasError => !string.IsNullOrWhiteSpace(ErrorSummary);

    public bool HasErrorDetail => !string.IsNullOrWhiteSpace(ErrorDetail);

    public DateTimeOffset? FaultedAt
    {
        get
        {
            lock (_gate)
            {
                return _faultedAt;
            }
        }
    }

    /// <summary>Human readable transcript of state transitions and host log lines.</summary>
    public IReadOnlyList<string> Messages
    {
        get
        {
            lock (_gate)
            {
                return _messages.ToArray();
            }
        }
    }

    public bool HasStartHandler => _hasStartHandler;

    public bool HasStopHandler => _hasStopHandler;

    /// <summary>
    /// Registers (or clears) the host delegates. Called by the composition root
    /// once the module controller exists; until then the start/stop commands
    /// stay disabled instead of pretending the relay is controllable.
    /// </summary>
    public void SetHandlers(Func<CancellationToken, IProgress<RelayStartPhase>, Task<RelayStartOutcome>>? start, Func<Task>? stop)
    {
        lock (_gate)
        {
            _startHandler = start;
            _stopHandler = stop;
            _hasStartHandler = start is not null;
            _hasStopHandler = stop is not null;
        }

        Raise(nameof(HasStartHandler));
        Raise(nameof(HasStopHandler));
        Raise(nameof(CanStart));
        Raise(nameof(CanStop));
    }

    /// <summary>
    /// Applies an actual module running notification. Repeated status/running
    /// events are deliberately idempotent; they must not restart a transition,
    /// clear a fault, or undo a stop that is already in progress.
    /// </summary>
    public void NotifyModuleRunning(int? pid)
    {
        lock (_gate)
        {
            if (_state is RelayState.Running or RelayState.Stopping or RelayState.Faulted or RelayState.Canceled)
            {
                return;
            }
        }

        SetState(
            RelayState.Running,
            log: null,
            pid is > 0 ? $"模组报告 relay 运行中，pid={pid.Value}。" : "模组报告 relay 运行中。");
        ClearError();
    }

    /// <summary>
    /// Applies the module's terminal stopped event. A stopped snapshot received
    /// while validating/attaching an existing module is expected and does not
    /// cancel the subsequent RUN. Once Starting/Running/Stopping is visible,
    /// however, this event is authoritative over a later start delegate return.
    /// </summary>
    public void NotifyModuleStopped(string? reason)
    {
        lock (_gate)
        {
            if (_state is not (RelayState.Starting or RelayState.Running or RelayState.Stopping or RelayState.Faulted))
            {
                return;
            }

            _hasTerminalModuleEvent = true;
        }

        SetState(
            RelayState.Idle,
            log: null,
            string.IsNullOrWhiteSpace(reason) ? "模组报告 relay 已停止。" : $"模组报告 relay 已停止：{reason}");
        ClearError();
    }

    /// <summary>Reports a real module error or a lost authenticated connection.</summary>
    public void NotifyModuleFault(string summary, string detail)
    {
        lock (_gate)
        {
            _hasTerminalModuleEvent = true;
        }

        SetFault(
            string.IsNullOrWhiteSpace(summary) ? "relay 模组报告故障。" : summary,
            detail ?? string.Empty,
            log: null);
    }

    /// <summary>
    /// Starts the relay through the delegate registered with <see cref="SetHandlers"/>.
    /// Returns immediately (and does nothing) when no delegate is registered, so a
    /// page created before the composition root cannot start a phantom relay.
    /// </summary>
    public async Task StartRegisteredAsync(Action<string>? log = null)
    {
        Func<CancellationToken, IProgress<RelayStartPhase>, Task<RelayStartOutcome>>? start;
        lock (_gate)
        {
            start = _startHandler;
        }

        if (start is null)
        {
            Append(log, "启动被忽略：宿主尚未接入启动委托。");
            return;
        }

        await StartAsync(start, log).ConfigureAwait(true);
    }

    /// <summary>Stops the relay through the delegate registered with <see cref="SetHandlers"/>.</summary>
    public async Task StopRegisteredAsync()
    {
        Func<Task>? stop;
        lock (_gate)
        {
            stop = _stopHandler;
        }

        if (stop is null)
        {
            Append(log: null, "停止被忽略：宿主尚未接入停止委托。");
            return;
        }

        await StopAsync(stop).ConfigureAwait(true);
    }

    public async Task StartAsync(
        Func<CancellationToken, IProgress<RelayStartPhase>, Task<RelayStartOutcome>> start,
        Action<string>? log = null)
    {
        ArgumentNullException.ThrowIfNull(start);

        // Re-entrancy guard: claim both operation ownership and the initial
        // transition before invoking any user code.
        if (!TryEnterStart())
        {
            Append(log, "启动请求被忽略：已有启动或停止操作正在进行。");
            return;
        }

        using var cancellation = new CancellationTokenSource();
        lock (_gate)
        {
            _cancellation = cancellation;
        }

        try
        {
            SetState(RelayState.Validating, log);
            var progress = new PhaseProgress(this);
            var outcome = await start(cancellation.Token, progress).ConfigureAwait(true);

            // The delegate may have discarded the progress object, so the final
            // state comes from the outcome rather than the last phase report.
            ApplyOutcome(outcome, log);
        }
        catch (OperationCanceledException) when (cancellation.IsCancellationRequested)
        {
            ApplyOutcome(RelayStartOutcome.Canceled("启动已被取消。"), log);
        }
        catch (Exception ex)
        {
            ApplyOutcome(RelayStartOutcome.Failed(ex.Message, ex.ToString()), log);
        }
        finally
        {
            lock (_gate)
            {
                _cancellation = null;
                _isBusy = false;
                _canCancel = false;
            }

            RaiseBusyState();
        }
    }

    public async Task StopAsync(Func<Task> stop)
    {
        ArgumentNullException.ThrowIfNull(stop);

        lock (_gate)
        {
            if (_stopping || _isBusy)
            {
                Append(log: null, "停止请求被忽略：已有操作正在进行。");
                return;
            }

            if (_state is not (RelayState.Running or RelayState.Starting or RelayState.Faulted))
            {
                Append(log: null, $"停止请求被忽略：当前状态为 {StateText}。");
                return;
            }

            _stopping = true;
            _isBusy = true;
            _canCancel = false;
        }

        SetState(RelayState.Stopping, log: null);
        try
        {
            // The host delegate sends STOP and waits for the module's stopped
            // event. Returning from the delegate alone only means that its wait
            // finished; it is not evidence that asynchronous relay disposal did.
            await stop().ConfigureAwait(true);
            if (State == RelayState.Idle)
            {
                Append(log: null, "已停止转发。");
            }
            else
            {
                Append(log: null, "停止委托已返回；保持当前状态，等待模组 stopped/lost 事件。");
            }
        }
        catch (Exception ex)
        {
            SetFault($"停止转发失败：{ex.Message}", ex.ToString(), log: null);
        }
        finally
        {
            lock (_gate)
            {
                _stopping = false;
                _isBusy = false;
            }

            RaiseBusyState();
        }
    }

    /// <summary>
    /// Requests cancellation. Returns true only when the request was accepted,
    /// which is possible only during Validating/Injecting. In Starting/Running
    /// the return value is false and the refusal is recorded in the transcript
    /// so the UI never claims to have cancelled a start that already committed.
    /// </summary>
    public bool RequestCancellation()
    {
        CancellationTokenSource? source;
        lock (_gate)
        {
            if (!_canCancel || _cancellation is null)
            {
                _messages.Add($"{DateTime.Now:HH:mm:ss} 取消请求被拒绝：已进入不可取消阶段。");
                TrimMessages();
                Raise(nameof(Messages));
                return false;
            }

            source = _cancellation;
            _canCancel = false;
        }

        Append(log: null, "已请求取消启动。");
        Raise(nameof(CanCancel));
        source.Cancel();
        return true;
    }

    /// <summary>Resets a faulted/canceled presentation back to the idle baseline.</summary>
    public void ClearFault()
    {
        lock (_gate)
        {
            if (_isBusy || _state is not (RelayState.Faulted or RelayState.Canceled))
            {
                return;
            }

            _state = RelayState.Idle;
            _errorSummary = string.Empty;
            _errorDetail = string.Empty;
            _faultedAt = null;
        }

        Raise(nameof(State));
        Raise(nameof(StateText));
        Raise(nameof(StateTone));
        Raise(nameof(ErrorSummary));
        Raise(nameof(ErrorDetail));
        Raise(nameof(HasError));
        Raise(nameof(HasErrorDetail));
        RaiseBusyState();
    }

    /// <summary>
    /// Marks the idle initial presentation as belonging to a host start request.
    /// This closes the gap before Validating is published: a second StartAsync
    /// must not turn an already-busy but still-Idle operation back into Idle.
    /// </summary>
    private bool TryEnterStart()
    {
        lock (_gate)
        {
            if (_isBusy || _state is not (RelayState.Idle or RelayState.Faulted or RelayState.Canceled))
            {
                return false;
            }

            _state = RelayState.Validating;
            _hasTerminalModuleEvent = false;
            _isBusy = true;
            return true;
        }
    }

    private void ApplyOutcome(RelayStartOutcome outcome, Action<string>? log)
    {
        // stopped/lost can arrive on the module message thread before the RUN
        // command returns. Never let a late Started/Canceled/Failed outcome
        // overwrite that authoritative terminal event.
        lock (_gate)
        {
            // Unknown (including a RUN acknowledgement timeout) deliberately
            // remains Faulted until a real running/stopped event resolves it.
            // Idle is terminal only when this attempt already received stopped.
            if (_state is RelayState.Idle or RelayState.Faulted
                || _state is RelayState.Running && _hasTerminalModuleEvent)
            {
                return;
            }
        }

        switch (outcome.Kind)
        {
            case RelayStartOutcomeKind.Started:
                SetState(RelayState.Running, log, "relay 已启动。");
                ClearError();
                RaiseBusyState();
                break;
            case RelayStartOutcomeKind.Canceled:
                SetState(RelayState.Canceled, log, outcome.Message ?? "启动已取消。");
                break;
            case RelayStartOutcomeKind.Unknown:
                SetFault(
                    outcome.Message ?? "RUN 结果未知；等待模组 running/stopped 事件确认实际状态。",
                    outcome.Detail ?? string.Empty,
                    log);
                break;
            case RelayStartOutcomeKind.Failed:
                SetFault(
                    outcome.Message ?? "启动失败。",
                    outcome.Detail ?? string.Empty,
                    log);
                break;
        }
    }

    private void ClearError()
    {
        ErrorSummary = string.Empty;
        ErrorDetail = string.Empty;
        lock (_gate)
        {
            _faultedAt = null;
        }

        Raise(nameof(FaultedAt));
    }

    private void SetFault(string summary, string detail, Action<string>? log)
    {
        lock (_gate)
        {
            _state = RelayState.Faulted;
            _canCancel = false;
            _faultedAt = DateTimeOffset.Now;
        }

        ErrorSummary = summary;
        ErrorDetail = detail;
        Append(log, $"故障：{summary}");
        Raise(nameof(State));
        Raise(nameof(StateText));
        Raise(nameof(StateTone));
        Raise(nameof(FaultedAt));
        RaiseBusyState();
    }

    private void SetState(RelayState state, Action<string>? log, string? transcript = null)
    {
        RelayState previous;
        lock (_gate)
        {
            previous = _state;
            _state = state;
            _canCancel = state is RelayState.Validating or RelayState.Injecting && !_stopping;
        }

        if (transcript is not null)
        {
            Append(log, transcript);
        }
        else if (previous != state)
        {
            Append(log, $"状态：{Describe(previous)} -> {Describe(state)}");
        }

        Raise(nameof(State));
        Raise(nameof(StateText));
        Raise(nameof(StateTone));
        RaiseBusyState();
    }

    /// <summary>
    /// Applies a phase reported by the host delegate. Phases only move forward;
    /// a late report after RUN cannot move the state back to Validating.
    /// </summary>
    private void ApplyPhase(RelayStartPhase phase)
    {
        lock (_gate)
        {
            if (!_isBusy || _stopping)
            {
                return;
            }

            var mapped = phase switch
            {
                RelayStartPhase.Validating => RelayState.Validating,
                RelayStartPhase.Injecting => RelayState.Injecting,
                RelayStartPhase.Starting => RelayState.Starting,
                RelayStartPhase.Running => RelayState.Running,
                _ => _state
            };

            if (Rank(mapped) <= Rank(_state))
            {
                return;
            }

            _state = mapped;
            // Cancellation closes permanently once RUN has been issued.
            _canCancel = mapped is RelayState.Validating or RelayState.Injecting;
        }

        Append(log: null, $"阶段：{StateText}");
        Raise(nameof(State));
        Raise(nameof(StateText));
        Raise(nameof(StateTone));
        RaiseBusyState();
    }

    private static int Rank(RelayState state) => state switch
    {
        RelayState.Idle => 0,
        RelayState.Validating => 1,
        RelayState.Injecting => 2,
        RelayState.Starting => 3,
        RelayState.Running => 4,
        _ => 4
    };

    private static string Describe(RelayState state) => state switch
    {
        RelayState.Idle => "未运行",
        RelayState.Validating => "正在验证",
        RelayState.Injecting => "正在注入",
        RelayState.Starting => "正在启动",
        RelayState.Running => "运行中",
        RelayState.Stopping => "正在停止",
        RelayState.Faulted => "故障",
        _ => "已取消"
    };

    private void RaiseBusyState()
    {
        Raise(nameof(IsBusy));
        Raise(nameof(CanCancel));
        Raise(nameof(CanStart));
        Raise(nameof(CanStop));
    }

    private void Append(Action<string>? log, string message)
    {
        log?.Invoke(message);
        lock (_gate)
        {
            _messages.Add($"{DateTime.Now:HH:mm:ss}  {message}");
            TrimMessages();
        }

        Raise(nameof(Messages));
    }

    private void TrimMessages()
    {
        while (_messages.Count > MaxMessages)
        {
            _messages.RemoveAt(0);
        }
    }

    private void Raise(string propertyName)
    {
        _dispatch(() => OnPropertyChanged(propertyName));
    }

    /// <summary>
    /// Records a host-side note in the transcript without changing state. Used by
    /// the composition root for messages that are not state transitions.
    /// </summary>
    public void AddNote(string message)
    {
        if (string.IsNullOrWhiteSpace(message))
        {
            return;
        }

        Append(log: null, message);
    }

    /// <summary>
    /// Bridges <see cref="IProgress{T}"/> (which may be invoked on a
    /// thread-pool thread by the host) onto the state machine's dispatcher.
    /// </summary>
    private sealed class PhaseProgress(RelayControlViewModel owner) : IProgress<RelayStartPhase>
    {
        public void Report(RelayStartPhase value)
        {
            owner._dispatch(() => owner.ApplyPhase(value));
        }
    }
}
