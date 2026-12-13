using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace ProxiFyre;

/// <summary>
/// UI-side telemetry pipe server. Injected relay processes connect to this
/// pipe and stream summaries plus connection records. This keeps high-frequency
/// network and per-connection data out of the log files and off the WM_COPYDATA
/// control channel.
/// </summary>
/// <remarks>
/// Up to <see cref="MaxClients"/> relay processes are served concurrently, one
/// dedicated read loop each. A line longer than
/// <see cref="TrafficTelemetryProtocol.MaxLineChars"/> terminates that client
/// immediately instead of buffering it. Malformed frames are counted and
/// dropped, and malformed frames never corrupt the batch currently being
/// assembled. Security setup fails closed: if the DACL or the medium integrity
/// label cannot be applied, no pipe instance is created and the error reaches
/// the caller through <see cref="Start"/>.
/// </remarks>
internal sealed class TrafficTelemetryServer : IDisposable
{
    /// <summary>Concurrent relay clients served by one server instance.</summary>
    public const int MaxClients = 8;

    /// <summary>
    /// Pipe instances created under one name. One is the permanent security
    /// anchor, one may be parked in <c>WaitForConnectionAsync</c>, and
    /// <see cref="MaxClients"/> can be serving traffic.
    /// </summary>
    private const int MaxServerInstances = MaxClients + 2;

    private const uint DaclSecurityInformation = 0x00000004;
    private const uint LabelSecurityInformation = 0x00000010;
    private const uint KernelObject = 6;
    private const uint SddlRevision1 = 1;
    private const int GenericAllMask = 0x10000000;
    private const int AnchorConnectTimeoutMilliseconds = 1000;

    private readonly Action<TrafficSummaryMessage> _onSnapshot;
    private readonly Action<TrafficTelemetryBatch>? _onConnectionBatch;
    private readonly Action<string>? _log;
    private readonly string _pipeName;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _logSync = new();
    private readonly SemaphoreSlim _clientSlots = new(MaxClients, MaxClients);
    private readonly object _securitySync = new();
    private NamedPipeServerStream? _securityAnchor;
    private NamedPipeClientStream? _securityAnchorClient;
    private Task? _acceptTask;
    private readonly string[] _lastLogMessages = new string[MaxClients + 1];
    private long _malformedFrames;
    private long _oversizedLines;
    private long _acceptedConnections;
    private long _lastSequence;
    private long _lastEpoch;
    private int _started;
    private int _disposed;
    private int _slotCounter = -1;

    public TrafficTelemetryServer(
        Action<TrafficSummaryMessage> onSnapshot,
        Action<string>? log = null,
        string? pipeName = null,
        Action<TrafficTelemetryBatch>? onConnectionBatch = null)
    {
        _onSnapshot = onSnapshot;
        _log = log;
        _onConnectionBatch = onConnectionBatch;
        _pipeName = string.IsNullOrWhiteSpace(pipeName)
            ? TrafficTelemetryProtocol.PipeName
            : pipeName;
    }

    public string PipeName => _pipeName;

    /// <summary>Highest sequence number observed from any client.</summary>
    public long LastSequence => Interlocked.Read(ref _lastSequence);

    /// <summary>Highest relay epoch observed from any client.</summary>
    public long LastEpoch => Interlocked.Read(ref _lastEpoch);

    /// <summary>Number of client sessions accepted since construction.</summary>
    public long AcceptedConnections => Interlocked.Read(ref _acceptedConnections);

    /// <summary>Frames rejected because they did not parse or violated the batch protocol.</summary>
    public long MalformedFrames => Interlocked.Read(ref _malformedFrames);

    /// <summary>Client sessions terminated for exceeding the line limit.</summary>
    public long OversizedLines => Interlocked.Read(ref _oversizedLines);

    /// <summary>
    /// Starts the accept loop. Throws when the security descriptor, the medium
    /// integrity label, or the first pipe instance cannot be established;
    /// telemetry never degrades to an unsecured pipe.
    /// </summary>
    /// <remarks>
    /// Windows honours <c>WRITE_OWNER</c> only on the first instance of a pipe
    /// name, so that instance stays open as a security anchor. It carries the
    /// DACL and the medium integrity label, and every later instance of the same
    /// name inherits both from the named pipe object.
    /// </remarks>
    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.Exchange(ref _started, 1) != 0)
        {
            return;
        }

        // Opening the anchor also validates the DACL and the label, so a
        // misconfigured security descriptor surfaces here as a hard failure.
        _ = OpenSecurityAnchor();
        _acceptTask = Task.Run(() => AcceptLoopAsync(), CancellationToken.None);
    }

    /// <summary>
    /// Creates and retains the first instance, which owns the pipe security
    /// descriptor and the integrity label.
    /// </summary>
    /// <remarks>
    /// The anchor must not stay in the listening pool: a client would connect to
    /// it and no read loop would ever drain its frames. It is therefore sealed by
    /// connecting a client to it immediately, while it is still the only instance
    /// of the name, and both ends are then held open for the server's lifetime.
    /// The anchor itself is never read, so it never consumes a session slot.
    /// </remarks>
    private NamedPipeServerStream OpenSecurityAnchor()
    {
        lock (_securitySync)
        {
            if (_securityAnchor is not null)
            {
                return _securityAnchor;
            }

            var anchor = CreateSecuredInstance();
            NamedPipeClientStream? anchorClient = null;
            try
            {
                if (!HasMediumIntegrityLabel(anchor.SafePipeHandle))
                {
                    throw new InvalidOperationException(
                        "The telemetry pipe medium integrity label could not be verified.");
                }

                if (!HasCurrentUserFullControl(anchor.SafePipeHandle))
                {
                    // Report the SID and the effective SDDL together: a bare
                    // boolean leaves an operator unable to tell a genuinely
                    // missing grant from a formatting difference.
                    var currentUser = GetCurrentUserSecurityIdentifier().Value;
                    var actualSddl = TryReadDaclSddl(anchor.SafePipeHandle) ?? "<unavailable>";
                    throw new InvalidOperationException(
                        $"The telemetry pipe DACL could not be verified for SID '{currentUser}' (SDDL: {actualSddl}).");
                }

                anchorClient = new NamedPipeClientStream(
                    ".",
                    _pipeName,
                    PipeDirection.Out,
                    PipeOptions.None,
                    TokenImpersonationLevel.Identification);

                // Begin the server-side wait before connecting so the pairing
                // is observed synchronously instead of racing on IsConnected.
                var handshake = anchor.WaitForConnectionAsync();
                anchorClient.Connect(AnchorConnectTimeoutMilliseconds);
                if (!handshake.Wait(AnchorConnectTimeoutMilliseconds))
                {
                    throw new InvalidOperationException(
                        "The telemetry security anchor could not be sealed.");
                }

                if (!anchor.IsConnected)
                {
                    throw new InvalidOperationException(
                        "The telemetry security anchor could not be sealed.");
                }
            }
            catch
            {
                anchorClient?.Dispose();
                anchor.Dispose();
                throw;
            }

            _securityAnchorClient = anchorClient;
            _securityAnchor = anchor;
            return anchor;
        }
    }

    /// <summary>
    /// Creates one additional pipe instance. It inherits the DACL and the
    /// integrity label from the security anchor, so no per-instance security
    /// write is attempted.
    /// </summary>
    internal NamedPipeServerStream CreateServer()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        _ = OpenSecurityAnchor();
        return new NamedPipeServerStream(
            _pipeName,
            PipeDirection.In,
            MaxServerInstances,
            PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous,
            inBufferSize: 16 * 1024,
            outBufferSize: 16 * 1024);
    }

    private NamedPipeServerStream CreateSecuredInstance()
    {
        var user = GetCurrentUserSid();
        PipeSecurity security;
        try
        {
            security = new PipeSecurity();
            security.SetSecurityDescriptorSddlForm(
                $"O:{user}G:{user}D:(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user})");
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                "Creating the secured telemetry pipe security descriptor failed.",
                ex);
        }

        NamedPipeServerStream server;
        try
        {
            server = NamedPipeServerStreamAcl.Create(
                _pipeName,
                PipeDirection.In,
                maxNumberOfServerInstances: MaxServerInstances,
                PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous,
                inBufferSize: 16 * 1024,
                outBufferSize: 16 * 1024,
                security,
                HandleInheritability.None,
                PipeAccessRights.ChangePermissions | PipeAccessRights.TakeOwnership);
        }
        catch (Exception ex)
        {
            throw new InvalidOperationException(
                "Creating the secured telemetry pipe failed.",
                ex);
        }

        try
        {
            SetMediumIntegrityLabel(server.SafePipeHandle);
        }
        catch
        {
            server.Dispose();
            throw;
        }

        return server;
    }

    private static SecurityIdentifier GetCurrentUserSecurityIdentifier()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User
            ?? throw new InvalidOperationException("The current Windows identity has no user SID.");
    }

    private static string GetCurrentUserSid()
    {
        return GetCurrentUserSecurityIdentifier().Value;
    }

    /// <summary>
    /// Single accept loop. Each iteration creates one instance, waits for a
    /// connection, and hands the connected stream to a dedicated read task
    /// before immediately creating the next instance. Concurrency is bounded
    /// by <see cref="_clientSlots"/>, so an idle server never holds more pipe
    /// instances than it has connected clients plus the one pending accept.
    /// </summary>
    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            NamedPipeServerStream server;
            try
            {
                server = CreateServer();
            }
            catch (Exception ex)
            {
                LogThrottled(
                    -1,
                    $"Traffic telemetry pipe instance creation failed: {ex.GetType().Name}: {ex.Message}"
                    + (ex.InnerException is null
                        ? string.Empty
                        : $" | inner {ex.InnerException.GetType().Name}: {ex.InnerException.Message}"));
                try
                {
                    await Task.Delay(TimeSpan.FromMilliseconds(250), _cts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                continue;
            }

            try
            {
                await server.WaitForConnectionAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                await server.DisposeAsync().ConfigureAwait(false);
                return;
            }
            catch (Exception ex)
            {
                LogThrottled(-1, $"Traffic telemetry accept failed: {ex.Message}");
                await server.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            Interlocked.Increment(ref _acceptedConnections);
            if (!_clientSlots.Wait(0))
            {
                // Every slot is busy: refuse this session instead of reading a
                // stream the server already decided it cannot serve.
                LogThrottled(-1, "Traffic telemetry refused a client: all session slots are busy.");
                await server.DisposeAsync().ConfigureAwait(false);
                continue;
            }

            var slot = NextSlot();
            _ = ReleaseWhenDoneAsync(HandleConnectionAsync(server, slot));
        }
    }

    private int NextSlot()
    {
        var index = Interlocked.Increment(ref _slotCounter) % MaxClients;
        return index < 0 ? 0 : index;
    }

    private async Task HandleConnectionAsync(NamedPipeServerStream server, int slot)
    {
        await using var stream = server;
        try
        {
            await ReadLoopAsync(stream, slot).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            LogThrottled(slot, $"Traffic telemetry client session failed: {ex.Message}");
        }
    }

    private async Task ReleaseWhenDoneAsync(Task connectionTask)
    {
        try
        {
            await connectionTask.ConfigureAwait(false);
        }
        catch
        {
        }
        finally
        {
            _clientSlots.Release();
        }
    }

    private async Task ReadLoopAsync(NamedPipeServerStream server, int slot)
    {
        using var reader = new StreamReader(
            server,
            new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false),
            detectEncodingFromByteOrderMarks: false,
            bufferSize: 16 * 1024,
            leaveOpen: true);
        var lineReader = new BoundedLineReader(reader);
        var session = new ClientSession();

        while (!_cts.IsCancellationRequested)
        {
            string? line;
            try
            {
                line = await lineReader.ReadLineAsync(_cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                return;
            }
            catch (InvalidDataException ex)
            {
                Interlocked.Increment(ref _oversizedLines);
                LogThrottled(
                    slot,
                    $"Traffic telemetry client sent an over-long line and was disconnected: {ex.Message}");
                return;
            }

            if (line is null)
            {
                return; // relay disconnected; the accept loop takes the next one
            }

            if (line.Length == 0)
            {
                continue;
            }

            if (!Dispatch(line, session, slot))
            {
                Interlocked.Increment(ref _malformedFrames);
                LogThrottled(slot, "Traffic telemetry dropped a malformed frame.");
            }
        }
    }

    /// <summary>
    /// Reads one line while enforcing <see cref="TrafficTelemetryProtocol.MaxLineChars"/>.
    /// Throws <see cref="InvalidDataException"/> as soon as the limit is exceeded
    /// so a peer cannot grow the buffer without bound.
    /// </summary>
    /// <remarks>
    /// A pipe write can deliver several frames in one chunk, so the reader keeps
    /// the characters that follow a newline instead of discarding them. Dropping
    /// that remainder used to lose the batch header and connection records that a
    /// single client write carried after the first line, while the summary line
    /// still arrived.
    /// </remarks>
    private sealed class BoundedLineReader
    {
        private readonly StreamReader _reader;
        private readonly char[] _buffer = new char[4096];
        private readonly StringBuilder _builder = new(512);
        private int _offset;
        private int _count;

        public BoundedLineReader(StreamReader reader)
        {
            _reader = reader;
        }

        public async Task<string?> ReadLineAsync(CancellationToken cancellationToken)
        {
            var limit = TrafficTelemetryProtocol.MaxLineChars;
            _builder.Clear();
            while (true)
            {
                for (var index = _offset; index < _count; index++)
                {
                    var character = _buffer[index];
                    if (character == '\n')
                    {
                        // Keep everything after the terminator for the next
                        // call; those characters belong to later frames.
                        _offset = index + 1;
                        return _builder.ToString();
                    }

                    if (character != '\r')
                    {
                        if (_builder.Length >= limit)
                        {
                            throw new InvalidDataException($"Line exceeded {limit} characters.");
                        }

                        _builder.Append(character);
                    }
                }

                _offset = 0;
                _count = await _reader
                    .ReadAsync(_buffer.AsMemory(), cancellationToken)
                    .ConfigureAwait(false);
                if (_count == 0)
                {
                    return _builder.Length == 0 ? null : _builder.ToString();
                }
            }
        }
    }

    private bool Dispatch(string line, ClientSession session, int slot)
    {
        if (!TrafficTelemetryProtocol.TryParseFrame(line, out var frame))
        {
            return false;
        }

        if (frame.Sequence > Interlocked.Read(ref _lastSequence))
        {
            Interlocked.Exchange(ref _lastSequence, frame.Sequence);
        }

        if (frame.Epoch > 0 && frame.Epoch > Interlocked.Read(ref _lastEpoch))
        {
            Interlocked.Exchange(ref _lastEpoch, frame.Epoch);
        }

        try
        {
            switch (frame.Kind)
            {
                case TrafficTelemetryFrameKind.Summary:
                case TrafficTelemetryFrameKind.LegacySummary:
                    // Aggregate counters belong to this client session only and
                    // are never gated on the global relay epoch. The relay epoch
                    // and sequence travel with them so the UI can reject a late
                    // summary from a previous relay session.
                    _onSnapshot(new TrafficSummaryMessage(
                        frame.Snapshot,
                        frame.Epoch,
                        frame.Sequence,
                        frame.Count));
                    return true;

                case TrafficTelemetryFrameKind.Full:
                case TrafficTelemetryFrameKind.Upsert:
                    if (frame.Epoch <= 0
                        || frame.Count is < 0 or > TrafficTelemetryProtocol.MaxConnectionsPerFrame)
                    {
                        return false;
                    }

                    if (!session.BeginBatch(frame.Kind, frame.Epoch, frame.Count))
                    {
                        LogThrottled(slot, "Traffic telemetry received an interleaved batch header.");
                        return false;
                    }

                    if (frame.Count == 0)
                    {
                        Emit(session.TakeCompletedBatch());
                    }

                    return true;

                case TrafficTelemetryFrameKind.Connection:
                    if (!session.TryAddConnection(frame.Connection))
                    {
                        LogThrottled(slot, "Traffic telemetry received an orphan connection record.");
                        return false;
                    }

                    if (session.IsBatchComplete())
                    {
                        Emit(session.TakeCompletedBatch());
                    }

                    return true;

                case TrafficTelemetryFrameKind.Remove:
                    // A remove frame is a complete unit. It either ends the
                    // current batch (after emitting it) or is emitted alone, so
                    // a consumer never observes a half-applied batch.
                    if (session.HasPendingBatch)
                    {
                        LogThrottled(slot, "Traffic telemetry ended a batch with a remove frame.");
                        Emit(session.TakeIncompleteBatch());
                    }

                    Emit(new TrafficTelemetryBatch(
                        frame.Epoch,
                        isFull: false,
                        [],
                        frame.RemovedIds));
                    return true;

                default:
                    return false;
            }
        }
        catch (Exception ex)
        {
            LogThrottled(slot, $"Traffic telemetry handler failed: {ex.Message}");
            return false;
        }
    }

    private void Emit(TrafficTelemetryBatch batch)
    {
        _onConnectionBatch?.Invoke(batch);
    }

    private void LogThrottled(int slot, string message)
    {
        lock (_logSync)
        {
            if (slot >= 0 && slot < _lastLogMessages.Length
                && string.Equals(_lastLogMessages[slot], message, StringComparison.Ordinal))
            {
                return;
            }

            if (slot >= 0 && slot < _lastLogMessages.Length)
            {
                _lastLogMessages[slot] = message;
            }
        }

        try
        {
            _log?.Invoke(message);
        }
        catch
        {
        }
    }

    /// <summary>
    /// Per-connection assembly state for full/upsert batches. Each client owns
    /// its own session, so two relays can never mix connection records.
    /// </summary>
    private sealed class ClientSession
    {
        private readonly List<ConnectionSnapshot> _pending = [];
        private long _epoch;
        private int _expected;
        private bool _isFull;
        private bool _active;

        public bool HasPendingBatch => _active;

        public bool BeginBatch(TrafficTelemetryFrameKind kind, long epoch, int count)
        {
            if (_active)
            {
                return false;
            }

            _pending.Clear();
            _active = true;
            _isFull = kind == TrafficTelemetryFrameKind.Full;
            _epoch = epoch;
            _expected = count;
            return true;
        }

        public bool TryAddConnection(ConnectionSnapshot connection)
        {
            if (!_active
                || _expected == 0
                || connection.RelayEpoch != _epoch)
            {
                return false;
            }

            _pending.Add(connection);
            return true;
        }

        public bool IsBatchComplete()
        {
            return _active && _pending.Count >= _expected;
        }

        public TrafficTelemetryBatch TakeCompletedBatch()
        {
            var batch = new TrafficTelemetryBatch(_epoch, _isFull, [.. _pending], []);
            Reset();
            return batch;
        }

        public TrafficTelemetryBatch TakeIncompleteBatch()
        {
            var batch = new TrafficTelemetryBatch(_epoch, isFull: false, [.. _pending], []);
            Reset();
            return batch;
        }

        private void Reset()
        {
            _pending.Clear();
            _expected = 0;
            _active = false;
            _isFull = false;
        }
    }

    private static void SetMediumIntegrityLabel(SafePipeHandle pipeHandle)
    {
        // Keep the UI elevated while allowing same-user, non-elevated relay
        // processes to write telemetry through the pipe.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptor(
                "S:(ML;;NW;;;ME)",
                SddlRevision1,
                out var descriptor,
                out _))
        {
            throw new InvalidOperationException(
                "ConvertStringSecurityDescriptorToSecurityDescriptor failed.",
                new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        }

        try
        {
            if (!GetSecurityDescriptorSacl(
                    descriptor,
                    out _,
                    out var systemAcl,
                    out _))
            {
                throw new InvalidOperationException(
                    "GetSecurityDescriptorSacl failed.",
                    new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
            }

            var result = SetSecurityInfo(
                pipeHandle.DangerousGetHandle(),
                KernelObject,
                LabelSecurityInformation,
                IntPtr.Zero,
                IntPtr.Zero,
                IntPtr.Zero,
                systemAcl);
            if (result != 0)
            {
                throw new InvalidOperationException(
                    "SetSecurityInfo could not set the medium integrity label.",
                    new System.ComponentModel.Win32Exception((int)result));
            }
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    internal static bool HasMediumIntegrityLabel(SafePipeHandle pipeHandle)
    {
        var result = GetSecurityInfo(
            pipeHandle.DangerousGetHandle(),
            KernelObject,
            LabelSecurityInformation,
            out _,
            out _,
            out _,
            out _,
            out var descriptor);
        if (result != 0 || descriptor == IntPtr.Zero)
        {
            return false;
        }

        try
        {
            if (!ConvertSecurityDescriptorToStringSecurityDescriptor(
                    descriptor,
                    SddlRevision1,
                    LabelSecurityInformation,
                    out var sddl,
                    out _))
            {
                return false;
            }

            try
            {
                return Marshal.PtrToStringUni(sddl)?.Contains(
                    "ML;;NW;;;ME",
                    StringComparison.OrdinalIgnoreCase) == true;
            }
            finally
            {
                _ = LocalFree(sddl);
            }
        }
        finally
        {
            _ = LocalFree(descriptor);
        }
    }

    /// <summary>
    /// Reports whether the pipe DACL grants the current user full control. This
    /// is the startup gate for the security anchor.
    /// </summary>
    internal static bool HasCurrentUserFullControl(SafePipeHandle pipeHandle)
    {
        return HasUserFullControl(pipeHandle, GetCurrentUserSecurityIdentifier());
    }

    /// <summary>
    /// Reports whether the pipe DACL grants <paramref name="user"/> full control.
    /// </summary>
    /// <remarks>
    /// The DACL is read as binary and matched by <see cref="SecurityIdentifier"/>
    /// equality, never by SDDL text. Converting to SDDL abbreviates well-known
    /// accounts, so the built-in Administrator (<c>RID 500</c>) is rendered as
    /// <c>LA</c> and a textual search for its SID would report a missing grant
    /// that is in fact present. That is the account GitHub's Windows runner
    /// uses.
    /// </remarks>
    internal static bool HasUserFullControl(SafePipeHandle pipeHandle, SecurityIdentifier user)
    {
        ArgumentNullException.ThrowIfNull(user);

        var added = false;
        try
        {
            pipeHandle.DangerousAddRef(ref added);
            var result = GetSecurityInfo(
                pipeHandle.DangerousGetHandle(),
                KernelObject,
                DaclSecurityInformation,
                out _,
                out _,
                out _,
                out _,
                out var descriptor);
            if (result != 0 || descriptor == IntPtr.Zero)
            {
                return false;
            }

            try
            {
                return DaclGrantsFullControl(ReadSecurityDescriptor(descriptor), user);
            }
            finally
            {
                _ = LocalFree(descriptor);
            }
        }
        finally
        {
            if (added)
            {
                pipeHandle.DangerousRelease();
            }
        }
    }

    /// <summary>
    /// Evaluates the discretionary ACL for one user. ACEs are applied in
    /// canonical order, so a deny entry can veto a grant that appears later.
    /// </summary>
    internal static bool DaclGrantsFullControl(RawSecurityDescriptor descriptor, SecurityIdentifier user)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        ArgumentNullException.ThrowIfNull(user);

        const int fullControl = (int)PipeAccessRights.FullControl;

        if (descriptor.DiscretionaryAcl is not { } acl)
        {
            return false;
        }

        var granted = 0;
        foreach (GenericAce ace in acl)
        {
            if (ace is not CommonAce common)
            {
                continue;
            }

            if ((common.AceFlags & AceFlags.InheritOnly) != 0)
            {
                continue;
            }

            if (!common.SecurityIdentifier.Equals(user))
            {
                continue;
            }

            // GENERIC_ALL is mapped into the specific rights by the object
            // manager before the ACE is stored, but a hand-authored descriptor
            // can still carry it.
            var mask = common.AccessMask | (((common.AccessMask & GenericAllMask) != 0) ? fullControl : 0);
            granted |= mask & fullControl;

            if (common.AceQualifier == AceQualifier.AccessDenied)
            {
                return false;
            }

            if ((granted & fullControl) == fullControl)
            {
                return true;
            }
        }

        return (granted & fullControl) == fullControl;
    }

    /// <summary>
    /// Best-effort SDDL rendering of the pipe DACL, for failure messages only.
    /// </summary>
    private static string? TryReadDaclSddl(SafePipeHandle pipeHandle)
    {
        var added = false;
        try
        {
            pipeHandle.DangerousAddRef(ref added);
            var result = GetSecurityInfo(
                pipeHandle.DangerousGetHandle(),
                KernelObject,
                DaclSecurityInformation,
                out _,
                out _,
                out _,
                out _,
                out var descriptor);
            if (result != 0 || descriptor == IntPtr.Zero)
            {
                return null;
            }

            try
            {
                if (!ConvertSecurityDescriptorToStringSecurityDescriptor(
                        descriptor,
                        SddlRevision1,
                        DaclSecurityInformation,
                        out var sddl,
                        out _))
                {
                    return null;
                }

                try
                {
                    return Marshal.PtrToStringUni(sddl);
                }
                finally
                {
                    _ = LocalFree(sddl);
                }
            }
            finally
            {
                _ = LocalFree(descriptor);
            }
        }
        finally
        {
            if (added)
            {
                pipeHandle.DangerousRelease();
            }
        }
    }

    private static RawSecurityDescriptor ReadSecurityDescriptor(IntPtr descriptor)
    {
        var length = checked((int)GetSecurityDescriptorLength(descriptor));
        var binary = new byte[length];
        Marshal.Copy(descriptor, binary, 0, length);
        return new RawSecurityDescriptor(binary, 0);
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor,
        uint stringSecurityDescriptorRevision,
        out IntPtr securityDescriptor,
        out uint securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetSecurityDescriptorSacl(
        IntPtr securityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool saclPresent,
        out IntPtr sacl,
        [MarshalAs(UnmanagedType.Bool)] out bool saclDefaulted);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(
        IntPtr handle,
        uint objectType,
        uint securityInfo,
        out IntPtr owner,
        out IntPtr group,
        out IntPtr dacl,
        out IntPtr sacl,
        out IntPtr securityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ConvertSecurityDescriptorToStringSecurityDescriptor(
        IntPtr securityDescriptor,
        uint stringSecurityDescriptorRevision,
        uint securityInformation,
        out IntPtr stringSecurityDescriptor,
        out uint stringSecurityDescriptorLength);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(
        IntPtr handle,
        uint objectType,
        uint securityInfo,
        IntPtr owner,
        IntPtr group,
        IntPtr dacl,
        IntPtr sacl);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr memory);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        try
        {
            var acceptTask = _acceptTask;
            if (acceptTask is not null)
            {
                _ = acceptTask.Wait(TimeSpan.FromSeconds(2));
            }
        }
        catch (AggregateException)
        {
        }

        NamedPipeServerStream? anchor;
        NamedPipeClientStream? anchorClient;
        lock (_securitySync)
        {
            anchor = _securityAnchor;
            anchorClient = _securityAnchorClient;
            _securityAnchor = null;
            _securityAnchorClient = null;
        }

        if (anchorClient is not null)
        {
            try
            {
                anchorClient.Dispose();
            }
            catch
            {
            }
        }

        if (anchor is not null)
        {
            try
            {
                anchor.Dispose();
            }
            catch
            {
            }
        }

        try
        {
            _cts.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }
    }
}
