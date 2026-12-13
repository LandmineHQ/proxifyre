namespace ProxiFyre;

/// <summary>
/// Production relay generation: one <see cref="RelayService"/> paired with the
/// telemetry client that belongs to that same service.
/// </summary>
/// <remarks>
/// <para>
/// The telemetry client captures a provider that resolves the registry of this
/// generation only, so a later RUN cannot inherit an older client's queue or
/// registry reference. It is created before the relay starts, and the first full
/// snapshot is sent as soon as the pipe connects.
/// </para>
/// <para>
/// Disposal stops the relay first, which publishes the final connection
/// snapshot, and disposes telemetry afterwards. A teardown failure is rethrown
/// after telemetry cleanup so the session's stop task can report it instead of
/// claiming a clean stop.
/// </para>
/// </remarks>
internal sealed class RelayGeneration : IModuleRelayGeneration
{
    private readonly RelayService _relay;
    private readonly AppConfiguration _configuration;
    private readonly ModuleRunOptions _options;
    private readonly TrafficTelemetryClient? _telemetry;
    private int _disposed;

    private RelayGeneration(
        RelayService relay,
        AppConfiguration configuration,
        ModuleRunOptions options,
        TrafficTelemetryClient? telemetry)
    {
        _relay = relay;
        _configuration = configuration;
        _options = options;
        _telemetry = telemetry;
    }

    public Exception? Fault => _relay.Fault;

    public bool IsHealthy => _relay.IsRunning;

    public static RelayGeneration Create(
        ModuleRunOptions options,
        AppConfiguration configuration,
        IModuleRelayDiagnostics diagnostics)
    {
        var relayHolder = new RelayHolder();
        TrafficTelemetryClient? telemetry = null;
        if (!string.IsNullOrWhiteSpace(options.TelemetryPipeName))
        {
            try
            {
                telemetry = new TrafficTelemetryClient(
                    options.TelemetryPipeName,
                    diagnostics.Warning,
                    () => relayHolder.Current?.Connections);
                telemetry.Start();
            }
            catch (Exception ex)
            {
                try
                {
                    telemetry?.Dispose();
                }
                catch (Exception disposeError)
                {
                    diagnostics.Warning(
                        $"A telemetry client that failed to start could not be disposed: {disposeError.GetType().Name}: {disposeError.Message}");
                }

                telemetry = null;
                diagnostics.Warning(
                    "Connection telemetry could not be started; live connection data is unavailable while the relay keeps working: " +
                    $"{ex.GetType().Name}: {ex.Message}");
            }
        }

        RelayService relay;
        try
        {
            relay = new RelayService(
                diagnostics.Info,
                options.Detailed,
                warningLog: diagnostics.Warning,
                errorLog: diagnostics.Error,
                telemetryClient: telemetry);
        }
        catch
        {
            // RelayService construction does not own the client, so a failure
            // here must release it; otherwise the pipe writer would outlive the
            // failed RUN.
            telemetry?.Dispose();
            throw;
        }

        relayHolder.Current = relay;
        return new RelayGeneration(relay, configuration, options, telemetry);
    }

    public void Start()
    {
        _relay.Start(
            _configuration,
            _options.ConfigPath,
            nativeDirectory: _options.NativeDirectory,
            networkHandle: _options.NetworkHandle,
            flowHandle: _options.FlowHandle);
    }

    public bool Reload(AppConfiguration configuration)
    {
        return _relay.Reload(configuration);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            _relay.Dispose();
        }
        finally
        {
            // Disposed after the relay so the final connection snapshot is
            // published before the channel closes. A telemetry failure must not
            // replace the relay's teardown error, so it is only rethrown when
            // the relay itself disposed cleanly.
            _telemetry?.Dispose();
        }
    }

    /// <summary>
    /// Holds the relay instance so the telemetry client's registry provider
    /// always resolves this generation. It is an instance, not a static, so two
    /// sequential generations cannot observe each other's relay.
    /// </summary>
    private sealed class RelayHolder
    {
        public RelayService? Current { get; set; }
    }
}
