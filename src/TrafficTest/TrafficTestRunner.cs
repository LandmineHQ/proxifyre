using System.Diagnostics;
using System.Text.Json;
using ProxiFyre;

namespace TrafficTest;

internal static class TrafficTestRunner
{
    public static async Task<int> RunAsync(string[] args)
    {
        try
        {
            if (TestHelp.TryRun(args, out var helpExitCode))
            {
                return helpExitCode;
            }

            if (args.Length > 0 && args[0].Equals("uu", StringComparison.OrdinalIgnoreCase))
            {
                return await ProcessNetworkDiagnostic.RunAsync("UU", "uu.exe", args.Skip(1).ToArray());
            }

            if (args.Length > 0 && args[0].Equals("steam", StringComparison.OrdinalIgnoreCase))
            {
                return await ProcessNetworkDiagnostic.RunAsync("Steam", "steamwebhelper.exe", args.Skip(1).ToArray());
            }

            if (args.Length > 0 && args[0].Equals("leigod-redirect", StringComparison.OrdinalIgnoreCase))
            {
                return await LeigodRedirectDemo.RunAsync(args.Skip(1).ToArray());
            }

            if (args.Length > 0 && args[0].Equals("traffic-telemetry", StringComparison.OrdinalIgnoreCase))
            {
                using var telemetryCts = new CancellationTokenSource();
                Console.CancelKeyPress += (_, e) =>
                {
                    e.Cancel = true;
                    telemetryCts.Cancel();
                };
                return await TrafficTelemetryDiagnostic.RunAsync(telemetryCts.Token);
            }

            if (args.Length > 0
                && (args[0].Equals("connection-registry-selftest", StringComparison.OrdinalIgnoreCase)
                    || args[0].Equals("connection-selftest", StringComparison.OrdinalIgnoreCase)))
            {
                return ConnectionRegistrySelfTest.Run();
            }

            if (args.Length > 0 && args[0].Equals("packet-selftest", StringComparison.OrdinalIgnoreCase))
            {
                return PacketSelfTest.Run();
            }

            if (args.Length > 0 && args[0].Equals("module-selftest", StringComparison.OrdinalIgnoreCase))
            {
                return ModulePipelineSelfTest.Run();
            }

            if (args.Length > 0 && args[0].Equals("host-selftest", StringComparison.OrdinalIgnoreCase))
            {
                return HostPipelineSelfTest.Run();
            }

            if (args.Length > 0 && args[0].Equals("ui-selftest", StringComparison.OrdinalIgnoreCase))
            {
                // View models first: they carry no Win32 dependency and their
                // failures are precise. The startup pass then parses the real
                // XAML, which is what a Release launch actually executes.
                var viewModelExit = await UiViewModelSelfTest.RunAsync();
                if (viewModelExit != 0)
                {
                    return viewModelExit;
                }

                return UiStartupSelfTest.Run();
            }

            if (args.Length > 0 && args[0].Equals("udp-loopback-probe", StringComparison.OrdinalIgnoreCase))
            {
                return UdpLoopbackProbe.Run();
            }

            if (args.Length > 0 && args[0].Equals("udp-selftest", StringComparison.OrdinalIgnoreCase))
            {
                return await UdpRelaySelfTest.RunAsync();
            }

            if (args.Length > 0 && args[0].Equals("tcp-selftest", StringComparison.OrdinalIgnoreCase))
            {
                return await TcpRelaySelfTest.RunAsync();
            }

            if (args.Length > 0 && args[0].Equals("windivert-probe", StringComparison.OrdinalIgnoreCase))
            {
                return WinDivertDiagnostic.Run();
            }

            if (args.Length > 0 && args[0].Equals("windivert-tcp-probe", StringComparison.OrdinalIgnoreCase))
            {
                return await WinDivertTcpProbe.RunAsync();
            }

            if (args.Length > 0 && args[0].Equals("windivert-tcp-probe-cross", StringComparison.OrdinalIgnoreCase))
            {
                return await WinDivertTcpProbe.RunCrossProcessAsync();
            }

            if (args.Length > 0 && args[0].Equals("windivert-tcp-probe-client", StringComparison.OrdinalIgnoreCase))
            {
                return await WinDivertTcpProbe.RunClientAsync();
            }

            if (args.Length > 0 && args[0].Equals("windivert-bypass-probe", StringComparison.OrdinalIgnoreCase))
            {
                return await WinDivertBypassDiagnostic.RunAsync();
            }

            if (args.Length > 0 && args[0].Equals("run-leigod-demo", StringComparison.OrdinalIgnoreCase))
            {
                return await LeigodRedirectDemo.RunChildAsync(args.Skip(1).ToArray());
            }

            if (args.Length > 0 && args[0].Equals("inject", StringComparison.OrdinalIgnoreCase))
            {
                return await RunInjectAsync(args.Skip(1).ToArray());
            }

            var options = TestOptions.Parse(args);
            return await RunRelayTestAsync(options);
        }
        catch (ArgumentException ex)
        {
            Console.Error.WriteLine(ex.Message);
            Console.WriteLine();
            TestHelp.Print();
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine(ex.ToString());
            return 1;
        }
    }

    private static async Task<int> RunRelayTestAsync(TestOptions options)
    {
        var root = RepositoryPaths.FindRepositoryRoot(AppContext.BaseDirectory);
        var artifactMoniker = GetCurrentArtifactMoniker();
        var configuration = GetConfigurationName(artifactMoniker);
        var coreDir = Path.Combine(root, "artifacts", "bin", "ProxiFyre", artifactMoniker);
        var testHostSource = Path.Combine(root, "artifacts", "bin", "TrafficTestHost", artifactMoniker, "TrafficTestHost.exe");
        var testHostDir = Path.Combine(root, "artifacts", "tmp", "aot-test-host", DateTime.Now.ToString("yyyyMMdd_HHmmss_fff"));
        var testHostExe = Path.Combine(testHostDir, TrafficTestConstants.DefaultCoreProcessName);
        var configPath = Path.Combine(coreDir, "traffic-test-config.json");
        var logPath = Path.Combine(coreDir, "proxifyre-core.log");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };

        if (!File.Exists(testHostSource))
        {
            Console.Error.WriteLine($"AOT test host executable not found: {testHostSource}");
            Console.Error.WriteLine($"Run .\\scripts\\proxifyre.ps1 build -Configuration {configuration} before test.");
            return 1;
        }

        if (!Directory.Exists(coreDir))
        {
            Console.Error.WriteLine($"ProxiFyre build output not found: {coreDir}");
            Console.Error.WriteLine($"Run .\\scripts\\proxifyre.ps1 build -Configuration {configuration} before test.");
            return 1;
        }

        var moduleDll = Path.Combine(root, "artifacts", "native", configuration, "ProxiFyre.Module.dll");
        if (!File.Exists(moduleDll))
        {
            Console.Error.WriteLine($"AOT module DLL not found: {moduleDll}");
            Console.Error.WriteLine($"Run .\\scripts\\proxifyre.ps1 build -Configuration {configuration} before test.");
            return 1;
        }

        var stunEndPoint = options.Kind == TestKind.Stun
            ? await StunClient.ResolveEndPointAsync(options.StunHost, options.StunPort, options.StunAddressFamily, cts.Token)
            : null;

        Directory.CreateDirectory(testHostDir);
        CopyTestHostFiles(Path.GetDirectoryName(testHostSource)!, testHostDir);
        File.Copy(testHostSource, testHostExe, overwrite: true);
        File.WriteAllText(logPath, string.Empty);
        File.WriteAllText(
            configPath,
            JsonSerializer.Serialize(
                new
                {
                    coreProcessName = Path.GetFileName(testHostExe),
                    apps = BuildAppPatterns(options)
                },
                new JsonSerializerOptions { WriteIndented = true }));

        Process? testHost = null;
        try
        {
            testHost = StartTestHost(testHostExe, testHostDir);
            await WaitForMainWindowAsync(testHost, cts.Token);
            Console.WriteLine($"AOT test host: {Path.GetFileName(testHostExe)} pid={testHost.Id}");

            using var module = new AotModuleTestController(
                configPath,
                logPath,
                Console.WriteLine,
                options.Detailed);
            await module.LoadAndRunAsync(
                testHost.Id,
                Path.GetFileName(testHostExe),
                testHostExe,
                BuildAppPatterns(options),
                LicenseKey.CreateKey(LicenseKey.GetCurrentDeviceId()),
                cts.Token).ConfigureAwait(false);
            await WaitForCoreReadyAsync(logPath, cts.Token);

            var result = options.Kind == TestKind.Curl
                ? await CurlTest.RunAsync(options, root, cts.Token)
                : await StunBindingTest.RunAsync(options, stunEndPoint!, cts.Token);

            await Task.Delay(TimeSpan.FromSeconds(1), cts.Token);
            var failed = !result.Success;
            CoreLogReporter.PrintLogSummary(logPath, includeRelevantLines: options.Detailed || failed);

            return result.Success ? 0 : 1;
        }
        catch (OperationCanceledException)
        {
            return 130;
        }
        finally
        {
            if (testHost is { HasExited: false })
            {
                testHost.Kill(entireProcessTree: true);
                await testHost.WaitForExitAsync();
            }

            testHost?.Dispose();
            TryDeleteDirectory(testHostDir);
        }
    }

    private static string GetCurrentArtifactMoniker()
    {
        var baseDirectory = AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        var directoryName = Path.GetFileName(baseDirectory);
        return string.IsNullOrWhiteSpace(directoryName)
            ? "debug_win-x64"
            : directoryName;
    }

    private static string GetConfigurationName(string artifactMoniker)
    {
        return artifactMoniker.StartsWith("release_", StringComparison.OrdinalIgnoreCase)
            ? "Release"
            : "Debug";
    }

    private static Process StartTestHost(string testHostExe, string testHostDir)
    {
        var process = new Process
        {
            StartInfo = new ProcessStartInfo
            {
                FileName = testHostExe,
                WorkingDirectory = testHostDir,
                UseShellExecute = false
            }
        };

        if (!process.Start())
        {
            process.Dispose();
            throw new InvalidOperationException($"Failed to start AOT test host: {testHostExe}");
        }

        return process;
    }

    private static async Task WaitForCoreReadyAsync(string logPath, CancellationToken cancellationToken)
    {
        await CoreLogReporter.WaitForLogLineAsync(logPath, "WinDivert packet router started.", TimeSpan.FromSeconds(15), cancellationToken);
        await Task.Delay(TimeSpan.FromMilliseconds(500), cancellationToken);
    }

    private static async Task WaitForMainWindowAsync(Process process, CancellationToken cancellationToken)
    {
        var deadline = DateTimeOffset.UtcNow + TimeSpan.FromSeconds(10);
        while (DateTimeOffset.UtcNow < deadline)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (process.HasExited)
            {
                throw new InvalidOperationException($"AOT test host exited early with code {process.ExitCode}.");
            }

            process.Refresh();
            if (process.MainWindowHandle != nint.Zero)
            {
                return;
            }

            await Task.Delay(100, cancellationToken);
        }

        throw new TimeoutException("Timed out waiting for AOT test host window.");
    }

    private static void CopyTestHostFiles(string sourceDirectory, string targetDirectory)
    {
        foreach (var file in Directory.EnumerateFiles(sourceDirectory))
        {
            var fileName = Path.GetFileName(file);
            if (fileName.Equals("TrafficTestHost.exe", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            File.Copy(file, Path.Combine(targetDirectory, fileName), overwrite: true);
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
        }
    }

    private static string[] BuildAppPatterns(TestOptions options)
    {
        return options.Kind switch
        {
            TestKind.Curl => ["curl.exe"],
            TestKind.Stun => [ProcessIdentity.GetCurrentExecutableName()],
            _ => throw new ArgumentOutOfRangeException(nameof(options))
        };
    }

    private static async Task<int> RunInjectAsync(string[] args)
    {
        string configPath = "app-config.json";
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals("--config", StringComparison.OrdinalIgnoreCase))
            {
                configPath = args[i + 1];
                break;
            }
        }

        configPath = Path.GetFullPath(configPath);
        if (!File.Exists(configPath))
        {
            Console.WriteLine($"Config file '{configPath}' not found. Generating default config with leishenSdk.exe and ProxiFyre.Probe.dll...");
            var defaultConfig = new
            {
                coreProcessName = "leishenSdk.exe",
                moduleDllName = "ProxiFyre.Probe.dll",
                apps = new[] { "steam.exe" }
            };
            File.WriteAllText(configPath, JsonSerializer.Serialize(defaultConfig, new JsonSerializerOptions { WriteIndented = true }));
        }

        Console.WriteLine($"Loading configuration from '{configPath}'...");
        var appConfig = AppConfiguration.Load(configPath);
        Console.WriteLine($"Target Process Name: {appConfig.CoreProcessName}");
        Console.WriteLine($"Module DLL Name: {appConfig.ModuleDllName}");

        string targetProcNameWithoutExe = Path.GetFileNameWithoutExtension(appConfig.CoreProcessName);
        var processes = Process.GetProcessesByName(targetProcNameWithoutExe);
        if (processes.Length == 0)
        {
            Console.Error.WriteLine($"Error: Target process '{appConfig.CoreProcessName}' is not running.");
            Console.Error.WriteLine("Please start the target process first!");
            return 1;
        }

        var process = processes[0];
        Console.WriteLine($"Found target process: {process.ProcessName} pid={process.Id}");

        var root = RepositoryPaths.FindRepositoryRoot(AppContext.BaseDirectory);
        var artifactMoniker = GetCurrentArtifactMoniker();
        var logPath = Path.Combine(root, "artifacts", "bin", "ProxiFyre", artifactMoniker, "proxifyre-core.log");

        using var cts = new CancellationTokenSource();
        Console.CancelKeyPress += (_, e) =>
        {
            e.Cancel = true;
            Console.WriteLine("Cancel key pressed. Stopping inject controller...");
            cts.Cancel();
        };

        Console.WriteLine("Injecting AOT module/probe...");
        using var module = new AotModuleTestController(configPath, logPath, Console.WriteLine);
        try
        {
            var task = module.LoadAndRunAsync(
                process.Id,
                appConfig.CoreProcessName,
                process.MainModule?.FileName,
                appConfig.Apps,
                LicenseKey.CreateKey(LicenseKey.GetCurrentDeviceId()),
                cts.Token);

            Console.WriteLine("Inject controller active. Press Ctrl+C to exit and stop probing.");
            await task.ConfigureAwait(false);

            while (!cts.IsCancellationRequested)
            {
                await Task.Delay(500, cts.Token);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error during injection/monitoring: {ex.Message}");
            return 1;
        }

        Console.WriteLine("Controller stopped. Target hooks will automatically clean up.");
        return 0;
    }
}
