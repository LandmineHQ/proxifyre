using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;

namespace ProxiFyre;

internal static class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        // A WinExe with requireAdministrator shows nothing when the first window
        // fails to parse: the process just disappears. Every startup path is
        // wrapped once so the failure is written to logs/startup-errors.log and
        // shown in a dialog instead of only reaching the Windows event log.
        try
        {
            return Run(args);
        }
        catch (Exception ex)
        {
            return StartupFailureReporter.Report(ex, DescribeStartupStage(args));
        }
    }

    private static int Run(string[] args)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            MessageBox.Show("This program requires Windows and the signed WinDivert driver.", "ProxiFyre", MessageBoxButton.OK, MessageBoxImage.Error);
            return 1;
        }

        if (UuElevation.IsElevatedUiLaunch(args))
        {
            return RunUi(TimeSpan.FromSeconds(10));
        }

        if (args.Length > 0)
        {
            return Cli.RunAsync(args).GetAwaiter().GetResult();
        }

        return RunUi(TimeSpan.Zero);
    }

    private static string DescribeStartupStage(string[] args)
    {
        if (args.Length == 0)
        {
            return "ui.startup";
        }

        return UuElevation.IsElevatedUiLaunch(args) ? "ui.elevated-startup" : "cli";
    }

    private static int RunUi(TimeSpan singleInstanceRetryTimeout)
    {
        if (!UiSingleInstanceCoordinator.TryAcquirePrimary(
                singleInstanceRetryTimeout,
                out var singleInstance))
        {
            return 0;
        }

        using (singleInstance)
        {
            var app = new App();
            app.InitializeComponent();
            var mainWindow = new MainWindow();
            singleInstance.StartListening(app.Dispatcher, mainWindow.ShowAndActivate);
            return app.Run(mainWindow);
        }
    }
}
