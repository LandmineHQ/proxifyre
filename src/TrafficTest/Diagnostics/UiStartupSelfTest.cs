using System.Diagnostics;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using ProxiFyre;

namespace TrafficTest;

/// <summary>
/// Loads the real WPF resources and constructs the real windows on an STA
/// thread. This is the coverage that was missing when a Release build shipped
/// with a resource URI that only failed at launch: the console view-model tests
/// never touched XAML, so a broken theme merge was invisible until a user
/// started the application.
///
/// Nothing here shows a window, pumps the message loop, injects into a process,
/// or opens a WinDivert handle. The main window is constructed because its XAML
/// and the theme it merges are the code under test; its resources are released
/// through the same path the close handler uses.
///
/// WPF allows exactly one <see cref="Application"/> per AppDomain, so every case
/// runs inside one STA thread that owns one application instance. A second
/// attempt would fail with "Cannot create more than one System.Windows.Application
/// instance", which says nothing about the resources under test.
/// </summary>
internal static class UiStartupSelfTest
{
    private static readonly TimeSpan StartupBudget = TimeSpan.FromSeconds(60);

    private static int _checks;
    private static int _failures;

    public static int Run()
    {
        _checks = 0;
        _failures = 0;

        Console.WriteLine("UI startup self test");

        RunOnStaThread();

        Console.WriteLine();
        if (_failures > 0)
        {
            Console.Error.WriteLine($"FAIL: {_failures} of {_checks} UI startup checks failed.");
            return 1;
        }

        Console.WriteLine($"PASS: {_checks} UI startup checks passed.");
        return 0;
    }

    private static void RunOnStaThread()
    {
        Exception? unexpected = null;
        var thread = new Thread(() =>
        {
            try
            {
                RunAllCases();
            }
            catch (Exception ex)
            {
                unexpected = ex;
            }
            finally
            {
                Dispatcher.CurrentDispatcher.InvokeShutdown();
            }
        })
        {
            IsBackground = true,
            Name = "ui-startup-selftest"
        };

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();

        if (!thread.Join(StartupBudget))
        {
            _failures++;
            Console.Error.WriteLine($"  FAIL startup thread did not finish within {StartupBudget.TotalSeconds:F0}s");
            return;
        }

        if (unexpected is not null)
        {
            _failures++;
            Console.Error.WriteLine($"  FAIL startup thread threw {unexpected.GetType().Name}: {unexpected.Message}");
        }
    }

    private static void RunAllCases()
    {
        // Constructing App runs the real App.xaml, including its merged theme
        // dictionary. This is the exact call that terminated the shipped Release
        // build, so it must be the first thing the test does.
        App app;
        try
        {
            app = new App();
            app.InitializeComponent();
        }
        catch (Exception ex)
        {
            // Without an application object none of the resource assertions can
            // run. Report the parse failure with its full chain, which is what
            // an operator would otherwise only find in the event log.
            Check(false, $"App.InitializeComponent threw {Describe(ex)}");
            return;
        }

        Case("application merges the console theme", () => ApplicationMergesTheme(app));
        Case("main window parses and builds its content tree", MainWindowParses);
        Case("every XAML control constructs", EveryXamlControlConstructs);
        Case("startup failure reporter writes an actionable record", ReporterWritesRecord);
        Case("startup failure reporter survives an unwritable directory", ReporterSurvivesUnwritableDirectory);

        app.Shutdown();
    }

    private static void Case(string name, Action test)
    {
        Console.WriteLine($"  {name}");
        try
        {
            test();
        }
        catch (Exception ex)
        {
            _failures++;
            Console.Error.WriteLine($"  FAIL {name}: {Describe(ex)}");
        }
    }

    private static string Describe(Exception exception)
    {
        var messages = new List<string>();
        for (Exception? current = exception; current is not null; current = current.InnerException)
        {
            messages.Add($"{current.GetType().Name}: {current.Message}");
        }

        return string.Join(" -> ", messages);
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

    // ----- real WPF startup -----------------------------------------------

    private static void ApplicationMergesTheme(Application app)
    {
        // These keys exist only in ConsoleTheme.xaml. Resolving one of each kind
        // proves the merged dictionary was loaded, not merely that a dictionary
        // object was created.
        Check(app.TryFindResource("ConsolePageBackgroundBrush") is not null, "theme brush ConsolePageBackgroundBrush must resolve");
        Check(app.TryFindResource("ConsolePanelBrush") is not null, "theme brush ConsolePanelBrush must resolve");
        Check(app.TryFindResource("ConsoleButtonStyle") is not null, "theme style ConsoleButtonStyle must resolve");
        Check(app.TryFindResource("ConsoleTextBoxStyle") is not null, "theme style ConsoleTextBoxStyle must resolve");
        Check(app.TryFindResource("ConsoleUiFontFamily") is not null, "theme font ConsoleUiFontFamily must resolve");
        Check(app.TryFindResource("BoolToVisibility") is not null, "theme converter BoolToVisibility must resolve");

        // The implicit styles in App.xaml depend on the theme's keyed styles.
        // A window style that resolves proves the merge happened before the
        // implicit setters were applied.
        var windowStyle = app.TryFindResource(typeof(Window)) as Style;
        Check(windowStyle is not null, "the implicit Window style must exist");
        Check(windowStyle?.Setters.Count > 0, "the implicit Window style must carry setters from App.xaml");
    }

    private static void MainWindowParses()
    {
        MainWindow? window = null;
        try
        {
            // Constructing the window parses MainWindow.xaml and every UserControl
            // it instantiates. It is not shown, so Loaded never runs: no
            // injection, no WinDivert handle, no module discovery.
            window = new MainWindow();

            Check(window.Title == "ProxiFyre Direct Relay", $"unexpected title '{window.Title}'");
            Check(window.Width > 0 && window.Height > 0, "the window must have a sized layout");
            Check(window.Content is not null, "the window must have a content tree");

            // The named parts come from MainWindow.xaml. A miss here means the
            // markup changed without the host code following.
            Check(window.FindName("Header") is not null, "MainWindow.xaml must define the Header part");
            Check(window.FindName("Announcement") is not null, "MainWindow.xaml must define the Announcement part");
            Check(window.FindName("Tabs") is not null, "MainWindow.xaml must define the Tabs part");

            // The target process name and custom rule entry belong to the
            // Application Rules page, not to the window above every page. This
            // fails if the bar is put back in the window.
            Check(window.FindName("RuleEntry") is null, "the window must not host a top-level RuleEntry bar");

            var tabs = window.FindName("Tabs") as MainTabs;
            Check(tabs is not null, "the Tabs part must be the console navigation host");

            var entry = tabs?.RuleEntry;
            Check(entry is not null, "the rules page must expose the one rule entry bar");
            Check(entry?.FindName("CoreProcessNameInput") is TextBox, "the rule entry bar must keep the target process name box");
            Check(entry?.FindName("AppInput") is TextBox, "the rule entry bar must keep the custom rule input");

            Check(
                tabs?.FindName("RulesPanel") is Panel rulesPanel
                && entry is not null
                && IsWithinLogicalAncestor(entry, rulesPanel),
                "the rule entry bar must sit inside the Application Rules page");
        }
        finally
        {
            window?.ReleaseWithoutShowing();

            // ReleaseWithoutShowing disposes the tray icon and logger; closing
            // the window afterwards keeps no handle alive for the next case.
            window?.Close();
        }
    }

    private static void EveryXamlControlConstructs()
    {
        // Every UI code-behind has a parameterless constructor, so each one can
        // be proved to parse. MainWindow has its own case above.
        var controlTypes = typeof(MainWindow).Assembly
            .GetTypes()
            .Where(type => type.Namespace == "ProxiFyre"
                && typeof(FrameworkElement).IsAssignableFrom(type)
                && type != typeof(MainWindow)
                && !type.IsAbstract
                && type.GetConstructor(Type.EmptyTypes) is not null)
            .OrderBy(type => type.Name, StringComparer.Ordinal)
            .ToArray();

        Check(controlTypes.Length >= 10, $"expected the full console control set, found {controlTypes.Length}");

        foreach (var type in controlTypes)
        {
            object? instance = null;
            try
            {
                instance = Activator.CreateInstance(type);
                Check(instance is FrameworkElement, $"{type.Name} must construct as a framework element");
            }
            catch (TargetInvocationException ex)
            {
                var inner = ex.InnerException ?? ex;
                Check(false, $"{type.Name} failed to construct: {Describe(inner)}");
            }
            finally
            {
                (instance as IDisposable)?.Dispose();
            }
        }
    }

    // ----- startup failure reporting --------------------------------------

    private static void ReporterWritesRecord()
    {
        var directory = Path.Combine(Path.GetTempPath(), "proxifyre-startup-reporter-" + Guid.NewGuid().ToString("N"));
        try
        {
            var exception = new InvalidOperationException("synthetic startup failure", new IOException("inner cause"));
            var path = StartupFailureReporter.TryWrite(directory, "ui.startup", exception);

            Check(path is not null, "the reporter must return the file it wrote");
            if (path is null)
            {
                return;
            }

            Check(File.Exists(path), "the startup error file must exist");

            var text = File.ReadAllText(path);
            Check(text.Contains("ui.startup", StringComparison.Ordinal), "the record must name the startup stage");
            Check(text.Contains("synthetic startup failure", StringComparison.Ordinal), "the record must carry the exception message");
            Check(text.Contains("InvalidOperationException", StringComparison.Ordinal), "the record must carry the exception type");
            Check(text.Contains("inner cause", StringComparison.Ordinal), "the record must carry the inner exception");

            // Appending a second failure must not truncate the first one.
            StartupFailureReporter.TryWrite(directory, "ui.startup", new IOException("second failure"));
            var lines = File.ReadAllLines(path).Where(line => line.Trim().Length > 0).ToArray();
            Check(lines.Length == 2, $"expected two appended records, found {lines.Length}");
        }
        finally
        {
            TryDeleteDirectory(directory);
        }
    }

    private static void ReporterSurvivesUnwritableDirectory()
    {
        // A path whose parent is a file cannot be created as a directory. The
        // reporter must report that as "no log path" instead of throwing, so the
        // original startup exception is never replaced by a logging exception.
        var blocker = Path.Combine(Path.GetTempPath(), "proxifyre-startup-blocker-" + Guid.NewGuid().ToString("N"));
        try
        {
            File.WriteAllText(blocker, "not a directory");
            var path = StartupFailureReporter.TryWrite(
                Path.Combine(blocker, "logs"),
                "ui.startup",
                new InvalidOperationException("failure while the log directory is unwritable"));

            Check(path is null, $"an unwritable directory must yield no path, got '{path}'");
        }
        finally
        {
            try
            {
                if (File.Exists(blocker))
                {
                    File.Delete(blocker);
                }
            }
            catch (Exception)
            {
                // A leftover temporary file must not fail the self test.
            }
        }
    }

    /// <summary>
    /// True when <paramref name="candidate"/> has <paramref name="ancestor"/> in
    /// its logical parent chain. The rules page is a Grid that also contains the
    /// rule list, so a presence check alone would not prove where the bar sits.
    /// </summary>
    private static bool IsWithinLogicalAncestor(DependencyObject candidate, DependencyObject ancestor)
    {
        for (var current = candidate; current is not null; current = LogicalTreeHelper.GetParent(current))
        {
            if (ReferenceEquals(current, ancestor))
            {
                return true;
            }
        }

        return false;
    }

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
            // The temp folder is reclaimed by the operating system.
        }
    }
}
