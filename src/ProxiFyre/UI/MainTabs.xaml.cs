using System.Collections.Specialized;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;

namespace ProxiFyre;

/// <summary>
/// Which page the console host is showing. The values are ordered to match the
/// Ctrl+1..6 accelerators.
/// </summary>
internal enum MainTabsPage
{
    Overview = 0,
    Connections = 1,
    Rules = 2,
    Logs = 3,
    Diagnostics = 4,
    Settings = 5
}

/// <summary>
/// Navigation host for the console UI. It owns the six pages, the left rail and
/// the traffic status bar, and keeps the public surface the main window was
/// written against (<see cref="Apps"/>, <see cref="Logs"/>, <see cref="RuleEntry"/>,
/// the request events and the setters) so no host code had to change.
///
/// The header bar and announcement panel stay in the window. The rule entry bar
/// lives on the Application Rules page (<see cref="RuleEntry"/> forwards that
/// single instance) so the target process name and custom rule input sit with
/// the rules they modify instead of above every page.
/// </summary>
public partial class MainTabs : UserControl
{
    private readonly DispatcherTimer _tickTimer = new()
    {
        Interval = TimeSpan.FromSeconds(1)
    };

    private SessionOverviewViewModel? _overview;
    private ConnectionTelemetryStore? _connectionStore;
    private TrafficSummaryViewModel? _trafficSummary;
    private ConnectionsViewModel? _connections;
    private DiagnosticsViewModel? _diagnostics;
    private RelayControlViewModel? _relay;
    private Window? _attachedWindow;

    public MainTabs()
    {
        InitializeComponent();
        BuildViewModels();
        WireRuleEvents();
        WireSettingsEvents();
        HookRuleCollection();
        _tickTimer.Tick += TickTimer_Tick;
        _tickTimer.Start();
        Loaded += MainTabs_Loaded;
        Unloaded += MainTabs_Unloaded;
    }

    public event EventHandler? SearchChanged;

    public event EventHandler<ItemRequestedEventArgs>? EditAppRequested;

    public event EventHandler<ItemRequestedEventArgs>? ToggleEnabledRequested;

    public event EventHandler<ItemRequestedEventArgs>? RemoveAppRequested;

    public event EventHandler? ReloadRequested;

    public event EventHandler<UuPatchToggleRequestedEventArgs>? UuPatchToggleRequested;

    public event EventHandler<DetailedLoggingToggleRequestedEventArgs>? DetailedLoggingToggleRequested;

    /// <summary>Rule list the host binds to its filtered rules view.</summary>
    public ListBox Apps => RulesHost.Apps;

    /// <summary>
    /// The one rule entry bar, hosted on the Application Rules page. The window
    /// keeps using <c>RuleEntry.CoreProcessName</c> and its request events; this
    /// forwards that instance instead of creating a second one.
    /// </summary>
    public RuleEntryBar RuleEntry => RuleEntryHost;

    /// <summary>Log list the host appends formatted lines to.</summary>
    public ListBox Logs => LogsHost.Logs;

    public string SearchText => RulesHost.SearchText;

    /// <summary>Row store behind the connections page; the host feeds it telemetry.</summary>
    internal ConnectionTelemetryStore ConnectionTelemetry => _connectionStore!;

    /// <summary>Relay lifecycle state machine shown on the overview page.</summary>
    internal RelayControlViewModel RelayControl => _relay!;

    /// <summary>Log projection behind the log page; null before a source is attached.</summary>
    internal LogsViewModel? LogViewModel => LogsHost.ViewModel;

    internal DiagnosticsViewModel Diagnostics => _diagnostics!;

    internal SessionOverviewViewModel Overview => _overview!;

    internal ConnectionsViewModel Connections => _connections!;

    /// <summary>Currently visible page.</summary>
    internal MainTabsPage CurrentPage { get; private set; } = MainTabsPage.Overview;

    /// <summary>
    /// Registers the host start/stop delegates. Until this is called the overview
    /// start/stop commands stay disabled and the page says why, instead of
    /// pretending the relay is controllable.
    /// </summary>
    internal void SetRelayHandlers(
        Func<CancellationToken, IProgress<RelayStartPhase>, Task<RelayStartOutcome>>? start,
        Func<Task>? stop)
    {
        _relay!.SetHandlers(start, stop);
    }

    /// <summary>Directory the log page reveals; null keeps the button disabled.</summary>
    public void SetLogDirectory(string? directory)
    {
        LogsHost.SetLogDirectory(directory);
    }

    /// <summary>
    /// Explicit log-source entry point. The legacy
    /// <c>Tabs.Logs.ItemsSource = _logs</c> assignment is still adopted (the page
    /// detects the first string collection assigned to its list), but hosts
    /// should prefer this call because it does not depend on that detection.
    /// </summary>
    public void AttachLogSource(System.Collections.ObjectModel.ObservableCollection<string> source)
    {
        LogsHost.AttachSource(source);
    }

    /// <summary>Switches pages and keeps the rail in sync.</summary>
    internal void NavigateTo(MainTabsPage page)
    {
        OverviewPanel.Visibility = Visible(page == MainTabsPage.Overview);
        ConnectionsPanel.Visibility = Visible(page == MainTabsPage.Connections);
        RulesPanel.Visibility = Visible(page == MainTabsPage.Rules);
        LogsPanel.Visibility = Visible(page == MainTabsPage.Logs);
        DiagnosticsPanel.Visibility = Visible(page == MainTabsPage.Diagnostics);
        SettingsPanel.Visibility = Visible(page == MainTabsPage.Settings);

        NavOverview.IsChecked = page == MainTabsPage.Overview;
        NavConnections.IsChecked = page == MainTabsPage.Connections;
        NavRules.IsChecked = page == MainTabsPage.Rules;
        NavLogs.IsChecked = page == MainTabsPage.Logs;
        NavDiagnostics.IsChecked = page == MainTabsPage.Diagnostics;
        NavSettings.IsChecked = page == MainTabsPage.Settings;

        CurrentPage = page;

        if (page == MainTabsPage.Logs)
        {
            LogsHost.ScrollToEnd();
        }
    }

    internal void SetSettingsViewModel(SettingsViewModel viewModel)
    {
        SettingsHost.DataContext = viewModel;
    }

    public void SetConfigPath(string configPath)
    {
        _overview!.SetConfigPath(configPath);
    }

    public void SetCoreProcessInfo(string text, string networkOwnerHint)
    {
        _overview!.SetCoreProcessInfo(text, networkOwnerHint);
    }

    public void SetLicenseKey(string? licenseKey)
    {
        _overview!.SetLicenseKey(licenseKey);
    }

    public void ScrollLogToEnd()
    {
        LogsHost.ScrollToEnd();
    }

    /// <summary>Ctrl+F for the current page; false when the page has no search field.</summary>
    internal bool FocusCurrentSearch()
    {
        switch (CurrentPage)
        {
            case MainTabsPage.Connections:
                ConnectionsHost.FocusSearch();
                return true;
            case MainTabsPage.Logs:
                LogsHost.FocusSearch();
                return true;
            case MainTabsPage.Rules:
                RulesHost.FocusSearch();
                return true;
            default:
                return false;
        }
    }

    /// <summary>Esc: clears the connection detail pane; false when nothing happened.</summary>
    internal bool HandleEscape()
    {
        return CurrentPage == MainTabsPage.Connections && ConnectionsHost.ClearSelection();
    }

    /// <summary>F5 on the current page.</summary>
    internal async Task RefreshCurrentPageAsync()
    {
        switch (CurrentPage)
        {
            case MainTabsPage.Diagnostics:
                await Diagnostics.RefreshAsync().ConfigureAwait(true);
                break;
            case MainTabsPage.Connections:
                _connections?.Ticker();
                break;
            case MainTabsPage.Logs:
                LogsHost.ScrollToEnd();
                break;
        }
    }

    private void BuildViewModels()
    {
        _connectionStore = new ConnectionTelemetryStore(action => Dispatcher.InvokeAsync(action));
        _trafficSummary = new TrafficSummaryViewModel(_connectionStore);
        _relay = new RelayControlViewModel(action => Dispatcher.InvokeAsync(action));
        _connections = new ConnectionsViewModel(_connectionStore);
        _overview = new SessionOverviewViewModel(_relay, _connectionStore);
        _diagnostics = new DiagnosticsViewModel(
            WinDivertNative.Inspect,
            action => Dispatcher.InvokeAsync(action));

        DashboardHost.Attach(_overview);
        ConnectionsHost.Attach(_connections);
        DiagnosticsHost.Attach(_diagnostics);
        StatusBar.Attach(_trafficSummary);

        _connectionStore.Changed += (_, _) => RefreshOverviewMetrics();
        _relay.PropertyChanged += (_, _) => RefreshOverviewMetrics();
        _overview.ReloadRequested += (_, _) => ReloadRequested?.Invoke(this, EventArgs.Empty);
    }

    private void WireRuleEvents()
    {
        RulesHost.SearchChanged += (_, _) => SearchChanged?.Invoke(this, EventArgs.Empty);
        RulesHost.EditAppRequested += (_, e) => EditAppRequested?.Invoke(this, e);
        RulesHost.ToggleEnabledRequested += (_, e) => ToggleEnabledRequested?.Invoke(this, e);
        RulesHost.RemoveAppRequested += (_, e) => RemoveAppRequested?.Invoke(this, e);
    }

    private void WireSettingsEvents()
    {
        SettingsHost.UuPatchToggleRequested += (_, e) => UuPatchToggleRequested?.Invoke(this, e);
        SettingsHost.DetailedLoggingToggleRequested += (_, e) => DetailedLoggingToggleRequested?.Invoke(this, e);
    }

    /// <summary>
    /// Keeps the overview rule counter honest without host cooperation: the list
    /// bound to <see cref="Apps"/> is observed directly, so the number always
    /// matches what the rules page shows.
    /// </summary>
    private void HookRuleCollection()
    {
        if (Apps.Items is INotifyCollectionChanged collection)
        {
            collection.CollectionChanged += (_, _) => RefreshOverviewMetrics();
        }

        RefreshOverviewMetrics();
    }

    private void RefreshOverviewMetrics()
    {
        if (_overview is null)
        {
            return;
        }

        var rules = Apps.Items.OfType<ConfiguredApplication>().ToArray();
        _overview.SetRuleCounts(rules.Count(rule => rule.IsEnabled), rules.Length);

        if (LogViewModel is { } logs)
        {
            _overview.SetAlerts(logs.GetRecentAlerts());
        }
    }

    private void MainTabs_Loaded(object sender, RoutedEventArgs e)
    {
        // Accelerators live on the owning window: focus can sit in the header bar
        // or the announcement banner, which are outside this control.
        if (_attachedWindow is null)
        {
            _attachedWindow = Window.GetWindow(this);
            if (_attachedWindow is not null)
            {
                _attachedWindow.PreviewKeyDown += Window_PreviewKeyDown;
            }
        }

        RefreshOverviewMetrics();

        if (_diagnostics is { HasReport: false, IsRunning: false })
        {
            // First visit shows the local environment without any handle probe.
            _ = _diagnostics.RefreshAsync();
        }
    }

    private void MainTabs_Unloaded(object sender, RoutedEventArgs e)
    {
        _tickTimer.Stop();
        if (_attachedWindow is not null)
        {
            _attachedWindow.PreviewKeyDown -= Window_PreviewKeyDown;
            _attachedWindow = null;
        }
    }

    private void TickTimer_Tick(object? sender, EventArgs e)
    {
        _connections?.Ticker();
        StatusBar.Refresh();
        RefreshOverviewMetrics();
    }

    private void Window_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        var focused = Keyboard.FocusedElement as DependencyObject;
        var isInTextBox = IsWithinTextBox(focused);

        if ((Keyboard.Modifiers & ModifierKeys.Control) == ModifierKeys.Control)
        {
            switch (e.Key)
            {
                case Key.D1:
                case Key.NumPad1:
                    NavigateTo(MainTabsPage.Overview);
                    e.Handled = true;
                    return;
                case Key.D2:
                case Key.NumPad2:
                    NavigateTo(MainTabsPage.Connections);
                    e.Handled = true;
                    return;
                case Key.D3:
                case Key.NumPad3:
                    NavigateTo(MainTabsPage.Rules);
                    e.Handled = true;
                    return;
                case Key.D4:
                case Key.NumPad4:
                    NavigateTo(MainTabsPage.Logs);
                    e.Handled = true;
                    return;
                case Key.D5:
                case Key.NumPad5:
                    NavigateTo(MainTabsPage.Diagnostics);
                    e.Handled = true;
                    return;
                case Key.D6:
                case Key.NumPad6:
                    NavigateTo(MainTabsPage.Settings);
                    e.Handled = true;
                    return;
                case Key.F:
                    if (FocusCurrentSearch())
                    {
                        e.Handled = true;
                    }

                    return;
                case Key.A:
                    // Never steal Select All from a text box.
                    if (!isInTextBox && CurrentPage == MainTabsPage.Rules && IsDescendantOf(focused, Apps))
                    {
                        Apps.SelectAll();
                        e.Handled = true;
                    }

                    return;
            }

            return;
        }

        switch (e.Key)
        {
            case Key.F5:
                _ = RefreshCurrentPageAsync();
                e.Handled = true;
                break;
            case Key.Escape:
                if (HandleEscape())
                {
                    e.Handled = true;
                }

                break;
            case Key.Delete:
                if (!isInTextBox && CurrentPage == MainTabsPage.Rules && IsDescendantOf(focused, Apps))
                {
                    RemoveSelectedRule();
                    e.Handled = true;
                }

                break;
        }
    }

    private void RemoveSelectedRule()
    {
        if (Apps.SelectedItem is ConfiguredApplication selected)
        {
            RemoveAppRequested?.Invoke(this, new ItemRequestedEventArgs(selected));
        }
    }

    private static Visibility Visible(bool value) => value ? Visibility.Visible : Visibility.Collapsed;

    private static bool IsWithinTextBox(DependencyObject? focused)
    {
        var current = focused;
        while (current is not null)
        {
            if (current is TextBox or PasswordBox or RichTextBox)
            {
                return true;
            }

            current = VisualTreeHelper.GetParent(current) ?? LogicalTreeHelper.GetParent(current);
        }

        return false;
    }

    private static bool IsDescendantOf(DependencyObject? candidate, DependencyObject ancestor)
    {
        var current = candidate;
        while (current is not null)
        {
            if (ReferenceEquals(current, ancestor))
            {
                return true;
            }

            current = VisualTreeHelper.GetParent(current) ?? LogicalTreeHelper.GetParent(current);
        }

        return false;
    }

    private void NavOverview_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Overview);

    private void NavConnections_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Connections);

    private void NavRules_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Rules);

    private void NavLogs_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Logs);

    private void NavDiagnostics_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Diagnostics);

    private void NavSettings_Click(object sender, RoutedEventArgs e) => NavigateTo(MainTabsPage.Settings);
}
