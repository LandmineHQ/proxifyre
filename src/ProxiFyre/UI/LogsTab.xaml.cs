using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace ProxiFyre;

/// <summary>
/// Log pane. The host keeps ownership of the raw
/// <see cref="ObservableCollection{T}"/> of formatted lines and assigns it to
/// <see cref="Logs"/> as before; this control detects that assignment and swaps
/// in a filtered projection, so the public contract stays a <see cref="ListBox"/>
/// while the pane gains level/category/search filtering.
/// </summary>
public partial class LogsTab : UserControl
{
    private LogsViewModel? _viewModel;
    private ObservableCollection<string>? _source;
    private bool _isSwappingItemsSource;

    public LogsTab()
    {
        InitializeComponent();
        Loaded += LogsTab_Loaded;
        Unloaded += LogsTab_Unloaded;

        var descriptor = DependencyPropertyDescriptor.FromProperty(
            ItemsControl.ItemsSourceProperty,
            typeof(ItemsControl));
        descriptor?.AddValueChanged(LogList, LogList_ItemsSourceChanged);
    }

    /// <summary>The list the host binds. Kept for MainWindow compatibility.</summary>
    public ListBox Logs => LogList;

    internal LogsViewModel? ViewModel => _viewModel;

    /// <summary>
    /// Attaches a log source explicitly. Calling this is optional: assigning an
    /// <see cref="ObservableCollection{T}"/> to <see cref="Logs"/> has the same
    /// effect, which is what the current host does.
    /// </summary>
    public void AttachSource(ObservableCollection<string> source)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (ReferenceEquals(_source, source))
        {
            return;
        }

        _source = source;
        _viewModel = new LogsViewModel(source);
        _viewModel.ScrollToEndRequested += (_, _) => Dispatcher.InvokeAsync(
            ScrollToEnd,
            DispatcherPriority.Background);
        DataContext = _viewModel;
        SwapItemsSource();
    }

    /// <summary>
    /// Directory the "open log folder" button reveals. A null value disables the
    /// button instead of opening an unrelated folder.
    /// </summary>
    public void SetLogDirectory(string? directory)
    {
        if (_viewModel is null)
        {
            _pendingLogDirectory = directory;
            return;
        }

        _viewModel.LogDirectory = directory;
    }

    private string? _pendingLogDirectory;

    /// <summary>Ctrl+F target for the log page.</summary>
    internal void FocusSearch()
    {
        SearchBox.Focus();
        SearchBox.SelectAll();
    }

    public void ScrollToEnd()
    {
        if (_viewModel is { AutoScroll: false })
        {
            return;
        }

        var items = LogList.Items;
        if (items.Count == 0)
        {
            return;
        }

        LogList.ScrollIntoView(items[^1]);
    }

    private void LogsTab_Loaded(object sender, RoutedEventArgs e)
    {
        if (_viewModel is null && LogList.ItemsSource is ObservableCollection<string> source)
        {
            AttachSource(source);
        }

        if (_viewModel is not null && _pendingLogDirectory is not null)
        {
            _viewModel.LogDirectory = _pendingLogDirectory;
            _pendingLogDirectory = null;
        }
    }

    private void LogsTab_Unloaded(object sender, RoutedEventArgs e)
    {
        var descriptor = DependencyPropertyDescriptor.FromProperty(
            ItemsControl.ItemsSourceProperty,
            typeof(ItemsControl));
        descriptor?.RemoveValueChanged(LogList, LogList_ItemsSourceChanged);
    }

    private void LogList_ItemsSourceChanged(object? sender, EventArgs e)
    {
        if (_isSwappingItemsSource)
        {
            return;
        }

        if (LogList.ItemsSource is ObservableCollection<string> source)
        {
            // First assignment from the host: adopt the collection and show the
            // filtered projection. Later direct assignments are respected.
            if (_viewModel is null)
            {
                _source = source;
                _viewModel = new LogsViewModel(source);
                _viewModel.ScrollToEndRequested += (_, _) => Dispatcher.InvokeAsync(
                    ScrollToEnd,
                    DispatcherPriority.Background);
                DataContext = _viewModel;
                SwapItemsSource();
            }
        }
    }

    private void SwapItemsSource()
    {
        if (_viewModel is null)
        {
            return;
        }

        _isSwappingItemsSource = true;
        try
        {
            LogList.ItemsSource = _viewModel.Visible;
        }
        finally
        {
            _isSwappingItemsSource = false;
        }
    }

    private void LogList_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            CopySelectedLines();
            e.Handled = true;
        }
    }

    private void CopyVisibleButton_Click(object sender, RoutedEventArgs e)
    {
        CopyVisibleLines();
    }

    private void CopySelectedMenuItem_Click(object sender, RoutedEventArgs e)
    {
        CopySelectedLines();
    }

    private void CopyVisibleMenuItem_Click(object sender, RoutedEventArgs e)
    {
        CopyVisibleLines();
    }

    private void ClearFiltersButton_Click(object sender, RoutedEventArgs e)
    {
        _viewModel?.ClearFilters();
    }

    private void OpenLogDirectoryButton_Click(object sender, RoutedEventArgs e)
    {
        var directory = _viewModel?.LogDirectory;
        if (string.IsNullOrWhiteSpace(directory))
        {
            return;
        }

        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(directory)
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
            or InvalidOperationException
            or System.IO.FileNotFoundException)
        {
            // The caller disables the button when no directory is known, so a
            // failure here is an environment problem; report it in the pane
            // rather than in a modal dialog.
            _viewModel!.SearchText = string.Empty;
            MessageBox.Show(
                $"无法打开日志目录：{directory}{Environment.NewLine}{ex.Message}",
                "ProxiFyre",
                MessageBoxButton.OK,
                MessageBoxImage.Information);
        }
    }

    private void CopySelectedLines()
    {
        if (_viewModel is null)
        {
            CopyItems(LogList.SelectedItems.Cast<object>());
            return;
        }

        var selected = LogList.SelectedItems
            .OfType<LogLine>()
            .Select(line => line.RawText)
            .ToArray();
        CopyItems(selected.Length > 0 ? selected : _viewModel.GetVisibleText());
    }

    private void CopyVisibleLines()
    {
        if (_viewModel is null)
        {
            CopyItems(LogList.Items.Cast<object>());
            return;
        }

        CopyItems(_viewModel.GetVisibleText());
    }

    private static void CopyItems(IEnumerable<object?> items)
    {
        var text = string.Join(
            Environment.NewLine,
            items.Select(item => item is LogLine line ? line.RawText : item?.ToString())
                .Where(line => !string.IsNullOrEmpty(line)));
        if (string.IsNullOrEmpty(text))
        {
            return;
        }

        try
        {
            Clipboard.SetText(text);
        }
        catch (System.Runtime.InteropServices.COMException)
        {
            // Another process owns the clipboard; ignoring the copy is better
            // than crashing the UI thread.
        }
    }
}
