using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;

namespace ProxiFyre;

/// <summary>
/// Connections page. The table projects
/// <see cref="ConnectionTelemetryStore"/> and the sidebar shows the selected
/// row's full detail. Nothing on this page creates or edits a connection.
/// </summary>
public partial class ConnectionsView : UserControl
{
    public ConnectionsView()
    {
        InitializeComponent();
    }

    internal ConnectionsViewModel? ViewModel { get; private set; }

    internal void Attach(ConnectionsViewModel viewModel)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        ViewModel = viewModel;
        DataContext = viewModel;
        viewModel.SearchFocusRequested += (_, _) => FocusSearch();
    }

    /// <summary>Ctrl+F target.</summary>
    internal void FocusSearch()
    {
        SearchBox.Focus();
        SearchBox.SelectAll();
    }

    internal void CopySelected()
    {
        if (ViewModel?.SelectedRow is not { } row)
        {
            return;
        }

        var text = string.Join(
            Environment.NewLine,
            $"{row.ProtocolText} · {row.StateText} · {row.DispositionText}",
            $"进程     {row.ProcessText}",
            $"路径     {(string.IsNullOrEmpty(row.Snapshot.ProcessPath) ? "—" : row.Snapshot.ProcessPath)}",
            $"客户端   {row.ClientEndpoint}",
            $"远端     {row.RemoteEndpointOrLastPeer}",
            $"接口     {row.InterfaceText}",
            $"用量     {row.TransferText} · {row.PacketText}",
            $"匹配规则 {(string.IsNullOrEmpty(row.MatchedPattern) ? "—" : row.MatchedPattern)}",
            $"UDP      {row.UdpLastPeerText}",
            $"统计口径 {row.StatsScopeText}",
            $"关闭原因 {row.CloseReasonText}",
            $"标识     {row.DetailsIdentityText}");
        CopyToClipboard(text);
    }

    /// <summary>Esc clears the detail pane selection.</summary>
    internal bool ClearSelection()
    {
        if (ViewModel is null || !ViewModel.HasSelection)
        {
            return false;
        }

        ViewModel.SelectedRow = null;
        return true;
    }

    private void ConnectionsGrid_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.C && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            CopySelected();
            e.Handled = true;
        }
        else if (e.Key == Key.F && Keyboard.Modifiers.HasFlag(ModifierKeys.Control))
        {
            FocusSearch();
            e.Handled = true;
        }
    }

    private void ClearClosedButton_Click(object sender, RoutedEventArgs e)
    {
        ViewModel?.ClearClosed();
    }

    private static void CopyToClipboard(string text)
    {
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
            // Another process owns the clipboard; a failed copy must not crash
            // the UI thread.
        }
    }
}
