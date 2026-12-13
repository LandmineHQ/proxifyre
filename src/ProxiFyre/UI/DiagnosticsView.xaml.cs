using System.IO;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace ProxiFyre;

/// <summary>
/// Diagnostics page. The probe itself lives in
/// <see cref="DiagnosticsViewModel"/> and runs
/// <see cref="WinDivertNative.Inspect"/> on a background thread; this control owns
/// only the clipboard and file-export actions.
/// </summary>
public partial class DiagnosticsView : UserControl
{
    public DiagnosticsView()
    {
        InitializeComponent();
    }

    internal DiagnosticsViewModel? ViewModel { get; private set; }

    internal void Attach(DiagnosticsViewModel viewModel)
    {
        ArgumentNullException.ThrowIfNull(viewModel);
        ViewModel = viewModel;
        DataContext = viewModel;
    }

    internal Task RefreshAsync() => ViewModel?.RefreshAsync() ?? Task.CompletedTask;

    private async void RerunButton_Click(object sender, RoutedEventArgs e)
    {
        if (ViewModel is not null)
        {
            await ViewModel.RefreshAsync().ConfigureAwait(true);
        }
    }

    private void CopyReportButton_Click(object sender, RoutedEventArgs e)
    {
        var text = ViewModel?.BuildPlainTextReport();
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
            // Clipboard contention is not a reason to fail the page.
        }
    }

    private void ExportJsonButton_Click(object sender, RoutedEventArgs e)
    {
        var json = ViewModel?.BuildJsonReport();
        if (string.IsNullOrEmpty(json))
        {
            return;
        }

        var dialog = new SaveFileDialog
        {
            Title = "导出 WinDivert 诊断报告",
            FileName = $"windivert-diagnostic-{DateTime.Now:yyyyMMdd-HHmmss}.json",
            Filter = "JSON (*.json)|*.json|All files (*.*)|*.*",
            DefaultExt = ".json",
            AddExtension = true
        };

        if (dialog.ShowDialog(Window.GetWindow(this)) != true)
        {
            return;
        }

        try
        {
            File.WriteAllText(dialog.FileName, json, System.Text.Encoding.UTF8);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            MessageBox.Show(
                Window.GetWindow(this),
                $"无法写入诊断报告：{ex.Message}",
                "ProxiFyre",
                MessageBoxButton.OK,
                MessageBoxImage.Warning);
        }
    }
}
