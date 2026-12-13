using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace ProxiFyre;

public partial class HeaderBar : UserControl
{
    public HeaderBar()
    {
        InitializeComponent();
    }

    public event EventHandler? OpenSourceRequested;

    public void SetVersionChecking(string localVersion)
    {
        LocalVersionText.Text = localVersion;
        RemoteVersionText.Text = "检查中";
        RemoteVersionText.Foreground = BrushFromHex("#667085");
    }

    public void SetRemoteVersion(string version, bool hasUpdate)
    {
        RemoteVersionText.Text = version;
        RemoteVersionText.Foreground = BrushFromHex(hasUpdate ? "#B54708" : "#067647");
    }

    public void SetVersionFailed()
    {
        RemoteVersionText.Text = "获取失败";
        RemoteVersionText.Foreground = BrushFromHex("#C73535");
    }

    /// <summary>
    /// Presentation only. The relay state machine lives in
    /// <see cref="RelayControlViewModel"/> on the overview page; this badge
    /// mirrors the last confirmed module state and must never drive a
    /// transition by itself.
    /// </summary>
    public void SetRunning(bool running)
    {
        StatusText.Text = running ? "模组运行中" : "未运行";
        StatusText.Foreground = BrushFromHex(running ? "#067647" : "#475467");
        StatusDot.Fill = BrushFromHex(running ? "#17B26A" : "#98A2B3");
        StatusBadge.Background = BrushFromHex(running ? "#ECFDF3" : "#EEF2F7");
    }

    private void SourceButton_Click(object sender, RoutedEventArgs e)
    {
        OpenSourceRequested?.Invoke(this, EventArgs.Empty);
    }

    private static SolidColorBrush BrushFromHex(string value)
    {
        var brush = new SolidColorBrush((Color)ColorConverter.ConvertFromString(value));
        brush.Freeze();
        return brush;
    }
}
