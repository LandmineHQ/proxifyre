using System.Windows.Controls;

namespace ProxiFyre;

/// <summary>
/// Overview page. Every displayed value comes from
/// <see cref="SessionOverviewViewModel"/> and <see cref="RelayControlViewModel"/>;
/// the control forwards start/stop/cancel to the relay state machine's commands
/// and never invents a state transition of its own.
/// </summary>
public partial class DashboardView : UserControl
{
    public DashboardView()
    {
        InitializeComponent();
    }

    /// <summary>
    /// The overview view model, or null before the host attaches one. Internal
    /// because the view model types are internal to the application assembly.
    /// </summary>
    internal SessionOverviewViewModel? Overview { get; private set; }

    internal void Attach(SessionOverviewViewModel overview)
    {
        ArgumentNullException.ThrowIfNull(overview);
        Overview = overview;
        DataContext = overview;
    }
}
