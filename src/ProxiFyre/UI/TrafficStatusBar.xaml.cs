using System.Windows.Controls;

namespace ProxiFyre;

public partial class TrafficStatusBar : UserControl
{
    private TrafficSummaryViewModel? _viewModel;

    public TrafficStatusBar()
    {
        InitializeComponent();
    }

    internal void Attach(TrafficSummaryViewModel viewModel)
    {
        _viewModel = viewModel ?? throw new ArgumentNullException(nameof(viewModel));
        DataContext = viewModel;
    }

    internal void Refresh()
    {
        _viewModel?.Refresh();
    }
}
