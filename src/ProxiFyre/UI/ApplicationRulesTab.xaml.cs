using System.Windows;
using System.Windows.Controls;

namespace ProxiFyre;

public partial class ApplicationRulesTab : UserControl
{
    public ApplicationRulesTab()
    {
        InitializeComponent();
    }

    public event EventHandler? SearchChanged;

    public event EventHandler<ItemRequestedEventArgs>? EditAppRequested;

    public event EventHandler<ItemRequestedEventArgs>? ToggleEnabledRequested;

    public event EventHandler<ItemRequestedEventArgs>? RemoveAppRequested;

    public ListBox Apps => AppsList;

    public string SearchText => SearchBox.Text;

    /// <summary>
    /// Moves keyboard focus to the rule search box and selects its text. Called
    /// by the console host for Ctrl+F on the rules page.
    /// </summary>
    internal void FocusSearch()
    {
        SearchBox.Focus();
        SearchBox.SelectAll();
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e)
    {
        SearchChanged?.Invoke(this, EventArgs.Empty);
    }

    private void EditAppButton_Click(object sender, RoutedEventArgs e)
    {
        EditAppRequested?.Invoke(this, new ItemRequestedEventArgs((sender as FrameworkElement)?.DataContext));
    }

    private void ToggleEnabledButton_Click(object sender, RoutedEventArgs e)
    {
        ToggleEnabledRequested?.Invoke(this, new ItemRequestedEventArgs((sender as FrameworkElement)?.DataContext));
    }

    private void RemoveAppButton_Click(object sender, RoutedEventArgs e)
    {
        RemoveAppRequested?.Invoke(this, new ItemRequestedEventArgs((sender as FrameworkElement)?.DataContext));
    }
}
