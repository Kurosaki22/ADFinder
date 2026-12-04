using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Input;

namespace ADFinder;

partial class ResultPane : UserControl
{
    string title = "";

    public ResultPane() => InitializeComponent();

    public event Action? SelectionChanged;
    public event Action? Opened;
    public event Action? BackRequested;

    public Result? Result { get; private set; }
    public Entry? Selected => Rows.SelectedItem as Entry;
    public string FilterText => Filter.Text;

    /// <summary>Names the controls for screen readers, e.g. "left".</summary>
    public string Side
    {
        set
        {
            AutomationProperties.SetName(Filter, $"Filter {value} list");
            AutomationProperties.SetName(Rows, $"{value} list");
        }
    }

    public bool CanGoBack
    {
        set => BackButton.Visibility = value ? Visibility.Visible : Visibility.Collapsed;
    }

    public void Clear(string heading, string hint)
    {
        Result = null;
        Rows.Items.Filter = null;
        Rows.ItemsSource = null;
        Filter.Clear();
        title = heading;
        Heading.Text = heading;
        Hint.Text = hint;
        SetBusy(null);
    }

    public void Show(Result result, string filter = "", Entry? selected = null)
    {
        Clear(result.Title, "");
        Filter.Text = filter;
        Result = result;
        // Groups carry the same text as name and account, so the account column only helps with users.
        Rows.Columns[1].Visibility = result.Entries.Any(e => !e.IsGroup) ? Visibility.Visible : Visibility.Collapsed;
        Rows.ItemsSource = result.Entries;
        ApplyFilter();
        if (selected == null) return;

        Rows.SelectedItem = selected;
        Rows.ScrollIntoView(selected);
    }

    public void SetBusy(string? phase)
    {
        Progress.Visibility = phase == null ? Visibility.Hidden : Visibility.Visible;
        if (phase != null && Result == null) Hint.Text = phase;
    }

    public void ShowHint(string hint) => Hint.Text = hint;

    public void FocusFilter() => Filter.Focus();

    void ApplyFilter()
    {
        if (Result == null) return;

        var text = Filter.Text.Trim();
        Rows.Items.Filter = item => ((Entry)item).Matches(text);

        var total = Result.Entries.Count;
        var shown = Rows.Items.Count;
        Heading.Text = shown == total ? $"{title} ({total})" : $"{title} ({shown} of {total})";
        Hint.Text = shown > 0 ? "" : total == 0 ? "No entries." : "No entries match the filter.";
    }

    void Filter_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    // Enter in the filter box must not start a new directory search.
    void Filter_PreviewKeyDown(object sender, KeyEventArgs e) => e.Handled = e.Key == Key.Enter;

    void Rows_SelectionChanged(object sender, SelectionChangedEventArgs e) => SelectionChanged?.Invoke();

    void Rows_DoubleClick(object sender, MouseButtonEventArgs e)
    {
        // Only rows open; headers and scroll bars raise the same event.
        if (ItemsControl.ContainerFromElement(Rows, (DependencyObject)e.OriginalSource) is DataGridRow) Opened?.Invoke();
    }

    void Rows_PreviewKeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key != Key.Enter || Selected == null) return;

        e.Handled = true; // otherwise the default button searches again
        Opened?.Invoke();
    }

    void Back_Click(object sender, RoutedEventArgs e) => BackRequested?.Invoke();
}
