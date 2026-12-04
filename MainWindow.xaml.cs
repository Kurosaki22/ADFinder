using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace ADFinder;

partial class MainWindow : Window
{
    readonly Stopwatch elapsed = new();
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    CancellationTokenSource? running;
    Result? result;
    string phase = "";

    public MainWindow()
    {
        InitializeComponent();
        timer.Tick += (_, _) => ShowPhase();
        Loaded += (_, _) => Query.Focus();
    }

    async void Search_Click(object sender, RoutedEventArgs e)
    {
        var input = Query.Text.Trim();
        if (input == "" || running != null) return;

        var login = new Login(Domain.Text.Trim(), UserName.Text.Trim(), Password.Password);
        var nested = Nested.IsChecked == true;
        using var cts = new CancellationTokenSource();
        // Late progress messages of an abandoned search must not reach the UI.
        var progress = new Progress<string>(text =>
        {
            if (running != cts || cts.IsCancellationRequested) return;
            phase = text;
            ShowPhase();
        });

        result = null;
        Results.Items.Filter = null;
        Results.ItemsSource = null;
        Filter.Clear();
        EmptyHint.Text = "";
        phase = "Searching…";
        elapsed.Restart();
        SetBusy(cts);
        Control? focus = null;
        try
        {
            // LDAP calls cannot be interrupted: WaitAsync frees the UI at once, the token stops the worker at its next step.
            result = await Task.Run(() => AdSearch.Search(input, nested, login, progress, cts.Token), cts.Token)
                .WaitAsync(cts.Token);
            Results.ItemsSource = result.Entries;
            ShowCount();
            focus = Filter;
        }
        catch (OperationCanceledException)
        {
            Status.Text = "Search cancelled.";
            focus = Query;
        }
        catch (UnauthorizedAccessException ex)
        {
            LoginPanel.Visibility = Visibility.Visible;
            Status.Text = "No access to Active Directory. Enter domain/DC and credentials, then search again.\n"
                + ex.Message.Trim();
            focus = Domain.Text == "" ? Domain : UserName;
        }
        catch (Exception ex)
        {
            Status.Text = ex.Message;
            focus = Query;
        }
        finally
        {
            SetBusy(null);
            focus?.Focus();
        }
    }

    void Cancel_Click(object sender, RoutedEventArgs e) => running?.Cancel();

    void SetBusy(CancellationTokenSource? search)
    {
        running = search;
        var busy = search != null;
        foreach (var control in new Control[] { Query, Domain, Nested, UserName, Password, SearchButton })
            control.IsEnabled = !busy;
        CancelButton.IsEnabled = busy;
        Progress.Visibility = busy ? Visibility.Visible : Visibility.Hidden;
        if (busy)
        {
            timer.Start();
            ShowPhase();
            CancelButton.Focus();
        }
        else
        {
            timer.Stop();
        }
    }

    void ShowPhase() => Status.Text = $"{phase} ({elapsed.Elapsed.TotalSeconds:0} s) – press Esc to cancel";

    void Filter_TextChanged(object sender, TextChangedEventArgs e)
    {
        if (result == null) return;

        // Filtering the view keeps the user's column sorting.
        var text = Filter.Text.Trim();
        Results.Items.Filter = item => ((Entry)item).Matches(text);
        ShowCount();
    }

    // Enter in the filter box must not start a new directory search.
    void Filter_PreviewKeyDown(object sender, KeyEventArgs e) => e.Handled = e.Key == Key.Enter;

    void ShowCount()
    {
        if (result == null) return;

        var total = result.Entries.Count;
        var shown = Results.Items.Count;
        Status.Text = shown == total ? $"{result.Title}: {total} results" : $"{result.Title}: {shown} of {total} results";
        EmptyHint.Text = shown > 0 ? "" : total == 0 ? "No results." : "No entries match the filter.";
    }
}
