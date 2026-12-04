using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Threading;

namespace ADFinder;

partial class MainWindow : Window
{
    record View(Result Result, string Filter, Entry? Selected);

    const string Ready = "Click a row to see its content on the right. Double-click on the right to continue from there.";

    readonly Stack<View> history = new();
    readonly Stopwatch elapsed = new();
    readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromSeconds(1) };
    CancellationTokenSource? searching; // fills the left list
    CancellationTokenSource? loading;   // fills the right list
    string phase = "";

    public MainWindow()
    {
        InitializeComponent();
        timer.Tick += (_, _) => ShowPhase();
        Loaded += (_, _) => Query.Focus();

        LeftPane.SelectionChanged += async () => await LoadRight(TimeSpan.FromMilliseconds(300));
        LeftPane.Opened += async () => await LoadRight(TimeSpan.Zero);
        LeftPane.BackRequested += GoBack;
        RightPane.SelectionChanged += () => ShowDetails(RightPane.Selected ?? LeftPane.Selected);
        RightPane.Opened += ContinueFromRight;
        LeftPane.Clear("Search results", "Enter a user or group name and press Enter.");
        ClearRight();
        Status.Text = Ready;
    }

    async void Search_Click(object sender, RoutedEventArgs e)
    {
        var input = Query.Text.Trim();
        if (input == "" || searching != null) return;

        StopLoading();
        history.Clear();
        LeftPane.CanGoBack = false;
        LeftPane.Clear($"Results for “{input}”", "");
        ClearRight();

        using var cts = new CancellationTokenSource();
        searching = cts;
        var result = await Load(input, LeftPane, cts, TimeSpan.Zero);
        searching = null;
        UpdateBusy();
        if (result == null)
        {
            LeftPane.ShowHint("Nothing loaded.");
            Query.Focus();
            return;
        }

        LeftPane.Show(result);
        LeftPane.FocusFilter();
    }

    /// <summary>Loads what is inside the entry selected on the left: members of a group, groups of a user.</summary>
    async Task LoadRight(TimeSpan delay)
    {
        StopLoading();
        var entry = LeftPane.Selected;
        ShowDetails(entry);
        if (entry == null)
        {
            ClearRight();
            UpdateBusy();
            return;
        }

        RightPane.Clear(entry.IsGroup ? $"Members of {entry.Name}" : $"Groups of {entry.Name}", "");
        using var cts = new CancellationTokenSource();
        loading = cts;
        // The short delay keeps arrow keys from firing one directory query per row.
        var result = await Load(entry.Dn, RightPane, cts, delay);
        if (loading != cts) return; // another row was selected meanwhile

        loading = null;
        UpdateBusy();
        if (result == null) RightPane.ShowHint("Nothing loaded. Double-click the row on the left to try again.");
        else RightPane.Show(result);
    }

    void ShowDetails(Entry? entry)
    {
        Description.Text = entry?.Description ?? "";
        Dn.Text = entry?.Dn ?? "";
    }

    void StopLoading()
    {
        var old = loading;
        loading = null; // first, so that the cancelled load knows it was replaced
        old?.Cancel();
    }

    /// <summary>Runs one directory search with progress in the given pane. Returns null if cancelled, replaced or failed.</summary>
    async Task<Result?> Load(string input, ResultPane pane, CancellationTokenSource cts, TimeSpan delay)
    {
        var login = new Login(Domain.Text.Trim(), UserName.Text.Trim(), Password.Password);
        var nested = Nested.IsChecked == true;
        bool Current() => (pane == LeftPane ? searching : loading) == cts;
        // Late progress messages of an abandoned search must not reach the UI.
        var progress = new Progress<string>(text =>
        {
            if (!Current() || cts.IsCancellationRequested) return;
            phase = text;
            pane.SetBusy(text);
            ShowPhase();
        });
        try
        {
            UpdateBusy();
            await Task.Delay(delay, cts.Token);
            phase = "Searching…";
            elapsed.Restart();
            pane.SetBusy(phase);
            ShowPhase();
            // LDAP calls cannot be interrupted: WaitAsync frees the UI at once, the token stops the worker at its next step.
            var result = await Task.Run(() => AdSearch.Search(input, nested, login, progress, cts.Token), cts.Token)
                .WaitAsync(cts.Token);
            if (!Current()) return null;

            Status.Text = $"{result.Timing}\n{Ready}";
            return result;
        }
        catch (OperationCanceledException)
        {
            if (Current()) Status.Text = "Search cancelled.";
        }
        catch (UnauthorizedAccessException ex)
        {
            if (!Current()) return null;

            LoginPanel.Visibility = Visibility.Visible;
            Status.Text = "No access to Active Directory. Enter domain/DC and credentials, then search again.\n"
                + ex.Message.Trim();
        }
        catch (Exception ex)
        {
            if (Current()) Status.Text = ex.Message;
        }
        finally
        {
            if (Current()) pane.SetBusy(null);
        }
        return null;
    }

    /// <summary>The right list moves to the left, with the opened row selected.</summary>
    void ContinueFromRight()
    {
        if (searching != null || LeftPane.Result == null || RightPane.Result is not { } next || RightPane.Selected is not { } entry) return;

        history.Push(new View(LeftPane.Result, LeftPane.FilterText, LeftPane.Selected));
        LeftPane.CanGoBack = true;
        LeftPane.Show(next, "", entry);
    }

    void GoBack()
    {
        if (searching != null || !history.TryPop(out var view)) return;

        LeftPane.CanGoBack = history.Count > 0;
        LeftPane.Show(view.Result, view.Filter, view.Selected);
    }

    protected override void OnPreviewKeyDown(KeyEventArgs e)
    {
        base.OnPreviewKeyDown(e);
        // With Alt held, WPF reports the arrow as a system key.
        if (e.Key != Key.System || e.SystemKey != Key.Left) return;

        e.Handled = true;
        GoBack();
    }

    void Cancel_Click(object sender, RoutedEventArgs e)
    {
        searching?.Cancel();
        loading?.Cancel();
    }

    void ClearRight() => RightPane.Clear("Content", "Select a row on the left.");

    void UpdateBusy()
    {
        // While a new search runs, its inputs are locked; loading the right side keeps everything usable.
        foreach (var control in new Control[] { Query, Domain, Nested, UserName, Password, SearchButton })
            control.IsEnabled = searching == null;
        var busy = searching != null || loading != null;
        CancelButton.IsEnabled = busy;
        if (busy) timer.Start();
        else
        {
            timer.Stop();
            RightPane.SetBusy(null);
        }
    }

    void ShowPhase()
    {
        if (searching != null || loading != null)
            Status.Text = $"{phase} ({elapsed.Elapsed.TotalSeconds:0} s) – press Esc to cancel";
    }
}
