namespace ADFinder;

class MainForm : Form
{
    readonly TextBox query = new() { Width = 260,PlaceholderText = "User oder Gruppe", AccessibleName = "User oder Gruppe" };
    readonly Button search = new() { Text = "&Suchen", AutoSize = true };
    readonly CheckBox nested = new() { Text = "&Verschachtelt", Checked = true, AutoSize = true };
    readonly TextBox server = new() { Width = 180, PlaceholderText = "leer = eigene Domäne",AccessibleName = "Domäne oder Domain Controller" };
    readonly TextBox user = new() { Width = 180, PlaceholderText = @"FIRMA\benutzer", AccessibleName = "Benutzer" };
    readonly TextBox password = new() { Width = 180, UseSystemPasswordChar = true, AccessibleName = "Passwort" };
    readonly FlowLayoutPanel loginPanel = Row();
    readonly TextBox filter = new() { Width = 320, PlaceholderText = "Ergebnisliste filtern", AccessibleName = "Ergebnisliste filtern" };
    readonly ListView list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
    Result? result;
    readonly Label status = new() { Dock = DockStyle.Bottom, AutoSize = false, Height = 48, Padding = new Padding(6) };

    public MainForm()
    {
        Text = "AD Finder";
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(900, 560);

        var searchRow = Row();
        // Domäne immer sichtbar (für andere Domänen); Zugangsdaten erst, wenn der Windows-User nicht reicht.
        searchRow.Controls.AddRange([query, search, nested, Caption("&Domäne / DC:"), server]);

        loginPanel.Visible = false;
        loginPanel.Controls.AddRange([
            Caption("Benutzer:"), user,
            Caption("Passwort:"), password]);

        var filterRow = Row();
        filterRow.Controls.AddRange([Caption("&Filter:"), filter]);

        list.Columns.Add("Name", 220);
        list.Columns.Add("Konto", 160);
        list.Columns.Add("Beschreibung", 220);
        list.Columns.Add("Pfad (DN)", 500);

        // Dock-Reihenfolge: zuletzt hinzugefügt wird zuerst angedockt.
        Controls.AddRange([list, status, filterRow, loginPanel, searchRow]);
        // Tab-Reihenfolge wie die Anzeige von oben nach unten.
        searchRow.TabIndex = 0;
        loginPanel.TabIndex = 1;
        filterRow.TabIndex = 2;
        list.TabIndex = 3;

        AcceptButton = search;
        search.Click += async (_, _) => await RunSearch();
        filter.TextChanged += (_, _) => ShowEntries();
        // Enter im Filterfeld soll nicht neu im AD suchen.
        filter.Enter += (_, _) => AcceptButton = null;
        filter.Leave += (_, _) => AcceptButton = search;
    }

    void ShowEntries()
    {
        if (result == null) return;

        var text = filter.Text.Trim();
        var items = result.Entries
            .Where(e => e.Matches(text))
            .Select(e => new ListViewItem([e.Name, e.Account, e.Description, e.Dn]))
            .ToArray();
        list.BeginUpdate();
        list.Items.Clear();
        list.Items.AddRange(items);
        list.EndUpdate();
        var total = result.Entries.Count;
        status.Text = items.Length == total
            ? $"{result.Title}: {total} Treffer"
            : $"{result.Title}: {items.Length} von {total} Treffern";
    }

    async Task RunSearch()
    {
        var input = query.Text.Trim();
        if (input == "") return;

        var login = new Login(server.Text.Trim(), user.Text.Trim(), password.Text);
        var includeNested = nested.Checked;
        search.Enabled = false;
        result = null;
        filter.Clear();
        list.Items.Clear();
        status.Text = "Suche läuft …";
        try
        {
            result = await Task.Run(() => AdSearch.Search(input, includeNested, login));
            ShowEntries();
        }
        catch (UnauthorizedAccessException ex)
        {
            loginPanel.Visible = true;
            status.Text = "Kein Zugriff auf das AD. Bitte Domäne/DC und Zugangsdaten eingeben und erneut suchen.\n"
                + ex.Message.Trim();
            (server.Text == "" ? server : user).Focus();
        }
        catch (Exception ex)
        {
            status.Text = ex.Message;
        }
        finally
        {
            search.Enabled = true;
        }
    }

    static FlowLayoutPanel Row() => new() { Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(4) };

    static Label Caption(string text) => new() { Text = text, AutoSize = true, Anchor = AnchorStyles.Left };
}
