namespace ADFinder;

class MainForm : Form
{
    readonly TextBox query = new() { Width = 320, PlaceholderText = "User oder Gruppe", AccessibleName = "User oder Gruppe" };
    readonly Button search = new() { Text = "&Suchen", AutoSize = true };
    readonly CheckBox nested = new() { Text = "&Verschachtelt", Checked = true, AutoSize = true };
    readonly TextBox server = new() { Width = 180, PlaceholderText = "firma.local oder DC-Name", AccessibleName = "Domäne oder Domain Controller" };
    readonly TextBox user = new() { Width = 180, PlaceholderText = @"FIRMA\benutzer", AccessibleName = "Benutzer" };
    readonly TextBox password = new() { Width = 180, UseSystemPasswordChar = true, AccessibleName = "Passwort" };
    readonly FlowLayoutPanel loginPanel = Row();
    readonly ListView list = new() { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true };
    readonly Label status = new() { Dock = DockStyle.Bottom, AutoSize = false, Height = 48, Padding = new Padding(6) };

    public MainForm()
    {
        Text = "AD Finder";
        AutoScaleDimensions = new SizeF(96, 96);
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(900, 560);

        var searchRow = Row();
        searchRow.Controls.AddRange([query, search, nested]);

        loginPanel.Visible = false;
        loginPanel.Controls.AddRange([
            Caption("Domäne / DC:"), server,
            Caption("Benutzer:"), user,
            Caption("Passwort:"), password]);

        list.Columns.Add("Name", 220);
        list.Columns.Add("Konto", 160);
        list.Columns.Add("Beschreibung", 220);
        list.Columns.Add("Pfad (DN)", 500);

        // Dock-Reihenfolge: zuletzt hinzugefügt wird zuerst angedockt.
        Controls.AddRange([list, status, loginPanel, searchRow]);

        AcceptButton = search;
        search.Click += async (_, _) => await RunSearch();
    }

    async Task RunSearch()
    {
        var input = query.Text.Trim();
        if (input == "") return;

        var login = new Login(server.Text.Trim(), user.Text.Trim(), password.Text);
        var includeNested = nested.Checked;
        search.Enabled = false;
        list.Items.Clear();
        status.Text = "Suche läuft …";
        try
        {
            var result = await Task.Run(() => AdSearch.Search(input, includeNested, login));
            list.Items.AddRange(result.Entries
                .Select(e => new ListViewItem([e.Name, e.Account, e.Description, e.Dn]))
                .ToArray());
            status.Text = $"{result.Title}: {result.Entries.Count} Treffer";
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
