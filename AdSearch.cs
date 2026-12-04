using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace ADFinder;

record Login(string Server, string User, string Password);

record Entry(string Name, string Account, string Description, string Dn)
{
    public bool Matches(string filter) => new[] { Name, Account, Description, Dn }
        .Any(field => field.Contains(filter, StringComparison.CurrentCultureIgnoreCase));
}

record Result(string Title, List<Entry> Entries);

static class AdSearch
{
    const string InChain = ":1.2.840.113556.1.4.1941:";
    const string UserFilter = "(&(objectCategory=person)(objectClass=user))";
    const string GroupFilter = "(objectCategory=group)";

    // Sealing/Signing: das Passwort geht nie im Klartext über die Leitung.
    const AuthenticationTypes Auth = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;

    static readonly string[] Props = ["cn", "displayName", "sAMAccountName", "description", "distinguishedName", "objectClass", "objectSid", "primaryGroupID"];

    public static Result Search(string input, bool nested, Login login)
    {
        var name = Normalize(input);
        if (name == "")
            throw new InvalidOperationException("Bitte einen User- oder Gruppennamen eingeben.");

        var (root, context, forest) = Connect(login);
        using var _ = root;
        using var catalog = ConnectCatalog(login, forest);

        var found = FindTarget(catalog ?? root, context, name);
        var dn = Text(found, "distinguishedName");
        var chain = nested ? InChain : "";
        var sid = new SecurityIdentifier((byte[])found.Properties["objectSid"][0]!, 0);

        // Das Objekt kann in einer anderen Domäne des Forests liegen als die Anmeldung.
        var (domainDn, dns) = DomainOf(dn);
        using var other = domainDn.Equals(context, StringComparison.OrdinalIgnoreCase)
            ? null
            : Bind($"LDAP://{dns}/{domainDn}", login);
        var home = other ?? root;

        // Eigene Domäne: alle Gruppenarten. Global Catalog: universelle Mitgliedschaften aus dem ganzen Forest.
        // shortcut: Ketten, die die Domäne wechseln (globale Gruppe in universeller Gruppe einer anderen Domäne),
        // und domänenlokale Gruppen dritter Domänen können fehlen; bei Bedarf Stufe für Stufe je Domäne auflösen.
        List<SearchResult> InForest(string filter) =>
            [.. Query(home, filter), .. catalog == null ? [] : Query(catalog, filter)];

        var note = catalog == null ? " (ohne Global Catalog, nur eine Domäne)" : "";

        if (found.Properties["objectClass"].Contains("group"))
        {
            var users = InForest($"(&{UserFilter}(memberOf{chain}={Escape(dn)}))");
            // Die Primärgruppe (z. B. Domain Users) steht nicht in memberOf. BUILTIN-Gruppen können keine sein.
            // Nur in der eigenen Domäne fragen: dieselbe RID gibt es in jeder Domäne.
            // shortcut: Primärgruppen von Untergruppen werden nicht aufgelöst.
            if (sid.AccountDomainSid != null)
                users.AddRange(Query(home, $"(&{UserFilter}(primaryGroupID={Rid(sid)}))"));
            return Build($"User in Gruppe {Text(found, "cn")}{note}", users);
        }

        var groups = InForest($"(&{GroupFilter}(member{chain}={Escape(dn)}))");
        if (found.Properties["primaryGroupID"].Count > 0 && sid.AccountDomainSid != null)
        {
            var primarySid = new SecurityIdentifier($"{sid.AccountDomainSid.Value}-{found.Properties["primaryGroupID"][0]}");
            foreach (var primary in Query(home, $"(&{GroupFilter}(objectSid={Bytes(primarySid)}))"))
            {
                groups.Add(primary);
                if (nested)
                    groups.AddRange(InForest($"(&{GroupFilter}(member{InChain}={Escape(Text(primary, "distinguishedName"))}))"));
            }
        }
        return Build($"Gruppen von User {Text(found, "cn")} ({Text(found, "sAMAccountName")}){note}", groups);
    }

    static DirectoryEntry Bind(string path, Login login) =>
        new(path, login.User == "" ? null : login.User, login.User == "" ? null : login.Password, Auth);

    static (DirectoryEntry Root, string Context, string Forest) Connect(Login login)
    {
        var prefix = Prefix("LDAP", login);
        try
        {
            using var rootDse = Bind(prefix + "RootDSE", login);
            var context = (string)rootDse.Properties["defaultNamingContext"][0]!;
            var forest = (string)rootDse.Properties["rootDomainNamingContext"][0]!;
            var root = Bind(prefix + context, login);
            _ = root.NativeObject; // erzwingt die Anmeldung
            return (root, context, forest);
        }
        catch (COMException ex)
        {
            // Nur Verbindungs-/Anmeldefehler sollen nach Zugangsdaten fragen, keine Abfragefehler.
            throw new UnauthorizedAccessException(ex.Message, ex);
        }
    }

    /// <summary>Suchwurzel für den ganzen Forest, oder null, wenn kein Global Catalog erreichbar ist.</summary>
    // shortcut: erfasst den Domänenbaum der Stammdomäne; weitere Bäume desselben Forests nicht.
    static DirectoryEntry? ConnectCatalog(Login login, string forest)
    {
        var gc = Bind(Prefix("GC", login) + forest, login);
        try
        {
            _ = gc.NativeObject; // Fehler hier abfangen, nicht erst bei der Suche
            return gc;
        }
        catch (Exception ex) when (ex is COMException or UnauthorizedAccessException)
        {
            gc.Dispose();
            return null;
        }
    }

    static string Prefix(string provider, Login login) =>
        login.Server == "" ? $"{provider}://" : $"{provider}://{login.Server}/";

    static SearchResult FindTarget(DirectoryEntry scope, string context, string name)
    {
        var types = $"(|{UserFilter}{GroupFilter})";
        var value = Escape(name);
        var hits = Query(scope, $"(&{types}(|(sAMAccountName={value})(userPrincipalName={value})))");
        if (hits.Count == 0)
            hits = Query(scope, $"(&{types}(cn={value}))");

        // Gleiche Namen gibt es in mehreren Domänen: die eigene bzw. eingetragene hat Vorrang.
        var local = hits.Where(h => DomainOf(Text(h, "distinguishedName")).Dn.Equals(context, StringComparison.OrdinalIgnoreCase)).ToList();
        if (local.Count == 1)
            return local[0];

        return hits.Count switch
        {
            1 => hits[0],
            0 => throw new InvalidOperationException($"Kein User und keine Gruppe '{name}' gefunden."),
            _ => throw new InvalidOperationException("Mehrdeutig, bitte Kontonamen oder Domäne eingeben: "
                    + string.Join(", ", hits.Select(h => $"{Text(h, "sAMAccountName")} ({DomainOf(Text(h, "distinguishedName")).Dns})"))),
        };
    }

    /// <summary>Domänenteil eines DN, als DN und als DNS-Name.</summary>
    static (string Dn, string Dns) DomainOf(string dn)
    {
        var parts = Regex.Split(dn, @"(?<!\\),")
            .Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .ToList();
        return (string.Join(",", parts), string.Join(".", parts.Select(p => p[3..])));
    }

    static List<SearchResult> Query(DirectoryEntry root, string filter)
    {
        // PageSize: ohne Paging schneidet AD bei 1000 Treffern stillschweigend ab.
        using var searcher = new DirectorySearcher(root, filter, Props) { PageSize = 1000 };
        using var results = searcher.FindAll();
        return results.Cast<SearchResult>().ToList();
    }

    static Result Build(string title, List<SearchResult> results) => new(title, results
        .Select(r => new Entry(
            Text(r, "displayName") is { Length: > 0 } display ? display : Text(r, "cn"),
            Text(r, "sAMAccountName"),
            Text(r, "description"),
            Text(r, "distinguishedName")))
        .DistinctBy(e => e.Dn)
        .OrderBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase)
        .ToList());

    static string Text(SearchResult r, string property) =>
        r.Properties[property].Count > 0 ? r.Properties[property][0]?.ToString() ?? "" : "";

    /// <summary>"DOMAIN\name" wird zu "name"; alles andere bleibt.</summary>
    static string Normalize(string input)
    {
        var s = input.Trim();
        return s[(s.IndexOf('\\') + 1)..];
    }

    /// <summary>Escaping für LDAP-Filter nach RFC 4515.</summary>
    static string Escape(string value) => value
        .Replace("\\", "\\5c")
        .Replace("*", "\\2a")
        .Replace("(", "\\28")
        .Replace(")", "\\29")
        .Replace("\0", "\\00");

    static string Rid(SecurityIdentifier sid) => sid.Value[(sid.Value.LastIndexOf('-') + 1)..];

    /// <summary>SID als Byte-Folge für den Filter ("\01\05\00…").</summary>
    static string Bytes(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return string.Concat(bytes.Select(b => $"\\{b:x2}"));
    }

    public static bool SelfTest() =>
        new Entry("Vertrieb Süd", "grp_vs", "", "CN=x").Matches("SÜD")
        && new Entry("a", "grp_vs", "", "CN=x").Matches("")
        && !new Entry("a", "b", "c", "d").Matches("x")
        && Escape(@"a*(b)\c" + "\0") == @"a\2a\28b\29\5cc\00"
        && Escape(@"CN=Doe\, John,DC=x") == @"CN=Doe\5c, John,DC=x"
        && Normalize(@"  FIRMA\mmuster ") == "mmuster"
        && Normalize("m.muster@firma.local") == "m.muster@firma.local"
        && Normalize("Domain Users") == "Domain Users"
        && DomainOf(@"CN=Doe\, John,OU=x,DC=sub,DC=firma,DC=local") == ("DC=sub,DC=firma,DC=local", "sub.firma.local")
        && Rid(new SecurityIdentifier("S-1-5-21-1-2-3-513")) == "513"
        && new SecurityIdentifier("S-1-5-32-544").AccountDomainSid == null
        && Bytes(new SecurityIdentifier("S-1-5-32-544")) == @"\01\02\00\00\00\00\00\05\20\00\00\00\20\02\00\00";
}
