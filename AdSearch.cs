using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Security.Principal;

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

        using var root = Connect(login);
        var found = FindTarget(root, name);
        var dn = Text(found, "distinguishedName");
        var chain = nested ? InChain : "";
        var sid = new SecurityIdentifier((byte[])found.Properties["objectSid"][0]!, 0);

        if (found.Properties["objectClass"].Contains("group"))
        {
            var members = $"(memberOf{chain}={Escape(dn)})";
            // Die Primärgruppe (z. B. Domain Users) steht nicht in memberOf. BUILTIN-Gruppen können keine sein.
            // shortcut: Primärgruppen von Untergruppen werden nicht aufgelöst; bei Bedarf deren RIDs hier mit-verodern.
            if (sid.AccountDomainSid != null)
                members = $"(|{members}(primaryGroupID={Rid(sid)}))";
            return Build($"User in Gruppe {Text(found, "cn")}", Query(root, $"(&{UserFilter}{members})"));
        }

        var groups = Query(root, $"(&{GroupFilter}(member{chain}={Escape(dn)}))");
        if (found.Properties["primaryGroupID"].Count > 0 && sid.AccountDomainSid != null)
        {
            var primarySid = new SecurityIdentifier($"{sid.AccountDomainSid.Value}-{found.Properties["primaryGroupID"][0]}");
            foreach (var primary in Query(root, $"(&{GroupFilter}(objectSid={Bytes(primarySid)}))"))
            {
                groups.Add(primary);
                if (nested)
                    groups.AddRange(Query(root, $"(&{GroupFilter}(member{InChain}={Escape(Text(primary, "distinguishedName"))}))"));
            }
        }
        return Build($"Gruppen von User {Text(found, "cn")} ({Text(found, "sAMAccountName")})", groups);
    }

    static DirectoryEntry Connect(Login login)
    {
        var prefix = login.Server == "" ? "LDAP://" : $"LDAP://{login.Server}/";
        var user = login.User == "" ? null : login.User;
        var password = user == null ? null : login.Password;

        try
        {
            using var rootDse = new DirectoryEntry(prefix + "RootDSE", user, password, Auth);
            var context = (string)rootDse.Properties["defaultNamingContext"][0]!;
            var root = new DirectoryEntry(prefix + context, user, password, Auth);
            _ = root.NativeObject; // erzwingt die Anmeldung
            return root;
        }
        catch (COMException ex)
        {
            // Nur Verbindungs-/Anmeldefehler sollen nach Zugangsdaten fragen, keine Abfragefehler.
            throw new UnauthorizedAccessException(ex.Message, ex);
        }
    }

    static SearchResult FindTarget(DirectoryEntry root, string name)
    {
        var types = $"(|{UserFilter}{GroupFilter})";
        var value = Escape(name);
        var hits = Query(root, $"(&{types}(|(sAMAccountName={value})(userPrincipalName={value})))");
        if (hits.Count == 0)
            hits = Query(root, $"(&{types}(cn={value}))");

        return hits.Count switch
        {
            1 => hits[0],
            0 => throw new InvalidOperationException($"Kein User und keine Gruppe '{name}' gefunden."),
            _ => throw new InvalidOperationException("Mehrdeutig, bitte den Kontonamen eingeben: "
                    + string.Join(", ", hits.Select(h => Text(h, "sAMAccountName")))),
        };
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
        && Rid(new SecurityIdentifier("S-1-5-21-1-2-3-513")) == "513"
        && new SecurityIdentifier("S-1-5-32-544").AccountDomainSid == null
        && Bytes(new SecurityIdentifier("S-1-5-32-544")) == @"\01\02\00\00\00\00\00\05\20\00\00\00\20\02\00\00";
}
