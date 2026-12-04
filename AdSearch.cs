using System.DirectoryServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace ADFinder;

record Login(string Server, string User, string Password);

record Entry(string Name, string Account, string Description, string Dn, bool IsGroup)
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

    // Sealing/signing: the password never crosses the wire in clear text.
    const AuthenticationTypes Auth = AuthenticationTypes.Secure | AuthenticationTypes.Signing | AuthenticationTypes.Sealing;

    static readonly string[] Props = ["cn", "displayName", "sAMAccountName", "description", "distinguishedName", "objectClass", "objectSid", "primaryGroupID"];

    public static Result Search(string input, bool nested, Login login, IProgress<string> progress, CancellationToken cancel)
    {
        var name = Normalize(input);
        if (name == "")
            throw new InvalidOperationException("Please enter a user or group name.");

        progress.Report("Connecting…");
        var (root, context, forest) = Connect(login);
        using var _ = root;
        cancel.ThrowIfCancellationRequested();
        using var catalog = ConnectCatalog(login, forest);

        progress.Report(IsDn(name) ? "Looking up the selected entry…" : $"Looking up '{name}'…");
        var found = FindTarget(catalog ?? root, context, name, cancel);
        var dn = Text(found, "distinguishedName");
        var chain = nested ? InChain : "";
        var sid = new SecurityIdentifier((byte[])found.Properties["objectSid"][0]!, 0);

        // The object may live in another domain of the forest than the one we signed in to.
        var (domainDn, dns) = DomainOf(dn);
        using var other = domainDn.Equals(context, StringComparison.OrdinalIgnoreCase)
            ? null
            : Bind($"LDAP://{dns}/{domainDn}", login);
        var home = other ?? root;

        // Own domain: all group types. Global catalog: universal memberships from the whole forest.
        // shortcut: chains that cross domains (global group inside a universal group of another domain) and domain
        // local groups of third domains can be missing; if needed, resolve level by level in every domain.
        List<SearchResult> InForest(string filter) =>
            [.. Query(home, filter, cancel), .. catalog == null ? [] : Query(catalog, filter, cancel)];

        var note = catalog == null ? " (no global catalog, one domain only)" : "";

        if (found.Properties["objectClass"].Contains("group"))
        {
            progress.Report($"Loading members of '{Text(found, "cn")}'…");
            var users = InForest($"(&{UserFilter}(memberOf{chain}={Escape(dn)}))");
            // The primary group (e.g. Domain Users) is not listed in memberOf. BUILTIN groups cannot be one.
            // Ask the home domain only: the same RID exists in every domain.
            // shortcut: primary groups of subgroups are not resolved.
            if (sid.AccountDomainSid != null)
                users.AddRange(Query(home, $"(&{UserFilter}(primaryGroupID={Rid(sid)}))", cancel));
            return Build($"Users in group {Text(found, "cn")}{note}", users);
        }

        progress.Report($"Loading groups of '{Text(found, "cn")}'…");
        var groups = InForest($"(&{GroupFilter}(member{chain}={Escape(dn)}))");
        if (found.Properties["primaryGroupID"].Count > 0 && sid.AccountDomainSid != null)
        {
            progress.Report("Resolving primary group…");
            var primarySid = new SecurityIdentifier($"{sid.AccountDomainSid.Value}-{found.Properties["primaryGroupID"][0]}");
            foreach (var primary in Query(home, $"(&{GroupFilter}(objectSid={Bytes(primarySid)}))", cancel))
            {
                groups.Add(primary);
                if (nested)
                    groups.AddRange(InForest($"(&{GroupFilter}(member{InChain}={Escape(Text(primary, "distinguishedName"))}))"));
            }
        }
        return Build($"Groups of user {Text(found, "cn")} ({Text(found, "sAMAccountName")}){note}", groups);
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
            _ = root.NativeObject; // forces authentication
            return (root, context, forest);
        }
        catch (COMException ex)
        {
            // Only connection/logon failures should ask for credentials, not failing queries.
            throw new UnauthorizedAccessException(ex.Message, ex);
        }
    }

    /// <summary>Search root for the whole forest, or null if no global catalog is reachable.</summary>
    // shortcut: covers the domain tree of the forest root; other trees of the same forest are not searched.
    static DirectoryEntry? ConnectCatalog(Login login, string forest)
    {
        var gc = Bind(Prefix("GC", login) + forest, login);
        try
        {
            _ = gc.NativeObject; // fail here, not later during the search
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

    static SearchResult FindTarget(DirectoryEntry scope, string context, string name, CancellationToken cancel)
    {
        var types = $"(|{UserFilter}{GroupFilter})";
        var value = Escape(name);
        var match = IsDn(name) ? $"(distinguishedName={value})" : $"(|(sAMAccountName={value})(userPrincipalName={value}))";
        var hits = Query(scope, $"(&{types}{match})", cancel);
        if (hits.Count == 0 && !IsDn(name))
            hits = Query(scope, $"(&{types}(cn={value}))", cancel);

        // The same name can exist in several domains: the own (or entered) domain wins.
        var local = hits.Where(h => DomainOf(Text(h, "distinguishedName")).Dn.Equals(context, StringComparison.OrdinalIgnoreCase)).ToList();
        if (local.Count == 1)
            return local[0];

        return hits.Count switch
        {
            1 => hits[0],
            0 => throw new InvalidOperationException($"No user or group '{name}' found."),
            _ => throw new InvalidOperationException("Ambiguous, please enter the account name or the domain: "
                    + string.Join(", ", hits.Select(h => $"{Text(h, "sAMAccountName")} ({DomainOf(Text(h, "distinguishedName")).Dns})"))),
        };
    }

    /// <summary>Domain part of a DN, as DN and as DNS name.</summary>
    static (string Dn, string Dns) DomainOf(string dn)
    {
        var parts = Regex.Split(dn, @"(?<!\\),")
            .Where(p => p.StartsWith("DC=", StringComparison.OrdinalIgnoreCase))
            .ToList();
        return (string.Join(",", parts), string.Join(".", parts.Select(p => p[3..])));
    }

    static List<SearchResult> Query(DirectoryEntry root, string filter, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        // PageSize: without paging AD silently truncates at 1000 hits.
        using var searcher = new DirectorySearcher(root, filter, Props) { PageSize = 1000 };
        using var results = searcher.FindAll();
        var list = new List<SearchResult>();
        foreach (SearchResult result in results)
        {
            cancel.ThrowIfCancellationRequested();
            list.Add(result);
        }
        return list;
    }

    static Result Build(string title, List<SearchResult> results) => new(title, results
        .Select(r => new Entry(
            Text(r, "displayName") is { Length: > 0 } display ? display : Text(r, "cn"),
            Text(r, "sAMAccountName"),
            Text(r, "description"),
            Text(r, "distinguishedName"),
            r.Properties["objectClass"].Contains("group")))
        .DistinctBy(e => e.Dn)
        .OrderBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase)
        .ToList());

    static string Text(SearchResult r, string property) =>
        r.Properties[property].Count > 0 ? r.Properties[property][0]?.ToString() ?? "" : "";

    /// <summary>"DOMAIN\name" becomes "name"; everything else, including a DN, stays.</summary>
    static string Normalize(string input)
    {
        var s = input.Trim();
        return IsDn(s) ? s : s[(s.IndexOf('\\') + 1)..];
    }

    static bool IsDn(string s) =>
        s.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) && s.Contains(",DC=", StringComparison.OrdinalIgnoreCase);

    /// <summary>LDAP filter escaping as of RFC 4515.</summary>
    static string Escape(string value) => value
        .Replace("\\", "\\5c")
        .Replace("*", "\\2a")
        .Replace("(", "\\28")
        .Replace(")", "\\29")
        .Replace("\0", "\\00");

    static string Rid(SecurityIdentifier sid) => sid.Value[(sid.Value.LastIndexOf('-') + 1)..];

    /// <summary>SID as byte sequence for a filter ("\01\05\00…").</summary>
    static string Bytes(SecurityIdentifier sid)
    {
        var bytes = new byte[sid.BinaryLength];
        sid.GetBinaryForm(bytes, 0);
        return string.Concat(bytes.Select(b => $"\\{b:x2}"));
    }

    public static bool SelfTest() =>
        new Entry("Sales Zürich", "grp_sz", "", "CN=x", true).Matches("ZÜRICH")
        && new Entry("a", "grp_sz", "", "CN=x", true).Matches("")
        && !new Entry("a", "b", "c", "d", false).Matches("x")
        && Escape(@"a*(b)\c" + "\0") == @"a\2a\28b\29\5cc\00"
        && Escape(@"CN=Doe\, John,DC=x") == @"CN=Doe\5c, John,DC=x"
        && Normalize(@"  CORP\jdoe ") == "jdoe"
        && Normalize("j.doe@corp.local") == "j.doe@corp.local"
        && Normalize("Domain Users") == "Domain Users"
        && Normalize(@"CN=Doe\, John,DC=corp,DC=local") == @"CN=Doe\, John,DC=corp,DC=local"
        && DomainOf(@"CN=Doe\, John,OU=x,DC=sub,DC=corp,DC=local") == ("DC=sub,DC=corp,DC=local", "sub.corp.local")
        && Rid(new SecurityIdentifier("S-1-5-21-1-2-3-513")) == "513"
        && new SecurityIdentifier("S-1-5-32-544").AccountDomainSid == null
        && Bytes(new SecurityIdentifier("S-1-5-32-544")) == @"\01\02\00\00\00\00\00\05\20\00\00\00\20\02\00\00";
}
