using System.Diagnostics;
using System.DirectoryServices;
using System.Globalization;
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

record Result(string Title, List<Entry> Entries, string Timing = "");

static class AdSearch
{
    const int BatchSize = 50; // DNs per OR filter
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

        // Step times, shown after the search: they tell where a slow directory spends them. No names in here.
        var clock = Stopwatch.StartNew();
        var steps = new List<string>();
        var last = TimeSpan.Zero;
        void Step(string step)
        {
            steps.Add($"{step} {(clock.Elapsed - last).TotalSeconds:0.0}");
            last = clock.Elapsed;
        }

        progress.Report("Connecting…");
        var (root, context, forest) = Connect(login);
        using var _ = root;
        Step("connect");
        cancel.ThrowIfCancellationRequested();
        using var catalog = ConnectCatalog(login, forest);
        Step("catalog");

        progress.Report(IsDn(name) ? "Looking up the selected entry…" : $"Looking up '{name}'…");
        var found = FindTarget(catalog ?? root, context, name, cancel);
        var dn = Text(found, "distinguishedName");
        var sid = new SecurityIdentifier((byte[])found.Properties["objectSid"][0]!, 0);
        Step("lookup");

        // The object may live in another domain of the forest than the one we signed in to.
        var (domainDn, dns) = DomainOf(dn);
        using var other = domainDn.Equals(context, StringComparison.OrdinalIgnoreCase)
            ? null
            : Bind($"LDAP://{dns}/{domainDn}", login);
        var home = other ?? root;

        var inDomain = new Stopwatch();
        var inCatalog = new Stopwatch();
        var queries = 0;
        List<SearchResult> Timed(Stopwatch watch, DirectoryEntry scope, string filter)
        {
            queries++;
            watch.Start();
            try { return Query(scope, filter, cancel); }
            finally { watch.Stop(); }
        }

        // Own domain: all group types. Global catalog: universal memberships from the whole forest.
        // shortcut: domain local groups of third domains, and members of another domain's global groups nested in a
        // group, can be missing; if needed, also ask the domain of every group found.
        List<SearchResult> InForest(string filter) =>
            [.. Timed(inDomain, home, filter), .. catalog == null ? [] : Timed(inCatalog, catalog, filter)];

        // Level by level over the indexed member/memberOf attributes: far cheaper for a domain controller than
        // the recursive matching rule (LDAP_MATCHING_RULE_IN_CHAIN).
        var levels = 0;
        List<SearchResult> Related(List<string> start, string types, string attribute) => Walk(
            start,
            batch => InForest($"(&{types}{AnyOf(attribute, batch)})"),
            r => Text(r, "distinguishedName"),
            r => nested && IsGroup(r),
            count => progress.Report($"Loading level {++levels} ({count} to check)…"),
            cancel);

        Result Done(string title, List<SearchResult> results)
        {
            Step("load");
            var timing = string.Create(CultureInfo.InvariantCulture,
                $"Done in {clock.Elapsed.TotalSeconds:0.0} s: {string.Join(", ", steps)} (domain {inDomain.Elapsed.TotalSeconds:0.0}, catalog {inCatalog.Elapsed.TotalSeconds:0.0}, {levels} levels, {queries} queries)");
            return Build(title, results) with { Timing = timing };
        }

        var note = catalog == null ? " (no global catalog, one domain only)" : "";

        if (IsGroup(found))
        {
            var members = Related([dn], nested ? $"(|{UserFilter}{GroupFilter})" : UserFilter, "memberOf");
            var users = members.Where(r => !IsGroup(r)).ToList();
            // The primary group (e.g. Domain Users) is not listed in memberOf. BUILTIN groups cannot be one.
            // Ask the home domain only: the same RID exists in every domain.
            // shortcut: primary groups of subgroups are not resolved.
            if (sid.AccountDomainSid != null)
                users.AddRange(Timed(inDomain, home, $"(&{UserFilter}(primaryGroupID={Rid(sid)}))"));
            return Done($"Users in group {Text(found, "cn")}{note}", users);
        }

        List<SearchResult> primary = [];
        if (found.Properties["primaryGroupID"].Count > 0 && sid.AccountDomainSid != null)
        {
            progress.Report("Resolving primary group…");
            var primarySid = new SecurityIdentifier($"{sid.AccountDomainSid.Value}-{found.Properties["primaryGroupID"][0]}");
            primary = Timed(inDomain, home, $"(&{GroupFilter}(objectSid={Bytes(primarySid)}))");
        }

        // Nested: the groups above the primary group count too.
        List<string> start = [dn, .. nested ? primary.Select(r => Text(r, "distinguishedName")) : []];
        return Done($"Groups of user {Text(found, "cn")} ({Text(found, "sAMAccountName")}){note}",
            [.. primary, .. Related(start, GroupFilter, "member")]);
    }

    /// <summary>
    /// Collects everything reachable from the start DNs: asks for the neighbours of a batch of DNs and continues
    /// with those that can be expanded until nothing new shows up. Every hit is returned once; loops end.
    /// </summary>
    static List<T> Walk<T>(List<string> start, Func<string[], IEnumerable<T>> neighbours, Func<T, string> dnOf,
        Func<T, bool> expand, Action<int> nextLevel, CancellationToken cancel)
    {
        var seen = new HashSet<string>(start, StringComparer.OrdinalIgnoreCase);
        var hits = new List<T>();
        var level = start;
        while (level.Count > 0)
        {
            nextLevel(level.Count);
            var following = new List<string>();
            foreach (var batch in level.Chunk(BatchSize))
            {
                cancel.ThrowIfCancellationRequested();
                foreach (var hit in neighbours(batch))
                {
                    if (!seen.Add(dnOf(hit))) continue;
                    hits.Add(hit);
                    if (expand(hit)) following.Add(dnOf(hit));
                }
            }
            level = following;
        }
        return hits;
    }

    static string AnyOf(string attribute, IEnumerable<string> values) =>
        $"(|{string.Concat(values.Select(v => $"({attribute}={Escape(v)})"))})";

    static bool IsGroup(SearchResult r) => r.Properties["objectClass"].Contains("group");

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
            IsGroup(r)))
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

    /// <summary>Made-up membership graph with a diamond, a loop back to the start and more entries than one batch.</summary>
    static bool WalkTest()
    {
        var many = Enumerable.Range(0, BatchSize + 5).Select(i => $"g{i}").ToList();
        var graph = new Dictionary<string, string[]>
        {
            ["start"] = ["a", "b"], ["a"] = ["c"], ["b"] = ["C"], ["c"] = ["start", "a", .. many], ["g54"] = ["end"],
        };
        List<int> sizes = [];
        List<string> Run(bool nested) => Walk(["start"], batch => batch.SelectMany(d => graph.GetValueOrDefault(d, [])),
            d => d, _ => nested, sizes.Add, CancellationToken.None);

        return Run(false).SequenceEqual(["a", "b"])
            && Run(true).SequenceEqual(["a", "b", "c", .. many, "end"])
            && sizes.SequenceEqual([1, 1, 2, 1, BatchSize + 5, 1]);
    }

    public static bool SelfTest() =>
        WalkTest()
        && AnyOf("member", ["CN=a(1),DC=x", "CN=b,DC=x"]) == @"(|(member=CN=a\281\29,DC=x)(member=CN=b,DC=x))"
        && new Entry("Sales Zürich", "grp_sz", "", "CN=x", true).Matches("ZÜRICH")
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
