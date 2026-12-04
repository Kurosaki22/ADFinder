using System.Windows;

namespace ADFinder;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--selftest"))
            return AdSearch.SelfTest() ? 0 : 1;

        // Windows 11 Fluent look, always light.
        var app = new Application { ThemeMode = ThemeMode.Light };
        return app.Run(new MainWindow());
    }
}
