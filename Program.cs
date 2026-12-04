using System.Windows;

namespace ADFinder;

static class Program
{
    [STAThread]
    static int Main(string[] args)
    {
        if (args.Contains("--selftest"))
            return AdSearch.SelfTest() ? 0 : 1;

        // Windows 11 Fluent look, follows the system's light/dark setting and accent color.
        var app = new Application { ThemeMode = ThemeMode.System };
        return app.Run(new MainWindow());
    }
}
