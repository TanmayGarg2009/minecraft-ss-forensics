using System;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.Export;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Policy;

namespace MinecraftSsForensics.Scanner.App;

public static class TerminalUi
{
    private const string AppName = "Minecraft SS Forensics";
    private const string Version = "5.3.0";

    public static async Task<int> RunInteractiveAsync()
    {
        Console.OutputEncoding = Encoding.UTF8;
        try { Console.Title = $"{AppName} (CMD) v{Version}"; } catch { }

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("========================================================================");
        Console.WriteLine($"  {AppName} v{Version}");
        Console.WriteLine("========================================================================");
        Console.ResetColor();
        Console.WriteLine("Read-only local scan of Minecraft folders, running processes,");
        Console.WriteLine("Modrinth hashes, history, staging files, and cheat domains.");
        Console.WriteLine("Accounts check reads usernames/UUIDs/launchers only (never tokens).");

        bool isAdmin = false;
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var id = System.Security.Principal.WindowsIdentity.GetCurrent();
                var principal = new System.Security.Principal.WindowsPrincipal(id);
                isAdmin = principal.IsInRole(System.Security.Principal.WindowsBuiltInRole.Administrator);
            }
        }
        catch { }

        Console.ForegroundColor = isAdmin ? ConsoleColor.Green : ConsoleColor.Yellow;
        Console.WriteLine(isAdmin
            ? "Privileges: Administrator (full system visibility enabled)."
            : "Privileges: Standard User (run as Administrator for Prefetch & Security Logs).");
        Console.ResetColor();
        Console.WriteLine();

        Console.Write("Start read-only scan? [Y/n]: ");
        string? consentAnswer = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(consentAnswer) && !consentAnswer.StartsWith("y", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Scan cancelled.");
            return 0;
        }

        var reg = new ModPolicyRegistry();
        ServerGamemodePolicy selectedPolicy = reg.GetPolicy("all-modes-v1");

        var locator = new InstallationLocator();
        var installations = locator.DiscoverInstallations();
        Console.WriteLine();
        Console.WriteLine($"Scanning {installations.Count} discovered Minecraft profile(s) (all rulesets + Modrinth + browser check)...");

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            ConsentTimestamp = DateTimeOffset.UtcNow,
            InspectBrowserHistory = true,
            PerformOnlineVerification = true
        };

        Console.WriteLine();
        var engine = new StandaloneScannerEngine();
        StandaloneReport report;
        using (var progressBar = new SmoothConsoleProgressBar(Console.Out))
        {
            try
            {
                report = await engine.ExecuteScanAsync(
                    consent,
                    scanMode: "FULL",
                    customDirectory: null,
                    onlyCustomDirectory: false,
                    progress: progressBar,
                    policy: selectedPolicy);
                progressBar.Complete();
            }
            catch (Exception ex)
            {
                Console.WriteLine();
                Console.Error.WriteLine($"Scan failed: {ex.Message}");
                return 1;
            }
        }

        Console.WriteLine();
        ConsoleReportRenderer.RenderSummary(Console.Out, report, useColors: true);

        bool browserOpened = false;
        while (true)
        {
            Console.WriteLine();
            Console.WriteLine(browserOpened
                ? "Next step:  [G] Re-open Browser GUI  |  [S] Save Report  |  [M] Mods  |  [F] Findings  |  [C] Coverage  |  [V] Verify Seal  |  [Q] Quit"
                : "Next step:  [G] Open Browser GUI  |  [S] Save Report  |  [M] Mods  |  [F] Findings  |  [C] Coverage  |  [V] Verify Seal  |  [Q] Quit");
            Console.Write(browserOpened ? "Select option [Q]: " : "Select option [G]: ");
            string? line = Console.ReadLine();
            if (line == null)
            {
                // EOF / closed stdin stream: exit cleanly instead of looping forever.
                return 0;
            }
            string rawChoice = line.Trim().ToLowerInvariant();
            string choice = string.IsNullOrEmpty(rawChoice) ? (browserOpened ? "q" : "g") : rawChoice;
            switch (choice)
            {
                case "g":
                case "gui":
                    OpenInGuiInteractive(report);
                    browserOpened = true;
                    break;
                case "s":
                    SaveReportInteractive(report);
                    break;
                case "m":
                    ConsoleReportRenderer.RenderCategoryDetails(Console.Out, report, "mods");
                    break;
                case "f":
                    ConsoleReportRenderer.RenderCategoryDetails(Console.Out, report, "findings");
                    break;
                case "c":
                    ConsoleReportRenderer.RenderCategoryDetails(Console.Out, report, "checks");
                    break;
                case "v":
                    VerifyReportInteractive();
                    break;
                case "q":
                case "exit":
                    return 0;
            }
        }
    }

    private static void OpenInGuiInteractive(StandaloneReport report)
    {
        try
        {
            string outDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "MinecraftSsForensics",
                "reports");
            Directory.CreateDirectory(outDir);
            string htmlPath = Path.GetFullPath(Path.Combine(outDir, $"MinecraftSsForensics_{report.ReportId}.html"));
            StandaloneHtmlExporter.SaveToFile(report, htmlPath);
            Console.WriteLine($"  [+] Generated interactive GUI report: {htmlPath}");
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(htmlPath)
            {
                UseShellExecute = true
            });
            Console.WriteLine("  [+] Opened report in your default browser.");
        }
        catch (Exception ex)
        {
            Console.WriteLine($"  [!] Could not launch browser GUI: {ex.Message}");
        }
    }

    private static void SaveReportInteractive(StandaloneReport report)
    {
        Console.Write("Format (json/txt/csv/md/html/all) [all]: ");
        string? fmtLine = Console.ReadLine();
        if (fmtLine == null) return;
        string fmt = fmtLine.Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(fmt)) fmt = "all";

        Console.Write("Output directory (Enter = ./reports): ");
        string? dirLine = Console.ReadLine();
        if (dirLine == null) return;
        string dir = dirLine.Trim().Trim('"');
        if (string.IsNullOrEmpty(dir))
            dir = Path.Combine(Directory.GetCurrentDirectory(), "reports");

        var formats = fmt == "all"
            ? new[] { "json", "txt", "csv", "markdown", "html" }
            : new[] { fmt == "md" ? "markdown" : fmt };

        var opts = new Cli.ScanCliOptions { OutputDirectory = dir, Formats = formats };
        var saved = HeadlessCli.ExportReports(report, opts);
        foreach (var path in saved)
            Console.WriteLine($"  [+] Saved: {path}");
    }

    private static void VerifyReportInteractive()
    {
        Console.Write("Path to sealed .json report: ");
        string path = (Console.ReadLine() ?? "").Trim().Trim('"');
        if (string.IsNullOrEmpty(path) || !File.Exists(path))
        {
            Console.WriteLine("  [!] File not found.");
            return;
        }
        var res = PortableJsonExporter.LoadFromFile(path);
        Console.WriteLine($"  Trust State : {res.TrustState}");
        Console.WriteLine($"  Details     : {res.StatusMessage}");
        if (res.Success && res.Report != null)
        {
            Console.Write("Show full report summary in CMD? [Y/n]: ");
            if (!string.Equals(Console.ReadLine()?.Trim(), "n", StringComparison.OrdinalIgnoreCase))
            {
                ConsoleReportRenderer.RenderSummary(Console.Out, res.Report, useColors: true);
            }
        }
    }
}
