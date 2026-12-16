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
    private const string Version = "3.1.0";

    public static async Task<int> RunInteractiveAsync()
    {
        Console.OutputEncoding = Encoding.UTF8;
        try { Console.Title = $"{AppName} (CMD) v{Version}"; } catch { }

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("========================================================================");
        Console.WriteLine($"  {AppName.ToUpperInvariant()} - FORENSIC SCANNER v{Version}");
        Console.WriteLine("========================================================================");
        Console.ResetColor();
        Console.WriteLine("Mode      : Read-Only CMD Scanner + Optional Local GUI Report");
        Console.WriteLine("Privacy   : Runs locally; browser history checks only cheat domains (no passwords/cookies).");
        Console.WriteLine();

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
            ? "[+] Privileges: Administrator (full Prefetch, Event Log, and handle visibility enabled)."
            : "[!] Privileges: Standard User (Prefetch/Security Event Logs/some handles may be restricted).");
        Console.ResetColor();
        Console.WriteLine();

        Console.WriteLine("Automatic Full Audit Scope (no extra configuration prompts):");
        Console.WriteLine("  1. Auto-detect all Minecraft root folders, launchers, and active game sessions");
        Console.WriteLine("  2. Audit mods, resourcepacks, shaderpacks, hidden/disguised files & Modrinth hashes");
        Console.WriteLine("  3. Audit java/javaw processes, loaded DLLs, JVM args, unbacked threads & render hooks");
        Console.WriteLine("  4. Audit Windows Prefetch, BAM/DAM, UserAssist, ShimCache, USN, JumpLists & PSReadLine");
        Console.WriteLine("  5. Audit staging folders, $Recycle.Bin, macro tools, browser cheat domains & anti-forensics");
        Console.WriteLine();

        Console.Write("Grant explicit consent to start read-only scan? [Y/n]: ");
        string? consentAnswer = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(consentAnswer) && !consentAnswer.StartsWith("y", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Consent declined. Scan cancelled.");
            return 0;
        }

        var reg = new ModPolicyRegistry();
        ServerGamemodePolicy selectedPolicy = reg.GetPolicy("all-modes-v1");

        Console.WriteLine();
        var locator = new InstallationLocator();
        var installations = locator.DiscoverInstallations();
        Console.WriteLine($"Detected {installations.Count} Minecraft root profile(s) (+ any active runtime game directories):");
        foreach (var inst in installations)
        {
            Console.WriteLine($"  - [{inst.LauncherType}] {ConsoleReportRenderer.SanitizeForConsole(inst.Name)} -> {ConsoleReportRenderer.SanitizeForConsole(inst.RootPath)}");
        }
        Console.WriteLine();
        Console.WriteLine($"Running FULL audit ({selectedPolicy.Gamemode} ruleset, browser cheat-domain check, Modrinth lookup)...");

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            ConsentTimestamp = DateTimeOffset.UtcNow,
            InspectBrowserHistory = true,
            PerformOnlineVerification = true
        };

        var engine = new StandaloneScannerEngine();
        StandaloneReport report;
        var progress = new Progress<ScanProgressUpdate>(u =>
        {
            var pct = Math.Clamp(u.PercentComplete, 0, 100);
            Console.WriteLine($"[{pct,3}%] {u.CurrentCategory}: {u.CurrentAction}");
        });

        try
        {
            report = await engine.ExecuteScanAsync(
                consent,
                scanMode: "FULL",
                customDirectory: null,
                onlyCustomDirectory: false,
                progress: progress,
                policy: selectedPolicy);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Scan failed: {ex.Message}");
            return 1;
        }

        Console.WriteLine();
        ConsoleReportRenderer.RenderSummary(Console.Out, report, useColors: true);

        while (true)
        {
            Console.WriteLine();
            Console.WriteLine("Actions: [G] Show in GUI  [S] Save Report (JSON/TXT/CSV/MD/HTML)  [M] List Mods  [F] Findings  [C] Collectors  [V] Verify Seal  [Q] Quit");
            Console.Write("Select action: ");
            string? choice = Console.ReadLine()?.Trim().ToLowerInvariant();
            switch (choice)
            {
                case "g":
                case "gui":
                    OpenInGuiInteractive(report);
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
        string fmt = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(fmt)) fmt = "all";

        Console.Write("Output directory (Enter = ./reports): ");
        string dir = (Console.ReadLine() ?? "").Trim().Trim('"');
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
