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
    private const string Version = "3.0.0";

    public static async Task<int> RunInteractiveAsync()
    {
        Console.OutputEncoding = Encoding.UTF8;
        try { Console.Title = $"{AppName} (CMD) v{Version}"; } catch { }

        Console.ForegroundColor = ConsoleColor.Cyan;
        Console.WriteLine("========================================================================");
        Console.WriteLine($"  {AppName.ToUpperInvariant()} - COMMAND-LINE FORENSIC SCANNER v{Version}");
        Console.WriteLine("========================================================================");
        Console.ResetColor();
        Console.WriteLine("Mode      : 100% Pure CMD (Read-Only Local System Audit)");
        Console.WriteLine("Privacy   : Scans locally; no background uploads or browser passwords accessed.");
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
            ? "[+] Privileges: Administrator (full Prefetch, Event Log, and handle access enabled)."
            : "[!] Privileges: Standard User (Prefetch/Event Logs/some handles may be restricted).");
        Console.ResetColor();
        Console.WriteLine();

        Console.WriteLine("Discovered Collection Scope:");
        Console.WriteLine("  1. Minecraft launcher installations, active mods, nested JARs & bytecode");
        Console.WriteLine("  2. Active java/javaw processes, loaded DLLs, JVM args, handles & memory flags");
        Console.WriteLine("  3. Windows Prefetch, BAM/DAM, UserAssist, PCA, PowerShell & DNS cache");
        Console.WriteLine("  4. Staging downloads/Recycle Bin (PE imports/entropy, Zone.Identifier ADS)");
        Console.WriteLine("  5. Anti-forensic checks (Event log clears, Prefetch config, IFEO, hosts)");
        Console.WriteLine();

        Console.Write("Grant explicit consent to start read-only CMD scan? [Y/n]: ");
        string? consentAnswer = Console.ReadLine()?.Trim();
        if (!string.IsNullOrEmpty(consentAnswer) && !consentAnswer.StartsWith("y", StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("Consent declined. Scan cancelled.");
            return 0;
        }

        Console.Write("Optional extra Minecraft folder path (press Enter to skip/auto-detect): ");
        string? customDir = Console.ReadLine()?.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(customDir) ||
            customDir.Equals("y", StringComparison.OrdinalIgnoreCase) ||
            customDir.Equals("n", StringComparison.OrdinalIgnoreCase))
        {
            customDir = null;
        }
        else if (!Directory.Exists(customDir))
        {
            Console.ForegroundColor = ConsoleColor.Yellow;
            Console.WriteLine($"[!] Directory not found: {ConsoleReportRenderer.SanitizeForConsole(customDir)} (continuing with auto-discovery).");
            Console.ResetColor();
            customDir = null;
        }

        var reg = new ModPolicyRegistry();
        var policies = reg.GetAllPolicies()
            .DistinctBy(p => p.PolicyId, StringComparer.OrdinalIgnoreCase)
            .ToList();
        Console.WriteLine();
        Console.WriteLine("Available Gamemode Policies:");
        for (int i = 0; i < policies.Count; i++)
        {
            Console.WriteLine($"  [{i + 1}] {policies[i].Gamemode,-14} ({policies[i].PolicyId})");
        }
        Console.Write("Select policy number [1 = Crystal PvP]: ");
        string? polChoice = Console.ReadLine()?.Trim();
        ServerGamemodePolicy selectedPolicy = policies[0];
        if (int.TryParse(polChoice, out int polIdx) && polIdx >= 1 && polIdx <= policies.Count)
        {
            selectedPolicy = policies[polIdx - 1];
        }

        Console.Write("Include opt-in Chromium cheat-domain history check? [y/N]: ");
        bool includeBrowser = (Console.ReadLine()?.Trim() ?? "").StartsWith("y", StringComparison.OrdinalIgnoreCase);

        Console.Write("Include opt-in Modrinth/CurseForge hash verification online lookup? [y/N]: ");
        bool enableOnline = (Console.ReadLine()?.Trim() ?? "").StartsWith("y", StringComparison.OrdinalIgnoreCase);

        Console.WriteLine();
        var locator = new InstallationLocator();
        var installations = locator.DiscoverInstallations(customDir);
        Console.WriteLine($"Detected {installations.Count} Minecraft profile(s):");
        foreach (var inst in installations)
        {
            Console.WriteLine($"  - [{inst.LauncherType}] {ConsoleReportRenderer.SanitizeForConsole(inst.Name)} -> {ConsoleReportRenderer.SanitizeForConsole(inst.ModsPath)}");
        }
        Console.WriteLine();
        Console.WriteLine("Starting forensic scan...");

        var consent = new ConsentScopeConfig
        {
            ConsentGiven = true,
            ConsentTimestamp = DateTimeOffset.UtcNow,
            InspectBrowserHistory = includeBrowser,
            PerformOnlineVerification = enableOnline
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
                customDirectory: customDir,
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
            Console.WriteLine("CMD Actions: [S] Save Report (JSON/TXT/CSV/MD)  [M] List Mods  [F] Detailed Findings  [C] Collector Status  [V] Verify JSON Seal  [Q] Quit");
            Console.Write("Select action: ");
            string? choice = Console.ReadLine()?.Trim().ToLowerInvariant();
            switch (choice)
            {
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

    private static void SaveReportInteractive(StandaloneReport report)
    {
        Console.Write("Format (json/txt/csv/md/all) [all]: ");
        string fmt = (Console.ReadLine() ?? "").Trim().ToLowerInvariant();
        if (string.IsNullOrEmpty(fmt)) fmt = "all";

        Console.Write("Output directory (Enter = ./reports): ");
        string dir = (Console.ReadLine() ?? "").Trim().Trim('"');
        if (string.IsNullOrEmpty(dir))
            dir = Path.Combine(Directory.GetCurrentDirectory(), "reports");

        var formats = fmt == "all"
            ? new[] { "json", "txt", "csv", "markdown" }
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
