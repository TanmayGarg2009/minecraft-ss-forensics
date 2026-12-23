using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Cli;
using MinecraftSsForensics.Scanner.Engine;
using MinecraftSsForensics.Scanner.Export;
using MinecraftSsForensics.Scanner.KnowledgeBase;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;
using MinecraftSsForensics.Scanner.Policy;

namespace MinecraftSsForensics.Scanner.App;

public static class HeadlessCli
{
    public static async Task<int> RunAsync(string[] args, TextWriter stdout, TextWriter stderr)
    {
        try
        {
            if (args.Length == 0)
            {
                PrintHelp(stdout);
                return 0;
            }

            string verb = args[0].ToLowerInvariant();
            if (verb is "--help" or "-h" or "help")
            {
                PrintHelp(stdout);
                return 0;
            }

            if (verb is "--version" or "-v")
            {
                stdout.WriteLine("Minecraft SS Forensics Terminal Scanner 5.1.1");
                return 0;
            }

            if (verb == "export-kb")
            {
                string outPath = args.Length >= 2 && !string.IsNullOrWhiteSpace(args[1])
                    ? args[1]
                    : Path.Combine(Environment.CurrentDirectory, "knowledge-base-bundle.json");
                string? dir = Path.GetDirectoryName(Path.GetFullPath(outPath));
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
                File.WriteAllText(outPath, KnowledgeBaseLoader.SerializeBundleJson(indented: true), Encoding.UTF8);
                stdout.WriteLine($"Exported Knowledge Base bundle: {Path.GetFullPath(outPath)}");
                return 0;
            }

            if (verb == "list-policies")
            {
                var reg = new ModPolicyRegistry();
                foreach (var p in reg.GetAllPolicies().DistinctBy(p => p.PolicyId, StringComparer.OrdinalIgnoreCase))
                    stdout.WriteLine($"{p.PolicyId}\t{p.Gamemode}\t{p.Description}");
                return 0;
            }

            if (verb is "verify" or "inspect")
            {
                return RunVerifyOrInspect(args, verb == "inspect", stdout, stderr);
            }

            string[] normalizedArgs = verb == "--scan"
                ? new[] { "scan" }.Concat(args[1..]).ToArray()
                : args;

            var parsed = ScanCliOptions.Parse(normalizedArgs);
            if (!parsed.Success || parsed.Options == null)
            {
                stderr.WriteLine(parsed.ErrorMessage);
                stderr.WriteLine();
                PrintHelp(stderr);
                return 2;
            }

            var options = parsed.Options;
            if (!string.IsNullOrWhiteSpace(options.CurseForgeApiKey))
            {
                Environment.SetEnvironmentVariable("CURSEFORGE_API_KEY", options.CurseForgeApiKey);
            }
            var consent = BuildConsent(options);
            var regPolicies = new ModPolicyRegistry();
            var policy = regPolicies.GetPolicy(options.Policy ?? options.Gamemode);

            if (!options.Quiet)
            {
                if (!Console.IsOutputRedirected)
                {
                    try { Console.OutputEncoding = Encoding.UTF8; } catch { }
                }
                stdout.WriteLine("Minecraft SS Forensics - Headless CMD Scanner");
                stdout.WriteLine("Read-only local collection; scan initiated after explicit --consent.");
                stdout.WriteLine($"Mode: {options.ScanMode} | Policy: {policy.Gamemode} | Online Check: {(options.EnableOnlineVerification ? "Opt-In" : "Offline")}");
                stdout.WriteLine();
            }

            var engine = new StandaloneScannerEngine();
            StandaloneReport report;
            using (var progressBar = options.Quiet ? null : new SmoothConsoleProgressBar(stdout))
            {
                report = await engine.ExecuteScanAsync(
                    consent,
                    options.ScanMode,
                    options.CustomDirectory,
                    onlyCustomDirectory: false,
                    progress: progressBar,
                    policy: policy);
                progressBar?.Complete();
            }

            var exports = ExportReports(report, options);

            if (options.OpenGui)
            {
                var htmlPath = exports.FirstOrDefault(p => p.EndsWith(".html", StringComparison.OrdinalIgnoreCase));
                if (!string.IsNullOrWhiteSpace(htmlPath) && File.Exists(htmlPath))
                {
                    try
                    {
                        System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(htmlPath)
                        {
                            UseShellExecute = true
                        });
                    }
                    catch { /* Headless sessions may lack interactive shell desktop */ }
                }
            }

            if (!options.Quiet)
            {
                stdout.WriteLine();
                ConsoleReportRenderer.RenderSummary(stdout, report, useColors: true);
                stdout.WriteLine();
            }

            foreach (var e in exports)
                stdout.WriteLine($"Export: {e}");

            return DetermineExitCode(report);
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"Scan failed: {ex.Message}");
            return 1;
        }
    }

    private static int RunVerifyOrInspect(string[] args, bool inspectFull, TextWriter stdout, TextWriter stderr)
    {
        if (args.Length < 2 || string.IsNullOrWhiteSpace(args[1]))
        {
            stderr.WriteLine($"Usage: MinecraftSsForensics.exe {args[0]} <path-to-report.json>");
            return 2;
        }

        string filePath = args[1];
        if (!File.Exists(filePath))
        {
            stderr.WriteLine($"Report file not found: {filePath}");
            return 2;
        }

        var loadResult = PortableJsonExporter.LoadFromFile(filePath);
        stdout.WriteLine($"File        : {Path.GetFullPath(filePath)}");
        stdout.WriteLine($"Trust State : {loadResult.TrustState}");
        stdout.WriteLine($"Details     : {loadResult.StatusMessage}");

        if (!loadResult.Success || loadResult.Report == null)
        {
            stderr.WriteLine($"Verification failed: {loadResult.StatusMessage}");
            return 1;
        }

        if (inspectFull)
        {
            stdout.WriteLine();
            ConsoleReportRenderer.RenderSummary(stdout, loadResult.Report, useColors: true);
        }

        return loadResult.TrustState == ReportLoadTrustState.TamperedDigestMismatch ? 2 : 0;
    }

    public static ConsentScopeConfig BuildConsent(ScanCliOptions options)
    {
        return new ConsentScopeConfig
        {
            ConsentGiven = options.Consent,
            ConsentTimestamp = DateTimeOffset.UtcNow,
            InspectMinecraftMods = !options.SkipMods,
            InspectProcessesAndModules = !options.SkipProcessScan,
            InspectProcessMemoryStrings = !options.SkipProcessScan && !options.SkipStringScan && !options.SkipJava,
            InspectExecutionArtifacts = !options.SkipExecution,
            InspectRegistryArtifacts = !options.SkipRegistry,
            InspectUsbHistory = !options.SkipUsb,
            InspectFileDiscovery = !options.SkipTemp,
            InspectServicesAndDrivers = !options.SkipServices,
            InspectAntiForensics = !options.SkipAntiForensics,
            InspectDnsCache = !options.SkipProcessScan,
            InspectBrowserHistory = options.IncludeBrowserHistory && !options.SkipBrowser,
            PerformOnlineVerification = options.EnableOnlineVerification
        };
    }

    public static IReadOnlyList<string> ExportReports(StandaloneReport report, ScanCliOptions options)
    {
        var outputDir = options.OutputDirectory;
        Directory.CreateDirectory(outputDir);
        var exported = new List<string>();
        var stem = Path.Combine(outputDir, $"MinecraftSsForensics_{report.ReportId}");
        foreach (var fmt in options.Formats.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                switch (fmt.ToLowerInvariant())
                {
                    case "json":
                    {
                        var jsonPath = Path.GetFullPath(stem + ".json");
                        PortableJsonExporter.SaveToFile(report, jsonPath);
                        exported.Add(jsonPath);
                        break;
                    }
                    case "txt":
                    case "text":
                    {
                        var txtPath = Path.GetFullPath(stem + ".txt");
                        TxtReportExporter.SaveToFile(report, txtPath);
                        exported.Add(txtPath);
                        break;
                    }
                    case "html":
                    {
                        var htmlPath = Path.GetFullPath(stem + ".html");
                        StandaloneHtmlExporter.SaveToFile(report, htmlPath);
                        exported.Add(htmlPath);
                        break;
                    }
                    case "csv":
                    {
                        var csvPath = Path.GetFullPath(stem + ".csv");
                        CsvExporter.SaveToFile(report, csvPath);
                        exported.Add(csvPath);
                        break;
                    }
                    case "md":
                    case "markdown":
                    {
                        var mdPath = Path.GetFullPath(stem + ".md");
                        MarkdownExporter.SaveToFile(report, mdPath);
                        exported.Add(mdPath);
                        break;
                    }
                }
            }
            catch (Exception ex)
            {
                exported.Add($"[export-failed:{fmt}] {ex.Message}");
            }
        }
        return exported;
    }

    public static int DetermineExitCode(StandaloneReport report)
    {
        var verdict = report.Verdict;
        bool inconclusive = verdict.OverallAssessment.Contains("Inconclusive", StringComparison.OrdinalIgnoreCase);
        bool nonClean = verdict.OverallAssessment != InvestigationVerdict.NoProhibitedIndicators;
        bool errors = report.CollectionOutcomes.Any(c => c.Status == CollectionStatus.Error);
        if (errors) return 1;
        if (inconclusive || nonClean) return 2;
        return 0;
    }

    private static void PrintHelp(TextWriter output)
    {
        output.WriteLine("Minecraft SS Forensics - Forensic Scanner v5.1.1");
        output.WriteLine();
        output.WriteLine("Usage:");
        output.WriteLine("  MinecraftSsForensics.exe                             Launch interactive CMD prompt");
        output.WriteLine("  MinecraftSsForensics.exe scan --consent [options]    Run headless CLI scan");
        output.WriteLine("  MinecraftSsForensics.exe verify <report.json>        Verify report SHA-256 integrity seal");
        output.WriteLine("  MinecraftSsForensics.exe inspect <report.json>       Inspect sealed JSON report in CMD");
        output.WriteLine("  MinecraftSsForensics.exe export-kb [out.json]        Export embedded Knowledge Base JSON bundle");
        output.WriteLine("  MinecraftSsForensics.exe list-policies               List built-in gamemode rulesets");
        output.WriteLine("  MinecraftSsForensics.exe --help                      Show help");
        output.WriteLine();
        output.WriteLine("Scan options:");
        output.WriteLine("  --consent                    Required explicit acknowledgement of local scan scope");
        output.WriteLine("  -o, --output <dir>           Output directory (default: ./reports)");
        output.WriteLine("  -m, --mode <QUICK|FULL>      Scan depth (default: FULL)");
        output.WriteLine("  -f, --format <list>          json,txt,csv,markdown,html,all (default: json,txt,csv,markdown)");
        output.WriteLine("  -g, --gamemode <name>        Gamemode policy (default: 'Crystal PvP')");
        output.WriteLine("  -p, --policy <id>            Explicit policy id override");
        output.WriteLine("  -d, --dir <path>             Include custom Minecraft folder in discovery");
        output.WriteLine("  --browser                    Opt-in Chromium/Firefox cheat-domain history check");
        output.WriteLine("  --online                     Opt-in Modrinth/CurseForge hash verification lookup");
        output.WriteLine("  --curseforge-key <key>       Optional CurseForge API key (or CURSEFORGE_API_KEY env var) for /v1/fingerprints/432");
        output.WriteLine("  --full-audit                 Shortcut: enable --browser, --online & unified all-modes policy");
        output.WriteLine("  --gui                        Export HTML dashboard and open it in the default browser");
        output.WriteLine("  --skip-mods                  Skip mods folder & archive inspection");
        output.WriteLine("  --skip-process-scan          Skip process, module & handle inspection");
        output.WriteLine("  --skip-string-scan           Skip read-only JVM memory cheat-string check");
        output.WriteLine("  --skip-antiforensics         Skip anti-forensic tamper checks");
        output.WriteLine("  --skip-execution             Skip Prefetch / BAM / PowerShell history audit");
        output.WriteLine("  --skip-registry              Skip UserAssist / PCA / Run / RecentDocs");
        output.WriteLine("  --skip-services              Skip Services / Drivers / Event ID 7045");
        output.WriteLine("  --skip-temp                  Skip Downloads / Desktop / Temp / Recycle Bin discovery");
        output.WriteLine("  --skip-usb                   Skip USBSTOR device history");
        output.WriteLine("  -q, --quiet                  Minimal output");
        output.WriteLine();
        output.WriteLine("Exit codes: 0 clean within inspected scope; 1 scan/export/integrity error; 2 invalid arguments, tampered seal, inconclusive, or non-clean assessment.");
    }
}
