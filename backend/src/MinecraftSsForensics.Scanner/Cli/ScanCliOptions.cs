using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using MinecraftSsForensics.Scanner.Policy;

namespace MinecraftSsForensics.Scanner.Cli;

public sealed class ScanCliOptions
{
    private static readonly HashSet<string> AllowedFormats = new(StringComparer.OrdinalIgnoreCase)
    {
        "json", "html", "csv", "markdown", "txt"
    };

    public string OutputDirectory { get; init; } = Path.Combine(Environment.CurrentDirectory, "reports");
    public string ScanMode { get; init; } = "FULL";
    public string Gamemode { get; init; } = "Crystal PvP";
    public string? Policy { get; init; }
    public string? CustomDirectory { get; init; }
    public bool Consent { get; init; }
    public bool IncludeBrowserHistory { get; init; }
    public bool EnableOnlineVerification { get; init; }
    public bool SkipMods { get; init; }
    public bool SkipProcessScan { get; init; }
    public bool SkipExecution { get; init; }
    public bool SkipUsb { get; init; }
    public bool SkipRegistry { get; init; }
    public bool SkipBrowser { get; init; }
    public bool SkipTemp { get; init; }
    public bool SkipServices { get; init; }
    public bool SkipRecycleBin { get; init; }
    public bool SkipJava { get; init; }
    public bool SkipStringScan { get; init; }
    public bool SkipAntiForensics { get; init; }
    public bool IncludeScreenshots { get; init; }
    public bool ScanAllProfiles { get; init; } = true;
    public bool OpenGui { get; init; }
    public bool Quiet { get; init; }
    public string? CaseId { get; init; }
    public string? CurseForgeApiKey { get; init; }
    public IReadOnlyList<string> Formats { get; init; } = new[] { "json", "txt", "csv", "markdown" };

    public sealed record ParseResult(bool Success, ScanCliOptions? Options, string ErrorMessage);

    public static ParseResult Parse(string[] args)
    {
        if (args == null || args.Length == 0 || !args[0].Equals("scan", StringComparison.OrdinalIgnoreCase))
            return new ParseResult(false, null, "A 'scan' command is required.");

        string output = Path.Combine(Environment.CurrentDirectory, "reports");
        string mode = "FULL";
        string gamemode = "Crystal PvP";
        string? policy = null;
        string? directory = null;
        string format = "json,txt,csv,markdown";
        bool consent = false;
        bool browser = false;
        bool online = false;
        bool skipMods = false, skipProc = false, skipExec = false, skipUsb = false, skipReg = false,
             skipBrowser = false, skipTemp = false, skipSvc = false, skipBin = false,
             skipJava = false, skipStr = false, skipAnti = false, screenshots = false,
             allProfiles = true, openGui = false, quiet = false;
        string? caseId = null;
        string? curseForgeApiKey = null;

        for (int i = 1; i < args.Length; i++)
        {
            string opt = args[i];
            switch (opt.ToLowerInvariant())
            {
                case "--consent":
                case "--yes":
                    consent = true;
                    break;
                case "--browser":
                    browser = true;
                    break;
                case "--online":
                case "--enable-online-verification":
                    online = true;
                    break;
                case "--skip-mods": skipMods = true; break;
                case "--skip-process-scan": skipProc = true; break;
                case "--skip-execution": skipExec = true; break;
                case "--skip-usb": skipUsb = true; break;
                case "--skip-registry": skipReg = true; break;
                case "--skip-browser": skipBrowser = true; break;
                case "--skip-temp":
                case "--skip-discovery": skipTemp = true; break;
                case "--skip-services": skipSvc = true; break;
                case "--skip-recycle-bin": skipBin = true; break;
                case "--skip-java": skipJava = true; break;
                case "--skip-string-scan":
                case "--skip-memory": skipStr = true; break;
                case "--skip-antiforensics":
                case "--skip-anti-forensics": skipAnti = true; break;
                case "--include-screenshots": screenshots = true; break;
                case "--all-profiles": allProfiles = true; break;
                case "--gui":
                case "--open-gui":
                    openGui = true;
                    break;
                case "--all-checks":
                case "--full-audit":
                    browser = true;
                    online = true;
                    policy ??= "all-modes-v1";
                    break;
                case "--quiet":
                case "-q":
                    quiet = true;
                    break;
                case "--output":
                case "-o":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--output' requires a value.");
                    output = args[++i];
                    break;
                case "--mode":
                case "-m":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--mode' requires a value.");
                    mode = args[++i].ToUpperInvariant();
                    if (mode is not ("QUICK" or "FULL"))
                        return new ParseResult(false, null, "Scan mode must be QUICK or FULL.");
                    break;
                case "--gamemode":
                case "-g":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--gamemode' requires a value.");
                    gamemode = args[++i];
                    if (!IsKnownPolicy(gamemode))
                        return new ParseResult(false, null, $"Unknown gamemode '{gamemode}'. Choose a registered policy name.");
                    break;
                case "--policy":
                case "-p":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--policy' requires a value.");
                    policy = args[++i];
                    if (!IsKnownPolicy(policy))
                        return new ParseResult(false, null, $"Unknown policy '{policy}'. Choose a registered policy id or name.");
                    break;
                case "--dir":
                case "-d":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--dir' requires a value.");
                    directory = args[++i];
                    break;
                case "--case-id":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--case-id' requires a value.");
                    caseId = args[++i];
                    break;
                case "--curseforge-key":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--curseforge-key' requires a value.");
                    curseForgeApiKey = args[++i];
                    break;
                case "--format":
                case "-f":
                    if (i + 1 >= args.Length || args[i + 1].StartsWith("-", StringComparison.Ordinal))
                        return new ParseResult(false, null, "Option '--format' requires a value.");
                    format = args[++i];
                    break;
                default:
                    return new ParseResult(false, null, $"Unknown scan option '{opt}'.");
            }
        }

        if (!consent)
            return new ParseResult(false, null, "Scanning requires explicit consent. Include --consent after reviewing the collection scope.");

        string[] formats = format.Equals("all", StringComparison.OrdinalIgnoreCase)
            ? new[] { "json", "txt", "csv", "markdown", "html" }
            : format.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                .Select(x => x.Equals("md", StringComparison.OrdinalIgnoreCase) ? "markdown" :
                             x.Equals("text", StringComparison.OrdinalIgnoreCase) ? "txt" : x.ToLowerInvariant())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();

        if (formats.Length == 0 || formats.Any(x => !AllowedFormats.Contains(x)))
            return new ParseResult(false, null, "Report formats must be json, txt, csv, markdown, html, or all (comma-separated).");

        if (directory != null && !Directory.Exists(directory))
            return new ParseResult(false, null, $"Custom Minecraft directory does not exist: {directory}");

        if (skipBrowser) browser = false;

        return new ParseResult(true, new ScanCliOptions
        {
            OutputDirectory = output,
            ScanMode = mode,
            Gamemode = policy ?? gamemode,
            Policy = policy,
            CustomDirectory = directory,
            Consent = true,
            IncludeBrowserHistory = browser,
            EnableOnlineVerification = online,
            SkipMods = skipMods,
            SkipProcessScan = skipProc,
            SkipExecution = skipExec,
            SkipUsb = skipUsb,
            SkipRegistry = skipReg,
            SkipBrowser = skipBrowser,
            SkipTemp = skipTemp,
            SkipServices = skipSvc,
            SkipRecycleBin = skipBin,
            SkipJava = skipJava,
            SkipStringScan = skipStr,
            SkipAntiForensics = skipAnti,
            IncludeScreenshots = screenshots,
            ScanAllProfiles = allProfiles,
            OpenGui = openGui,
            Quiet = quiet,
            CaseId = caseId,
            CurseForgeApiKey = curseForgeApiKey,
            Formats = openGui && !formats.Contains("html", StringComparer.OrdinalIgnoreCase)
                ? formats.Append("html").ToArray()
                : formats
        }, string.Empty);
    }

    private static bool IsKnownPolicy(string requested)
    {
        var registry = new ModPolicyRegistry();
        return registry.GetAllPolicies().Any(p =>
            p.Gamemode.Equals(requested, StringComparison.OrdinalIgnoreCase) ||
            p.PolicyName.Equals(requested, StringComparison.OrdinalIgnoreCase) ||
            p.PolicyId.Equals(requested, StringComparison.OrdinalIgnoreCase) ||
            p.PolicyId.Replace('-', '_').Equals(requested, StringComparison.OrdinalIgnoreCase) ||
            (p.Gamemode.EndsWith(" PvP", StringComparison.OrdinalIgnoreCase) &&
             p.Gamemode[..^4].Equals(requested, StringComparison.OrdinalIgnoreCase)));
    }
}
