using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Hashing;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Collectors;

public class RecycleBinMetadata
{
    public long OriginalSize { get; set; }
    public DateTimeOffset DeletionTimestamp { get; set; }
    public string OriginalFilePath { get; set; } = string.Empty;
    public string OriginalFileName => Path.GetFileName(OriginalFilePath);
    public string DataFilePath { get; set; } = string.Empty;
    public string MetadataFilePath { get; set; } = string.Empty;
}

/// <summary>
/// Fast file discovery auditor inspecting common download and staging directories
/// (Downloads, Desktop, %TEMP%, and multi-volume $Recycle.Bin) for cheat binaries and renamed JARs.
/// Performs genuine directory recursion up to maxDepth and parses Windows $I/$R Recycle Bin metadata.
/// </summary>
public class FileDiscoveryScanner
{
    private readonly IFileHasher _hasher;
    private readonly SafeArchiveInspector _archiveInspector;

    public FileDiscoveryScanner(IFileHasher? hasher = null, SafeArchiveInspector? archiveInspector = null)
    {
        _hasher = hasher ?? new StreamingFileHasher();
        _archiveInspector = archiveInspector ?? new SafeArchiveInspector();
    }

    private const FileAttributes RecallOnDataAccessAttribute = (FileAttributes)0x00400000;
    private const FileAttributes RecallOnOpenAttribute = (FileAttributes)0x00040000;
    private const long MaxDiscoverFilesBudgetMs = 12_000;

    public List<DiscoveredFileItem> DiscoverFiles(out List<FindingRecord> findings)
    {
        return DiscoverFiles(out findings, out _, progressCallback: null);
    }

    public List<DiscoveredFileItem> DiscoverFiles(
        out List<FindingRecord> findings,
        out List<string> notes,
        Action<int, int, string>? progressCallback = null)
    {
        var items = new List<DiscoveredFileItem>();
        findings = new List<FindingRecord>();
        notes = new List<string>();
        var totalSw = System.Diagnostics.Stopwatch.StartNew();

        var targetFolders = new List<(string Path, int Depth)>();

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(userProfile))
        {
            string downloads = Path.Combine(userProfile, "Downloads");
            if (Directory.Exists(downloads)) targetFolders.Add((downloads, 2));

            string desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
            if (Directory.Exists(desktop)) targetFolders.Add((desktop, 2));

            string docs = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
            if (Directory.Exists(docs)) targetFolders.Add((docs, 2));

            string videos = Environment.GetFolderPath(Environment.SpecialFolder.MyVideos);
            if (Directory.Exists(videos)) targetFolders.Add((videos, 1));
        }

        string temp = Path.GetTempPath();
        if (Directory.Exists(temp)) targetFolders.Add((temp, 2));

        string publicDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonDocuments), "..");
        try
        {
            string normPublic = Path.GetFullPath(publicDir);
            if (Directory.Exists(normPublic)) targetFolders.Add((normPublic, 2));
        }
        catch { }

        string winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        if (Directory.Exists(winTemp)) targetFolders.Add((winTemp, 1));

        string savedGames = Path.Combine(userProfile, "Saved Games");
        if (!string.IsNullOrEmpty(userProfile) && Directory.Exists(savedGames))
            targetFolders.Add((savedGames, 2));

        string userStartup = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup));
        if (!string.IsNullOrEmpty(userStartup) && Directory.Exists(userStartup))
            targetFolders.Add((userStartup, 2));

        string commonStartup = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));
        if (!string.IsNullOrEmpty(commonStartup) && Directory.Exists(commonStartup))
            targetFolders.Add((commonStartup, 2));

        foreach (string substTarget in RegistryScanner.DiscoverSubstDriveTargets())
            targetFolders.Add((substTarget, 2));

        int peBudget = 120;
        int jarBudget = 80;
        int scriptBudget = 80;
        int disguisedBudget = 150;
        var seenJars = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var distinctFolders = targetFolders.DistinctBy(x => x.Path, StringComparer.OrdinalIgnoreCase).ToList();

        for (int idx = 0; idx < distinctFolders.Count; idx++)
        {
            if (totalSw.ElapsedMilliseconds >= MaxDiscoverFilesBudgetMs)
            {
                notes.Add($"Staging file discovery stopped after {totalSw.ElapsedMilliseconds / 1000.0:F1}s safety budget ({idx}/{distinctFolders.Count} roots completed).");
                break;
            }

            var folder = distinctFolders[idx];
            progressCallback?.Invoke(idx, Math.Max(1, distinctFolders.Count), Path.GetFileName(folder.Path.TrimEnd('\\')));
            try
            {
                ScanDirectoryRecursive(folder.Path, items, findings, currentDepth: 0, maxDepth: folder.Depth, ref peBudget, ref jarBudget, ref scriptBudget, ref disguisedBudget, seenJars, totalSw);
            }
            catch (UnauthorizedAccessException)
            {
                // A denied root is not equivalent to an empty scan result.
            }
            catch (IOException)
            {
                // Continue with other roots if a filesystem entry changes during collection.
            }
        }

        // Check Recycle Bin across all fixed drives
        progressCallback?.Invoke(distinctFolders.Count, Math.Max(1, distinctFolders.Count), "$Recycle.Bin");
        ScanRecycleBin(items, findings);

        // Check well-known orphaned cheat client configuration folders (non-execution historical remnants)
        ScanOrphanedCheatConfigDirectories(findings);

        // Check mouse/keyboard software macro profiles for explicit PvP autoclicker keywords
        ScanPeripheralMacroConfigs(findings);

        return items;
    }

    /// <summary>
    /// Scans an explicit directory tree for staged binaries, packed/injection PEs, cheat JARs,
    /// clicker/stager scripts, hidden/system files, disguised payloads, and secondary NTFS Alternate Data Streams.
    /// </summary>
    public List<DiscoveredFileItem> ScanDirectoryForArtifacts(string directory, out List<FindingRecord> findings, int maxDepth = 2)
    {
        var items = new List<DiscoveredFileItem>();
        findings = new List<FindingRecord>();
        int peBudget = 80;
        int jarBudget = 60;
        int scriptBudget = 60;
        int disguisedBudget = 120;
        var seenJars = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        ScanDirectoryRecursive(directory, items, findings, currentDepth: 0, maxDepth: maxDepth, ref peBudget, ref jarBudget, ref scriptBudget, ref disguisedBudget, seenJars, sw);
        return items;
    }

    private static bool IsCloudOnlyPlaceholder(FileAttributes attrs) =>
        (attrs & (FileAttributes.Offline | RecallOnDataAccessAttribute | RecallOnOpenAttribute)) != 0;

    /// <summary>
    /// Fast central-directory check (&lt;5 ms) to detect pure Bukkit/Paper/Spigot server plugin JARs
    /// that contain no Fabric/Forge metadata and no cheat-matching entry names, preventing multi-second
    /// full bytecode decompression of shaded 10-20 MB server plugins on Desktop/Downloads.
    /// </summary>
    private static bool ShouldSkipHeavyServerPluginDecompression(string jarPath, bool fileNameMatchedCheat)
    {
        if (fileNameMatchedCheat) return false;
        try
        {
            var fi = new FileInfo(jarPath);
            // Tiny plugin JARs (<2 MB) inspect in milliseconds; only skip heavy bytecode decompression on large shaded server plugins.
            if (fi.Length < 2 * 1024 * 1024) return false;

            using var fs = new FileStream(jarPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: false);
            bool hasServerManifest = false;
            bool hasClientModManifest = false;
            foreach (var entry in zip.Entries)
            {
                string n = entry.FullName;
                if (n.Equals("plugin.yml", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("paper-plugin.yml", StringComparison.OrdinalIgnoreCase) ||
                    n.Equals("bungee.yml", StringComparison.OrdinalIgnoreCase))
                {
                    hasServerManifest = true;
                }
                else if (n.Equals("fabric.mod.json", StringComparison.OrdinalIgnoreCase) ||
                         n.Equals("META-INF/mods.toml", StringComparison.OrdinalIgnoreCase) ||
                         n.Equals("META-INF/neoforge.mods.toml", StringComparison.OrdinalIgnoreCase) ||
                         n.Equals("mcmod.info", StringComparison.OrdinalIgnoreCase))
                {
                    hasClientModManifest = true;
                }
                else if (n.EndsWith(".class", StringComparison.OrdinalIgnoreCase) &&
                         CheatDetectionDatabase.MatchClassOrPackage(n) != null)
                {
                    return false; // Always run full inspection if any class name matches a known cheat
                }
                else if (n.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                         n.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
                {
                    return false; // Never skip JARs carrying native binaries
                }
            }
            return hasServerManifest && !hasClientModManifest;
        }
        catch
        {
            return false;
        }
    }

    private void ScanDirectoryRecursive(
        string currentDir,
        List<DiscoveredFileItem> items,
        List<FindingRecord> findings,
        int currentDepth,
        int maxDepth,
        ref int peBudget,
        ref int jarBudget,
        ref int scriptBudget,
        ref int disguisedBudget,
        HashSet<string> seenJars,
        System.Diagnostics.Stopwatch totalSw)
    {
        if (currentDepth > maxDepth || !Directory.Exists(currentDir) || totalSw.ElapsedMilliseconds >= MaxDiscoverFilesBudgetMs) return;

        try
        {
            var dirInfo = new DirectoryInfo(currentDir);
            foreach (var file in dirInfo.GetFiles("*.*", SearchOption.TopDirectoryOnly))
            {
                if (totalSw.ElapsedMilliseconds >= MaxDiscoverFilesBudgetMs) break;
                if (IsCloudOnlyPlaceholder(file.Attributes)) continue;
                string ext = file.Extension.ToLowerInvariant();
                bool isScript = ext is ".ps1" or ".hta" or ".bat" or ".cmd" or ".vbs" or ".ahk" or ".lua";
                bool isBinary = ext is ".jar" or ".exe" or ".dll";
                bool isDisguiseCandidate = ext is ".png" or ".jpg" or ".jpeg" or ".dat" or ".bin" or ".tmp" or ".txt" or ".ogg" or ".cfg" or ".json";
                if (!isBinary && !isScript)
                {
                    if (isDisguiseCandidate && disguisedBudget > 0 && file.Length > 64 && file.Length <= 25 * 1024 * 1024)
                    {
                        disguisedBudget--;
                        InspectDisguisedBinaryFile(file, dirInfo.Name, items, findings);
                    }
                    if (OperatingSystem.IsWindows())
                        InspectHiddenAlternateDataStreams(file, findings);
                    continue;
                }

                bool isHidden = (file.Attributes & FileAttributes.Hidden) != 0;
                bool isSystem = (file.Attributes & FileAttributes.System) != 0;

                string sha256 = string.Empty;
                bool fileChangedConcurrently = false;
                bool hashAttempted = false;

                void TryHashFile()
                {
                    if (hashAttempted) return;
                    hashAttempted = true;
                    try
                    {
                        long initialLength = file.Length;
                        DateTime initialWriteTime = file.LastWriteTimeUtc;

                        using (var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                        {
                            byte[] hashBytes = SHA256.HashData(stream);
                            sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
                        }

                        file.Refresh();
                        if (file.Exists && (file.Length != initialLength || file.LastWriteTimeUtc != initialWriteTime))
                        {
                            fileChangedConcurrently = true;
                        }
                    }
                    catch { /* Inaccessible file */ }
                }

                var sig = CheatDetectionDatabase.MatchFileName(file.Name);
                if (sig != null)
                {
                    TryHashFile();

                    var item = new DiscoveredFileItem
                    {
                        FileName = file.Name,
                        FilePath = file.FullName,
                        FileSizeBytes = file.Length,
                        Sha256 = sha256,
                        LastModified = file.LastWriteTimeUtc,
                        SuspicionReason = fileChangedConcurrently
                            ? $"Matched known cheat file pattern: {sig.Name} (Warning: File modified concurrently during collection)"
                            : $"Matched known cheat file pattern: {sig.Name}"
                    };
                    items.Add(item);

                    // Identity-based clustering: group by hash or canonical software name
                    string clusterId = "CLUSTER-" + (!string.IsNullOrEmpty(sha256)
                        ? $"{sig.Name.ToLowerInvariant().Replace(" ", "-")}-{sha256[..Math.Min(12, sha256.Length)]}"
                        : sig.Name.ToLowerInvariant().Replace(" ", "-"));

                    // Forensic Correctness (F-008): Filename match alone is a StrongIndicator / NeedsReview with Medium confidence, NOT Certain
                    findings.Add(new FindingRecord
                    {
                        RuleId = "FILE-CHEAT-NAME-MATCH",
                        DetectionName = $"Potential Cheat Artifact on Disk (Filename Match): {sig.Name}",
                        FindingTitle = $"Potential Cheat Artifact on Disk (Filename Match): {sig.Name}",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = fileChangedConcurrently ? FindingClassification.NeedsReview : FindingClassification.StrongIndicator,
                        Severity = Severity.Medium,
                        EvidenceStrength = fileChangedConcurrently ? EvidenceStrength.Inconclusive : EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Medium,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        SoftwareStateDescription = $"Physical file present on disk in '{dirInfo.FullName}'. Filename matches known pattern; binary hash not corroborated.",
                        EvidenceSource = $"File System ({dirInfo.Name})",
                        FilePath = file.FullName,
                        FileSha256 = sha256,
                        FileSizeBytes = file.Length,
                        ObservedTimestamp = file.LastWriteTimeUtc,
                        IsInScanWindow = false,
                        EvidenceClusterId = clusterId,
                        Interpretation = $"A file matching known cheat filename pattern '{sig.Name}' is physically stored on disk in '{dirInfo.FullName}'.",
                        TechnicalExplanation = $"File '{file.Name}' in '{dirInfo.FullName}' matches known cheat signature pattern '{sig.Name}'. Description: {sig.Description}. Bitstream was not verified against trusted cheat hash database.",
                        WhyItMatters = "Filename matches known cheat client loader or advantage software; requires review to verify internal contents.",
                        AlternativeLegitimateExplanations = "Benign utility or mod renamed by user, joke filename, or empty file.",
                        WhatIsProven = "A file with this name physically exists on disk.",
                        WhatIsNotProven = "Does not prove internal contents are malicious, nor that the file was executed or used in Minecraft without runtime/historical telemetry.",
                        Limitations = fileChangedConcurrently
                            ? "TOCTOU Warning: File modified concurrently during scanning. Presence established only; internal integrity inconclusive."
                            : "Filename presence alone does NOT establish confirmed cheat identity without hash verification or bytecode decompilation.",
                        RecommendedReview = "Verify internal JAR classes, compute cryptographic hash against known cheat repositories, and review Prefetch/BAM records.",
                        EvidenceStrengtheningFinding = "Prefetch or BAM execution timestamp during the match timeframe, or internal bytecode signature match.",
                        EvidenceWeakeningFinding = "File has never been executed (no Prefetch / BAM records) and last modified date is old."
                    });
                }

                if (isHidden || isSystem)
                {
                    TryHashFile();

                    if (sig == null)
                    {
                        items.Add(new DiscoveredFileItem
                        {
                            FileName = file.Name,
                            FilePath = file.FullName,
                            FileSizeBytes = file.Length,
                            Sha256 = sha256,
                            LastModified = file.LastWriteTimeUtc,
                            SuspicionReason = $"File has concealed attributes: {(isHidden ? "Hidden " : "")}{(isSystem ? "System" : "")}".Trim()
                        });
                    }

                    findings.Add(new FindingRecord
                    {
                        RuleId = "FILE-CONCEALED-ATTRIBUTE",
                        DetectionName = "Concealed File Artifact on Disk (Hidden/System Attribute)",
                        FindingTitle = $"Concealed Executable/Archive on Disk: {file.Name}",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.StrongIndicator,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        SoftwareStateDescription = $"Physical file present on disk with concealed attributes ({file.Attributes}) in '{dirInfo.FullName}'.",
                        EvidenceSource = $"File System ({dirInfo.Name})",
                        FilePath = file.FullName,
                        FileSha256 = sha256,
                        FileSizeBytes = file.Length,
                        ObservedTimestamp = file.LastWriteTimeUtc,
                        IsInScanWindow = false,
                        EvidenceClusterId = !string.IsNullOrEmpty(sha256) ? $"CLUSTER-CONCEALED-{sha256[..Math.Min(12, sha256.Length)]}" : string.Empty,
                        Interpretation = "An executable or archive file in a user directory has its Hidden or System attribute explicitly enabled, hiding it from default Windows Explorer views.",
                        TechnicalExplanation = $"File '{file.FullName}' possesses filesystem attributes: {file.Attributes}. Benign game files, mods, and regular user software typically do not have Hidden or System attributes set in staging directories.",
                        WhyItMatters = "Setting Hidden or System attributes is a common technique used by evasion scripts and screen-share bypassers to conceal injectors, autoclickers, or cheat JARs from manual inspection.",
                        AlternativeLegitimateExplanations = "User or utility script previously ran 'attrib +h' or copied files from an archive preserving system flags.",
                        WhatIsProven = "The file physically exists with Hidden or System attributes set.",
                        WhatIsNotProven = "Does not prove the file was executed or that its contents are malicious without binary/bytecode analysis.",
                        Limitations = "Attribute presence alone does not establish malicious execution.",
                        RecommendedReview = "Inspect file contents, check cryptographic hash, and check whether it was executed via Prefetch/BAM.",
                        EvidenceStrengtheningFinding = "Prefetch or BAM execution timestamp during the match timeframe, or internal bytecode signature match.",
                        EvidenceWeakeningFinding = "File has never been executed (no Prefetch / BAM records) and last modified date is old."
                    });
                }

                // Deep staged JAR bytecode inspection (especially catches renamed cheat JARs in Downloads/Temp)
                if (ext == ".jar" && jarBudget > 0 && file.Length <= 20 * 1024 * 1024)
                {
                    string dedupKey = $"{file.Name}:{file.Length}:{file.LastWriteTimeUtc.Ticks}";
                    if (!seenJars.Add(dedupKey) || ShouldSkipHeavyServerPluginDecompression(file.FullName, sig != null))
                    {
                        if (OperatingSystem.IsWindows())
                            InspectHiddenAlternateDataStreams(file, findings);
                        continue;
                    }
                    jarBudget--;
                    try
                    {
                        var jarMeta = _archiveInspector.InspectModJarAsync(file.FullName).GetAwaiter().GetResult();
                        if (jarMeta.MatchedCheatSignatures.Count > 0)
                        {
                            TryHashFile();
                            bool isServerAnticheat =
                                jarMeta.Loader.Contains("Bukkit", StringComparison.OrdinalIgnoreCase) ||
                                jarMeta.MatchedCheatSignatures.Any(s => s.Contains("anticheat", StringComparison.OrdinalIgnoreCase));

                            findings.Add(new FindingRecord
                            {
                                RuleId = isServerAnticheat ? "FILE-STAGED-ANTICHEAT-PLUGIN" : "FILE-STAGED-CHEAT-JAR",
                                DetectionName = isServerAnticheat
                                    ? $"Server Anti-Cheat Plugin JAR on Disk: {file.Name}"
                                    : $"Staged Cheat JAR Bytecode on Disk: {file.Name} ({jarMeta.MatchedCheatSignatures[0]})",
                                FindingTitle = isServerAnticheat
                                    ? $"Server Anti-Cheat Plugin JAR on Disk: {file.Name}"
                                    : $"Staged Cheat JAR Bytecode on Disk: {file.Name}",
                                Category = FindingCategory.CheatArtifact,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = isServerAnticheat ? FindingClassification.Informational : FindingClassification.ConfirmedCheatArtifact,
                                Severity = isServerAnticheat ? Severity.Informational : Severity.High,
                                EvidenceStrength = isServerAnticheat ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                                Confidence = isServerAnticheat ? ConfidenceLevel.Medium : ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.BytecodeStructure,
                                SoftwareState = isServerAnticheat ? SoftwareEvidenceState.SoftwarePresent : SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                                EvidenceSource = $"File System ({dirInfo.Name})",
                                FilePath = file.FullName,
                                FileSha256 = sha256,
                                FileSizeBytes = file.Length,
                                ObservedTimestamp = file.LastWriteTimeUtc,
                                Interpretation = isServerAnticheat
                                    ? $"Server plugin '{file.FullName}' ({jarMeta.Loader}) references cheat check identifiers ({string.Join(", ", jarMeta.MatchedCheatSignatures.Take(5))})."
                                    : $"Staged JAR '{file.FullName}' contains internal cheat bytecode matching: {string.Join(", ", jarMeta.MatchedCheatSignatures.Take(8))}.",
                                AlternativeLegitimateExplanations = isServerAnticheat
                                    ? "Bukkit/Paper server anti-cheat plugin naturally contains check class names like KillAuraCheck or CrystalAuraCheck."
                                    : "Archived test build in Downloads outside active mods/ folder.",
                                WhatIsProven = "Bytecode signatures or check identifiers exist inside the JAR on disk.",
                                WhatIsNotProven = isServerAnticheat
                                    ? "Server-side plugin jars cannot run on a Fabric/Forge Minecraft client and are not client cheats."
                                    : "Being in a staging folder does NOT prove it was loaded into the active Minecraft session without -DaddMods, open handles, or Prefetch.",
                                RecommendedReview = isServerAnticheat
                                    ? "Confirm whether this is a server plugin backup."
                                    : "Check whether this archive was copied into mods/ or launched via -javaagent/-DaddMods."
                            });
                        }
                    }
                    catch { }
                }

                // Deep PE binary inspection for staged .exe / .dll (catches renamed injectors/clickers)
                if ((ext == ".exe" || ext == ".dll") && peBudget > 0 && file.Length <= 25 * 1024 * 1024)
                {
                    peBudget--;
                    var pe = PeBinaryAnalyzer.AnalyzeFile(file.FullName);
                    if (pe.IsValidPe)
                    {
                        if (pe.MatchedCheatStrings.Count > 0)
                        {
                            TryHashFile();
                            findings.Add(new FindingRecord
                            {
                                RuleId = "FILE-PE-CHEAT-STRINGS",
                                DetectionName = $"Cheat Indicators Inside Binary: {file.Name}",
                                FindingTitle = $"Cheat Indicators Inside Binary: {file.Name}",
                                Category = FindingCategory.CheatArtifact,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = FindingClassification.StrongIndicator,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.BytecodeStructure,
                                SoftwareState = SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                                EvidenceSource = $"PeBinaryAnalyzer ({dirInfo.Name})",
                                FilePath = file.FullName,
                                FileSha256 = sha256,
                                FileSizeBytes = file.Length,
                                ObservedTimestamp = file.LastWriteTimeUtc,
                                Interpretation = $"Executable/DLL '{file.Name}' contains high-specificity cheat string(s): {string.Join(", ", pe.MatchedCheatStrings)}.",
                                AlternativeLegitimateExplanations = "Security research sample or anti-cheat string database.",
                                WhatIsProven = "Matched ASCII/UTF-16 strings physically exist inside the PE file on disk.",
                                WhatIsNotProven = "Does not prove execution or injection into Minecraft without runtime/Prefetch/BAM evidence.",
                                RecommendedReview = "Correlate SHA-256 with Prefetch/BAM/UserAssist."
                            });
                        }
                        else
                        {
                            var trust = OperatingSystem.IsWindows()
                                ? AuthenticodeTrustValidator.VerifyFileTrust(file.FullName)
                                : null;

                            if (!(trust?.IsTrusted ?? false))
                            {
                                bool hasStrongInjectionImport =
                                    pe.JvmAttachImports.Count > 0 ||
                                    pe.InjectionImports.Count >= 2 ||
                                    pe.InjectionImports.Any(i =>
                                        i.Contains("Write", StringComparison.OrdinalIgnoreCase) ||
                                        i.Contains("CreateRemoteThread", StringComparison.OrdinalIgnoreCase) ||
                                        i.Contains("VirtualAllocEx", StringComparison.OrdinalIgnoreCase) ||
                                        i.Contains("NtMapViewOfSection", StringComparison.OrdinalIgnoreCase));

                                bool hasGenuineHollowingApi = pe.AntiDebugOrHollowImports.Any(i =>
                                    i.Contains("SetThreadContext", StringComparison.OrdinalIgnoreCase) ||
                                    i.Contains("UnmapViewOfSection", StringComparison.OrdinalIgnoreCase) ||
                                    i.Contains("QueueUserAPC", StringComparison.OrdinalIgnoreCase));

                                bool looksLikeBenignHardwareOrSetupInstaller =
                                    pe.InjectionImports.Count == 0 &&
                                    pe.JvmAttachImports.Count == 0;

                                if (hasStrongInjectionImport || (hasGenuineHollowingApi && pe.HasHighEntropyPacking && !looksLikeBenignHardwareOrSetupInstaller))
                                {
                                    TryHashFile();
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "FILE-PE-INJECTION-CAPABILITY",
                                        DetectionName = $"Unsigned Staging Binary with Process-Injection / Hollowing Imports: {file.Name}",
                                        FindingTitle = $"Unsigned Staging Binary with Process-Injection / Hollowing Imports: {file.Name}",
                                        Category = FindingCategory.ProcessInjection,
                                        EvidenceCategory = EvidenceCategory.Disk,
                                        Classification = FindingClassification.NeedsReview,
                                        Severity = Severity.Medium,
                                        EvidenceStrength = EvidenceStrength.Weak,
                                        Confidence = ConfidenceLevel.High,
                                        DetectionMethod = DetectionMethod.Heuristic,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        EvidenceSource = $"PeBinaryAnalyzer ({dirInfo.Name})",
                                        FilePath = file.FullName,
                                        FileSha256 = sha256,
                                        FileSizeBytes = file.Length,
                                        ObservedTimestamp = file.LastWriteTimeUtc,
                                        Interpretation = $"Unsigned PE binary in staging folder imports process/hollowing/JVM manipulation APIs: {string.Join(", ", pe.InjectionImports.Concat(pe.JvmAttachImports).Concat(pe.AntiDebugOrHollowImports.Take(5)))}.",
                                        AlternativeLegitimateExplanations = "Screen recorders, game overlays, debuggers, or unsigned third-party game launchers.",
                                        WhatIsProven = "Unsigned PE binary contains import table entries for cross-process memory or JVM APIs.",
                                        WhatIsNotProven = "API imports do NOT prove malicious intent or Minecraft injection.",
                                        RecommendedReview = "Verify tool identity and check execution history (Prefetch/BAM)."
                                    });
                                }
                                else if (pe.HasHighEntropyPacking &&
                                         pe.InputMacroImports.Any(i =>
                                             i.Equals("SendInput", StringComparison.OrdinalIgnoreCase) ||
                                             i.Equals("mouse_event", StringComparison.OrdinalIgnoreCase) ||
                                             i.Equals("keybd_event", StringComparison.OrdinalIgnoreCase)))
                                {
                                    TryHashFile();
                                    string packDesc = pe.PackerSections.Count > 0
                                        ? $"packer={string.Join(",", pe.PackerSections)}; maxH={pe.MaxSectionEntropy:F2}"
                                        : $"maxH={pe.MaxSectionEntropy:F2}";
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "FILE-PE-MACRO-PACKED",
                                        DetectionName = $"Unsigned Packed Binary with Input-Automation APIs: {file.Name}",
                                        FindingTitle = $"Unsigned Packed Binary with Input-Automation APIs: {file.Name}",
                                        Category = FindingCategory.CheatArtifact,
                                        EvidenceCategory = EvidenceCategory.Disk,
                                        Classification = FindingClassification.NeedsReview,
                                        Severity = Severity.Medium,
                                        EvidenceStrength = EvidenceStrength.Weak,
                                        Confidence = ConfidenceLevel.Medium,
                                        DetectionMethod = DetectionMethod.Heuristic,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        EvidenceSource = $"PeBinaryAnalyzer ({dirInfo.Name})",
                                        FilePath = file.FullName,
                                        FileSha256 = sha256,
                                        FileSizeBytes = file.Length,
                                        ObservedTimestamp = file.LastWriteTimeUtc,
                                        Interpretation = $"Unsigned binary '{file.Name}' combines high entropy/packing ({packDesc}) with synthetic input APIs ({string.Join(", ", pe.InputMacroImports)}).",
                                        AlternativeLegitimateExplanations = "Packed commercial mouse software utility or hotkey tool.",
                                        WhatIsProven = "PE section entropy and imports indicate packed synthetic-input software on disk.",
                                        WhatIsNotProven = "Does not prove use as an autoclicker or execution.",
                                        RecommendedReview = "Check Prefetch/BAM and verify file provenance."
                                    });
                                }
                                else if (ext == ".exe" && file.Length <= 10 * 1024 * 1024 && IsCompiledAutoHotkeyExecutable(file.FullName))
                                {
                                    TryHashFile();
                                    bool modifiedRecently = (DateTime.UtcNow - file.LastWriteTimeUtc).TotalHours <= 2.0;
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "MACRO-COMPILED-AHK",
                                        DetectionName = $"Compiled AutoHotkey Binary in Staging Folder: {file.Name}",
                                        FindingTitle = $"Compiled AutoHotkey Macro: {file.Name}",
                                        Category = FindingCategory.CheatArtifact,
                                        EvidenceCategory = EvidenceCategory.Disk,
                                        Classification = modifiedRecently ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                                        Severity = modifiedRecently ? Severity.High : Severity.Medium,
                                        EvidenceStrength = modifiedRecently ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                                        Confidence = ConfidenceLevel.High,
                                        DetectionMethod = DetectionMethod.MetadataRule,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        EvidenceSource = $"PeBinaryAnalyzer ({dirInfo.Name})",
                                        FilePath = file.FullName,
                                        FileSha256 = sha256,
                                        FileSizeBytes = file.Length,
                                        ObservedTimestamp = file.LastWriteTimeUtc,
                                        Interpretation = $"Unsigned executable '{file.Name}' contains compiled AutoHotkey script signatures ('>AUTOHOTKEY SCRIPT<' / AHK metadata).",
                                        WhyItMatters = "Compiled AHK binaries run autoclickers, crystal/anchor macros, and triggerbots without leaving .ahk files behind.",
                                        AlternativeLegitimateExplanations = "Legitimate productivity shortcut compiled by the user with Ahk2Exe.",
                                        WhatIsProven = "The executable contains AutoHotkey compiled script markers on disk.",
                                        WhatIsNotProven = "Presence on disk does not establish execution during a Minecraft match without BAM/Prefetch correlation.",
                                        RecommendedReview = "Check BAM/Prefetch timestamps and inspect embedded script intent."
                                    });
                                }
                            }
                        }
                    }
                }

                // Small stager / clicker / anti-forensic script analysis (.ps1/.hta/.bat/.cmd/.vbs <= 512 KB)
                if (isScript && scriptBudget > 0 && file.Length > 0 && file.Length <= 512 * 1024)
                {
                    scriptBudget--;
                    InspectStagerOrClickerScript(file, dirInfo.Name, findings, TryHashFile, () => sha256);
                }

                if (OperatingSystem.IsWindows())
                {
                    InspectHiddenAlternateDataStreams(file, findings);
                }
            }

            if (currentDepth < maxDepth)
            {
                foreach (var subDir in dirInfo.GetDirectories())
                {
                    // Avoid infinite symlink recursion and skip massive build/VCS caches
                    if ((subDir.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    if (subDir.Name is ".git" or "node_modules" or "bin" or "obj" or ".vs" or "TestResults") continue;
                    ScanDirectoryRecursive(subDir.FullName, items, findings, currentDepth + 1, maxDepth, ref peBudget, ref jarBudget, ref scriptBudget, ref disguisedBudget, seenJars, totalSw);
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Keep scanning other roots after a denied subtree.
        }
        catch (IOException)
        {
            // Directory contents can change during collection.
        }
    }

    private void ScanRecycleBin(List<DiscoveredFileItem> items, List<FindingRecord> findings)
    {
        IEnumerable<DriveInfo> drives;
        try
        {
            drives = DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady);
        }
        catch
        {
            drives = new[] { new DriveInfo(Path.GetPathRoot(Environment.SystemDirectory) ?? "C:\\") };
        }

        foreach (var drive in drives)
        {
            string recycleBinPath = Path.Combine(drive.RootDirectory.FullName, "$Recycle.Bin");
            ScanRecycleBinDirectory(recycleBinPath, items, findings, drive.Name);
        }
    }

    public void ScanRecycleBinDirectory(string recycleBinPath, List<DiscoveredFileItem> items, List<FindingRecord> findings, string volumeName = "C:")
    {
        if (!Directory.Exists(recycleBinPath)) return;

        try
        {
            var binDir = new DirectoryInfo(recycleBinPath);
            foreach (var userDir in binDir.GetDirectories())
            {
                try
                {
                    foreach (var iFile in userDir.GetFiles("$I*", SearchOption.TopDirectoryOnly))
                    {
                        var meta = ParseIndexFile(iFile.FullName);
                            if (meta == null || string.IsNullOrWhiteSpace(meta.OriginalFileName)) continue;

                            string ext = Path.GetExtension(meta.OriginalFileName).ToLowerInvariant();
                            if (ext is not (".jar" or ".exe" or ".dll" or ".ahk" or ".lua" or ".bat" or ".ps1" or ".hta" or ".zip" or ".rar" or ".7z" or ".tmp")) continue;

                            var sig = CheatDetectionDatabase.MatchFileName(meta.OriginalFileName);
                            if (sig != null)
                            {
                                string sha256 = string.Empty;
                                long fileSize = meta.OriginalSize;
                                bool dataExists = File.Exists(meta.DataFilePath);
                                bool contentVerifiedCheat = false;
                                string? verifiedDetail = null;

                                if (dataExists)
                                {
                                    try
                                    {
                                        using (var stream = new FileStream(meta.DataFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                                        {
                                            byte[] hashBytes = SHA256.HashData(stream);
                                            sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
                                            fileSize = stream.Length;
                                        }

                                        // If JAR archive, inspect internal bytecode for confirmed cheat classes
                                        if (ext == ".jar")
                                        {
                                            try
                                            {
                                                using var zip = ZipFile.OpenRead(meta.DataFilePath);
                                                foreach (var entry in zip.Entries)
                                                {
                                                    if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                                                    {
                                                        var classSig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
                                                        if (classSig != null)
                                                        {
                                                            contentVerifiedCheat = true;
                                                            verifiedDetail = $"Internal class bytecode matched: {classSig.Name} ({entry.FullName})";
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                            catch { /* Unparseable or corrupt archive */ }
                                        }
                                    }
                                    catch { /* Best effort file read */ }
                                }

                                string suspicionReason;
                                if (!dataExists)
                                {
                                    suspicionReason = $"Recycle Bin metadata ($I) references deleted filename matching known cheat pattern: {sig.Name} (Data payload $R purged/unavailable; content unverified)";
                                }
                                else if (contentVerifiedCheat)
                                {
                                    suspicionReason = $"Deleted cheat artifact recovered from Recycle Bin with verified cheat bytecode: {sig.Name}";
                                }
                                else
                                {
                                    suspicionReason = $"Deleted file in Recycle Bin matches known cheat filename pattern: {sig.Name} (Data payload preserved; content not confirmed as cheat)";
                                }

                                var item = new DiscoveredFileItem
                                {
                                    FileName = meta.OriginalFileName,
                                    FilePath = meta.OriginalFilePath,
                                    FileSizeBytes = fileSize,
                                    Sha256 = sha256,
                                    LastModified = meta.DeletionTimestamp,
                                    SuspicionReason = suspicionReason
                                };
                                items.Add(item);

                                string recycleClusterId = "CLUSTER-" + (!string.IsNullOrEmpty(sha256) ? sha256[..Math.Min(12, sha256.Length)] : sig.Name.ToLowerInvariant().Replace(" ", "-"));

                                // Forensic Correctness (FND-003):
                                // 1. Missing $R payload: Metadata-only observation. Cannot claim confirmed cheat content or Certain confidence.
                                // 2. Preserved $R with verified bytecode: ConfirmedCheatArtifact on disk, Certain confidence.
                                // 3. Preserved $R with unverified/benign content: StrongIndicator with Medium confidence. Never ConfirmedCheatArtifact.
                                if (!dataExists)
                                {
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "RECYCLE-BIN-CHEAT-METADATA",
                                        DetectionName = $"Recycle Bin Metadata Pattern Match: {sig.Name} ($I index record, content unavailable)",
                                        FindingTitle = $"Recycle Bin Metadata Pattern Match: {sig.Name} ($I index record, content unavailable)",
                                        Category = FindingCategory.FileDeletion,
                                        EvidenceCategory = EvidenceCategory.FileDeletion,
                                        Classification = FindingClassification.Suspicious,
                                        Severity = Severity.Low,
                                        EvidenceStrength = EvidenceStrength.Weak,
                                        Confidence = ConfidenceLevel.Low,
                                        DetectionMethod = DetectionMethod.MetadataRule,
                                        EvidenceState = EvidenceState.DATA_EXPIRED_OR_OVERWRITTEN,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        SoftwareStateDescription = "Recycle Bin metadata index ($I) observed; data payload ($R) is purged/unavailable. Content not verified.",
                                        EvidenceSource = $"Recycle Bin ({volumeName.TrimEnd('\\')})",
                                        FilePath = meta.OriginalFilePath,
                                        FileSha256 = sha256,
                                        FileSizeBytes = fileSize,
                                        ObservedTimestamp = meta.DeletionTimestamp,
                                        IsInScanWindow = false,
                                        EvidenceClusterId = recycleClusterId,
                                        Interpretation = $"Recycle Bin metadata index record indicates a file named '{meta.OriginalFileName}' was deleted on {ForensicTimeFormatter.FormatIstDateTime(meta.DeletionTimestamp)}. The file data payload ($R) has been purged; contents and cryptographic hash cannot be verified.",
                                        TechnicalExplanation = $"Recycle Bin index record ($I) in '{iFile.FullName}' recorded deletion of '{meta.OriginalFilePath}' (Original size: {meta.OriginalSize} bytes, Deletion timestamp: {ForensicTimeFormatter.FormatIstDateTime(meta.DeletionTimestamp)}). The associated data file '{meta.DataFilePath}' was not found on disk. File content was not available for verification.",
                                        WhyItMatters = "Deleted file records can indicate attempts to clean up unapproved software, but without data payload, malicious intent cannot be verified.",
                                        AlternativeLegitimateExplanations = "User deleted an empty, renamed, or unrelated file that happened to share a filename with a known client.",
                                        WhatIsProven = $"Recycle Bin metadata recorded that a file named '{meta.OriginalFileName}' was deleted on {ForensicTimeFormatter.FormatIstDateTime(meta.DeletionTimestamp)}.",
                                        WhatIsNotProven = "File contents, cryptographic hash, bytecode, and execution cannot be established because the data payload is missing.",
                                        Limitations = "Metadata observation only. A filename in $Recycle.Bin does not prove the file contained functional cheat code or was ever executed.",
                                        RecommendedReview = "Review Prefetch and BAM execution records to determine if an executable with this name ever ran."
                                    });
                                }
                                else if (contentVerifiedCheat)
                                {
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "RECYCLE-BIN-CHEAT-DELETED-VERIFIED",
                                        DetectionName = $"Verified Deleted Cheat Artifact in Recycle Bin: {sig.Name}",
                                        FindingTitle = $"Verified Deleted Cheat Artifact in Recycle Bin: {sig.Name}",
                                        Category = FindingCategory.FileDeletion,
                                        EvidenceCategory = EvidenceCategory.Disk,
                                        Classification = FindingClassification.ConfirmedCheatArtifact,
                                        Severity = Severity.Medium,
                                        EvidenceStrength = EvidenceStrength.Strong,
                                        Confidence = ConfidenceLevel.Certain,
                                        DetectionMethod = DetectionMethod.BytecodeStructure,
                                        EvidenceState = EvidenceState.CONFIRMED,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        SoftwareStateDescription = $"Deleted cheat file payload ($R) preserved in $Recycle.Bin. {verifiedDetail}",
                                        EvidenceSource = $"Recycle Bin ({volumeName.TrimEnd('\\')})",
                                        FilePath = meta.OriginalFilePath,
                                        FileSha256 = sha256,
                                        FileSizeBytes = fileSize,
                                        ObservedTimestamp = meta.DeletionTimestamp,
                                        IsInScanWindow = false,
                                        EvidenceClusterId = recycleClusterId,
                                        Interpretation = $"A deleted file matching known cheat signature '{sig.Name}' was recovered from $Recycle.Bin and verified by bytecode analysis.",
                                        TechnicalExplanation = $"Recovered deleted cheat artifact from $Recycle.Bin metadata index '{iFile.Name}' and preserved data file '{meta.DataFilePath}'. {verifiedDetail}. SHA-256: {sha256}. Original path: '{meta.OriginalFilePath}'. Exact Deletion Timestamp: {ForensicTimeFormatter.FormatIstDateTime(meta.DeletionTimestamp)}.",
                                        WhyItMatters = "Players often delete cheat files immediately before or during an investigation to hide evidence.",
                                        AlternativeLegitimateExplanations = "Player may have cleaned up old files days or weeks prior.",
                                        WhatIsProven = $"A deleted archive containing verified cheat bytecode was recovered from the Recycle Bin with SHA-256 {sha256} on volume {volumeName.TrimEnd('\\')} at {ForensicTimeFormatter.FormatIstDateTime(meta.DeletionTimestamp)}.",
                                        WhatIsNotProven = "Does not prove the cheat was executed or active during the Minecraft session without independent execution telemetry.",
                                        Limitations = "Artifact presence in Recycle Bin proves possession and deletion on disk. Does not establish execution during any match.",
                                        RecommendedReview = "Review Prefetch and BAM execution records to check if execution occurred prior to deletion."
                                    });
                                }
                                else
                                {
                                    findings.Add(new FindingRecord
                                    {
                                        RuleId = "RECYCLE-BIN-CHEAT-NAME-MATCH",
                                        DetectionName = $"Potential Deleted Cheat Artifact (Filename Match): {sig.Name}",
                                        FindingTitle = $"Potential Deleted Cheat Artifact (Filename Match): {sig.Name}",
                                        Category = FindingCategory.FileDeletion,
                                        EvidenceCategory = EvidenceCategory.Disk,
                                        Classification = FindingClassification.StrongIndicator,
                                        Severity = Severity.Medium,
                                        EvidenceStrength = EvidenceStrength.Moderate,
                                        Confidence = ConfidenceLevel.Medium,
                                        DetectionMethod = DetectionMethod.MetadataRule,
                                        EvidenceState = EvidenceState.STRONG_INDICATOR,
                                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                        SoftwareStateDescription = "Deleted file preserved in $Recycle.Bin. Filename matches pattern; content not confirmed as cheat.",
                                        EvidenceSource = $"Recycle Bin ({volumeName.TrimEnd('\\')})",
                                        FilePath = meta.OriginalFilePath,
                                        FileSha256 = sha256,
                                        FileSizeBytes = fileSize,
                                        ObservedTimestamp = meta.DeletionTimestamp,
                                        IsInScanWindow = false,
                                        EvidenceClusterId = recycleClusterId,
                                        Interpretation = $"A deleted file named '{meta.OriginalFileName}' was preserved in $Recycle.Bin ($R file: {meta.DataFilePath}). Filename matches pattern '{sig.Name}', but internal content has not been confirmed as a functional cheat.",
                                        TechnicalExplanation = $"Recovered deleted file from $Recycle.Bin. Filename matches signature pattern '{sig.Name}'. Data payload is preserved with SHA-256 {sha256}. Content did not match known cheat bytecode signatures.",
                                        WhyItMatters = "Filename matches a known cheat client, but binary verification is required to confirm malicious functionality.",
                                        AlternativeLegitimateExplanations = "Benign utility or custom code using a similar or renamed file name.",
                                        WhatIsProven = $"A deleted file named '{meta.OriginalFileName}' exists in the Recycle Bin with SHA-256 {sha256}.",
                                        WhatIsNotProven = "File content is not confirmed to be a functional cheat; execution was not established.",
                                        Limitations = "Filename match alone cannot prove malicious content or execution.",
                                        RecommendedReview = "Perform deep binary analysis on the recovered $R data payload."
                                    });
                                }
                            }
                        }
                    }
                    catch { /* Restricted user SID directory */ }
                }
            }
            catch { /* Non-fatal volume error */ }
        }

    /// <summary>
    /// Parses a Windows $I Recycle Bin metadata index file.
    /// Supports both Version 1 (Windows Vista/7/8) and Version 2 (Windows 10/11) formats.
    /// </summary>
    public static RecycleBinMetadata? ParseIndexFile(string iFilePath)
    {
        if (string.IsNullOrWhiteSpace(iFilePath) || !File.Exists(iFilePath)) return null;

        try
        {
            byte[] bytes = File.ReadAllBytes(iFilePath);
            if (bytes.Length < 28) return null;

            long version = BitConverter.ToInt64(bytes, 0);
            long originalSize = BitConverter.ToInt64(bytes, 8);
            long fileTime = BitConverter.ToInt64(bytes, 16);

            DateTimeOffset deletionTime;
            try
            {
                deletionTime = fileTime > 0 ? DateTimeOffset.FromFileTime(fileTime) : DateTimeOffset.MinValue;
            }
            catch
            {
                deletionTime = DateTimeOffset.MinValue;
            }

            string originalPath;
            if (version == 2 && bytes.Length >= 28)
            {
                // Windows 10/11: Offset 24 is character count (int32), followed by UTF-16LE characters
                int charCount = BitConverter.ToInt32(bytes, 24);
                int byteLength = charCount * 2;
                if (28 + byteLength <= bytes.Length)
                {
                    originalPath = Encoding.Unicode.GetString(bytes, 28, byteLength).TrimEnd('\0');
                }
                else
                {
                    originalPath = Encoding.Unicode.GetString(bytes, 28, bytes.Length - 28).TrimEnd('\0');
                }
            }
            else
            {
                // Windows Vista/7/8: Offset 24 contains fixed 520 bytes (260 WCHARs)
                originalPath = Encoding.Unicode.GetString(bytes, 24, Math.Min(520, bytes.Length - 24)).TrimEnd('\0');
            }

            int nullIdx = originalPath.IndexOf('\0');
            if (nullIdx >= 0) originalPath = originalPath[..nullIdx];

            string dir = Path.GetDirectoryName(iFilePath) ?? string.Empty;
            string fileName = Path.GetFileName(iFilePath);
            string dataFileName = "$R" + fileName[2..];
            string dataFilePath = Path.Combine(dir, dataFileName);

            return new RecycleBinMetadata
            {
                MetadataFilePath = iFilePath,
                DataFilePath = dataFilePath,
                OriginalSize = originalSize,
                DeletionTimestamp = deletionTime,
                OriginalFilePath = originalPath
            };
        }
        catch
        {
            return null;
        }
    }

    private static void InspectStagerOrClickerScript(
        FileInfo file,
        string dirName,
        List<FindingRecord> findings,
        Action tryHashFile,
        Func<string> getSha256)
    {
        try
        {
            using var fs = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            string text = sr.ReadToEnd();
            string codeOnly = StripScriptComments(text, file.Extension);
            string lower = codeOnly.ToLowerInvariant();

            var triggers = new List<string>();

            bool hasAutoClicker =
                (lower.Contains("sendinput") || lower.Contains("mouse_event") ||
                 lower.Contains("setmousedelay") || lower.Contains("send, {lbutton") ||
                 lower.Contains("click, left") || lower.Contains("click down")) &&
                (lower.Contains("getasynckeystate") || lower.Contains("getkeystate") ||
                 lower.Contains("lbutton") || lower.Contains("rbutton") ||
                 lower.Contains("cps") || lower.Contains("autoclick") ||
                 lower.Contains("doubleclick") || lower.Contains("totem") ||
                 lower.Contains("crystal") || lower.Contains("anchor"));

            bool isAhkOrLuaClicker =
                (file.Extension.Equals(".ahk", StringComparison.OrdinalIgnoreCase) ||
                 file.Extension.Equals(".lua", StringComparison.OrdinalIgnoreCase)) &&
                (hasAutoClicker ||
                 (lower.Contains("sleep") && (lower.Contains("click") || lower.Contains("lbutton") || lower.Contains("rbutton")) &&
                  (lower.Contains("minecraft") || lower.Contains("javaw") || lower.Contains("totem") || lower.Contains("crystal") || lower.Contains("anchor") || lower.Contains("cps"))));

            if (hasAutoClicker || isAhkOrLuaClicker || lower.Contains("shadowclicker") || lower.Contains("shadow clicker"))
                triggers.Add("Synthetic clicker / PvP macro script patterns");

            bool hasDownloadCradle =
                (lower.Contains("invoke-expression") || lower.Contains("iex ") || lower.Contains("iex(") || lower.Contains("mshta")) &&
                (lower.Contains("downloadstring") || lower.Contains("invoke-restmethod") || lower.Contains("irm ") ||
                 lower.Contains("frombase64string") || lower.Contains("wscript.shell"));
            if (hasDownloadCradle)
                triggers.Add("Remote stager / obfuscated script cradle (IEX/MSHTA + download/decode)");

            bool hasAntiForensics =
                lower.Contains("wevtutil cl") ||
                lower.Contains("clear-eventlog") ||
                lower.Contains("fsutil usn deletejournal") ||
                lower.Contains("vssadmin delete shadows") ||
                lower.Contains("wmic shadowcopy delete") ||
                lower.Contains("wbadmin delete") ||
                lower.Contains("stop-service sysmain") ||
                (lower.Contains("reg delete") && (lower.Contains("userassist") || lower.Contains("\\bam\\"))) ||
                (lower.Contains("set-mppreference") && lower.Contains("exclusion"));
            if (hasAntiForensics)
                triggers.Add("Anti-forensic log/VSS/USN/Prefetch/Defender manipulation commands");

            if (triggers.Count == 0) return;

            tryHashFile();
            findings.Add(new FindingRecord
            {
                RuleId = isAhkOrLuaClicker ? "MACRO-SCRIPT-ARTIFACT" : "FILE-SCRIPT-STAGER-OR-CLICKER",
                DetectionName = $"Suspicious Script / Stager Artifact: {file.Name}",
                FindingTitle = $"Suspicious Script / Stager Artifact: {file.Name}",
                Category = FindingCategory.CheatArtifact,
                EvidenceCategory = EvidenceCategory.Disk,
                Classification = hasAutoClicker || hasAntiForensics ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                Severity = hasAutoClicker || hasAntiForensics ? Severity.High : Severity.Medium,
                EvidenceStrength = EvidenceStrength.Moderate,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.MetadataRule,
                SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                EvidenceSource = $"File System ({dirName})",
                FilePath = file.FullName,
                FileSha256 = getSha256(),
                FileSizeBytes = file.Length,
                ObservedTimestamp = file.LastWriteTimeUtc,
                Interpretation = $"Script '{file.Name}' on disk matches: {string.Join("; ", triggers)}.",
                AlternativeLegitimateExplanations = "Administrative automation script or downloaded open-source script repo.",
                WhatIsProven = "Script file containing listed patterns exists at this disk path.",
                WhatIsNotProven = "Presence of a script on disk does NOT prove execution unless corroborated by PowerShell history or process creation.",
                RecommendedReview = "Check ConsoleHost_history.txt and inspect the script lines carefully."
            });
        }
        catch { }
    }

    private static readonly HashSet<string> BenignAdsStreamNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Zone.Identifier", "StreamedFileState", "SmartScreen", "OECustomProperty", "favicon"
    };

    public static bool IsBenignAlternateDataStream(string? streamName)
    {
        if (string.IsNullOrWhiteSpace(streamName)) return true;
        if (streamName.Equals("::$DATA", StringComparison.OrdinalIgnoreCase)) return true;

        string clean = streamName;
        if (clean.StartsWith(':')) clean = clean[1..];
        if (clean.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase)) clean = clean[..^6];

        return BenignAdsStreamNames.Contains(clean) ||
               clean.StartsWith("com.dropbox.", StringComparison.OrdinalIgnoreCase) ||
               clean.StartsWith("com.dropbox", StringComparison.OrdinalIgnoreCase);
    }

    public static void InspectHiddenAlternateDataStreams(FileInfo file, List<FindingRecord> findings)
    {
        if (!OperatingSystem.IsWindows()) return;

        IntPtr findHandle = IntPtr.Zero;
        try
        {
            var data = new WIN32_FIND_STREAM_DATA();
            findHandle = FindFirstStreamW(file.FullName, StreamInfoLevels.FindStreamInfoStandard, out data, 0);
            if (findHandle == IntPtr.Zero || findHandle == new IntPtr(-1)) return;

            Span<byte> hdr = stackalloc byte[4];
            do
            {
                string? streamName = data.cStreamName;
                if (IsBenignAlternateDataStream(streamName))
                    continue;
                string nonNullStream = streamName!;

                string cleanStreamSuffix = nonNullStream.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase)
                    ? nonNullStream[..^6]
                    : nonNullStream;
                string fullAdsPath = file.FullName + cleanStreamSuffix;

                string magicHint = "Unknown payload";
                try
                {
                    using var fs = new FileStream(fullAdsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    int read = fs.Read(hdr);
                    if (read >= 2 && hdr[0] == 0x4D && hdr[1] == 0x5A)
                        magicHint = "PE Executable / DLL (MZ header)";
                    else if (read >= 4 && hdr[0] == 0x50 && hdr[1] == 0x4B && hdr[2] == 0x03 && hdr[3] == 0x04)
                        magicHint = "ZIP / JAR Archive (PK header)";
                }
                catch { }

                findings.Add(new FindingRecord
                {
                    RuleId = "FILE-HIDDEN-NTFS-ADS",
                    DetectionName = $"Hidden NTFS Alternate Data Stream on {file.Name}: {cleanStreamSuffix}",
                    FindingTitle = $"Hidden NTFS Alternate Data Stream on {file.Name}: {cleanStreamSuffix}",
                    Category = FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Disk,
                    Classification = magicHint.Contains("MZ") || magicHint.Contains("PK") ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                    Severity = magicHint.Contains("MZ") || magicHint.Contains("PK") ? Severity.High : Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                    EvidenceSource = "NTFS:AlternateDataStreams",
                    FilePath = fullAdsPath,
                    FileSizeBytes = data.StreamSize,
                    ObservedTimestamp = file.LastWriteTimeUtc,
                    Interpretation = $"File '{file.Name}' carries non-standard NTFS Alternate Data Stream '{cleanStreamSuffix}' ({data.StreamSize:N0} bytes; Magic: {magicHint}).",
                    WhyItMatters = "Secondary NTFS data streams hide payloads inside normal files without changing file size in Explorer.",
                    AlternativeLegitimateExplanations = "Sync/DRM/antivirus custom metadata stream attached by a utility.",
                    WhatIsProven = $"NTFS stream '{cleanStreamSuffix}' exists attached to '{file.FullName}'.",
                    WhatIsNotProven = "Stream presence does not prove execution without process/runtime evidence.",
                    RecommendedReview = "Inspect stream contents safely before concluding intent."
                });
            }
            while (FindNextStreamW(findHandle, out data));
        }
        catch { }
        finally
        {
            if (findHandle != IntPtr.Zero && findHandle != new IntPtr(-1))
                _ = FindClose(findHandle);
        }
    }

    private static void ScanOrphanedCheatConfigDirectories(List<FindingRecord> findings)
    {
        try
        {
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

            var candidates = new (string Path, string ClientName)[]
            {
                (Path.Combine(appData, ".vape"), "Vape Client"),
                (Path.Combine(appData, ".vapev4"), "Vape V4"),
                (Path.Combine(appData, ".drip"), "Drip / Drip Lite"),
                (Path.Combine(appData, ".slinky"), "Slinky Ghost Client"),
                (Path.Combine(appData, "boze"), "Boze Client"),
                (Path.Combine(appData, "rusherhack"), "RusherHack"),
                (Path.Combine(appData, ".minecraft", "Future"), "Future Client"),
                (Path.Combine(appData, ".minecraft", "rusherhack"), "RusherHack"),
                (Path.Combine(appData, ".minecraft", "boze"), "Boze Client"),
                (Path.Combine(appData, ".minecraft", "meteor-client"), "Meteor Client"),
                (Path.Combine(appData, ".minecraft", "Wurst"), "Wurst Client"),
                (Path.Combine(appData, ".minecraft", "Aristois"), "Aristois"),
                (Path.Combine(appData, ".minecraft", "LiquidBounce"), "LiquidBounce"),
                (Path.Combine(appData, ".minecraft", "prestige"), "Prestige Client"),
                (Path.Combine(appData, ".minecraft", "config", "prestige"), "Prestige Client"),
                (Path.Combine(appData, ".minecraft", "config", "doomsday"), "Doomsday Client"),
                (Path.Combine(localAppData, "Vape"), "Vape Client"),
                (Path.Combine(userProfile, ".vape"), "Vape Client"),
                (Path.Combine(userProfile, ".slinky"), "Slinky Ghost Client")
            };

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (dirPath, clientName) in candidates)
            {
                if (string.IsNullOrWhiteSpace(dirPath) || !Directory.Exists(dirPath) || !seen.Add(dirPath))
                    continue;

                int fileCount = 0;
                DateTime? latestWriteUtc = null;
                try
                {
                    foreach (var fp in Directory.EnumerateFiles(dirPath, "*", SearchOption.AllDirectories).Take(50))
                    {
                        fileCount++;
                        var wt = File.GetLastWriteTimeUtc(fp);
                        if (!latestWriteUtc.HasValue || wt > latestWriteUtc.Value)
                            latestWriteUtc = wt;
                    }
                }
                catch { }

                if (fileCount == 0) continue;

                findings.Add(new FindingRecord
                {
                    RuleId = "FILE-ORPHANED-CHEAT-CONFIG",
                    DetectionName = $"Cheat Client Config Directory Remnant: {clientName}",
                    FindingTitle = $"Cheat Client Config Directory Remnant: {clientName}",
                    Category = FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                    EvidenceSource = "FileSystem:OrphanedCheatConfig",
                    FilePath = dirPath,
                    ObservedTimestamp = latestWriteUtc ?? Directory.GetLastWriteTimeUtc(dirPath),
                    IsInScanWindow = false,
                    Interpretation = $"Persistent configuration directory for '{clientName}' exists at '{dirPath}' containing {fileCount} file(s) (latest write: {ForensicTimeFormatter.FormatIstDateTime(latestWriteUtc ?? Directory.GetLastWriteTimeUtc(dirPath))}).",
                    TechnicalExplanation = "Self-destructing or uninstalled clients frequently delete their primary executable/JAR while leaving profile settings directories behind.",
                    AlternativeLegitimateExplanations = "Historical remnant from a previous OS/mod test or older singleplayer experiment.",
                    WhatIsProven = $"Directory '{dirPath}' with {fileCount} configuration file(s) exists on disk.",
                    WhatIsNotProven = "Config remnants alone prove historical configuration presence, NOT active execution during the current session.",
                    RecommendedReview = "Inspect file timestamps against active match start times and process/memory findings."
                });
            }
        }
        catch { }
    }

    private static string StripScriptComments(string raw, string extension)
    {
        if (string.IsNullOrEmpty(raw)) return string.Empty;

        string cleaned = raw;
        if (extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase))
        {
            // Remove PowerShell block comments (<# ... #>)
            while (true)
            {
                int start = cleaned.IndexOf("<#", StringComparison.Ordinal);
                if (start < 0) break;
                int end = cleaned.IndexOf("#>", start + 2, StringComparison.Ordinal);
                if (end < 0) { cleaned = cleaned[..start]; break; }
                cleaned = cleaned[..start] + "\n" + cleaned[(end + 2)..];
            }
        }

        var sb = new StringBuilder(cleaned.Length);
        using var reader = new StringReader(cleaned);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            string trimmed = line.TrimStart();
            if (trimmed.StartsWith("#", StringComparison.Ordinal) ||
                trimmed.StartsWith(";", StringComparison.Ordinal) ||
                trimmed.StartsWith("::", StringComparison.Ordinal) ||
                trimmed.StartsWith("//", StringComparison.Ordinal) ||
                trimmed.StartsWith("REM ", StringComparison.OrdinalIgnoreCase) ||
                trimmed.StartsWith("'", StringComparison.Ordinal))
            {
                continue;
            }
            sb.AppendLine(line);
        }
        return sb.ToString();
    }

    private static void InspectDisguisedBinaryFile(
        FileInfo file,
        string dirName,
        List<DiscoveredFileItem> items,
        List<FindingRecord> findings)
    {
        bool isPe = BinaryMagicDetector.HasVerifiedPeHeader(file.FullName);
        bool isZip = !isPe && BinaryMagicDetector.HasZipArchiveHeader(file.FullName);
        if (!isPe && !isZip) return;

        // Skip Inno Setup / NSIS / Squirrel / MSI temporary installer stubs and any validly CA-signed
        // non-cheat binary (e.g., vendor updaters or plugins renamed to .tmp/.bin/.dat)
        if (CheatDetectionDatabase.MatchFileName(file.FullName) == null &&
            (CheatDetectionDatabase.IsBenignInstallerTempPath(file.FullName) ||
             (file.Extension.Equals(".tmp", StringComparison.OrdinalIgnoreCase) &&
              CheatDetectionDatabase.IsTempInstallerOrUpdater(file.FullName)) ||
             AuthenticodeTrustValidator.IsValidCaSignedNonBlockedBinary(file.FullName)))
        {
            return;
        }

        // Avoid flagging ordinary JSON/TXT config backups unless actually executable or ZIP
        string sha256 = string.Empty;
        try
        {
            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            sha256 = Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
        }
        catch { }

        string kindLabel = isPe ? "PE Executable / DLL (MZ+PE header)" : "ZIP / JAR Archive (PK header)";
        items.Add(new DiscoveredFileItem
        {
            FileName = file.Name,
            FilePath = file.FullName,
            FileSizeBytes = file.Length,
            Sha256 = sha256,
            LastModified = file.LastWriteTimeUtc,
            SuspicionReason = $"Disguised binary header ({kindLabel}) under '{file.Extension}' extension"
        });

        findings.Add(new FindingRecord
        {
            RuleId = "FILE-DISGUISED-PAYLOAD",
            DetectionName = $"Disguised {(isPe ? "Executable/DLL" : "ZIP/JAR Archive")} Saved as {file.Extension}: {file.Name}",
            FindingTitle = $"Disguised {(isPe ? "Executable/DLL" : "ZIP/JAR")} Payload: {file.Name}",
            Category = FindingCategory.CheatArtifact,
            EvidenceCategory = EvidenceCategory.Disk,
            Classification = isPe ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
            Severity = isPe ? Severity.High : Severity.Medium,
            EvidenceStrength = EvidenceStrength.Strong,
            Confidence = ConfidenceLevel.Certain,
            DetectionMethod = DetectionMethod.BytecodeStructure,
            SoftwareState = SoftwareEvidenceState.SoftwarePresent,
            EvidenceSource = $"FileSystem:MagicHeader ({dirName})",
            FilePath = file.FullName,
            FileSha256 = sha256,
            FileSizeBytes = file.Length,
            ObservedTimestamp = file.LastWriteTimeUtc,
            Interpretation = $"File '{file.Name}' uses extension '{file.Extension}', but its header bytes match a valid {kindLabel}.",
            AlternativeLegitimateExplanations = isZip
                ? "Custom resource pack or compressed data cache renamed without .zip."
                : "Manual file renaming or obfuscated custom installer.",
            WhatIsProven = $"Bytes at '{file.FullName}' parse as {kindLabel}.",
            WhatIsNotProven = "Disguised extension proves format mismatch on disk, not execution or active injection into Minecraft.",
            RecommendedReview = "Inspect binary contents or load signature before attributing intent."
        });
    }

    public static void ScanPeripheralMacroConfigs(List<FindingRecord> findings, IEnumerable<string>? customMacroRoots = null)
    {
        try
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            string commonAppData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

            var roots = customMacroRoots?.ToList() ?? new List<string>
            {
                Path.Combine(localAppData, "LGHUB"),
                Path.Combine(localAppData, "Logi", "LogiOptionsPlus"),
                Path.Combine(commonAppData, "Razer", "Synapse3"),
                Path.Combine(localAppData, "Razer"),
                Path.Combine(appData, "SteelSeries Engine"),
                Path.Combine(commonAppData, "SteelSeries"),
                Path.Combine(appData, "Corsair", "CUE"),
                Path.Combine(appData, "Wooting"),
                Path.Combine(commonAppData, "Glorious Core"),
                Path.Combine(commonAppData, "Bloody7"),
                Path.Combine(appData, "Redragon"),
                Path.Combine(appData, "TGMacro"),
                Path.Combine(appData, "MacroGamer"),
                Path.Combine(appData, "Jitbit"),
                Path.Combine(appData, "Pulover")
            };

            string[] keywords =
            {
                "autoclick", "auto click", "doubleclick", "double click", "butterfly",
                "dragclick", "drag click", "auto totem", "autototem", "anchor macro",
                "crystal macro", "20cps", "25cps", "30cps"
            };

            int filesChecked = 0;
            foreach (var root in roots.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
                try
                {
                    foreach (var fp in Directory.EnumerateFiles(root, "*.*", SearchOption.AllDirectories))
                    {
                        if (++filesChecked > 40) break;
                        string ext = Path.GetExtension(fp).ToLowerInvariant();
                        if (ext is not (".lua" or ".xml" or ".json" or ".cfg" or ".amc" or ".mgn" or ".txt"))
                            continue;

                        var fi = new FileInfo(fp);
                        if (fi.Length == 0 || fi.Length > 1024 * 1024) continue;

                        string text = File.ReadAllText(fp);
                        string? hit = keywords.FirstOrDefault(k => text.Contains(k, StringComparison.OrdinalIgnoreCase));
                        if (hit == null) continue;

                        bool modifiedRecently = (DateTime.UtcNow - fi.LastWriteTimeUtc).TotalHours <= 2.0;
                        findings.Add(new FindingRecord
                        {
                            RuleId = "MACRO-PERIPHERAL-CONFIG",
                            DetectionName = $"Mouse/Keyboard Macro Software Profile References '{hit}': {fi.Name}",
                            FindingTitle = modifiedRecently
                                ? $"Recently Modified Peripheral Macro ({hit}): {fi.Name}"
                                : $"Peripheral Macro Profile Match ({hit}): {fi.Name}",
                            Category = FindingCategory.CheatArtifact,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = modifiedRecently ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                            Severity = modifiedRecently ? Severity.High : Severity.Medium,
                            EvidenceStrength = modifiedRecently ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.MetadataRule,
                            SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                            EvidenceSource = "FileSystem:PeripheralMacroConfig",
                            FilePath = fp,
                            FileSizeBytes = fi.Length,
                            ObservedTimestamp = fi.LastWriteTimeUtc,
                            Interpretation = $"Peripheral driver configuration file '{fi.Name}' contains PvP/clicker macro keyword '{hit}'" +
                                (modifiedRecently ? $" and was modified recently ({ForensicTimeFormatter.FormatIstDateTime(fi.LastWriteTimeUtc)})." : "."),
                            WhyItMatters = "Hardware mouse/keyboard macros execute outside Minecraft's JVM and leave no mod JAR or injected DLL.",
                            AlternativeLegitimateExplanations = "Mouse/keyboard hardware suites allow custom profiles; profile could be inactive, bound to non-Minecraft apps, or created earlier.",
                            WhatIsProven = $"String '{hit}' exists inside hardware peripheral configuration file '{fp}'.",
                            WhatIsNotProven = "Profile presence on disk does not establish that a macro was enabled or active during any Minecraft match.",
                            RecommendedReview = "Ask the player to review active profile bindings in LGHUB / Synapse / Wooting / Bloody software."
                        });
                    }
                }
                catch { }
            }
        }
        catch { }
    }

    public static bool IsCompiledAutoHotkeyExecutable(string exePath)
    {
        try
        {
            var vi = System.Diagnostics.FileVersionInfo.GetVersionInfo(exePath);
            if ((vi.ProductName?.Contains("AutoHotkey", StringComparison.OrdinalIgnoreCase) ?? false) ||
                (vi.FileDescription?.Contains("AutoHotkey", StringComparison.OrdinalIgnoreCase) ?? false) ||
                (vi.InternalName?.Contains("AutoHotkey", StringComparison.OrdinalIgnoreCase) ?? false))
            {
                return true;
            }
        }
        catch { }

        try
        {
            using var fs = new FileStream(exePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long len = fs.Length;
            if (len < 1024) return false;
            int tailLen = (int)Math.Min(512 * 1024, len);
            fs.Seek(len - tailLen, SeekOrigin.Begin);
            byte[] buf = new byte[tailLen];
            int n = fs.Read(buf, 0, tailLen);
            if (n > 32)
            {
                string ascii = Encoding.ASCII.GetString(buf, 0, n);
                if (ascii.Contains(">AUTOHOTKEY SCRIPT<", StringComparison.OrdinalIgnoreCase))
                    return true;
            }
        }
        catch { }

        return false;
    }

    private enum StreamInfoLevels
    {
        FindStreamInfoStandard = 0
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string cStreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(
        string lpFileName,
        StreamInfoLevels InfoLevel,
        out WIN32_FIND_STREAM_DATA lpFindStreamData,
        uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool FindNextStreamW(
        IntPtr hFindStream,
        out WIN32_FIND_STREAM_DATA lpFindStreamData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);
}
