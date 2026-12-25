using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading;
using System.Threading.Tasks;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Collectors;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Graph;
using MinecraftSsForensics.Scanner.Hashing;
using MinecraftSsForensics.Scanner.Identities;
using MinecraftSsForensics.Scanner.Integrity;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Lookalike;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;
using MinecraftSsForensics.Scanner.Platform;
using MinecraftSsForensics.Scanner.Policy;
using MinecraftSsForensics.Scanner.Process;
using MinecraftSsForensics.Scanner.Verification;

namespace MinecraftSsForensics.Scanner.Engine;

public interface IStandaloneScannerEngine
{
    Task<StandaloneReport> ExecuteScanAsync(
        ConsentScopeConfig consent,
        string scanMode = "QUICK",
        string? customDirectory = null,
        bool onlyCustomDirectory = false,
        IProgress<ScanProgressUpdate>? progress = null,
        ServerGamemodePolicy? policy = null,
        CancellationToken ct = default);
}

public class StandaloneScannerEngine : IStandaloneScannerEngine
{
    private readonly IFileHasher _hasher;
    private readonly ISafeArchiveInspector _archiveInspector;
    private readonly IModVerifier _verifier;
    private readonly LookalikeDetector _lookalikeDetector;
    private readonly IProcessScanner _processScanner;
    private readonly InstallationLocator _installationLocator;
    private readonly LogAuditor _logAuditor;
    private readonly HistoricalEvidenceScanner _historicalScanner;
    private readonly RegistryScanner _registryScanner;
    private readonly UsbHistoryScanner _usbScanner;
    private readonly BrowserHistoryScanner _browserScanner;
    private readonly FileDiscoveryScanner _fileDiscoveryScanner;
    private readonly ServiceAndDriverScanner _serviceScanner;
    private readonly AntiForensicScanner _antiForensicScanner;
    private readonly DnsCacheScanner _dnsCacheScanner;
    private readonly EvidenceCorrelationEngine _correlationEngine;
    private readonly ModPolicyEngine _policyEngine;
    private readonly Func<List<DiscoveredInstallation>>? _installationDiscoveryOverride;
    private bool _onlineConsentActive;

    public StandaloneScannerEngine(
        IFileHasher? hasher = null,
        ISafeArchiveInspector? archiveInspector = null,
        IModVerifier? verifier = null,
        LookalikeDetector? lookalikeDetector = null,
        IProcessScanner? processScanner = null,
        InstallationLocator? installationLocator = null,
        LogAuditor? logAuditor = null,
        HistoricalEvidenceScanner? historicalScanner = null,
        RegistryScanner? registryScanner = null,
        UsbHistoryScanner? usbScanner = null,
        BrowserHistoryScanner? browserScanner = null,
        FileDiscoveryScanner? fileDiscoveryScanner = null,
        ServiceAndDriverScanner? serviceScanner = null,
        EvidenceCorrelationEngine? correlationEngine = null,
        ModPolicyEngine? policyEngine = null,
        Func<List<DiscoveredInstallation>>? installationDiscoveryOverride = null)
    {
        _hasher = hasher ?? new StreamingFileHasher();
        _archiveInspector = archiveInspector ?? new SafeArchiveInspector();
        _lookalikeDetector = lookalikeDetector ?? new LookalikeDetector();
        _processScanner = processScanner ?? new ProcessScanner(_hasher);
        _installationLocator = installationLocator ?? new InstallationLocator();
        _logAuditor = logAuditor ?? new LogAuditor();
        _historicalScanner = historicalScanner ?? new HistoricalEvidenceScanner();
        _registryScanner = registryScanner ?? new RegistryScanner();
        _usbScanner = usbScanner ?? new UsbHistoryScanner();
        _browserScanner = browserScanner ?? new BrowserHistoryScanner();
        _fileDiscoveryScanner = fileDiscoveryScanner ?? new FileDiscoveryScanner(_hasher);
        _serviceScanner = serviceScanner ?? new ServiceAndDriverScanner();
        _antiForensicScanner = new AntiForensicScanner();
        _dnsCacheScanner = new DnsCacheScanner();
        _policyEngine = policyEngine ?? new ModPolicyEngine();
        _correlationEngine = correlationEngine ?? new EvidenceCorrelationEngine(_policyEngine);
        _installationDiscoveryOverride = installationDiscoveryOverride;

        if (verifier == null)
        {
            var cache = new VerificationCache();
            var modrinth = new ModrinthVerificationProvider(isConsentGranted: () => _onlineConsentActive);
            var curse = new CurseForgeVerificationProvider(isConsentGranted: () => _onlineConsentActive);
            var github = new GitHubVerificationProvider(isConsentGranted: () => _onlineConsentActive);
            _verifier = new CompositeModVerifier(cache, modrinth, curse, github);
        }
        else
        {
            _verifier = verifier;
        }
    }

    public async Task<StandaloneReport> ExecuteScanAsync(
        ConsentScopeConfig consent,
        string scanMode = "QUICK",
        string? customDirectory = null,
        bool onlyCustomDirectory = false,
        IProgress<ScanProgressUpdate>? progress = null,
        ServerGamemodePolicy? policy = null,
        CancellationToken ct = default)
    {
        if (!consent.IsValidConsent(out string consentErr))
        {
            throw new InvalidOperationException($"Scan aborted: {consentErr}");
        }

        _onlineConsentActive = consent.ConsentGiven && consent.PerformOnlineVerification;
        if (_verifier is CompositeModVerifier cmv) { cmv.AllowNetworkRequests = _onlineConsentActive; }
        try
        {
        var stopwatch = Stopwatch.StartNew();
        DateTimeOffset scanStart = DateTimeOffset.UtcNow;
        var activePolicy = policy ?? _policyEngine.Registry.GetPolicy("Crystal PvP");
        var instanceById = new Dictionary<string, MinecraftInstallationInfo>(StringComparer.OrdinalIgnoreCase);

        var report = new StandaloneReport
        {
            ScannerVersion = "5.3.0",
            ScannerBuild = $"Standalone-{(OperatingSystem.IsWindows() ? "Win" : OperatingSystem.IsMacOS() ? "macOS" : "Linux")}-{RuntimeInformation.ProcessArchitecture}-Release",
            ScanMode = scanMode.ToUpperInvariant(),
            ScanStartedAt = scanStart,
            Consent = consent,
            PolicyEvaluation = new PolicyEvaluationSummary
            {
                AppliedGamemode = activePolicy.Gamemode,
                AppliedPolicyName = activePolicy.PolicyName,
                AppliedPolicyVersion = activePolicy.PolicyVersion,
                RulesDocumentationUrl = activePolicy.ServerRulesUrl ?? string.Empty
            },
            TargetSystem = new TargetSystemInfo
            {
                OsName = RuntimeInformation.OSDescription,
                OsVersion = Environment.OSVersion.Version.ToString(),
                Architecture = RuntimeInformation.ProcessArchitecture.ToString().ToUpperInvariant()
            }
        };

        var observations = new List<IObservation>();
        var outcomes = new List<CollectionOutcome>();
        var verifiedDiskInternalClasses = new HashSet<string>(StringComparer.Ordinal);
        var knownLiveTargetPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var update = new ScanProgressUpdate { PercentComplete = 2, CurrentCategory = "Initialization", CurrentAction = "Starting forensic audit..." };
        progress?.Report(update);

        // 1. Locate Minecraft Installations
        update.CurrentCategory = "Game Installation Discovery";
        update.CurrentAction = "Searching for Minecraft and third-party launcher directories...";
        update.PercentComplete = 5;
        progress?.Report(update);

        var swInst = Stopwatch.StartNew();
        var discoveredInstallations = _installationDiscoveryOverride != null
            ? _installationDiscoveryOverride()
            : _installationLocator.DiscoverInstallations(customDirectory, onlyCustomDirectory);

        List<DiscoveredProcess>? preScannedProcesses = null;
        if (consent.InspectProcessesAndModules)
        {
            preScannedProcesses = _processScanner is ProcessScanner concretePreScanner
                ? concretePreScanner.ScanProcesses(inspectModules: true, inspectMemoryStrings: consent.InspectProcessMemoryStrings)
                : _processScanner.ScanProcesses(inspectModules: true);

            if (!onlyCustomDirectory && _installationDiscoveryOverride == null)
            {
                var knownDirs = new HashSet<string>(
                    discoveredInstallations.Select(d =>
                    {
                        try { return Path.GetFullPath(d.GameDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                        catch { return d.GameDirectory; }
                    }),
                    StringComparer.OrdinalIgnoreCase);

                var seedPaths = new List<string?>();
                var openJarPaths = new List<string>();

                foreach (var p in preScannedProcesses)
                {
                    if (!p.IsGameProcess)
                        continue;

                    if (!string.IsNullOrWhiteSpace(p.ExecutablePath))
                        seedPaths.Add(p.ExecutablePath);
                    if (!string.IsNullOrWhiteSpace(p.GameDirectory))
                    {
                        seedPaths.Add(p.GameDirectory);
                        string fullGd;
                        try { fullGd = Path.GetFullPath(p.GameDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                        catch { fullGd = p.GameDirectory; }

                        if (knownDirs.Add(fullGd))
                        {
                            discoveredInstallations.Add(_installationLocator.CreateRuntimeDiscoveredInstance(fullGd));
                        }
                    }

                    if (!string.IsNullOrWhiteSpace(p.ClientJarPath))
                        seedPaths.Add(p.ClientJarPath);

                    foreach (var mp in p.AdditionalModsPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(mp))
                        {
                            seedPaths.Add(mp);
                            openJarPaths.Add(mp);
                        }
                    }

                    foreach (var lp in p.OpenLogPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(lp))
                            seedPaths.Add(lp);
                    }

                    foreach (var oh in p.OpenHandleJarPaths)
                    {
                        if (!string.IsNullOrWhiteSpace(oh))
                        {
                            openJarPaths.Add(oh);
                            seedPaths.Add(oh);
                        }
                    }
                }

                // Dynamically discover sibling clusters/instances/profiles/modpacks for ANY launcher (e.g. OneClient, custom launchers)
                if (seedPaths.Count > 0 || openJarPaths.Count > 0)
                {
                    foreach (var sib in _installationLocator.DiscoverSiblingInstancesFromRuntimeHints(seedPaths, openJarPaths))
                    {
                        string fullSib;
                        try { fullSib = Path.GetFullPath(sib.GameDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
                        catch { fullSib = sib.GameDirectory; }

                        if (knownDirs.Add(fullSib))
                            discoveredInstallations.Add(sib);
                    }
                }
            }
        }

        var accessibleInstallations = new List<DiscoveredInstallation>();
        var reportedInstances = new Dictionary<string, MinecraftInstallationInfo>(StringComparer.OrdinalIgnoreCase);

        foreach (var inst in discoveredInstallations)
        {
            ct.ThrowIfCancellationRequested();
            var instanceInfo = new MinecraftInstallationInfo
            {
                InstanceId = inst.InstanceId,
                Name = inst.Name,
                LauncherType = inst.LauncherType,
                RootPath = inst.GameDirectory,
                ModsPath = inst.ModsPath,
                ConfigPath = inst.ConfigPath,
                LogsPath = inst.LogsPath,
                GameVersion = inst.GameVersion,
                Loader = inst.Loader,
                LoaderVersion = inst.LoaderVersion,
                DiscoverySource = inst.DiscoverySource,
                DiscoveryConfidence = inst.DiscoveryConfidence,
                Exists = inst.DirectoryExists,
                IsAccessible = inst.IsAccessible,
                AvailabilityNote = inst.AvailabilityNote,
                InspectionStatus = inst.IsAccessible ? "Pending" : "Unavailable"
            };
            report.MinecraftInstallations.Add(instanceInfo);
            reportedInstances[inst.InstanceId] = instanceInfo;
            instanceById[inst.InstanceId] = instanceInfo;

            observations.Add(new RawObservation
            {
                ObservationType = "InstallationObservation",
                SourceCollector = "InstallationLocator",
                SourceIdentity = "FileSystem_Directory",
                Provenance = inst.DiscoverySource,
                TargetEntityId = $"instance:{inst.InstanceId}",
                Properties = new Dictionary<string, string>
                {
                    ["InstanceId"] = inst.InstanceId,
                    ["RootPath"] = inst.GameDirectory,
                    ["ModsPath"] = inst.ModsPath,
                    ["LauncherType"] = inst.LauncherType,
                    ["Name"] = inst.Name,
                    ["GameVersion"] = inst.GameVersion ?? string.Empty,
                    ["Loader"] = inst.Loader ?? string.Empty,
                    ["DiscoveryConfidence"] = inst.DiscoveryConfidence
                }
            });

            if (inst.IsAccessible)
            {
                accessibleInstallations.Add(inst);
                if (!Directory.Exists(inst.ModsPath))
                    instanceInfo.AvailabilityNote = "Instance is readable; no mods directory exists at the configured launcher path.";
            }

            foreach (string rawJavaArgs in inst.ConfiguredJavaArgs)
            {
                if (rawJavaArgs.Contains("-javaagent:", StringComparison.OrdinalIgnoreCase) ||
                    rawJavaArgs.Contains("-agentpath:", StringComparison.OrdinalIgnoreCase) ||
                    rawJavaArgs.Contains("-agentlib:jdwp", StringComparison.OrdinalIgnoreCase) ||
                    rawJavaArgs.Contains("-Xbootclasspath", StringComparison.OrdinalIgnoreCase) ||
                    rawJavaArgs.Contains("-Dfabric.addMods", StringComparison.OrdinalIgnoreCase) ||
                    rawJavaArgs.Contains("-Dloader.addMods", StringComparison.OrdinalIgnoreCase))
                {
                    bool hasCheatToken = Cheats.CheatDetectionDatabase.MatchFileName(rawJavaArgs) != null ||
                        Cheats.CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(rawJavaArgs) != null;
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "LAUNCHER-JVM-AGENT-CONFIG",
                        DetectionName = $"Launcher Profile Configures Agent / External Mod Override: {inst.Name}",
                        FindingTitle = $"Launcher Profile Configures Agent / External Mod Override: {inst.Name}",
                        Category = FindingCategory.JvmEnvironment,
                        EvidenceCategory = EvidenceCategory.JvmEnvironment,
                        Classification = hasCheatToken ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.Suspicious,
                        Severity = hasCheatToken ? Severity.Critical : Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceSource = $"LauncherConfig ({inst.DiscoverySource})",
                        MinecraftInstanceId = inst.InstanceId,
                        MinecraftInstanceName = inst.Name,
                        FilePath = inst.GameDirectory,
                        IsInScanWindow = false,
                        Interpretation = $"Saved launcher JVM arguments for '{inst.Name}' contain instrumentation or external-mod override: {CommandLineRedactor.Redact(rawJavaArgs)}",
                        AlternativeLegitimateExplanations = "Custom profiler or developer debugging configuration saved in launcher settings.",
                        WhatIsProven = $"Launcher configuration file on disk saves the listed JVM override flags for '{inst.Name}'.",
                        WhatIsNotProven = "Saved launcher configuration alone does not prove active injection in a currently closed session.",
                        RecommendedReview = "Inspect the referenced agent JAR or -Dfabric.addMods target path."
                    });
                }
            }
            if (!inst.IsAccessible)
            {
                bool isStaleLauncherProfile = !inst.DirectoryExists &&
                    string.Equals(inst.DiscoverySource, "launcher_profiles.json", StringComparison.OrdinalIgnoreCase);
                if (isStaleLauncherProfile)
                {
                    outcomes.Add(CollectionOutcome.PartiallySucceeded(
                        $"Instance:{inst.InstanceId}",
                        0,
                        TimeSpan.Zero,
                        inst.AvailabilityNote ?? "Stale profile directory in launcher_profiles.json no longer exists on disk."));
                }
                else
                {
                    outcomes.Add(CollectionOutcome.SourceUnavailable($"Instance:{inst.InstanceId}", inst.AvailabilityNote ?? "Game directory is unavailable."));
                }
                report.TechnicalLimitations.Add($"Instance '{inst.Name}' ({inst.LauncherType}) was not inspected: {inst.AvailabilityNote ?? "directory unavailable"}");
            }
        }

        swInst.Stop();
        outcomes.Add(CollectionOutcome.Succeeded("InstallationLocator", discoveredInstallations.Count, swInst.Elapsed,
            new[] { $"Accessible instances: {accessibleInstallations.Count}; unavailable instances: {discoveredInstallations.Count - accessibleInstallations.Count}." }));

        report.DiagnosticChecks.Add(new DiagnosticCheckItem
        {
            CheckId = "CHK-INSTALLATIONS",
            CheckName = "Minecraft Client Discovery",
            Source = "InstallationLocator",
            Status = accessibleInstallations.Count > 0 ? CheckStatus.PASSED : CheckStatus.UNAVAILABLE,
            Reason = discoveredInstallations.Count == 0
                ? "No Minecraft game directory was discovered in supported launcher locations."
                : $"Located {discoveredInstallations.Count} instance(s); {accessibleInstallations.Count} accessible for inspection."
        });

            // 2. Discover and Inspect Mod JARs
        if (consent.InspectMinecraftMods)
        {
            var swMods = Stopwatch.StartNew();
            update.CurrentCategory = "Mod Folder Discovery";
            update.CurrentAction = "Scanning active mods, calculating SHA-256 hashes, and inspecting JAR contents...";
            update.PercentComplete = 14;
            progress?.Report(update);

            var modJars = new List<(string Path, DiscoveredInstallation Instance)>();
            var concealedModCandidates = new List<(string Path, DiscoveredInstallation Instance, bool IsRenamedMagic)>();
            foreach (var inst in accessibleInstallations)
            {
                ct.ThrowIfCancellationRequested();
                var instanceInfo = instanceById[inst.InstanceId];
                instanceInfo.InspectionStatus = "Scanning";
                if (!Directory.Exists(inst.ModsPath))
                {
                    instanceInfo.InspectionStatus = "InspectedNoModsDirectory";
                    outcomes.Add(CollectionOutcome.PartiallySucceeded($"Instance:{inst.InstanceId}", 0, TimeSpan.Zero,
                        $"No mod directory found at the configured launcher path {inst.ModsPath}."));
                    continue;
                }

                try
                {
                    // Enumerate .jar files inside mods/ up to bounded depth 3 (catches mods/1.21/, mods/.hidden/cache/, etc.)
                    // Detect symlink/junction redirection on mods/ folder itself
                    try
                    {
                        var modsDirInfo = new DirectoryInfo(inst.ModsPath);
                        if (modsDirInfo.Exists && (modsDirInfo.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "MOD-SYMLINK-REDIRECT",
                                DetectionName = $"Mods Folder Is a Symlink/Junction Redirect: {inst.Name}",
                                FindingTitle = $"Mods Folder Is a Symlink/Junction: {inst.Name}",
                                Category = FindingCategory.ModIntegrity,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "FileSystem:ReparsePoint",
                                MinecraftInstanceId = inst.InstanceId,
                                MinecraftInstanceName = inst.Name,
                                FilePath = inst.ModsPath,
                                Interpretation = $"Directory '{inst.ModsPath}' is a filesystem reparse point (symlink/junction), redirecting mod loading to an alternate location (potentially external/hidden/removable).",
                                AlternativeLegitimateExplanations = "Shared modpack folder or SSD space management symlink.",
                                WhatIsProven = "NTFS ReparsePoint attribute is set on the mods directory.",
                                WhatIsNotProven = "Redirection alone does not prove cheat mods exist at the target."
                            });
                        }
                    }
                    catch { }

                    foreach (var jar in EnumerateFilesBounded(inst.ModsPath, maxDepth: 3, p => p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase), maxFiles: 400))
                    {
                        modJars.Add((Path: jar, Instance: inst));
                    }

                    // Also inspect Polyfrost OneClient Hotwire overlay JARs (hotwire\added\*.jar) if present
                    string hotwireAdded = Path.Combine(inst.GameDirectory, "hotwire", "added");
                    if (Directory.Exists(hotwireAdded))
                    {
                        foreach (var jar in EnumerateFilesBounded(hotwireAdded, maxDepth: 2, p => p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase), maxFiles: 250))
                        {
                            modJars.Add((Path: jar, Instance: inst));
                        }
                    }

                    // Inspect disabled, zipped, or disguised ZIP/PE files up to depth 2 inside mods/
                    foreach (var otherFile in EnumerateFilesBounded(inst.ModsPath, maxDepth: 2, p => !p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase), maxFiles: 120))
                    {
                        if (otherFile.EndsWith(".jar.disabled", StringComparison.OrdinalIgnoreCase) ||
                            otherFile.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                        {
                            concealedModCandidates.Add((otherFile, inst, false));
                        }
                        else if (BinaryMagicDetector.HasZipArchiveHeader(otherFile) ||
                                 BinaryMagicDetector.HasVerifiedPeHeader(otherFile))
                        {
                            concealedModCandidates.Add((otherFile, inst, true));
                        }
                    }

                    instanceInfo.InspectionStatus = "Inspected";
                }
                catch (UnauthorizedAccessException ex)
                {
                    instanceInfo.InspectionStatus = "PermissionDenied";
                    instanceInfo.AvailabilityNote = ex.GetType().Name;
                    outcomes.Add(CollectionOutcome.AccessDenied($"Instance:{inst.InstanceId}:ModInspection", inst.ModsPath));
                }
                catch (Exception ex) when (ex is IOException or System.Security.SecurityException)
                {
                    instanceInfo.InspectionStatus = "Error";
                    instanceInfo.AvailabilityNote = ex.GetType().Name;
                    outcomes.Add(CollectionOutcome.Failed($"Instance:{inst.InstanceId}:ModInspection", ex));
                }
            }

            modJars = modJars.DistinctBy(x => x.Path, StringComparer.OrdinalIgnoreCase).ToList();

            var preparedMods = new List<(string JarPath, string InstanceId, MinecraftInstallationInfo InstanceInfo, string FileName, Hashing.FileHashResult HashResult, ModMetadata Meta, DiscoveredMod DiscoveredMod)>(modJars.Count);
            var modMetaBySha256 = new Dictionary<string, ModMetadata>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < modJars.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                string jarPath = modJars[i].Path;
                string instanceId = modJars[i].Instance.InstanceId;
                var instanceInfo = instanceById[instanceId];
                string fileName = Path.GetFileName(jarPath);

                update.CurrentAction = $"Inspecting mod ({i + 1}/{modJars.Count}): {fileName}";
                update.PercentComplete = 15 + (int)((double)(i + 1) / Math.Max(1, modJars.Count) * 33);
                progress?.Report(update);

                var hashResult = await _hasher.ComputeHashesAsync(jarPath, ct);
                bool canUseCache = !string.IsNullOrEmpty(hashResult.Sha256) && hashResult.Success;
                ModMetadata meta;
                if (canUseCache && modMetaBySha256.TryGetValue(hashResult.Sha256, out var cachedMeta))
                {
                    meta = cachedMeta;
                }
                else
                {
                    meta = await _archiveInspector.InspectModJarAsync(jarPath, ct);
                    if (canUseCache && meta.ParseSuccess)
                        modMetaBySha256[hashResult.Sha256] = meta;
                }

                DateTimeOffset? modTime = null;
                try
                {
                    if (File.Exists(jarPath))
                    {
                        var jarFi = new FileInfo(jarPath);
                        modTime = new DateTimeOffset(jarFi.LastWriteTimeUtc, TimeSpan.Zero);

                        if ((jarFi.Attributes & FileAttributes.ReparsePoint) != 0)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "MOD-SYMLINK-REDIRECT",
                                DetectionName = $"Mod JAR Is a Symlink/Reparse Point: {fileName}",
                                FindingTitle = $"Mod JAR Symlink Redirect: {fileName}",
                                Category = FindingCategory.ModIntegrity,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "FileSystem:ReparsePoint",
                                MinecraftInstanceId = instanceId,
                                MinecraftInstanceName = instanceInfo.Name,
                                FilePath = jarPath,
                                Interpretation = $"Mod '{fileName}' is a symlink/reparse point redirecting to another file outside standard mods/ storage.",
                                WhatIsProven = "NTFS ReparsePoint attribute is set on this JAR file.",
                                WhatIsNotProven = "Does not prove malicious contents without inspecting the linked target."
                            });
                        }

                        if (jarFi.LastWriteTimeUtc > DateTime.UtcNow.AddDays(1) || jarFi.LastWriteTimeUtc.Year < 2012)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "FILE-TIMESTOMP-ANOMALY",
                                DetectionName = $"Suspicious Timestomp Date on Mod JAR: {fileName}",
                                FindingTitle = $"Anomalous File Timestamp: {fileName}",
                                Category = FindingCategory.ModIntegrity,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.Heuristic,
                                EvidenceSource = "FileSystem:Timestamps",
                                MinecraftInstanceId = instanceId,
                                MinecraftInstanceName = instanceInfo.Name,
                                FilePath = jarPath,
                                ObservedTimestamp = modTime,
                                Interpretation = $"Mod '{fileName}' has an anomalous modification date ({ForensicTimeFormatter.FormatIstDateTime(jarFi.LastWriteTimeUtc)}), consistent with timestomping or broken archive metadata.",
                                AlternativeLegitimateExplanations = "System clock misconfiguration or fixed-epoch reproducible build archive.",
                                WhatIsProven = "Filesystem LastWriteTimeUtc lies before 2012 or more than 24 hours in the future.",
                                WhatIsNotProven = "Timestamp anomaly alone does not prove cheating."
                            });
                        }

                        if (OperatingSystem.IsWindows())
                        {
                            FileDiscoveryScanner.InspectHiddenAlternateDataStreams(jarFi, report.Findings);
                        }
                    }
                }
                catch { }

                var extraModProps = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                if (!string.IsNullOrEmpty(meta.LauncherSourceUrl))
                    extraModProps["LauncherSourceUrl"] = PrivacyBoundary.RedactString(meta.LauncherSourceUrl);
                if (!string.IsNullOrEmpty(meta.DownloadSourceUrl))
                    extraModProps["DownloadSourceUrl"] = PrivacyBoundary.RedactString(meta.DownloadSourceUrl);
                if (meta.NestedArchivePaths.Count > 0)
                    extraModProps["NestedArchiveCount"] = meta.NestedArchivePaths.Count.ToString();
                if (meta.SecurityBehaviorFlags.Count > 0)
                    extraModProps["SecurityFlags"] = string.Join("; ", meta.SecurityBehaviorFlags);
                if (meta.ObfuscationFlags.Count > 0)
                    extraModProps["ObfuscationFlags"] = string.Join("; ", meta.ObfuscationFlags);
                observations.Add(RawObservation.CreateFileObservation(
                    "ModInspection",
                    jarPath,
                    hashResult.FileSizeBytes,
                    hashResult.Sha256 ?? string.Empty,
                    modTime,
                    "ModArchiveInspection",
                    extraModProps));

                var discoveredMod = new DiscoveredMod
                {
                    FilePath = jarPath,
                    FileName = fileName,
                    FileSizeBytes = hashResult.FileSizeBytes,
                    CreatedTimeUtc = File.Exists(jarPath) ? File.GetCreationTimeUtc(jarPath) : DateTime.UtcNow,
                    ModifiedTimeUtc = File.Exists(jarPath) ? File.GetLastWriteTimeUtc(jarPath) : DateTime.UtcNow,
                    Hashes = hashResult,
                    Metadata = meta,
                    InstallationDirectory = Path.GetDirectoryName(Path.GetDirectoryName(jarPath)) ?? string.Empty
                };

                preparedMods.Add((jarPath, instanceId, instanceInfo, fileName, hashResult, meta, discoveredMod));
            }

            if (consent.PerformOnlineVerification && preparedMods.Count > 0 && _verifier is CompositeModVerifier batchVerifier)
            {
                update.CurrentAction = $"Verifying {preparedMods.Count} mod hash(es) against Modrinth online catalog...";
                update.PercentComplete = 50;
                progress?.Report(update);
                await batchVerifier.PreloadBatchVerificationsAsync(preparedMods.Select(p => p.DiscoveredMod), ct);
            }

            var modsWithVerification = new List<(DiscoveredMod Mod, ModVerificationResult Verification)>();

            for (int i = 0; i < preparedMods.Count; i++)
            {
                ct.ThrowIfCancellationRequested();
                update.PercentComplete = 53 + (int)((double)(i + 1) / Math.Max(1, preparedMods.Count) * 6);
                progress?.Report(update);
                var (jarPath, instanceId, instanceInfo, fileName, hashResult, meta, discoveredMod) = preparedMods[i];

                // Mod Verification (hits preloaded cache for batch-matched Modrinth releases)
                ModVerificationResult verResult;
                if (consent.PerformOnlineVerification)
                {
                    try
                    {
                        verResult = await _verifier.VerifyModAsync(discoveredMod, ct);
                    }
                    catch
                    {
                        verResult = new ModVerificationResult
                        {
                            State = ModVerificationState.VERIFICATION_UNAVAILABLE,
                            Explanation = "Online mod verification service was unavailable or timed out."
                        };
                    }
                }
                else
                {
                    verResult = new ModVerificationResult
                    {
                        State = ModVerificationState.UNKNOWN_OR_UNLISTED,
                        Explanation = "Online verification omitted per consent scope."
                    };
                }

                bool isVerified = verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE || verResult.State == ModVerificationState.VERIFIED_TRUSTED_SIGNATURE;
                string verState = verResult.State.ToString();
                if (!string.IsNullOrWhiteSpace(jarPath))
                    knownLiveTargetPaths.Add(jarPath);
                if (isVerified && meta.InternalClassNames != null)
                {
                    foreach (string cls in meta.InternalClassNames)
                        verifiedDiskInternalClasses.Add(cls);
                }

                // Evaluate Policy
                var polEval = _policyEngine.EvaluateMod(discoveredMod, verResult, activePolicy);

                var modItem = new DiscoveredModItem
                {
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceInfo.Name,
                    Name = !string.IsNullOrWhiteSpace(meta.ModName) ? meta.ModName : (!string.IsNullOrWhiteSpace(meta.ModId) ? meta.ModId : Path.GetFileNameWithoutExtension(fileName)),
                    FileName = fileName,
                    FullPath = jarPath,
                    FileSizeBytes = hashResult.FileSizeBytes,
                    Sha256 = hashResult.Sha256 ?? string.Empty,
                    ModId = meta.ModId ?? "unknown",
                    Version = meta.Version ?? "1.0",
                    Loader = meta.Loader,
                    Verified = isVerified,
                    VerificationState = verState,
                    VerificationProvider = verResult.Provider ?? "None",
                    ProjectUrl = verResult.ProjectUrl,
                    DownloadCount = verResult.DownloadCount,
                    FlagsSummary = meta.SecurityBehaviorFlags
                        .Concat(meta.ObfuscationFlags)
                        .Concat(meta.EmbeddedExecutables.Select(e => $"Embedded:{e}"))
                        .Concat(meta.MatchedCheatSignatures.Select(s => $"Signature:{s}"))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(8)
                        .ToList(),
                    GameplayPolicy = polEval.Policy.ToString(),
                    BehaviorCategory = polEval.Behavior.ToString(),
                    PolicyReason = polEval.Reason,
                    HasConflictingSignals = polEval.HasConflictingSignals,
                    ConflictDetails = polEval.ConflictDetails
                };

                report.ModInventory.Add(modItem);
                modsWithVerification.Add((discoveredMod, verResult));

                // Check for Known Cheat Signatures in Class Names or Filenames
                var cheatFileMatch = CheatDetectionDatabase.MatchFileName(fileName);
                bool isBenignKnownKryptonMod = cheatFileMatch != null &&
                    cheatFileMatch.Name.Contains("Krypton", StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(meta.ModId, "krypton", StringComparison.OrdinalIgnoreCase) &&
                    meta.MatchedCheatSignatures.Count == 0 &&
                    (meta.Authors.Any(a => a.Contains("astei", StringComparison.OrdinalIgnoreCase) || a.Contains("Tux", StringComparison.OrdinalIgnoreCase)) ||
                     (meta.Description?.Contains("networking", StringComparison.OrdinalIgnoreCase) ?? false));

                if (cheatFileMatch != null && !isBenignKnownKryptonMod)
                {
                    string clusterId = "CLUSTER-" + (!string.IsNullOrEmpty(hashResult.Sha256) ? hashResult.Sha256[..Math.Min(12, hashResult.Sha256.Length)] : cheatFileMatch.Name.ToLowerInvariant().Replace(" ", "-"));
                    bool isAuthenticRelease = isVerified && verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE;

                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isAuthenticRelease ? "MOD-LOOKALIKE-BENIGN-RENAMED" : "CHEAT-JAR-FILENAME",
                        DetectionName = isAuthenticRelease
                            ? $"Authentic Community Mod with Unusual Filename: {modItem.Name} (Matches '{cheatFileMatch.Name}')"
                            : $"Potential Cheat Client JAR on Disk (Filename Match): {cheatFileMatch.Name}",
                        FindingTitle = isAuthenticRelease
                            ? $"Authentic Community Mod with Unusual Filename: {modItem.Name} (Matches '{cheatFileMatch.Name}')"
                            : $"Potential Cheat Client JAR on Disk (Filename Match): {cheatFileMatch.Name}",
                        Category = isAuthenticRelease ? FindingCategory.ModIntegrity : FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = isAuthenticRelease ? FindingClassification.NeedsReview : FindingClassification.StrongIndicator,
                        Severity = isAuthenticRelease ? Severity.Low : (polEval.Policy == GameplayPolicy.PROHIBITED_POSSESSION ? Severity.High : Severity.Medium),
                        EvidenceStrength = isAuthenticRelease ? EvidenceStrength.Inconclusive : EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Medium,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceState = EvidenceState.STRONG_INDICATOR,
                        SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                        SoftwareStateDescription = isAuthenticRelease
                            ? $"Mod archive hash verified as authentic {verResult.ProjectName}; filename matches cheat pattern."
                            : "Known cheat client filename pattern found in active Minecraft profile mods folder. Content not verified.",
                        PolicyViolationScope = polEval.Policy == GameplayPolicy.PROHIBITED_POSSESSION ? "PROHIBITED_POSSESSION" : string.Empty,
                        EvidenceSource = "ModFolder",
                        MinecraftInstanceId = instanceId,
                        MinecraftInstanceName = instanceInfo.Name,
                        FilePath = jarPath,
                        FileSha256 = hashResult.Sha256,
                        FileSizeBytes = hashResult.FileSizeBytes,
                        IsInScanWindow = false,
                        EvidenceClusterId = clusterId,
                        Interpretation = isAuthenticRelease
                            ? $"File '{fileName}' has authentic content matching {verResult.ProjectName}, despite matching cheat filename pattern."
                            : $"Mod file '{fileName}' in active profile mods folder matches known cheat signature pattern '{cheatFileMatch.Name}'.",
                        TechnicalExplanation = isAuthenticRelease
                            ? $"Mod archive '{fileName}' matches official release hash for '{verResult.ProjectName}' on {verResult.Provider}. Filename pattern match '{cheatFileMatch.Name}' is superseded by cryptographic content verification."
                            : $"Mod archive '{fileName}' matches filename pattern for '{cheatFileMatch.Name}'. Description: {cheatFileMatch.Description}. Bytecode inspection did not confirm known cheat classes.",
                        WhyItMatters = isAuthenticRelease ? "Benign mods renamed to match cheat names cause false alarms." : "Suspicious filename in active mods directory.",
                        AlternativeLegitimateExplanations = isAuthenticRelease ? "Renamed utility mod or user repack." : "User downloaded file for review, testing, or unused on another game server.",
                        WhatIsProven = isAuthenticRelease ? "The file contents are verified authentic." : "A file with this name was physically placed in the mods directory.",
                        WhatIsNotProven = "Does not prove that cheat features were present or loaded during match without session correlation.",
                        Limitations = "Filename match proves presence of file on disk; does not prove cheat capabilities or execution without bytecode confirmation.",
                        RecommendedReview = "Review active JVM process arguments and server match logs to verify if loaded."
                    });
                }

                if (meta.MatchedCheatSignatures.Count > 0)
                {
                    string clusterId = "CLUSTER-BC-" + meta.MatchedCheatSignatures[0].ToLowerInvariant().Replace(" ", "-");
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "CHEAT-BYTECODE-CLASS",
                        DetectionName = $"Cheat Bytecode / Class Match: {meta.MatchedCheatSignatures[0]}",
                        FindingTitle = $"Cheat Bytecode / Class Match: {meta.MatchedCheatSignatures[0]}",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.ModIntegrity,
                        Classification = FindingClassification.ConfirmedCheatArtifact,
                        Severity = Severity.Critical,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.BytecodeStructure,
                        EvidenceState = EvidenceState.CONFIRMED,
                        SoftwareState = SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                        SoftwareStateDescription = "Archive contains internal classes matching known cheat package.",
                        PolicyViolationScope = "PROHIBITED_POSSESSION",
                        EvidenceSource = "JAR Archive Bytecode",
                        MinecraftInstanceId = instanceId,
                        MinecraftInstanceName = instanceInfo.Name,
                        FilePath = jarPath,
                        FileSha256 = hashResult.Sha256,
                        FileSizeBytes = hashResult.FileSizeBytes,
                        IsInScanWindow = false,
                        EvidenceClusterId = clusterId,
                        Interpretation = $"Mod archive '{fileName}' contains internal package/class bytecode matching known cheat ({meta.MatchedCheatSignatures.Count} match(es)): {string.Join(", ", meta.MatchedCheatSignatures.Take(10))}{(meta.MatchedCheatSignatures.Count > 10 ? $", +{meta.MatchedCheatSignatures.Count - 10} more" : "")}.",
                        TechnicalExplanation = $"Archive '{fileName}' contains internal class matching known cheat package: {string.Join(", ", meta.MatchedCheatSignatures.Take(12))}{(meta.MatchedCheatSignatures.Count > 12 ? $" (+{meta.MatchedCheatSignatures.Count - 12} more)" : "")}",
                        WhyItMatters = "Bytecode class analysis indicates modified or disguised cheat jar.",
                        AlternativeLegitimateExplanations = "Custom mod developer testing local build.",
                        WhatIsProven = "The mod archive contains cheat class bytecode.",
                        WhatIsNotProven = "Does not prove feature activation during gameplay.",
                        Limitations = "Bytecode match proves internal capability and possession; does not prove feature activation during gameplay.",
                        RecommendedReview = "Decompile classes to confirm if cheat functionality is active."
                    });
                }
                else if (polEval.Policy.IsProhibited())
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "MOD-POLICY-PROHIBITED",
                        DetectionName = $"Prohibited Mod Under {activePolicy.Gamemode} Ruleset: {modItem.Name}",
                        FindingTitle = $"Prohibited Mod Under {activePolicy.Gamemode} Ruleset: {modItem.Name}",
                        Category = FindingCategory.PolicyViolation,
                        EvidenceCategory = EvidenceCategory.PolicyViolation,
                        Classification = FindingClassification.ConfirmedCheatArtifact,
                        Severity = polEval.Policy == GameplayPolicy.PROHIBITED_POSSESSION ? Severity.High : Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        EvidenceState = EvidenceState.CONFIRMED,
                        SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                        SoftwareStateDescription = $"Mod is installed in active profile mods folder under {activePolicy.Gamemode} ruleset.",
                        PolicyViolationScope = polEval.Policy.ToString(),
                        EvidenceSource = "ModPolicyEngine",
                        MinecraftInstanceId = instanceId,
                        MinecraftInstanceName = instanceInfo.Name,
                        FilePath = jarPath,
                        FileSha256 = hashResult.Sha256,
                        FileSizeBytes = hashResult.FileSizeBytes,
                        IsInScanWindow = false,
                        Interpretation = $"Mod '{modItem.Name}' violates active {activePolicy.Gamemode} ruleset policy ({polEval.Policy}).",
                        TechnicalExplanation = $"Mod '{modItem.Name}' is prohibited under active {activePolicy.Gamemode} ruleset. Reason: {polEval.Reason}",
                        WhyItMatters = "Provides prohibited gameplay advantages in active competitive gamemode.",
                        AlternativeLegitimateExplanations = "Player may use this profile for other servers or singleplayer.",
                        WhatIsProven = "Mod is installed in the active profile.",
                        WhatIsNotProven = polEval.Policy == GameplayPolicy.PROHIBITED_POSSESSION
                            ? "Gameplay use is not proven, but is not required under the applicable possession policy."
                            : "Does not prove the feature was used during competition.",
                        Limitations = polEval.Reason,
                        RecommendedReview = "Review server rules and match timeline."
                    });
                }
                else if (meta.BytecodeAnalysis != null &&
                         meta.BytecodeAnalysis.DetectedCapabilities.Any(c =>
                         {
                             bool highTrustVerified = isVerified &&
                                                      verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE &&
                                                      (verResult.DownloadCount ?? 0) >= 5000 &&
                                                      !polEval.Policy.IsProhibited() &&
                                                      meta.MatchedCheatSignatures.Count == 0;
                             if (c.CapabilityType == BytecodeCapabilityType.CrystalAutomation ||
                                 c.CapabilityType == BytecodeCapabilityType.CombatAutomation)
                                 return true;
                             if (!highTrustVerified &&
                                 (c.CapabilityType == BytecodeCapabilityType.PacketManipulation ||
                                  c.CapabilityType == BytecodeCapabilityType.InputSimulation))
                                 return true;
                             return false;
                         }))
                {
                    bool highTrustVerified = isVerified &&
                                             verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE &&
                                             (verResult.DownloadCount ?? 0) >= 5000 &&
                                             !polEval.Policy.IsProhibited() &&
                                             meta.MatchedCheatSignatures.Count == 0;
                    var automationCaps = meta.BytecodeAnalysis.DetectedCapabilities
                        .Where(c =>
                            c.CapabilityType == BytecodeCapabilityType.CrystalAutomation ||
                            c.CapabilityType == BytecodeCapabilityType.CombatAutomation ||
                            (!highTrustVerified && (c.CapabilityType == BytecodeCapabilityType.PacketManipulation || c.CapabilityType == BytecodeCapabilityType.InputSimulation)))
                        .Select(c => c.CapabilityType.ToString())
                        .Distinct()
                        .ToList();

                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "MOD-BYTECODE-AUTOMATION",
                        DetectionName = $"Automation Capabilities in Mod Bytecode: {modItem.Name}",
                        FindingTitle = $"Automation Capabilities in Mod Bytecode: {modItem.Name}",
                        Category = FindingCategory.ModIntegrity,
                        EvidenceCategory = EvidenceCategory.ModIntegrity,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.BytecodeStructure,
                        EvidenceState = EvidenceState.STRONG_INDICATOR,
                        SoftwareState = SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                        SoftwareStateDescription = "Mod archive contains constant pool bytecode references for automated combat, crystal placement, or packet manipulation.",
                        PolicyViolationScope = "NEEDS_REVIEW",
                        EvidenceSource = "StaticBytecodeAnalyzer",
                        MinecraftInstanceId = instanceId,
                        MinecraftInstanceName = instanceInfo.Name,
                        FilePath = jarPath,
                        FileSha256 = hashResult.Sha256,
                        FileSizeBytes = hashResult.FileSizeBytes,
                        IsInScanWindow = false,
                        Interpretation = $"Bytecode contains structural capabilities: {string.Join(", ", automationCaps)}.",
                        TechnicalExplanation = $"Static bytecode constant pool analysis identified capabilities: {string.Join(", ", automationCaps)}.",
                        WhyItMatters = "Mod contains automation or packet manipulation structures that may violate competitive server policies.",
                        AlternativeLegitimateExplanations = "Mod may use mixins or packet listeners for legitimate quality-of-life or diagnostic features.",
                        WhatIsProven = "Archive contains structural capability bytecode.",
                        WhatIsNotProven = "Does NOT prove in-game use without runtime session correlation.",
                        Limitations = "Structural bytecode capability does not establish in-game execution or toggling during matches.",
                        RecommendedReview = "Inspect method call sites and mixin injection targets."
                    });
                }

                EmitDeepModFindings(report, meta, verResult, modItem, instanceId, instanceInfo.Name, jarPath, hashResult, polEval.Policy.IsProhibited());
            }

            // Inspect concealed or disabled archives inside mods folders
            foreach (var (cPath, cInst, isRenamedMagic) in concealedModCandidates.DistinctBy(x => x.Path, StringComparer.OrdinalIgnoreCase))
            {
                ct.ThrowIfCancellationRequested();
                var cHash = await _hasher.ComputeHashesAsync(cPath, ct);
                var cMeta = await _archiveInspector.InspectModJarAsync(cPath, ct);
                string cName = Path.GetFileName(cPath);
                var cInstInfo = instanceById[cInst.InstanceId];

                if (isRenamedMagic)
                {
                    bool isDisguisedPe = BinaryMagicDetector.HasVerifiedPeHeader(cPath);
                    bool hasCheatSignals = !isDisguisedPe && cMeta.MatchedCheatSignatures.Count > 0;
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isDisguisedPe ? "FILE-DISGUISED-PAYLOAD" : "MOD-CONCEALED-IN-MODS",
                        DetectionName = isDisguisedPe
                            ? $"Disguised PE Executable/DLL in Mods Folder: {cName}"
                            : $"Disguised ZIP/JAR Archive in Mods Folder: {cName}",
                        FindingTitle = isDisguisedPe
                            ? $"Disguised PE Executable/DLL in Mods Folder: {cName}"
                            : $"Disguised ZIP/JAR Archive in Mods Folder: {cName}",
                        Category = FindingCategory.ModIntegrity,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = isDisguisedPe || hasCheatSignals ? FindingClassification.StrongIndicator : FindingClassification.Suspicious,
                        Severity = hasCheatSignals ? Severity.Critical : (isDisguisedPe ? Severity.High : Severity.Medium),
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.Heuristic,
                        EvidenceState = EvidenceState.STRONG_INDICATOR,
                        SoftwareState = hasCheatSignals ? SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities : SoftwareEvidenceState.SoftwareInstalled,
                        EvidenceSource = isDisguisedPe ? "BinaryMagicDetector" : "SafeArchiveInspector",
                        MinecraftInstanceId = cInst.InstanceId,
                        MinecraftInstanceName = cInstInfo.Name,
                        FilePath = cPath,
                        FileSha256 = cHash.Sha256,
                        FileSizeBytes = cHash.FileSizeBytes,
                        Interpretation = isDisguisedPe
                            ? $"File '{cName}' in mods directory is not a valid JAR but carries a verified Windows PE executable/DLL (MZ+PE) header."
                            : $"File '{cName}' in mods directory lacks a .jar extension but starts with ZIP/JAR magic bytes (PK).",
                        TechnicalExplanation = isDisguisedPe
                            ? $"A native Windows binary stored with a non-executable filename in '{cInst.ModsPath}' is anomalous."
                            : hasCheatSignals
                                ? $"Disguised archive '{cName}' contains known cheat signatures: {string.Join(", ", cMeta.MatchedCheatSignatures)}."
                                : $"File '{cName}' uses a disguised filename extension inside mods folder while structured as a valid ZIP archive.",
                        WhyItMatters = "Renaming archive or native binary extensions hides cheat mods or injectors from standard directory checks.",
                        AlternativeLegitimateExplanations = "Temporary download file or custom backup created manually.",
                        WhatIsProven = isDisguisedPe
                            ? "A valid Windows PE executable/DLL masquerading under another extension exists in the mods directory."
                            : "A ZIP/JAR archive with a non-JAR extension exists inside the mods directory.",
                        WhatIsNotProven = "Fabric/Forge only loads *.jar by default unless referenced via -Dfabric.addMods or an external injector.",
                        Limitations = "Requires JVM flag, loaded DLL, or process correlation to establish active loading.",
                        RecommendedReview = "Inspect binary contents and check running loaded DLLs / JVM arguments."
                    });
                }
                else if (cMeta.MatchedCheatSignatures.Count > 0 || (cMeta.BytecodeAnalysis?.HasAutomationCapabilities ?? false) || cMeta.EmbeddedExecutables.Count > 0 || cMeta.SecurityBehaviorFlags.Count > 0)
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "MOD-DISABLED-SUSPICIOUS",
                        DetectionName = $"Disabled/Zipped Archive with Suspicious Content in Mods Folder: {cName}",
                        FindingTitle = $"Disabled/Zipped Archive with Suspicious Content in Mods Folder: {cName}",
                        Category = FindingCategory.ModIntegrity,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = cMeta.MatchedCheatSignatures.Count > 0 ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = cMeta.MatchedCheatSignatures.Count > 0 ? Severity.Medium : Severity.Low,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.Medium,
                        DetectionMethod = DetectionMethod.BytecodeStructure,
                        EvidenceState = EvidenceState.STRONG_INDICATOR,
                        SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                        EvidenceSource = "SafeArchiveInspector",
                        MinecraftInstanceId = cInst.InstanceId,
                        MinecraftInstanceName = cInstInfo.Name,
                        FilePath = cPath,
                        FileSha256 = cHash.Sha256,
                        FileSizeBytes = cHash.FileSizeBytes,
                        Interpretation = $"Disabled/compressed archive '{cName}' inside mods directory contains suspicious indicators.",
                        TechnicalExplanation = $"Signatures: [{string.Join(", ", cMeta.MatchedCheatSignatures)}], EmbeddedExes: [{string.Join(", ", cMeta.EmbeddedExecutables)}], SecurityFlags: [{string.Join(", ", cMeta.SecurityBehaviorFlags)}].",
                        WhyItMatters = "Disabled mods (.jar.disabled) are inactive in standard launches unless re-enabled before/after a check.",
                        AlternativeLegitimateExplanations = "Old disabled mod kept in instance backup.",
                        WhatIsProven = "Disabled archive with flagged static indicators resides in mods folder.",
                        WhatIsNotProven = "Disabled archives are NOT loaded by default Fabric/Forge launchers unless renamed back to .jar or passed explicitly.",
                        Limitations = "Does not prove the disabled mod was active during gameplay.",
                        RecommendedReview = "Check file timestamps vs active Minecraft process launch time."
                    });
                }
            }

            // Lookalike check & Duplicate Mod ID check
            var lookalikeFindings = _lookalikeDetector.AnalyzeMods(modsWithVerification);
            foreach (var lookalike in lookalikeFindings)
            {
                bool isAuthentic = lookalike.RuleId.StartsWith("INFO-", StringComparison.OrdinalIgnoreCase) ||
                                   lookalike.RuleId.Equals("MOD-RENAMED-GENUINE", StringComparison.OrdinalIgnoreCase);
                bool isInformational = isAuthentic ||
                                       lookalike.Severity.Equals("Informational", StringComparison.OrdinalIgnoreCase);
                Severity mappedSeverity = isInformational
                    ? Severity.Informational
                    : lookalike.Severity.ToLowerInvariant() switch
                    {
                        "critical" => Severity.Critical,
                        "high" => Severity.High,
                        "medium" => Severity.Medium,
                        "low" => Severity.Low,
                        _ => Severity.Low
                    };
                FindingClassification mappedClass = isInformational
                    ? FindingClassification.Informational
                    : mappedSeverity == Severity.Critical
                        ? FindingClassification.StrongIndicator
                        : mappedSeverity >= Severity.High ? FindingClassification.Suspicious : FindingClassification.NeedsReview;

                report.Findings.Add(new FindingRecord
                {
                    RuleId = lookalike.RuleId,
                    DetectionName = lookalike.Title,
                    FindingTitle = lookalike.Title,
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = mappedClass,
                    Severity = mappedSeverity,
                    EvidenceStrength = isInformational ? EvidenceStrength.Weak : (mappedSeverity >= Severity.Medium ? EvidenceStrength.Moderate : EvidenceStrength.Weak),
                    Confidence = isAuthentic ? ConfidenceLevel.Certain : ConfidenceLevel.High,
                    DetectionMethod = isAuthentic ? DetectionMethod.HashMatch : DetectionMethod.MetadataRule,
                    EvidenceSource = lookalike.EvidenceSource,
                    MinecraftInstanceId = modJars.FirstOrDefault(x => x.Path.Equals(lookalike.FilePath, StringComparison.OrdinalIgnoreCase)).Instance?.InstanceId,
                    MinecraftInstanceName = modJars.FirstOrDefault(x => x.Path.Equals(lookalike.FilePath, StringComparison.OrdinalIgnoreCase)).Instance?.Name,
                    FilePath = lookalike.FilePath,
                    FileSha256 = lookalike.FileSha256,
                    IsInScanWindow = false,
                    Interpretation = lookalike.Explanation,
                    TechnicalExplanation = lookalike.Explanation,
                    WhyItMatters = isAuthentic
                        ? "Mod file was renamed by user, but cryptographic hash confirms exact authentic release."
                        : lookalike.RuleId.Equals("MOD-DUPLICATE-ID", StringComparison.OrdinalIgnoreCase)
                            ? "Duplicate mod IDs are typically leftover older mod versions after updating."
                            : "Potentially spoofed filename or duplicate mod ID masking custom or unlisted mod bytecode.",
                    AlternativeLegitimateExplanations = "User launcher sorting or local build numbering.",
                    Limitations = lookalike.Limitations,
                    RecommendedReview = "Verify official publisher repository and hashes."
                });
            }

            swMods.Stop();
            outcomes.Add(CollectionOutcome.Succeeded("ModInspection", modJars.Count, swMods.Elapsed));

            // Check instance libraries/ for unexpected fabric.mod.json/mods.toml/cheat classes & check log file tampering
            ScanInstanceLibrariesAndLogs(accessibleInstallations, report, ct);

            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-MOD-INVENTORY",
                CheckName = "Mod Inventory & Policy Audit",
                Source = "ModPolicyEngine",
                Status = CheckStatus.PASSED,
                Reason = $"Audited {report.ModInventory.Count} mod JARs against {activePolicy.Gamemode} ruleset."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("ModInspection", "Mod folder inspection was excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-MOD-INVENTORY",
                CheckName = "Mod Inventory & Policy Audit",
                Source = "ModPolicyEngine",
                Status = CheckStatus.SKIPPED,
                Reason = "Mod folder inspection was excluded from scan scope."
            });
        }

        // 3. Process & Runtime Modules (with JNA false positive mitigation)
        if (consent.InspectProcessesAndModules)
        {
            var swProc = Stopwatch.StartNew();
            update.CurrentCategory = "Process & Runtime Inspection";
            update.CurrentAction = "Auditing active javaw.exe processes, loaded modules, JVM flags, and handles...";
            update.PercentComplete = 60;
            progress?.Report(update);

            foreach (var envVar in ProcessScanner.ScanJavaEnvironmentVariables())
            {
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "PROC-JAVA-ENV-VAR",
                    DetectionName = $"Global Java Environment Override Set: {envVar.VariableName} ({envVar.Scope})",
                    FindingTitle = $"Global Java Environment Override Set: {envVar.VariableName} ({envVar.Scope})",
                    Category = FindingCategory.JvmEnvironment,
                    EvidenceCategory = EvidenceCategory.JvmEnvironment,
                    Classification = envVar.ContainsAgentOrOverride ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                    Severity = envVar.ContainsAgentOrOverride ? Severity.High : Severity.Low,
                    EvidenceStrength = envVar.ContainsAgentOrOverride ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                    ExecutionState = ExecutionEvidenceState.LaunchConfigurationReference,
                    EvidenceSource = $"Environment:{envVar.Scope}:{envVar.VariableName}",
                    Interpretation = $"Environment variable '{envVar.VariableName}' ({envVar.Scope}) injects global JVM options into every Java launch: {envVar.RedactedValue}",
                    TechnicalExplanation = $"Any JVM launched under this scope automatically inherits {envVar.VariableName}={envVar.RedactedValue}.",
                    WhyItMatters = "Attackers use _JAVA_OPTIONS or JAVA_TOOL_OPTIONS to silently attach Java agents without modifying launcher profiles.",
                    AlternativeLegitimateExplanations = "Developer JDK tuning, accessibility hooks, or corporate proxy flags.",
                    WhatIsProven = $"Environment variable {envVar.VariableName} is configured at {envVar.Scope} scope.",
                    WhatIsNotProven = "Does not independently prove the running Minecraft session loaded an unauthorized cheat.",
                    RecommendedReview = "Check whether any -javaagent/-agentpath path referenced in the variable exists on disk."
                });
            }

            var processes = preScannedProcesses ?? (_processScanner is ProcessScanner concreteProcessScanner
                ? concreteProcessScanner.ScanProcesses(inspectModules: true, inspectMemoryStrings: consent.InspectProcessMemoryStrings)
                : _processScanner.ScanProcesses(inspectModules: true));

            foreach (var pipe in ProcessScanner.ScanSuspiciousNamedPipes())
            {
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "PROC-CHEAT-NAMED-PIPE",
                    DetectionName = $"Suspicious Active Windows Named Pipe: {Path.GetFileName(pipe)}",
                    FindingTitle = $"Suspicious Active Windows Named Pipe: {Path.GetFileName(pipe)}",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.RunningProcess,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    SoftwareState = SoftwareEvidenceState.SoftwareActiveDuringSession,
                    EvidenceSource = "Windows:NamedPipes",
                    FilePath = pipe,
                    IsInScanWindow = true,
                    Interpretation = $"An active Windows IPC named pipe matching known cheat/injector token exists at '{pipe}'.",
                    AlternativeLegitimateExplanations = "Coincidental custom IPC service using similar substring.",
                    WhatIsProven = $"Named pipe '{pipe}' was open on Windows at scan time.",
                    WhatIsNotProven = "Pipe presence alone does not identify which process owns it without process/module correlation.",
                    RecommendedReview = "Check running processes and handles."
                });
            }

            ScanJvmCrashLogs(accessibleInstallations, report);
            ScanRotatedLogGzHistory(accessibleInstallations, report);

            var svcMemLimitations = new List<string>();
            var svcMemFindings = ServiceMemoryForensics.ScanLiveServices(svcMemLimitations);
            report.Findings.AddRange(svcMemFindings);
            foreach (var lim in svcMemLimitations)
            {
                if (!report.TechnicalLimitations.Contains(lim))
                    report.TechnicalLimitations.Add(lim);
            }

            foreach (var proc in processes)
            {
                report.RunningProcesses.Add(new ProcessTelemetryItem
                {
                    ProcessId = proc.ProcessId,
                    ProcessName = proc.ProcessName,
                    ExecutablePath = proc.ExecutablePath,
                    ImageSha256 = proc.ImageSha256,
                    ProcessInstanceId = proc.ProcessInstanceId,
                    ParentProcessId = proc.ParentProcessId,
                    ParentProcessName = proc.ParentProcessName,
                    SanitizedCommandLine = proc.RedactedCommandLine,
                    Architecture = proc.Architecture,
                    StartTime = proc.StartTime.HasValue ? new DateTimeOffset(proc.StartTime.Value) : null,
                    CollectionTimeUtc = proc.CollectionTimeUtc,
                    ModuleStatus = proc.ModuleEnumerationStatus,
                    ModuleStatusNote = proc.ModuleEnumerationNote,
                    AmbiguityReason = proc.AmbiguityReason
                });

                observations.Add(RawObservation.CreateProcessObservation(
                    "ProcessScanner",
                    proc.ProcessId,
                    proc.ProcessName,
                    proc.ExecutablePath ?? string.Empty,
                    proc.StartTime.HasValue ? new DateTimeOffset(proc.StartTime.Value) : null,
                    proc.RedactedCommandLine,
                    proc.ProcessInstanceId));

                if (proc.IsMacroScriptProcess)
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "PROC-MACRO-RUNTIME",
                        DetectionName = $"Running Macro / Script Host Targeting Input or Minecraft: {proc.ProcessName} (PID {proc.ProcessId})",
                        FindingTitle = $"Running Macro Script Host: {proc.ProcessName} (PID {proc.ProcessId})",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.RunningProcess,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.RuntimeObservation,
                        SoftwareState = SoftwareEvidenceState.SoftwareActiveDuringSession,
                        ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                        EvidenceSource = "ProcessScanner:WmiCommandLine",
                        FilePath = proc.ExecutablePath,
                        FileSha256 = proc.ImageSha256,
                        ProcessId = proc.ProcessId,
                        ProcessName = proc.ProcessName,
                        ProcessCommandLine = proc.RedactedCommandLine,
                        ObservedTimestamp = proc.StartTime.HasValue ? new DateTimeOffset(proc.StartTime.Value) : null,
                        IsInScanWindow = true,
                        Interpretation = $"{proc.MatchedMacroDetails}. Active scripting host was running at scan time with command line: {proc.RedactedCommandLine ?? proc.ProcessName}.",
                        AlternativeLegitimateExplanations = "Productivity hotkeys, accessibility scripts, or custom key remapping unrelated to gameplay automation.",
                        WhatIsProven = $"Process '{proc.ProcessName}' (PID {proc.ProcessId}) was executing with matching script/clicker command-line parameters.",
                        WhatIsNotProven = "Script runtime presence alone does not establish automated clicking or crystal macros during combat without inspecting the referenced script file.",
                        RecommendedReview = "Inspect the referenced .ahk / .lua / .vbs script file on disk."
                    });
                }

                if (proc.IsGameProcess)
                {
                    report.JavaRuntime.JavaExecutablePath = proc.ExecutablePath;
                    report.JavaRuntime.RawJvmArguments = proc.RedactedCommandLine;

                    foreach (var mod in proc.LoadedModules)
                    {
                        var modItem = new LoadedModuleItem
                        {
                            ProcessId = proc.ProcessId,
                            ProcessInstanceId = proc.ProcessInstanceId,
                            ModuleInstanceId = mod.ModuleInstanceId,
                            ModuleName = mod.ModuleName,
                            FilePath = mod.FilePath,
                            BaseAddressHex = mod.BaseAddressHex,
                            Sha256 = mod.Sha256,
                            FileSizeBytes = mod.FileSizeBytes,
                            CollectionTimeUtc = mod.CollectionTimeUtc,
                            LastWriteTimeUtc = mod.LastWriteTimeUtc,
                            IsSigned = mod.IsSigned,
                            IsTrustedSignature = mod.IsTrustedSignature,
                            SignerSubject = mod.SignerSubject,
                            TrustStatusExplanation = mod.TrustStatusExplanation,
                            EnumerationStatus = mod.ModuleEnumerationStatus,
                            EnumerationNote = mod.ModuleEnumerationNote,
                            IsInTempDirectory = mod.IsSuspiciousLocation,
                            IsRecognizedJavaNativeLibrary = mod.IsRecognizedJavaNativeLibrary,
                            ProvenanceAssessment = mod.ProvenanceAssessment
                        };
                        report.LoadedModules.Add(modItem);

                        observations.Add(new RawObservation
                        {
                            ObservationType = "ModuleObservation",
                            SourceCollector = "ProcessScanner",
                            SourceIdentity = "VirtualMemory_Module",
                            Provenance = "EnumProcessModulesEx",
                            TargetEntityId = mod.ModuleInstanceId ?? $"mod:{proc.ProcessInstanceId}:{mod.BaseAddressHex ?? "0x0"}:{mod.FileSizeBytes ?? 0}:{mod.Sha256 ?? "unknown"}",
                            Properties = new Dictionary<string, string>
                            {
                                ["ModuleName"] = mod.ModuleName,
                                ["FilePath"] = mod.FilePath,
                                ["ProcessId"] = proc.ProcessId.ToString(),
                                ["ProcessInstanceId"] = proc.ProcessInstanceId ?? string.Empty,
                                ["BaseAddressHex"] = mod.BaseAddressHex ?? "0x0",
                                ["ModuleEnumerationStatus"] = mod.ModuleEnumerationStatus.ToString(),
                                ["IsRecognizedJavaNativeLibrary"] = mod.IsRecognizedJavaNativeLibrary.ToString(),
                                ["ProvenanceAssessment"] = mod.ProvenanceAssessment
                            }
                        });

                        // 1. Unbacked executable memory regions (Reflective / manual-mapped PE or header-stripped native hook region)
                        if (mod.FilePath.StartsWith("<VirtualMemory:", StringComparison.OrdinalIgnoreCase))
                        {
                            bool hasStrippedHookToken = mod.ProvenanceAssessment.Contains("cheat token", StringComparison.OrdinalIgnoreCase) ||
                                                        mod.ProvenanceAssessment.Contains("JNI/JVMTI", StringComparison.OrdinalIgnoreCase);
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-MANUAL-MAPPED-PE",
                                DetectionName = mod.ModuleName.Contains("Manual Mapped", StringComparison.OrdinalIgnoreCase)
                                    ? $"Unbacked Manual-Mapped PE in {proc.ProcessName}: {mod.BaseAddressHex}"
                                    : $"Header-Stripped Native Hook Region in {proc.ProcessName}: {mod.BaseAddressHex}",
                                FindingTitle = mod.ModuleName.Contains("Manual Mapped", StringComparison.OrdinalIgnoreCase)
                                    ? $"Unbacked Manual-Mapped PE in {proc.ProcessName}: {mod.BaseAddressHex}"
                                    : $"Header-Stripped Native Hook Region in {proc.ProcessName}: {mod.BaseAddressHex}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Injected,
                                Classification = mod.ProvenanceAssessment.Contains("cheat token", StringComparison.OrdinalIgnoreCase)
                                    ? FindingClassification.StrongIndicator
                                    : FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                                ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                                SoftwareStateDescription = mod.ProvenanceAssessment,
                                EvidenceSource = "VirtualQueryEx+ReadProcessMemory",
                                FilePath = mod.FilePath,
                                FileSizeBytes = mod.FileSizeBytes,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                EvidenceClusterId = $"CLUSTER-MMAP-{mod.BaseAddressHex ?? "0x0"}",
                                Interpretation = $"Running {proc.ProcessName} (PID {proc.ProcessId}) contains private executable virtual memory region '{mod.BaseAddressHex}' ({mod.FileSizeBytes / 1024} KB): {mod.ProvenanceAssessment}",
                                TechnicalExplanation = "Standard signed DLLs and HotSpot JVM JIT code cache pages do not contain private MZ headers or JNI/MinHook import/export stubs in unbacked executable allocations.",
                                WhyItMatters = "Reflective DLL injectors and ghost clients map native code manually via VirtualAllocEx/WriteProcessMemory to bypass EnumProcessModules and GetModuleHandle.",
                                AlternativeLegitimateExplanations = hasStrippedHookToken
                                    ? "Rare custom native profiler/JIT instrumentation."
                                    : "Rare custom native overlay allocating executable buffers with MZ signatures.",
                                WhatIsProven = $"Unbacked private executable allocation was observed inside PID {proc.ProcessId} at {mod.BaseAddressHex}.",
                                WhatIsNotProven = "Does not establish which client features were toggled during a match without symbol/file corroboration.",
                                RecommendedReview = "Correlate base address, external handle accessors, and staging PE binaries."
                            });
                        }
                        // 2. Loaded non-system, non-JVM, unsigned DLL exhibiting JNI/JVMTI attach or native hook indicators
                        else if ((mod.MatchedPeCheatStrings.Count > 0 || mod.JvmAttachOrHookImports.Count > 0 || mod.NativeHookStrings.Count > 0) &&
                                 !mod.IsStandardSystemModule && !mod.IsJavaRuntimeModule && !mod.IsTrustedSignature && !mod.IsRecognizedJavaNativeLibrary)
                        {
                            var indicatorParts = new List<string>();
                            if (mod.MatchedPeCheatStrings.Count > 0)
                                indicatorParts.Add($"cheat tokens [{string.Join(", ", mod.MatchedPeCheatStrings)}]");
                            if (mod.JvmAttachOrHookImports.Count > 0)
                                indicatorParts.Add($"JVM/JVMTI imports [{string.Join(", ", mod.JvmAttachOrHookImports)}]");
                            if (mod.NativeHookStrings.Count > 0)
                                indicatorParts.Add($"native hook strings [{string.Join(", ", mod.NativeHookStrings)}]");

                            bool hasCheatTokens = mod.MatchedPeCheatStrings.Count > 0;
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-INJECTED-JNI-DLL",
                                DetectionName = hasCheatTokens
                                    ? $"Cheat-Linked Unsigned DLL Loaded in {proc.ProcessName}: {mod.ModuleName}"
                                    : $"Unsigned JNI/Hook DLL Loaded in {proc.ProcessName}: {mod.ModuleName}",
                                FindingTitle = hasCheatTokens
                                    ? $"Cheat-Linked Unsigned DLL Loaded in {proc.ProcessName}: {mod.ModuleName}"
                                    : $"Unsigned JNI/Hook DLL Loaded in {proc.ProcessName}: {mod.ModuleName}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Injected,
                                Classification = hasCheatTokens ? FindingClassification.StrongIndicator : FindingClassification.Suspicious,
                                Severity = hasCheatTokens ? Severity.Critical : Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                                ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                                SoftwareStateDescription = $"Unsigned non-runtime DLL loaded into javaw.exe with {string.Join("; ", indicatorParts)}.",
                                EvidenceSource = "ProcessModules+PeBinaryAnalyzer",
                                FilePath = mod.FilePath,
                                FileSha256 = mod.Sha256,
                                FileSizeBytes = mod.FileSizeBytes,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                EvidenceClusterId = "CLUSTER-MOD-" + mod.ModuleName.ToLowerInvariant(),
                                Interpretation = $"Running {proc.ProcessName} (PID {proc.ProcessId}) has loaded unsigned non-JVM module '{mod.ModuleName}' containing {string.Join("; ", indicatorParts)}.",
                                TechnicalExplanation = "Injectable clients commonly load an unsigned native C++ DLL into javaw.exe via LoadLibrary/VirtualAllocEx and call JNI_GetCreatedJavaVMs or JVMTI RedefineClasses/RetransformClasses + OpenGL wglSwapBuffers/MinHook.",
                                WhyItMatters = "JNI/JVMTI hook APIs allow native DLLs to transform live Minecraft bytecode and render in-game ImGui overlays completely outside the mods/ directory.",
                                AlternativeLegitimateExplanations = "Custom unsigned native overlay, graphics hook, or local developer native mod agent.",
                                WhatIsProven = $"Unsigned DLL '{mod.FilePath}' (SHA-256: {mod.Sha256 ?? "unavailable"}) was mapped in PID {proc.ProcessId} and exposes listed JNI/hook/cheat markers.",
                                WhatIsNotProven = "Does not establish specific match timestamps unless correlated with gameplay logs or config remnants.",
                                RecommendedReview = "Inspect DLL file provenance (:Zone.Identifier, Prefetch/Downloads) and reverse-engineer exports if unrecognized."
                            });
                        }
                        // 3. Suspicious temp DLLs that are NOT legitimate Java native libraries
                        else if (mod.IsSuspiciousLocation && !mod.IsRecognizedJavaNativeLibrary && !mod.IsSigned)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-SUSP-TEMP-MODULE",
                                DetectionName = $"Unsigned Temporary DLL Loaded into javaw.exe: {mod.ModuleName}",
                                FindingTitle = $"Unsigned Temporary DLL Loaded into javaw.exe: {mod.ModuleName}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.LoadedModule,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.Medium,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                                SoftwareStateDescription = "Unsigned DLL mapped into javaw.exe address space from temporary directory.",
                                EvidenceSource = "ProcessMemoryMetadata",
                                FilePath = mod.FilePath,
                                FileSha256 = mod.Sha256,
                                FileSizeBytes = mod.FileSizeBytes,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                EvidenceClusterId = "CLUSTER-MOD-" + mod.ModuleName.ToLowerInvariant(),
                                Interpretation = $"Process PID {proc.ProcessId} (javaw.exe) has loaded module '{mod.ModuleName}' from temporary directory without Java native library provenance.",
                                TechnicalExplanation = $"Process PID {proc.ProcessId} (javaw.exe) has loaded module '{mod.FilePath}' from a temporary directory without Java native library provenance (JNA/LWJGL).",
                                WhyItMatters = "Screenshare bypasses and injected cheat DLLs commonly load from temporary directories.",
                                AlternativeLegitimateExplanations = "Custom third-party screen recorder, Discord overlay, or graphics driver hook.",
                                WhatIsProven = "Module was mapped into javaw.exe process memory.",
                                WhatIsNotProven = "Does not prove malicious intent without reverse-engineering module exports.",
                                Limitations = "Module mapping indicates memory presence, but does not prove malicious intent or packet modification without reverse engineering.",
                                RecommendedReview = "Examine module export table, digital signature, and parent process."
                            });
                        }
                        // 4. Other unsigned non-runtime DLL outside Windows / Program Files / Java Runtime
                        else if (!mod.IsStandardSystemModule && !mod.IsJavaRuntimeModule && !mod.IsTrustedSignature &&
                                 !mod.IsRecognizedJavaNativeLibrary && !mod.IsSuspiciousLocation)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-UNSIGNED-NONRUNTIME-DLL",
                                DetectionName = $"Unsigned Non-Runtime DLL Loaded into javaw.exe: {mod.ModuleName}",
                                FindingTitle = $"Unsigned Non-Runtime DLL Loaded into javaw.exe: {mod.ModuleName}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.LoadedModule,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                                ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                                SoftwareStateDescription = "Unsigned DLL loaded outside Windows, Program Files, and Java Runtime directories.",
                                EvidenceSource = "ProcessModules+Authenticode",
                                FilePath = mod.FilePath,
                                FileSha256 = mod.Sha256,
                                FileSizeBytes = mod.FileSizeBytes,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                EvidenceClusterId = "CLUSTER-MOD-" + mod.ModuleName.ToLowerInvariant(),
                                Interpretation = $"Unsigned non-system DLL '{mod.ModuleName}' is loaded into running javaw.exe (PID {proc.ProcessId}) from '{mod.FilePath}'.",
                                TechnicalExplanation = "Module is unsigned and does not belong to standard Windows system DLLs, Program Files components, the active Java runtime, or recognized LWJGL/JNA natives.",
                                AlternativeLegitimateExplanations = "Unsigned third-party FPS/shader helper library or user-installed native dependency.",
                                WhatIsProven = $"Unsigned DLL '{mod.FilePath}' was loaded in PID {proc.ProcessId} at scan time.",
                                WhatIsNotProven = "Does not prove injection or cheating without corroborating symbols or agent parameters.",
                                RecommendedReview = "Verify why this unsigned DLL was loaded from outside standard runtime folders."
                            });
                        }
                    }

                    // Audit JVM -javaagent arguments
                    foreach (var agent in proc.JavaAgents)
                    {
                        var agentSig = CheatDetectionDatabase.MatchFileName(Path.GetFileName(agent));
                        bool isTemp = agent.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                                      agent.Contains(@"/temp/", StringComparison.OrdinalIgnoreCase);
                        bool agentExists = File.Exists(agent);
                        bool agentContentVerified = false;
                        string agentHash = string.Empty;

                        if (agentExists)
                        {
                            try
                            {
                                using var stream = new FileStream(agent, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                                agentHash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(stream)).ToLowerInvariant();

                                using var zip = System.IO.Compression.ZipFile.OpenRead(agent);
                                foreach (var entry in zip.Entries)
                                {
                                    if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase) &&
                                        CheatDetectionDatabase.MatchClassOrPackage(entry.FullName) != null)
                                    {
                                        agentContentVerified = true;
                                        break;
                                    }
                                }
                            }
                            catch { /* Inaccessible file */ }
                        }

                        if (agentSig != null)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-CHEAT-JAVA-AGENT",
                                DetectionName = agentContentVerified
                                    ? $"Verified Cheat Java Agent Attached: {agentSig.Name}"
                                    : $"Java Agent Launch Parameter References Cheat Name: {agentSig.Name}",
                                FindingTitle = agentContentVerified
                                    ? $"Verified Cheat Java Agent Attached: {agentSig.Name}"
                                    : $"Java Agent Launch Parameter References Cheat Name: {agentSig.Name}",
                                Category = FindingCategory.JvmEnvironment,
                                EvidenceCategory = agentContentVerified ? EvidenceCategory.Injected : EvidenceCategory.JvmEnvironment,
                                Classification = agentContentVerified ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                                Severity = agentContentVerified ? Severity.Critical : Severity.High,
                                EvidenceStrength = agentContentVerified ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                                Confidence = agentContentVerified ? ConfidenceLevel.Certain : ConfidenceLevel.Medium,
                                DetectionMethod = agentContentVerified ? DetectionMethod.BytecodeStructure : DetectionMethod.MetadataRule,
                                SoftwareState = agentContentVerified ? SoftwareEvidenceState.SoftwareInteractingWithMinecraft : SoftwareEvidenceState.SoftwarePresent,
                                ExecutionState = agentContentVerified ? ExecutionEvidenceState.MinecraftProcessAssociation : ExecutionEvidenceState.LaunchConfigurationReference,
                                SoftwareStateDescription = agentContentVerified
                                    ? $"Java Agent containing verified cheat bytecode '{agentSig.Name}' passed via -javaagent to javaw.exe."
                                    : $"Java Agent parameter matching known cheat filename '{agentSig.Name}' passed to javaw.exe. " + (agentExists ? "Agent content was not confirmed as cheat." : "Agent file was not found on disk."),
                                EvidenceSource = "JvmArguments",
                                FilePath = agent,
                                FileSha256 = agentHash,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = agentContentVerified,
                                EvidenceClusterId = "CLUSTER-AGENT-" + agentSig.Name.ToLowerInvariant().Replace(" ", "-"),
                                Interpretation = agentContentVerified
                                    ? $"A verified cheat Java Agent was attached to the running Minecraft JVM (PID {proc.ProcessId})."
                                    : $"Process PID {proc.ProcessId} launch arguments contain -javaagent parameter '{agent}'. File content was not verified as cheat bytecode.",
                                TechnicalExplanation = $"Command line arguments for javaw.exe (PID {proc.ProcessId}) include -javaagent targeting '{agent}'. " +
                                    (agentExists ? $"Agent file exists on disk (SHA-256: {agentHash})." : "Agent file does not exist on disk at specified path."),
                                WhyItMatters = "Java agents possess full bytecode instrumentation capabilities to intercept and modify game classes at runtime.",
                                AlternativeLegitimateExplanations = "Custom launcher or diagnostic tool using test filename.",
                                WhatIsProven = $"Process PID {proc.ProcessId} was launched with -javaagent argument '{agent}'.",
                                WhatIsNotProven = agentContentVerified
                                    ? "Does not prove individual features were toggled during a specific match moment."
                                    : "Does not prove the agent file exists, contained functional cheat code, or successfully instrumented classes.",
                                Limitations = "JVM argument proves parameter was passed at process startup. Without verified bytecode, malicious intent is not confirmed.",
                                RecommendedReview = "Review launcher profile configuration and parent process."
                            });
                        }
                        else if (isTemp)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-SUSP-JAVA-AGENT",
                                DetectionName = $"Unverified Java Agent Loaded from Temp: {Path.GetFileName(agent)}",
                                FindingTitle = $"Unverified Java Agent Loaded from Temp: {Path.GetFileName(agent)}",
                                Category = FindingCategory.JvmEnvironment,
                                EvidenceCategory = EvidenceCategory.JvmEnvironment,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.Medium,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                                ExecutionState = ExecutionEvidenceState.LaunchConfigurationReference,
                                SoftwareStateDescription = "Java Agent referenced from temporary directory in launch arguments.",
                                EvidenceSource = "JvmArguments",
                                FilePath = agent,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                EvidenceClusterId = "CLUSTER-AGENT-" + Path.GetFileNameWithoutExtension(agent).ToLowerInvariant(),
                                Interpretation = $"Unverified Java Agent '{Path.GetFileName(agent)}' loaded from temporary directory into javaw.exe.",
                                TechnicalExplanation = $"Process PID {proc.ProcessId} (javaw.exe) was launched with -javaagent targeting temporary path '{agent}'.",
                                WhyItMatters = "Attackers frequently stage bytecode modification agents in %TEMP% to evade static mod folder scanning.",
                                AlternativeLegitimateExplanations = "Custom launcher or diagnostic profiler agent.",
                                WhatIsProven = "Java Agent was attached to the active game process.",
                                WhatIsNotProven = "Intent requires bytecode decompilation of the agent JAR.",
                                Limitations = "Detects argument attachment; requires archive inspection.",
                                RecommendedReview = "Inspect agent archive bytecode and manifest."
                            });
                        }
                    }

                    // Audit native JVM agents (-agentpath / -agentlib / jdwp)
                    foreach (var nativeAgent in proc.NativeAgents)
                    {
                        bool isJdwp = proc.HasDebugAgent &&
                                      (nativeAgent.Contains("jdwp", StringComparison.OrdinalIgnoreCase) ||
                                       nativeAgent.Contains("Xrunjdwp", StringComparison.OrdinalIgnoreCase));
                        string? diskPath = File.Exists(nativeAgent) ? nativeAgent : null;
                        string diskHash = string.Empty;
                        bool signed = false;
                        if (diskPath != null)
                        {
                            try { diskHash = (await _hasher.ComputeHashesAsync(diskPath, ct)).Sha256 ?? string.Empty; } catch { }
                            try { signed = AuthenticodeTrustValidator.VerifyFileTrust(diskPath).IsTrusted; } catch { }
                        }

                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = isJdwp ? "PROC-JDWP-DEBUG-AGENT" : "PROC-NATIVE-JAVA-AGENT",
                            DetectionName = isJdwp
                                ? "JVM Debug Protocol Agent Attached (-agentlib:jdwp)"
                                : $"Native JVM Instrumentation Agent Attached: {Path.GetFileName(nativeAgent)}",
                            FindingTitle = isJdwp
                                ? "JVM Debug Protocol Agent Attached (-agentlib:jdwp)"
                                : $"Native JVM Instrumentation Agent Attached: {Path.GetFileName(nativeAgent)}",
                            Category = FindingCategory.JvmEnvironment,
                            EvidenceCategory = EvidenceCategory.JvmEnvironment,
                            Classification = signed ? FindingClassification.NeedsReview : FindingClassification.Suspicious,
                            Severity = signed ? Severity.Low : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.LaunchConfigurationReference,
                            EvidenceSource = "JvmArguments",
                            FilePath = diskPath ?? nativeAgent,
                            FileSha256 = diskHash,
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = isJdwp
                                ? $"Running Minecraft JVM (PID {proc.ProcessId}) was launched with Java Debug Wire Protocol enabled ({nativeAgent})."
                                : $"Running Minecraft JVM (PID {proc.ProcessId}) includes native agent parameter '{nativeAgent}'.",
                            TechnicalExplanation = "Native JVMTI agents and JDWP debuggers can inspect, redefine, or hotswap live loaded Java classes at runtime.",
                            AlternativeLegitimateExplanations = "Local mod development/debugging session or commercial profiler (YourKit, JProfiler).",
                            WhatIsProven = $"Active process PID {proc.ProcessId} command line includes native agent '{nativeAgent}'.",
                            WhatIsNotProven = "Does not prove unauthorized class modification without bytecode/module verification.",
                            RecommendedReview = "Verify why debugging or native instrumentation is enabled during gameplay."
                        });
                    }

                    // Audit -Xbootclasspath / --patch-module overrides
                    foreach (var bootOverride in proc.BootClasspathOverrides)
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-BOOTCLASSPATH-OVERRIDE",
                            DetectionName = $"JVM Boot Classpath / Module Override: {Path.GetFileName(bootOverride)}",
                            FindingTitle = $"JVM Boot Classpath / Module Override: {Path.GetFileName(bootOverride)}",
                            Category = FindingCategory.JvmEnvironment,
                            EvidenceCategory = EvidenceCategory.JvmEnvironment,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.LaunchConfigurationReference,
                            EvidenceSource = "JvmArguments",
                            FilePath = bootOverride,
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"Process PID {proc.ProcessId} uses -Xbootclasspath or --patch-module targeting '{bootOverride}'.",
                            TechnicalExplanation = "Boot classpath overrides prepend custom classes/archives ahead of standard JVM or game modules.",
                            AlternativeLegitimateExplanations = "Custom Java runtime compatibility fix.",
                            WhatIsProven = "Override flag is present in JVM launch parameters.",
                            WhatIsNotProven = "Does not independently prove prohibited gameplay features.",
                            RecommendedReview = "Inspect the referenced override JAR or directory."
                        });
                    }

                    // Audit -Djdk.attach.allowAttachSelf=true
                    if (proc.AllowsSelfAttach)
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-ALLOW-ATTACH-SELF",
                            DetectionName = "JVM Self-Attach Flag Enabled (-Djdk.attach.allowAttachSelf=true)",
                            FindingTitle = "JVM Self-Attach Flag Enabled (-Djdk.attach.allowAttachSelf=true)",
                            Category = FindingCategory.JvmEnvironment,
                            EvidenceCategory = EvidenceCategory.JvmEnvironment,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Low,
                            EvidenceStrength = EvidenceStrength.Weak,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            EvidenceSource = "JvmArguments",
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"Process PID {proc.ProcessId} permits self-attachment via JDK Attach API.",
                            TechnicalExplanation = "Allowing self-attach enables loaded code to connect via VirtualMachine.attach to its own JVM.",
                            AlternativeLegitimateExplanations = "Used legitimately by some telemetry mods, MixinExtras/diagnostics, or hot-reload helpers.",
                            WhatIsProven = "Flag is present on the running JVM command line.",
                            WhatIsNotProven = "Self-attach flag alone is NOT proof of cheating.",
                            RecommendedReview = "Correlate with MOD-SECURITY-PRIMITIVE Attach API warnings."
                        });
                    }

                    // Audit external mod injection flags (-Dfabric.addMods / -Dloader.addMods / gameJarPath)
                    foreach (var addModEntry in proc.AdditionalModsPaths)
                    {
                        int eqIdx = addModEntry.IndexOf('=');
                        string flagKey = eqIdx > 0 ? addModEntry[..eqIdx] : "addMods";
                        string targetPath = eqIdx > 0 ? addModEntry[(eqIdx + 1)..] : addModEntry;
                        var candidateJars = new List<string>();
                        if (File.Exists(targetPath) && targetPath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                            candidateJars.Add(targetPath);
                        else if (Directory.Exists(targetPath))
                        {
                            try { candidateJars.AddRange(Directory.GetFiles(targetPath, "*.jar", SearchOption.TopDirectoryOnly)); } catch { }
                        }

                        if (candidateJars.Count == 0)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-EXTERNAL-ADDMODS",
                                DetectionName = $"External Mod Path Argument ({flagKey}): {Path.GetFileName(targetPath)}",
                                FindingTitle = $"External Mod Path Argument ({flagKey}): {Path.GetFileName(targetPath)}",
                                Category = FindingCategory.JvmEnvironment,
                                EvidenceCategory = EvidenceCategory.JvmEnvironment,
                                Classification = FindingClassification.NeedsReview,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                EvidenceSource = "JvmArguments",
                                FilePath = targetPath,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                Interpretation = $"JVM was instructed via -D{flagKey} to load mod artifact '{targetPath}' outside normal mods/ folder.",
                                AlternativeLegitimateExplanations = "Modrinth/Prism/development environment staging external dependency paths.",
                                WhatIsProven = $"-D{flagKey} parameter was supplied to PID {proc.ProcessId}.",
                                WhatIsNotProven = "Target path could not be parsed as an existing JAR on disk.",
                                RecommendedReview = "Locate and inspect the referenced path."
                            });
                        }
                        else
                        {
                            foreach (var extJar in candidateJars)
                            {
                                var extHash = await _hasher.ComputeHashesAsync(extJar, ct);
                                var extMeta = await _archiveInspector.InspectModJarAsync(extJar, ct);
                                bool isCheat = extMeta.MatchedCheatSignatures.Count > 0 || CheatDetectionDatabase.MatchFileName(Path.GetFileName(extJar)) != null;
                                bool hasAuto = extMeta.BytecodeAnalysis?.HasAutomationCapabilities ?? false;

                                report.Findings.Add(new FindingRecord
                                {
                                    RuleId = isCheat ? "PROC-EXTERNAL-ADDMODS-CHEAT" : "PROC-EXTERNAL-ADDMODS",
                                    DetectionName = isCheat
                                        ? $"Cheat Mod Loaded via -D{flagKey}: {Path.GetFileName(extJar)}"
                                        : $"External Mod Loaded via -D{flagKey}: {Path.GetFileName(extJar)}",
                                    FindingTitle = isCheat
                                        ? $"Cheat Mod Loaded via -D{flagKey}: {Path.GetFileName(extJar)}"
                                        : $"External Mod Loaded via -D{flagKey}: {Path.GetFileName(extJar)}",
                                    Category = FindingCategory.JvmEnvironment,
                                    EvidenceCategory = isCheat ? EvidenceCategory.Injected : EvidenceCategory.JvmEnvironment,
                                    Classification = isCheat ? FindingClassification.ConfirmedCheatArtifact : (hasAuto ? FindingClassification.Suspicious : FindingClassification.NeedsReview),
                                    Severity = isCheat ? Severity.Critical : (hasAuto ? Severity.High : Severity.Medium),
                                    EvidenceStrength = EvidenceStrength.Strong,
                                    Confidence = ConfidenceLevel.Certain,
                                    DetectionMethod = isCheat ? DetectionMethod.BytecodeStructure : DetectionMethod.RuntimeObservation,
                                    SoftwareState = isCheat ? SoftwareEvidenceState.SoftwareInteractingWithMinecraft : SoftwareEvidenceState.SoftwareInstalled,
                                    ExecutionState = isCheat ? ExecutionEvidenceState.MinecraftProcessAssociation : ExecutionEvidenceState.LaunchConfigurationReference,
                                    EvidenceSource = "JvmArguments",
                                    FilePath = extJar,
                                    FileSha256 = extHash.Sha256,
                                    FileSizeBytes = extHash.FileSizeBytes,
                                    ProcessId = proc.ProcessId,
                                    ProcessName = proc.ProcessName,
                                    IsInScanWindow = true,
                                    Interpretation = $"Running game JVM PID {proc.ProcessId} references external JAR '{extJar}' via -D{flagKey}.",
                                    TechnicalExplanation = isCheat
                                        ? $"Matched cheat indicators: {string.Join(", ", extMeta.MatchedCheatSignatures)}."
                                        : $"External JAR inspected ({extMeta.BytecodeAnalysis?.TotalClassesAnalyzed ?? 0} classes, {extMeta.SecurityBehaviorFlags.Count} security flags).",
                                    AlternativeLegitimateExplanations = "Custom launcher profile loading shared library/dependency JAR outside instance folder.",
                                    WhatIsProven = $"External JAR '{extJar}' is referenced by -D{flagKey} on active Minecraft process PID {proc.ProcessId}.",
                                    WhatIsNotProven = isCheat ? "Specific match timestamps of feature activation." : "Requires manual review if not an approved dependency.",
                                    RecommendedReview = "Inspect external JAR and verify why -D" + flagKey + " was configured."
                                });
                            }
                        }
                    }

                    // Audit unexpected open file handles held by running javaw.exe (JARs outside mods/libraries/JRE, or unusual Temp DLLs)
                    foreach (var handlePath in proc.OpenHandleJarPaths)
                    {
                        bool isJar = handlePath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase);
                        bool isStandardLocation =
                            handlePath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ||
                            handlePath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\libraries\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\versions\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\assets\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\runtime\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\.fabric\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\.quilt\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.Contains(@"\.mixin.out\", StringComparison.OrdinalIgnoreCase) ||
                            handlePath.EndsWith("sklauncher-fx.jar", StringComparison.OrdinalIgnoreCase);

                        if (isStandardLocation) continue;
                        if (!isJar && !handlePath.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase)) continue;

                        if (isJar && File.Exists(handlePath))
                        {
                            var hHash = await _hasher.ComputeHashesAsync(handlePath, ct);
                            var hMeta = await _archiveInspector.InspectModJarAsync(handlePath, ct);
                            bool isCheat = hMeta.MatchedCheatSignatures.Count > 0 || CheatDetectionDatabase.MatchFileName(Path.GetFileName(handlePath)) != null;
                            bool isBehavioralFlag = hMeta.EmbeddedExecutables.Count > 0 ||
                                hMeta.BytecodeAnalysis.SecurityFlags.Any(f => f.Contains("Behavioral combat/evasion", StringComparison.OrdinalIgnoreCase));

                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = isCheat ? "PROC-OPEN-HANDLE-CHEAT-JAR" : isBehavioralFlag ? "PROC-OPEN-HANDLE-BEHAVIORAL-JAR" : "PROC-OPEN-HANDLE-JAR",
                                DetectionName = isCheat
                                    ? $"Cheat JAR Held Open by Running Minecraft JVM: {Path.GetFileName(handlePath)}"
                                    : isBehavioralFlag
                                        ? $"Suspicious Custom JAR Held Open Outside mods/: {Path.GetFileName(handlePath)}"
                                        : $"Non-Standard Open JAR Handle in Minecraft JVM: {Path.GetFileName(handlePath)}",
                                FindingTitle = isCheat
                                    ? $"Cheat JAR Held Open by Running Minecraft JVM: {Path.GetFileName(handlePath)}"
                                    : isBehavioralFlag
                                        ? $"Suspicious Open JAR Outside mods/: {Path.GetFileName(handlePath)}"
                                        : $"Non-Standard Open JAR Handle in Minecraft JVM: {Path.GetFileName(handlePath)}",
                                Category = FindingCategory.JvmEnvironment,
                                EvidenceCategory = (isCheat || isBehavioralFlag) ? EvidenceCategory.Injected : EvidenceCategory.RunningProcess,
                                Classification = isCheat ? FindingClassification.ConfirmedCheatArtifact : isBehavioralFlag ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                                Severity = isCheat ? Severity.Critical : isBehavioralFlag ? Severity.High : Severity.Low,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.High,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                                ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                                EvidenceSource = "NtQuerySystemInformation:FileHandles",
                                FilePath = handlePath,
                                FileSha256 = hHash.Sha256,
                                FileSizeBytes = hHash.FileSizeBytes,
                                ProcessId = proc.ProcessId,
                                ProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                Interpretation = $"Active Minecraft JVM (PID {proc.ProcessId}) currently holds an open kernel file handle to JAR '{handlePath}' outside standard mods/libraries directories.",
                                TechnicalExplanation = "Kernel handle table observation shows this non-standard archive is open inside the live game process.",
                                AlternativeLegitimateExplanations = "Custom resource pack converter, mod dependency cache, or Java runtime library in custom JDK path.",
                                WhatIsProven = $"OS handle table proves PID {proc.ProcessId} had an open file handle to '{handlePath}' during scan.",
                                WhatIsNotProven = isCheat ? "Exact in-match activation timestamp." : "Does not prove cheating without signature/bytecode confirmation.",
                                RecommendedReview = "Inspect why this external JAR was held open by javaw.exe."
                            });
                        }
                    }

                    // Emit bounded read-only memory cheat-string findings (with latest.log chat/nickname anti-FP cross-check)
                    if (proc.MemoryCheatStringHits.Count > 0)
                    {
                        var extraLogs = accessibleInstallations
                            .Where(a => !string.IsNullOrEmpty(a.LogsPath))
                            .Select(a => Path.Combine(a.LogsPath!, "latest.log"));
                        ProcessScanner.CrossCheckMemoryHitsAgainstLatestLogs(proc, extraLogs);

                        bool allMatchedInChat = proc.ChatFilteredMemoryHits.Count > 0 &&
                            proc.MemoryCheatStringHits.All(hit => proc.ChatFilteredMemoryHits.Any(cf => hit.Contains($"'{cf}'", StringComparison.OrdinalIgnoreCase)));

                        var matchedClients = new List<string>();
                        if (!allMatchedInChat)
                        {
                            foreach (var hit in proc.MemoryCheatStringHits)
                            {
                                int q1 = hit.IndexOf('\'');
                                int q2 = q1 >= 0 ? hit.IndexOf('\'', q1 + 1) : -1;
                                if (q1 < 0 || q2 <= q1 + 1) continue;
                                string tok = hit[(q1 + 1)..q2];
                                var sig = CheatDetectionDatabase.MatchClassOrPackage(tok);
                                string? matchedName = sig?.Name;
                                if (matchedName == null && CheatDetectionDatabase.IsKnownCheatDomain(tok, out var domCheat))
                                    matchedName = domCheat;
                                if (!string.IsNullOrWhiteSpace(matchedName) && !matchedClients.Contains(matchedName, StringComparer.OrdinalIgnoreCase))
                                    matchedClients.Add(matchedName);
                            }
                        }

                        bool hasStrongClientPackageMatch = !allMatchedInChat && matchedClients.Count > 0;
                        string chatNote = proc.ChatFilteredMemoryHits.Count > 0
                            ? $" CHAT-CONTEXT WARNING: Indicator(s) [{string.Join(", ", proc.ChatFilteredMemoryHits)}] ALSO appeared in latest.log [CHAT]/player lines (likely chat or nickname bait)."
                            : string.Empty;

                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-MEMORY-CHEAT-STRING",
                            DetectionName = allMatchedInChat
                                ? $"Memory String Matches Also Found in Chat Logs ({proc.MemoryCheatStringHits.Count})"
                                : hasStrongClientPackageMatch
                                    ? $"Active Game Memory Matches {string.Join(", ", matchedClients)} Indicators ({proc.MemoryCheatStringHits.Count})"
                                    : $"Cheat Signature Strings Observed in Game Memory ({proc.MemoryCheatStringHits.Count})",
                            FindingTitle = allMatchedInChat
                                ? $"Memory String Matches Also Found in Chat Logs ({proc.MemoryCheatStringHits.Count})"
                                : hasStrongClientPackageMatch
                                    ? $"Active Game Memory Matches {string.Join(", ", matchedClients)} Indicators ({proc.MemoryCheatStringHits.Count})"
                                    : $"Cheat Signature Strings Observed in Game Memory ({proc.MemoryCheatStringHits.Count})",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.RunningProcess,
                            Classification = allMatchedInChat
                                ? FindingClassification.NeedsReview
                                : (hasStrongClientPackageMatch ? FindingClassification.StrongIndicator : FindingClassification.Suspicious),
                            Severity = allMatchedInChat
                                ? Severity.Low
                                : (hasStrongClientPackageMatch ? Severity.High : Severity.Medium),
                            EvidenceStrength = hasStrongClientPackageMatch ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                            Confidence = hasStrongClientPackageMatch ? ConfidenceLevel.Medium : ConfidenceLevel.Low,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            EvidenceSource = "ProcessMemoryStrings",
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"Read-only memory scan of PID {proc.ProcessId} observed high-specificity keyword(s): {string.Join("; ", proc.MemoryCheatStringHits.Take(10))}.{chatNote}",
                            TechnicalExplanation = $"Scan note: {proc.MemoryStringScanNote ?? "Completed"}. Matches found across private/mapped readable memory pages.",
                            WhyItMatters = "High-specificity strings can indicate loaded client classes or uncleaned runtime allocations.",
                            AlternativeLegitimateExplanations = "In-game chat messages, server scoreboard/MOTD warnings, replay/screen-share plugins, or loaded anti-cheat telemetry can leave matching words in JVM heap memory.",
                            WhatIsProven = $"Specific ASCII/UTF-16 strings existed in readable private/mapped memory of PID {proc.ProcessId} at scan time.",
                            WhatIsNotProven = "String presence in JVM RAM does NOT independently prove injected cheat code or gameplay execution.",
                            Limitations = "Bounded read-only string scan; requires disk/module/agent corroboration before any policy action.",
                            RecommendedReview = "Correlate matched strings with installed mods, Java agents, loaded DLLs, and chat logs."
                        });

                        // Corroborate: Confirmed cheat mod in the EXACT active --gameDir/mods + its package markers in that SAME live PID memory
                        if (hasStrongClientPackageMatch && !string.IsNullOrWhiteSpace(proc.GameDirectory))
                        {
                            string normalizedGameDir = proc.GameDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
                            foreach (var diskCheat in report.Findings.Where(f =>
                                f.RuleId == "CHEAT-BYTECODE-CLASS" &&
                                !string.IsNullOrWhiteSpace(f.FilePath) &&
                                f.FilePath.StartsWith(normalizedGameDir, StringComparison.OrdinalIgnoreCase)).ToList())
                            {
                                string? corroboratedClient = matchedClients.FirstOrDefault(c =>
                                    diskCheat.DetectionName.Contains(c, StringComparison.OrdinalIgnoreCase) ||
                                    (diskCheat.Interpretation?.Contains(c, StringComparison.OrdinalIgnoreCase) ?? false));

                                if (corroboratedClient == null)
                                    continue;

                                report.Findings.Add(new FindingRecord
                                {
                                    RuleId = "PROC-CHEAT-CORROBORATED-ACTIVE",
                                    DetectionName = $"Confirmed Cheat Active in Running Minecraft Instance ({corroboratedClient}): {Path.GetFileName(diskCheat.FilePath)}",
                                    FindingTitle = $"Confirmed Cheat Active in Running Minecraft Instance ({corroboratedClient}): {Path.GetFileName(diskCheat.FilePath)}",
                                    Category = FindingCategory.CheatArtifact,
                                    EvidenceCategory = EvidenceCategory.ActiveInScanWindow,
                                    Classification = FindingClassification.ConfirmedCheatArtifact,
                                    Severity = Severity.Critical,
                                    EvidenceStrength = EvidenceStrength.Strong,
                                    Confidence = ConfidenceLevel.Certain,
                                    DetectionMethod = DetectionMethod.RuntimeObservation,
                                    EvidenceState = EvidenceState.CONFIRMED,
                                    SoftwareState = SoftwareEvidenceState.SoftwareActiveDuringSession,
                                    ExecutionState = ExecutionEvidenceState.MinecraftProcessAssociation,
                                    PolicyViolationScope = diskCheat.PolicyViolationScope,
                                    EvidenceSource = "ProcessMemory + ActiveGameDirectory + ModBytecode",
                                    MinecraftInstanceId = diskCheat.MinecraftInstanceId,
                                    MinecraftInstanceName = diskCheat.MinecraftInstanceName,
                                    FilePath = diskCheat.FilePath,
                                    FileSha256 = diskCheat.FileSha256,
                                    FileSizeBytes = diskCheat.FileSizeBytes,
                                    ProcessId = proc.ProcessId,
                                    ProcessName = proc.ProcessName,
                                    IsInScanWindow = true,
                                    EvidenceClusterId = diskCheat.EvidenceClusterId,
                                    Interpretation = $"Running Minecraft JVM PID {proc.ProcessId} (--gameDir '{proc.GameDirectory}') actively matches bytecode-confirmed cheat archive '{Path.GetFileName(diskCheat.FilePath)}' ({corroboratedClient}) with matching package indicators observed in process memory.",
                                    TechnicalExplanation = $"Triple corroboration on PID {proc.ProcessId}: active --gameDir points directly to '{proc.GameDirectory}', mod bytecode confirmed '{corroboratedClient}' in mods/, and non-chat memory strings matched [{string.Join(", ", matchedClients)}].",
                                    WhyItMatters = "Independently corroborates an on-disk cheat JAR with the active running Minecraft instance during this inspection window.",
                                    AlternativeLegitimateExplanations = "None when bytecode classes, active instance path, and live JVM memory markers all align.",
                                    WhatIsProven = $"Bytecode-confirmed '{corroboratedClient}' archive is inside PID {proc.ProcessId}'s active --gameDir mods directory AND its client markers were observed in PID {proc.ProcessId} memory.",
                                    WhatIsNotProven = "Exact match timestamps when specific combat modules were toggled on.",
                                    Limitations = "Proves active session loading/presence in the live Minecraft process; does not capture per-module click timestamps.",
                                    RecommendedReview = "Immediate staff review and tournament/server policy enforcement."
                                });
                            }
                        }
                    }
                    else if (!string.IsNullOrEmpty(proc.MemoryStringScanNote) &&
                             proc.MemoryStringScanNote.StartsWith("AccessDenied", StringComparison.OrdinalIgnoreCase))
                    {
                        report.TechnicalLimitations.Add($"Memory string scan for {proc.ProcessName} (PID {proc.ProcessId}) unavailable: {proc.MemoryStringScanNote}");
                    }

                    // Active-Session Check: Detect mod JARs modified AFTER running Minecraft process launched (hot-swap / post-launch staging)
                    if (proc.StartTime.HasValue)
                    {
                        DateTime procStartUtc = proc.StartTime.Value.Kind == DateTimeKind.Utc
                            ? proc.StartTime.Value
                            : proc.StartTime.Value.ToUniversalTime();

                        foreach (var modItem in report.ModInventory)
                        {
                            try
                            {
                                if (string.IsNullOrWhiteSpace(modItem.FullPath) || !File.Exists(modItem.FullPath)) continue;
                                if (!string.IsNullOrEmpty(proc.CurrentWorkingDirectory) &&
                                    !modItem.FullPath.StartsWith(proc.CurrentWorkingDirectory, StringComparison.OrdinalIgnoreCase))
                                {
                                    // Check parent of working directory or standard .minecraft overlap before skipping
                                    string? instRoot = Path.GetDirectoryName(Path.GetDirectoryName(modItem.FullPath));
                                    if (!string.IsNullOrEmpty(instRoot) &&
                                        !proc.CurrentWorkingDirectory.StartsWith(instRoot, StringComparison.OrdinalIgnoreCase))
                                    {
                                        continue;
                                    }
                                }

                                DateTime modWriteUtc = File.GetLastWriteTimeUtc(modItem.FullPath);
                                if (modWriteUtc > procStartUtc.AddSeconds(5))
                                {
                                    report.Findings.Add(new FindingRecord
                                    {
                                        RuleId = "MOD-MODIFIED-AFTER-LAUNCH",
                                        DetectionName = $"Mod File Modified After Minecraft Launch: {modItem.FileName}",
                                        FindingTitle = $"Mod File Modified After Minecraft Launch: {modItem.FileName}",
                                        Category = FindingCategory.ModIntegrity,
                                        EvidenceCategory = EvidenceCategory.ActiveInScanWindow,
                                        Classification = FindingClassification.Suspicious,
                                        Severity = Severity.High,
                                        EvidenceStrength = EvidenceStrength.Strong,
                                        Confidence = ConfidenceLevel.High,
                                        DetectionMethod = DetectionMethod.RuntimeObservation,
                                        SoftwareState = SoftwareEvidenceState.SoftwareActiveDuringSession,
                                        EvidenceSource = "FileTimestampVsProcessStart",
                                        MinecraftInstanceId = modItem.MinecraftInstanceId,
                                        MinecraftInstanceName = modItem.MinecraftInstanceName,
                                        FilePath = modItem.FullPath,
                                        FileSha256 = modItem.Sha256,
                                        ProcessId = proc.ProcessId,
                                        ProcessName = proc.ProcessName,
                                        ObservedTimestamp = new DateTimeOffset(modWriteUtc, TimeSpan.Zero),
                                        IsInScanWindow = true,
                                        Interpretation = $"Mod '{modItem.FileName}' was modified at {ForensicTimeFormatter.FormatIstDateTime(modWriteUtc)}, AFTER Minecraft PID {proc.ProcessId} started at {ForensicTimeFormatter.FormatIstDateTime(procStartUtc)}.",
                                        TechnicalExplanation = "Post-launch modification of files inside mods/ can indicate swapping mods mid-session or staging replacements prior to screenshare inspection.",
                                        AlternativeLegitimateExplanations = "Another launcher profile sync, mod auto-updater, or manual download saved into mods/ while playing.",
                                        WhatIsProven = "Filesystem LastWriteTimeUtc of the mod JAR is later than the running Minecraft process start time.",
                                        WhatIsNotProven = "Does not prove the old JAR removed earlier was a cheat without Recycle Bin/USN/Prefetch corroboration.",
                                        RecommendedReview = "Check $Recycle.Bin, Prefetch, and RecentDocs around the post-launch timestamp."
                                    });
                                }
                            }
                            catch { }
                        }
                    }

                    // Audit external processes holding VM_READ / VM_WRITE / VM_OPERATION / CREATE_THREAD handles into this game PID
                    foreach (var extAcc in proc.ExternalHandleAccessors)
                    {
                        bool spoofedSystemName = IsSpoofedWindowsSystemProcess(extAcc.SourceName, extAcc.SourcePath);
                        bool elevatedRisk = spoofedSystemName || (!extAcc.SourceIsTrusted && extAcc.HasVmWriteOrThreadRights);
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = spoofedSystemName ? "PROC-SPOOFED-SYSTEM-HANDLE" : "PROC-EXTERNAL-PROCESS-HANDLE",
                            DetectionName = spoofedSystemName
                                ? $"Possible Spoofed Windows Process Holding Handle to Minecraft PID {proc.ProcessId}: {extAcc.SourceName} (PID {extAcc.SourcePid})"
                                : $"External Process Holding Handle to Minecraft PID {proc.ProcessId}: {extAcc.SourceName} (PID {extAcc.SourcePid})",
                            FindingTitle = spoofedSystemName
                                ? $"Possible Spoofed System Process Holding Handle: {extAcc.SourceName}"
                                : $"External Process Holding Handle to Minecraft: {extAcc.SourceName}",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.RunningProcess,
                            Classification = elevatedRisk ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                            Severity = elevatedRisk ? Severity.High : Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.MinecraftProcessAssociation,
                            EvidenceSource = "NtQuerySystemInformation:ProcessHandles",
                            FilePath = extAcc.SourcePath ?? $"PID:{extAcc.SourcePid}",
                            FileSha256 = extAcc.SourceSha256 ?? string.Empty,
                            ProcessId = extAcc.SourcePid,
                            ProcessName = extAcc.SourceName,
                            IsInScanWindow = true,
                            EvidenceClusterId = $"CLUSTER-EXTHANDLE-{extAcc.SourcePid}",
                            Interpretation = $"External process '{extAcc.SourceName}' (PID {extAcc.SourcePid}, trusted={(extAcc.SourceIsTrusted ? "Yes" : "No")}) holds an active process handle to javaw.exe PID {proc.ProcessId} with access mask 0x{extAcc.GrantedAccessMask:X8} (write/thread rights={extAcc.HasVmWriteOrThreadRights}).",
                            TechnicalExplanation = "External ghost clients (Koid/Entropy/Vape external/triggerbots) and native DLL injectors open OpenProcess handles with PROCESS_VM_READ (0x10), PROCESS_VM_WRITE (0x20), PROCESS_VM_OPERATION (0x08), or PROCESS_CREATE_THREAD (0x02) targeting javaw.exe.",
                            WhyItMatters = "Unexplained non-system, unsigned processes holding read/write/thread handles into javaw.exe are primary indicators of external cheats or live injectors.",
                            AlternativeLegitimateExplanations = "Screen capture software, custom overlay, GPU monitoring tool, or accessibility utility.",
                            WhatIsProven = $"Kernel handle table observed PID {extAcc.SourcePid} ({extAcc.SourceName}) holding access mask 0x{extAcc.GrantedAccessMask:X8} to javaw.exe PID {proc.ProcessId}.",
                            WhatIsNotProven = "Open handle observation alone does not prove memory modification or cheating without binary analysis.",
                            RecommendedReview = "Verify the identity, Authenticode signature, and PE imports of the handle-holding executable."
                        });
                    }

                    // Active-session check: unbacked execution threads, OpenGL wglSwapBuffers hooks, and PEB-unlinked DLLs
                    foreach (var th in proc.UnbackedThreads)
                    {
                        bool hasHit = !string.IsNullOrWhiteSpace(th.CheatStringHit);
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-UNBACKED-THREAD",
                            DetectionName = hasHit
                                ? $"Unbacked Native Thread Matching Cheat Indicator in {proc.ProcessName} (TID {th.ThreadId}): {th.CheatStringHit}"
                                : $"Unbacked Executable Thread Start Address in {proc.ProcessName} (TID {th.ThreadId})",
                            FindingTitle = hasHit
                                ? $"Unbacked Native Thread Matching Cheat Indicator (TID {th.ThreadId})"
                                : $"Unbacked Executable Thread Start Address (TID {th.ThreadId})",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.Injected,
                            Classification = hasHit ? FindingClassification.StrongIndicator : FindingClassification.Suspicious,
                            Severity = hasHit ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                            EvidenceSource = "NtQueryInformationThread:Win32StartAddress",
                            FilePath = $"<VirtualMemory:{th.StartAddressHex}>",
                            FileSizeBytes = th.RegionSizeBytes,
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            EvidenceClusterId = $"CLUSTER-THREAD-{th.ThreadId}",
                            Interpretation = $"Thread TID {th.ThreadId} inside {proc.ProcessName} (PID {proc.ProcessId}) starts at '{th.StartAddressHex}' inside private executable memory ({th.RegionSizeBytes / 1024} KB) not backed by any loaded DLL{(hasHit ? $"; region probed string '{th.CheatStringHit}'" : "")}.",
                            TechnicalExplanation = "Standard Windows threads and HotSpot JVM worker threads start inside file-backed MEM_IMAGE modules (jvm.dll, ntdll.dll, kernel32.dll). Manual-mapped native cheats spawn background threads directly inside VirtualAlloc private pages.",
                            AlternativeLegitimateExplanations = "Rare specialized JIT/DRM native stub executing unbacked helper threads.",
                            WhatIsProven = $"OS thread table reports TID {th.ThreadId} in PID {proc.ProcessId} starts inside unbacked MEM_PRIVATE executable page {th.StartAddressHex}.",
                            WhatIsNotProven = "Does not identify specific in-game cheat toggles without module/symbol corroboration.",
                            RecommendedReview = "Correlate unbacked pages, external handle accessors, and open file handles."
                        });
                    }

                    foreach (var hook in proc.RenderHooks)
                    {
                        if (hook.TargetIsTrustedOverlay) continue;
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-OPENGL-RENDER-HOOK",
                            DetectionName = $"Suspicious OpenGL Render Detour on {hook.FunctionName}: {hook.TargetModuleName ?? "Unknown"}",
                            FindingTitle = $"OpenGL Render Hook Detected ({hook.FunctionName})",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.Injected,
                            Classification = FindingClassification.Suspicious,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                            EvidenceSource = "ReadProcessMemory:OpenGLPrologue",
                            FilePath = hook.TargetModulePath ?? $"<VirtualMemory:{hook.TargetAddressHex ?? "0x0"}>",
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"Live {hook.FunctionName} bytes inside {proc.ProcessName} (PID {proc.ProcessId}) contain '{hook.HookKind}' ({hook.PrologueHex[..Math.Min(24, hook.PrologueHex.Length)]}...) redirecting to unsigned/unbacked target '{hook.TargetModuleName}' ({hook.TargetAddressHex ?? "?"}).",
                            TechnicalExplanation = "Internal C++ ESP/ImGui ghost clients hook opengl32!wglSwapBuffers to intercept frame swaps. Legitimate signed overlays (Discord/OBS/NVIDIA/RTSS) were checked and excluded.",
                            AlternativeLegitimateExplanations = "Unsigned third-party FPS overlay or custom screen capture hook.",
                            WhatIsProven = $"{hook.FunctionName} prologue in PID {proc.ProcessId} differs from on-disk opengl32.dll via an active detour instruction.",
                            WhatIsNotProven = "Rendering hooks alone do not distinguish benign unsigned overlays from cheat ESP without binary inspection.",
                            RecommendedReview = "Inspect the hook destination DLL or unbacked memory allocation."
                        });
                    }

                    foreach (var unlinkedPath in proc.PebUnlinkedImagePaths)
                    {
                        bool existsOnDisk = File.Exists(unlinkedPath);
                        AuthenticodeVerificationResult? trust = existsOnDisk
                            ? AuthenticodeTrustValidator.VerifyFileTrust(unlinkedPath)
                            : null;
                        if (trust != null && ProcessScanner.ShouldSuppressPebUnlinkedImage(
                                unlinkedPath, trust.IsSigned && trust.IsTrusted, trust.SignerSubject))
                        {
                            continue;
                        }

                        var pe = existsOnDisk ? PeBinaryAnalyzer.AnalyzeFile(unlinkedPath) : new PeAnalysisResult();
                        bool hasCheat = pe.MatchedCheatStrings.Count > 0 || pe.JvmAttachImports.Count > 0 || pe.NativeHookStrings.Count > 0;
                        string sigDesc = trust == null
                            ? "File unavailable on disk"
                            : trust.IsTrusted
                                ? $"Validly signed by '{trust.SignerSubject ?? "Trusted"}' (outside system/driver directories)"
                                : $"Untrusted/Unsigned ({trust.TrustStatus})";
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-PEB-UNLINKED-DLL",
                            DetectionName = $"PEB-Unlinked Hidden DLL Mapped in {proc.ProcessName}: {Path.GetFileName(unlinkedPath)}",
                            FindingTitle = $"PEB-Unlinked Hidden DLL: {Path.GetFileName(unlinkedPath)}",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.Injected,
                            Classification = hasCheat ? FindingClassification.StrongIndicator : FindingClassification.Suspicious,
                            Severity = hasCheat ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                            EvidenceSource = "VirtualQueryEx+GetMappedFileNameW vs PEB",
                            FilePath = unlinkedPath,
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"Kernel virtual memory mapping (MEM_IMAGE) inside PID {proc.ProcessId} exposes '{unlinkedPath}', yet it was missing from standard PEB module enumeration. Signature: {sigDesc}.{(hasCheat ? $" PE markers: {string.Join(", ", pe.MatchedCheatStrings.Concat(pe.JvmAttachImports).Concat(pe.NativeHookStrings))}" : "")}",
                            TechnicalExplanation = "Stealth DLL loaders unlink modules from PEB InLoadOrderModuleList to hide from EnumProcessModules/Process Explorer while kernel section mappings remain visible via GetMappedFileNameW.",
                            AlternativeLegitimateExplanations = "Rare timing race during immediate library unload.",
                            WhatIsProven = $"Kernel section mapping exists in PID {proc.ProcessId} for '{unlinkedPath}' absent from standard PEB module list.",
                            WhatIsNotProven = "Exact toggle usage in-game unless correlated with logs/strings.",
                            RecommendedReview = "Inspect the unlinked DLL binary immediately."
                        });
                    }

                    // Check PEB loaded non-system modules with wiped 64-byte DOS headers (anti-dump stealth)
                    foreach (var zeroMod in proc.ZeroedPeHeaderModules)
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-ZEROED-PE-HEADER",
                            DetectionName = $"Loaded Module Has Wiped PE Header in {proc.ProcessName}: {Path.GetFileName(zeroMod)}",
                            FindingTitle = $"Wiped PE Header in Loaded Module: {Path.GetFileName(zeroMod)}",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.Injected,
                            Classification = FindingClassification.ConfirmedCheatArtifact,
                            Severity = Severity.Critical,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                            ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                            EvidenceSource = "ReadProcessMemory:ModuleHeader",
                            FilePath = zeroMod,
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"The first 64 bytes of loaded module '{zeroMod}' inside PID {proc.ProcessId} are completely zeroed (0x00), a classic anti-dump technique used by ghost clients/injectors.",
                            WhatIsProven = "Live module base address holds all-zero bytes instead of a valid MZ DOS header.",
                            WhatIsNotProven = "Header wiping alone does not identify the client brand without string/disk correlation."
                        });
                    }

                    // Active JVM Attach API listener pipe (dynamic VirtualMachine.attach / JVMTI agent)
                    if (proc.HasActiveJvmAttachPipe)
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "PROC-JVM-ATTACH-ACTIVE",
                            DetectionName = $"Dynamic JVM Attach API Listener Active on {proc.ProcessName} (PID {proc.ProcessId})",
                            FindingTitle = $"JVM Attach API Active (PID {proc.ProcessId})",
                            Category = FindingCategory.JvmEnvironment,
                            EvidenceCategory = EvidenceCategory.JvmEnvironment,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            EvidenceSource = @"Windows:NamedPipes\javatool",
                            ProcessId = proc.ProcessId,
                            ProcessName = proc.ProcessName,
                            IsInScanWindow = true,
                            Interpretation = $"HotSpot AttachListener pipe is active for running Minecraft PID {proc.ProcessId}. Dynamic agents can attach post-launch via VirtualMachine.attach() without appearing in launch arguments.",
                            AlternativeLegitimateExplanations = "Developer profiler (VisualVM, JFR, JConsole, IntelliJ debugger) attached to this JVM.",
                            WhatIsProven = "Active JVM Attach API named pipe was present at scan time.",
                            WhatIsNotProven = "Does not establish malicious agent attachment without module/memory corroboration."
                        });
                    }

                    // Active-session check for 0-byte wiped latest.log while javaw.exe is actively running
                    if (!string.IsNullOrWhiteSpace(proc.GameDirectory) &&
                        proc.StartTime.HasValue &&
                        (DateTime.UtcNow - proc.StartTime.Value.ToUniversalTime()).TotalSeconds > 15)
                    {
                        try
                        {
                            string activeLog = Path.Combine(proc.GameDirectory, "logs", "latest.log");
                            if (File.Exists(activeLog) && new FileInfo(activeLog).Length == 0)
                            {
                                report.Findings.Add(new FindingRecord
                                {
                                    RuleId = "ANTIFORENSIC-LOG-WIPED",
                                    DetectionName = $"Active Minecraft latest.log Truncated to 0 Bytes ({proc.ProcessName} PID {proc.ProcessId})",
                                    FindingTitle = "Active Minecraft latest.log Truncated to 0 Bytes",
                                    Category = FindingCategory.ModIntegrity,
                                    EvidenceCategory = EvidenceCategory.Disk,
                                    Classification = FindingClassification.Suspicious,
                                    Severity = Severity.Medium,
                                    EvidenceStrength = EvidenceStrength.Moderate,
                                    Confidence = ConfidenceLevel.High,
                                    DetectionMethod = DetectionMethod.RuntimeObservation,
                                    EvidenceSource = "FileSystem:ActiveGameLog",
                                    FilePath = activeLog,
                                    ProcessId = proc.ProcessId,
                                    ProcessName = proc.ProcessName,
                                    IsInScanWindow = true,
                                    Interpretation = $"Running Minecraft PID {proc.ProcessId} uses --gameDir '{proc.GameDirectory}', yet '{activeLog}' is 0 bytes.",
                                    TechnicalExplanation = "Minecraft normally writes startup, loader, and mod initialization lines into logs/latest.log within seconds of launch; a 0-byte log during a live session often reflects manual or self-destruct truncation.",
                                    AlternativeLegitimateExplanations = "Explicit log suppression argument (-Dlog4j.configurationFile) or log rotation.",
                                    WhatIsProven = $"logs/latest.log exists with 0 bytes while PID {proc.ProcessId} has been running for >15 seconds.",
                                    WhatIsNotProven = "Does not identify specific deleted log lines or prove cheating independently.",
                                    RecommendedReview = "Check launcher console output and inspect loaded JARs/process handles directly."
                                });
                            }
                        }
                        catch { }
                    }
                }
            }

            swProc.Stop();
            outcomes.Add(CollectionOutcome.Succeeded("ProcessScanner", processes.Count, swProc.Elapsed));

            bool procModuleIncomplete = processes.Any(p => p.IsGameProcess && p.ModuleEnumerationStatus != ModuleEnumerationStatus.Complete);
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-PROCESS-MODULES",
                CheckName = "Active Process & Loaded Module Audit",
                Source = "ProcessScanner",
                Status = procModuleIncomplete ? CheckStatus.UNAVAILABLE : CheckStatus.PASSED,
                Reason = procModuleIncomplete
                    ? "Active Minecraft process found, but loaded module enumeration was restricted or incomplete."
                    : processes.Any(p => p.IsGameProcess)
                        ? $"Audited active Minecraft game process (PID {processes.First(p => p.IsGameProcess).ProcessId}) and loaded modules."
                        : "Process scan complete; no active Minecraft javaw.exe process was running during scan."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("ProcessScanner", "Process inspection excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-PROCESS-MODULES",
                CheckName = "Active Process & Loaded Module Audit",
                Source = "ProcessScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Process and loaded module audit was excluded from scan scope."
            });
        }

        var pendingPrefetchDeletedRecords = new List<HistoricalArtifactRecord>();
        var usnDeletedEvents = new List<UsnDeletedFileEvent>();

        // 4. Execution Artifacts (Prefetch, BAM, PCA, PowerShell)
        if (consent.InspectExecutionArtifacts)
        {
            var swHist = Stopwatch.StartNew();
            update.CurrentCategory = "Execution History";
            update.CurrentAction = "Auditing Windows Prefetch, BAM, PCA, and command history...";
            update.PercentComplete = 66;
            progress?.Report(update);

            var histRecords = _historicalScanner.ScanHistoricalArtifacts();
            foreach (var hr in histRecords)
            {
                report.ExecutionHistory.Add(new ExecutionHistoryItem
                {
                    Source = hr.Source,
                    ApplicationName = Path.GetFileName(hr.Path),
                    ApplicationPath = hr.Path,
                    LastExecutionTime = hr.Timestamp.HasValue ? new DateTimeOffset(hr.Timestamp.Value) : null,
                    CollectionTimeUtc = hr.CollectionTimeUtc,
                    ExecutionCount = hr.RunCount,
                    IsCorruptOrMalformed = hr.IsCorruptOrMalformed,
                    ParseFailureReason = hr.ParseFailureReason,
                    Details = hr.Description
                });

                if (hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.LimitationNote))
                {
                    if (!report.TechnicalLimitations.Contains(hr.LimitationNote))
                        report.TechnicalLimitations.Add(hr.LimitationNote);
                }

                if (string.Equals(hr.Source, "UsnJournal", StringComparison.OrdinalIgnoreCase) && hr.UsnEvents.Count > 0)
                {
                    usnDeletedEvents.AddRange(hr.UsnEvents);
                }

                if (string.Equals(hr.Source, "HotSpotPerfData", StringComparison.OrdinalIgnoreCase))
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "PROC-HSPERFDATA-INDICATOR",
                        DetectionName = $"HotSpot JVM PerfData Snapshot Flagged: {Path.GetFileName(hr.Path)}",
                        FindingTitle = $"HotSpot JVM PerfData Snapshot Flagged: {Path.GetFileName(hr.Path)}",
                        Category = FindingCategory.JvmEnvironment,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = "HotSpotPerfData",
                        FilePath = hr.Path,
                        ObservedTimestamp = hr.Timestamp.HasValue ? new DateTimeOffset(hr.Timestamp.Value, TimeSpan.Zero) : null,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        TechnicalExplanation = "HotSpot JVMs write startup VM arguments and attach telemetry into %TEMP%\\hsperfdata_<user>\\<pid> memory-mapped files, which often survive brief sessions or crashes.",
                        AlternativeLegitimateExplanations = "Diagnostic profiler, IDE launch, or leftover snapshot from an unrelated local JVM.",
                        WhatIsProven = $"HotSpot PerfData file '{hr.Path}' contains the listed indicator.",
                        WhatIsNotProven = "PerfData snapshots do not independently establish that the flagged token executed inside an active match.",
                        RecommendedReview = "Verify the PID and timestamp of the PerfData snapshot against running Minecraft processes."
                    });
                }
                else if (string.Equals(hr.Source, "Prefetch", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    bool matchedCheatTool = hr.Description.Contains("matching cheat", StringComparison.OrdinalIgnoreCase) ||
                        hr.Description.Contains("suspicious module", StringComparison.OrdinalIgnoreCase);
                    bool matchedAntiForensicTool = hr.Description.Contains("anti-forensic / mount / macro tool", StringComparison.OrdinalIgnoreCase);
                    bool matchedJvmLoader = hr.Description.Contains("referenced JVM / Minecraft files", StringComparison.OrdinalIgnoreCase);
                    bool matchedDeletedArtifact = hr.Description.Contains("missing-on-disk Minecraft artifact", StringComparison.OrdinalIgnoreCase);
                    bool matchedSpoofedZip = hr.Description.Contains("spoofed-extension JAR/ZIP", StringComparison.OrdinalIgnoreCase);
                    if (matchedDeletedArtifact)
                    {
                        // Deferred until after parallel collectors (USN, Anti-Forensics, Defender 5007/1116/1117, logs)
                        // so smart escalation and session-log cross-checks see full corroborating context.
                        pendingPrefetchDeletedRecords.Add(hr);
                    }
                    else if (matchedSpoofedZip)
                    {
                        DateTimeOffset? obsTs = hr.Timestamp.HasValue
                            ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                            : null;
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "EXEC-PREFETCH-SPOOFED-JAR",
                            DetectionName = $"Prefetch Referenced Spoofed-Extension ZIP/JAR: {Path.GetFileName(hr.Path)}",
                            FindingTitle = $"Spoofed-Extension JAR/ZIP in Prefetch: {Path.GetFileName(hr.Path)}",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = "WindowsPrefetch",
                            FilePath = hr.ReferencedPaths.FirstOrDefault() ?? hr.Path,
                            ObservedTimestamp = obsTs,
                            IsInScanWindow = false,
                            Interpretation = hr.Description + (obsTs.HasValue ? $" (Last run: {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)})" : string.Empty),
                            WhyItMatters = "Cheats renamed to benign extensions (e.g., .png, .dat, .tmp) still retain PK\\x03\\x04 ZIP magic bytes and appear in Prefetch referenced-file lists.",
                            AlternativeLegitimateExplanations = "Custom application archive formats using ZIP containers (e.g., .docx, .nupkg, .pack).",
                            WhatIsProven = $"Prefetch record '{Path.GetFileName(hr.Path)}' referenced a file whose magic header is PK\\x03\\x04 despite using a non-archive extension.",
                            WhatIsNotProven = "Archive magic alone does not confirm malicious bytecode without inspecting the file contents."
                        });
                    }
                    else if (matchedCheatTool || matchedAntiForensicTool)
                    {
                        DateTimeOffset? obsTs = hr.Timestamp.HasValue
                            ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                            : null;
                        bool isWiper = matchedAntiForensicTool && (hr.Path.Contains("FSUTIL", StringComparison.OrdinalIgnoreCase) ||
                            hr.Path.Contains("VSSADMIN", StringComparison.OrdinalIgnoreCase) ||
                            hr.Path.Contains("WEVTUTIL", StringComparison.OrdinalIgnoreCase) ||
                            hr.Path.Contains("CIPHER", StringComparison.OrdinalIgnoreCase) ||
                            hr.Path.Contains("SDELETE", StringComparison.OrdinalIgnoreCase));
                        bool isAmbiguousWinAdminTool = matchedAntiForensicTool &&
                            (hr.Path.Contains("WEVTUTIL", StringComparison.OrdinalIgnoreCase) ||
                             hr.Path.Contains("FSUTIL", StringComparison.OrdinalIgnoreCase));

                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = matchedCheatTool ? "EXEC-PREFETCH-CHEAT" : "EXEC-ANTIFORENSIC-TOOL-RUN",
                            DetectionName = matchedCheatTool
                                ? $"Windows Prefetch Records Cheat Execution/Module: {Path.GetFileName(hr.Path)}"
                                : $"Windows Prefetch Records Evasion/Mount/Admin Utility: {Path.GetFileName(hr.Path)}",
                            FindingTitle = matchedCheatTool
                                ? $"Prefetch Execution / Loaded Module Match: {Path.GetFileName(hr.Path)}"
                                : $"Prefetch Admin / Mount / Macro Tool: {Path.GetFileName(hr.Path)}",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = matchedCheatTool ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.NeedsReview,
                            Severity = matchedCheatTool ? Severity.Critical : (isAmbiguousWinAdminTool ? Severity.Medium : (isWiper ? Severity.High : Severity.Medium)),
                            EvidenceStrength = isAmbiguousWinAdminTool ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = "WindowsPrefetch",
                            FilePath = hr.Path,
                            ObservedTimestamp = obsTs,
                            IsInScanWindow = false,
                            Interpretation = hr.Description + (obsTs.HasValue ? $" (Last run: {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)})" : string.Empty) +
                                (isAmbiguousWinAdminTool ? " Note: Prefetch does not record command-line flags; Windows Update, Defender, and software installers routinely invoke this built-in Windows tool." : string.Empty),
                            AlternativeLegitimateExplanations = matchedAntiForensicTool
                                ? "Windows Update, software installers, administrative troubleshooting, or disk cleanup (Prefetch does not show command-line arguments)."
                                : "Historical execution prior to server session.",
                            WhatIsProven = "Windows Prefetch binary metadata recorded execution of the executable and/or referenced modules.",
                            WhatIsNotProven = "Prefetch execution proves Windows launch history; match-time use depends on timestamp alignment."
                        });
                    }
                    else if (matchedJvmLoader)
                    {
                        DateTimeOffset? obsTs = hr.Timestamp.HasValue
                            ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                            : null;
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "EXEC-PREFETCH-JVM-LOADER",
                            DetectionName = $"Recent Executable Referenced JVM/Minecraft Files: {Path.GetFileName(hr.Path)}",
                            FindingTitle = $"Prefetch JVM/Minecraft Loader Trace: {Path.GetFileName(hr.Path)}",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.Medium,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = "WindowsPrefetch",
                            FilePath = hr.Path,
                            ObservedTimestamp = obsTs,
                            Interpretation = hr.Description,
                            WhyItMatters = "Renamed external injectors and loaders leave Prefetch records referencing jvm.dll, javaw.exe, or .minecraft even after the EXE is deleted.",
                            AlternativeLegitimateExplanations = "Alternative launcher, profiler, modpack installer, or Java utility.",
                            WhatIsProven = "Windows Prefetch recorded this executable accessing JVM or Minecraft files.",
                            WhatIsNotProven = "Does not prove malicious injection without correlating the executable identity."
                        });
                    }
                }
                else if (string.Equals(hr.Source, "Windows11PCA", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    bool isWiper = hr.IsDeletedIndicator;
                    DateTimeOffset? obsTs = hr.Timestamp.HasValue
                        ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                        : null;
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isWiper ? "EXEC-ANTIFORENSIC-TOOL-RUN" : "EXEC-PCA-LOG-CHEAT",
                        DetectionName = isWiper
                            ? $"Windows 11 PCA Log Records Evasion/Macro/Mount Utility: {Path.GetFileName(hr.Path)}"
                            : $"Windows 11 PCA Log Records Cheat Execution: {Path.GetFileName(hr.Path)}",
                        FindingTitle = isWiper
                            ? $"PCA Log Utility Run: {Path.GetFileName(hr.Path)}"
                            : $"PCA Log Cheat Execution: {Path.GetFileName(hr.Path)}",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = isWiper ? FindingClassification.NeedsReview : FindingClassification.ConfirmedCheatArtifact,
                        Severity = isWiper ? Severity.High : Severity.Critical,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                        EvidenceSource = "Windows11PCA",
                        FilePath = hr.Path,
                        ObservedTimestamp = obsTs,
                        IsInScanWindow = false,
                        Interpretation = hr.Description + (obsTs.HasValue ? $" (Logged: {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)})" : string.Empty),
                        AlternativeLegitimateExplanations = isWiper
                            ? "Manual administrative maintenance or disk/archive utility."
                            : "Historical execution prior to scan.",
                        WhatIsProven = "Windows 11 Program Compatibility Assistant text log recorded execution path.",
                        WhatIsNotProven = "Does not establish active injection if the game was closed during scan."
                    });
                }
                else if (string.Equals(hr.Source, "Amcache", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "EXEC-AMCACHE-CHEAT",
                        DetectionName = $"Windows Amcache Retains Cheat Artifact: {Path.GetFileName(hr.Path)}",
                        FindingTitle = $"Amcache Cheat Artifact: {Path.GetFileName(hr.Path)}",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.ConfirmedCheatArtifact,
                        Severity = Severity.Critical,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                        EvidenceSource = "WindowsAmcache",
                        FilePath = hr.Path,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        WhatIsProven = "Amcache hive/transaction log preserved the matched binary path.",
                        WhatIsNotProven = "Does not establish exact match-time execution without correlated timestamp."
                    });
                }
                else if ((string.Equals(hr.Source, "WindowsBAM", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(hr.Source, "WindowsDAM", StringComparison.OrdinalIgnoreCase)) &&
                         !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    bool isCheat = hr.Description.Contains("matching known cheat", StringComparison.OrdinalIgnoreCase);
                    bool isWiper = hr.IsDeletedIndicator;
                    DateTimeOffset? obsTs = hr.Timestamp.HasValue
                        ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                        : null;

                    if (isCheat || isWiper)
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = isCheat ? "EXEC-BAM-CHEAT" : "EXEC-ANTIFORENSIC-TOOL-RUN",
                            DetectionName = isCheat
                                ? $"Windows BAM Execution Record: {Path.GetFileName(hr.Path)}"
                                : $"Windows BAM Evasion/Macro/Mount Utility Run: {Path.GetFileName(hr.Path)}",
                            FindingTitle = isCheat
                                ? $"BAM Kernel Execution Record: {Path.GetFileName(hr.Path)}"
                                : $"BAM Utility Run: {Path.GetFileName(hr.Path)}",
                            Category = FindingCategory.ExecutionArtifacts,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = isCheat ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.NeedsReview,
                            Severity = isCheat ? Severity.Critical : Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = hr.Source,
                            FilePath = hr.Path,
                            ObservedTimestamp = obsTs,
                            IsInScanWindow = false,
                            Interpretation = hr.Description + (obsTs.HasValue ? $" at {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)}" : string.Empty),
                            WhatIsProven = "Windows Background Activity Moderator recorded exact binary path and execution timestamp.",
                            WhatIsNotProven = "Kernel BAM records OS execution history; it does not prove active injection in a closed game."
                        });
                    }
                    else if (obsTs.HasValue && IsSessionDeletedStagingExecutable(hr.Path, obsTs.Value, report))
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "EXEC-SESSION-SELF-DESTRUCT",
                            DetectionName = $"Staging Executable Ran During Session & Deleted: {Path.GetFileName(hr.Path)}",
                            FindingTitle = $"Deleted Session Executable: {Path.GetFileName(hr.Path)}",
                            Category = FindingCategory.FileDeletion,
                            EvidenceCategory = EvidenceCategory.FileDeletion,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.HistoricalArtifact,
                            SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                            EvidenceSource = hr.Source,
                            FilePath = hr.Path,
                            ObservedTimestamp = obsTs,
                            IsInScanWindow = true,
                            Interpretation = $"BAM recorded '{hr.Path}' executing at {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)} during the active session window, and the file no longer exists on disk.",
                            WhyItMatters = "Private/renamed external ghost clients and injectors often run once from Temp/Downloads/Desktop and immediately self-delete after injecting into javaw.exe.",
                            AlternativeLegitimateExplanations = "Self-extracting temporary installer or updater that cleaned itself up after finishing.",
                            WhatIsProven = $"Windows BAM confirms '{hr.Path}' executed at {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)} and is currently absent on disk.",
                            WhatIsNotProven = "Deletion after execution alone does not prove the executable targeted Minecraft without corroborating handle/module/Prefetch evidence.",
                            RecommendedReview = "Check Prefetch, USN Journal, and Windows 11 PCA logs for the same filename."
                        });
                    }
                }
                else if (string.Equals(hr.Source, "PowerShellHistory", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "EXEC-POWERSHELL-TAMPER",
                        DetectionName = "PowerShell Command History Contains Anti-Forensic or Cheat Command",
                        FindingTitle = "PowerShell History Contains Suspicious Command",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = hr.IsDeletedIndicator ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = hr.IsDeletedIndicator ? Severity.High : Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "PSReadLine:ConsoleHost_history",
                        FilePath = hr.Path,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        AlternativeLegitimateExplanations = "Administrative troubleshooting script or system optimization command.",
                        WhatIsProven = "ConsoleHost_history.txt on disk retains the listed PowerShell line.",
                        WhatIsNotProven = "Command history does not prove cheat injection into Minecraft."
                    });
                }
                else if (string.Equals(hr.Source, "UsnJournal", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.LimitationNote))
                {
                    if (!report.TechnicalLimitations.Contains(hr.LimitationNote))
                        report.TechnicalLimitations.Add(hr.LimitationNote);
                }
                else if (string.Equals(hr.Source, "PrefetchIntegrity", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    bool isHidden = hr.Description.Contains("Hidden Prefetch", StringComparison.OrdinalIgnoreCase);
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isHidden ? "ANTIFORENSIC-HIDDEN-PREFETCH" : "ANTIFORENSIC-DUPLICATE-PREFETCH-HASH",
                        DetectionName = isHidden ? "Hidden Attribute Set on Windows Prefetch File(s)" : "Duplicate SHA-256 Hash Across Prefetch Files",
                        FindingTitle = isHidden ? "Hidden Prefetch File Attribute Detected" : "Duplicate Prefetch File Hash (Overwrite Anomaly)",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.Suspicious,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "WindowsPrefetch:Integrity",
                        FilePath = hr.Path,
                        Interpretation = hr.Description,
                        WhyItMatters = "Hidden or duplicated Prefetch files indicate tampering to conceal or overwrite execution history (e.g., attrib +h or replacing a cheat .pf with a benign copy).",
                        AlternativeLegitimateExplanations = "Corrupted disk cache or manual administrative troubleshooting.",
                        WhatIsProven = hr.Description,
                        WhatIsNotProven = "Prefetch integrity anomalies do not identify which specific cheat ran without corroborating USN or BAM records."
                    });
                }
                else if (string.Equals(hr.Source, "UsnJournal", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    bool isSecureWipe = hr.Description.Contains("secure-wipe deletion sequence", StringComparison.OrdinalIgnoreCase);
                    bool isPfTamper = hr.Description.Contains("post-boot JAVA/JAVAW Prefetch tamper", StringComparison.OrdinalIgnoreCase);
                    bool isCheatMatch = hr.Description.Contains("matching known cheat", StringComparison.OrdinalIgnoreCase);
                    bool isInactiveOrReset = hr.Description.Contains("INACTIVE", StringComparison.OrdinalIgnoreCase) || hr.Description.Contains("post-boot", StringComparison.OrdinalIgnoreCase);
                    bool isScopedDeletion = hr.Description.Contains("inside Minecraft/Temp/Downloads", StringComparison.OrdinalIgnoreCase);
                    DateTimeOffset? obsTs = hr.Timestamp.HasValue
                        ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                        : null;
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isSecureWipe ? "HIST-USN-SECURE-WIPE" : isPfTamper ? "ANTIFORENSIC-PREFETCH-USN-TAMPERED" : isInactiveOrReset ? "HIST-USN-JOURNAL-RESET" : isScopedDeletion ? "HIST-USN-SCOPED-DELETION" : "HIST-USN-DELETION-TRACE",
                        DetectionName = isSecureWipe
                            ? "NTFS USN Secure-Wipe Sequence (Overwrite + Truncate/Rename -> Delete)"
                            : isPfTamper
                                ? "Post-Boot JAVA/JAVAW Prefetch Tampering in USN Journal"
                                : isInactiveOrReset
                                    ? "NTFS USN Journal Inactive or Reset Post-Boot"
                                    : isCheatMatch
                                        ? "USN Journal Records Deletion of Cheat-Named File"
                                        : isScopedDeletion
                                            ? "USN Journal Records Recent Minecraft/Temp/Downloads Deletion or Truncation"
                                            : "USN Journal Records Recent Mass Deletion Burst",
                        FindingTitle = isSecureWipe
                            ? "USN Secure-Wipe Self-Destruct Sequence"
                            : isPfTamper
                                ? "JAVA/JAVAW Prefetch Tampered Post-Boot (USN)"
                                : isInactiveOrReset
                                    ? "NTFS USN Journal Inactive or Reset Post-Boot"
                                    : isCheatMatch
                                        ? "USN Journal Records Deletion of Cheat-Named File"
                                        : isScopedDeletion
                                            ? "Recent Deletion/Truncation in Minecraft/Temp/Downloads"
                                            : "USN Journal Records Recent Mass Deletion Burst",
                        Category = isCheatMatch || isScopedDeletion || isSecureWipe ? FindingCategory.FileDeletion : FindingCategory.RegistryArtifact,
                        EvidenceCategory = isCheatMatch || isScopedDeletion || isSecureWipe ? EvidenceCategory.FileDeletion : EvidenceCategory.Historical,
                        Classification = isSecureWipe ? FindingClassification.StrongIndicator : (isCheatMatch ? FindingClassification.NeedsReview : FindingClassification.Suspicious),
                        Severity = isSecureWipe ? Severity.Critical : (isCheatMatch ? Severity.High : (isPfTamper ? Severity.High : Severity.Medium)),
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceTier = (isSecureWipe || isPfTamper || isInactiveOrReset || isScopedDeletion)
                            ? EvidenceTier.AntiForensicAnomaly
                            : EvidenceTier.UnverifiedHistoricalLead,
                        EvidenceTierExplicitlySet = true,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = "NTFS:UsnJournal",
                        FilePath = hr.Path,
                        ObservedTimestamp = obsTs,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        WhyItMatters = isSecureWipe
                            ? "Overwriting and truncating/renaming a file before deleting it on the same FRN is a classic secure-wipe self-destruct signature."
                            : isScopedDeletion
                                ? "Catches renamed or randomized .jar/.dll/.exe/.log files removed or truncated inside game/staging directories even when filenames do not match known cheats."
                            : "NTFS USN Journal retains low-level filesystem change history even after files are deleted or emptied from the Recycle Bin.",
                        AlternativeLegitimateExplanations = isInactiveOrReset
                            ? "Custom Windows storage policy or clean re-provisioning."
                            : "Manual cleanup of temporary caches, modpack updates, or uninstaller runs.",
                        WhatIsProven = "Read-only NTFS USN Journal query observed the listed deletion/reset event and timestamp.",
                        WhatIsNotProven = "File deletions or journal resets alone do not prove execution of specific cheat software.",
                        RecommendedReview = "Correlate timestamps with match time, Recycle Bin, BAM, and Prefetch."
                    });
                }
                else if ((string.Equals(hr.Source, "WindowsWER", StringComparison.OrdinalIgnoreCase) ||
                          string.Equals(hr.Source, "CrashDumps", StringComparison.OrdinalIgnoreCase)) &&
                         !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description) &&
                         (!hr.Description.Contains("Java crash dump retained", StringComparison.OrdinalIgnoreCase) ||
                          hr.Description.Contains("• References:", StringComparison.OrdinalIgnoreCase)))
                {
                    bool hasCheatIndicator = hr.Description.Contains("indicator '", StringComparison.OrdinalIgnoreCase) ||
                                             hr.Description.Contains("matching known cheat", StringComparison.OrdinalIgnoreCase);
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = hasCheatIndicator ? "HIST-CRASHDUMP-CHEAT" : "HIST-WER-CRASHDUMP",
                        DetectionName = hasCheatIndicator
                            ? $"CrashDump/WER Retains Cheat Indicator: {Path.GetFileName(hr.Path)}"
                            : $"Windows Crash/WER Telemetry References Suspicious Temp DLL: {Path.GetFileName(hr.Path)}",
                        FindingTitle = hasCheatIndicator
                            ? $"CrashDump Cheat Indicator: {Path.GetFileName(hr.Path)}"
                            : $"Crash/WER Telemetry Reference: {Path.GetFileName(hr.Path)}",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = hasCheatIndicator ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                        Severity = hasCheatIndicator ? Severity.High : Severity.Medium,
                        EvidenceStrength = hasCheatIndicator ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                        EvidenceSource = hr.Source,
                        FilePath = hr.Path,
                        ObservedTimestamp = hr.Timestamp.HasValue ? new DateTimeOffset(hr.Timestamp.Value, TimeSpan.Zero) : null,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        WhyItMatters = "Windows CrashDumps preserve a snapshot of javaw.exe memory and loaded Temp DLL paths from crashed sessions even after files are deleted and the PC reboots.",
                        AlternativeLegitimateExplanations = "Historical crash prior to the inspected competitive session.",
                        WhatIsProven = "WER or CrashDump metadata persisted on disk references the named artifact.",
                        WhatIsNotProven = "Historical crash reports do not prove current-session execution."
                    });
                }
                else if (string.Equals(hr.Source, "DefenderHistory", StringComparison.OrdinalIgnoreCase) && !hr.HasAccessDenied && !string.IsNullOrWhiteSpace(hr.Description))
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "HIST-DEFENDER-DETECTION",
                        DetectionName = "Windows Defender DetectionHistory Retains Related Record",
                        FindingTitle = "Windows Defender DetectionHistory Retains Related Record",
                        Category = FindingCategory.RegistryArtifact,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = "Defender:DetectionHistory",
                        FilePath = hr.Path,
                        ObservedTimestamp = hr.Timestamp.HasValue ? new DateTimeOffset(hr.Timestamp.Value, TimeSpan.Zero) : null,
                        IsInScanWindow = false,
                        Interpretation = hr.Description,
                        AlternativeLegitimateExplanations = "False positive AV quarantine or previously removed download.",
                        WhatIsProven = "Read-only Defender history file contains listed path or classification string.",
                        WhatIsNotProven = "AV detection history does not establish runtime execution inside Minecraft."
                    });
                }

                observations.Add(RawObservation.CreateHistoricalObservation(
                    "HistoricalEvidenceScanner",
                    hr.Source,
                    Path.GetFileName(hr.Path),
                    hr.Timestamp.HasValue ? new DateTimeOffset(hr.Timestamp.Value) : DateTimeOffset.UtcNow,
                    hr.Source));
            }

            swHist.Stop();
            outcomes.Add(CollectionOutcome.Succeeded("HistoricalEvidenceScanner", histRecords.Count, swHist.Elapsed));

            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-EXEC-HISTORY",
                CheckName = "Windows Execution History Audit",
                Source = "Prefetch/BAM",
                Status = CheckStatus.PASSED,
                Reason = $"Collected {histRecords.Count} execution history entries."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("HistoricalEvidenceScanner", "Execution history excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-EXEC-HISTORY",
                CheckName = "Windows Execution History Audit",
                Source = "Prefetch/BAM",
                Status = CheckStatus.SKIPPED,
                Reason = "Execution history audit was excluded from scan scope."
            });
        }

        // Steps 5–11 are independent read-only collectors; run them concurrently to stay well under 60-90s.
        update.CurrentCategory = "System Forensics";
        update.CurrentAction = "Running Registry, USB/VHD, Browser, Staging, Services, Anti-Forensics, and DNS checks in parallel...";
        update.PercentComplete = 76;
        progress?.Report(update);

        DateTimeOffset? latestJavawStartUtc = report.RunningProcesses
            .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
            .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
            .OrderByDescending(t => t)
            .FirstOrDefault();

        var regTask = Task.Run(() =>
        {
            if (!consent.InspectRegistryArtifacts) return (Skipped: true, Items: new List<RegistryEvidenceItem>(), Findings: new List<FindingRecord>(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var items = _registryScanner.ScanRegistryArtifacts(out var f);
            sw.Stop();
            return (Skipped: false, Items: items, Findings: f, Elapsed: sw.Elapsed);
        });

        var usbTask = Task.Run(() =>
        {
            if (!consent.InspectUsbHistory) return (Skipped: true, Devices: new List<UsbDeviceItem>(), Findings: new List<FindingRecord>(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var devs = _usbScanner.ScanUsbStorageDevices(out var f);
            sw.Stop();
            return (Skipped: false, Devices: devs, Findings: f, Elapsed: sw.Elapsed);
        });

        var deletedFilenamesForBrowser = pendingPrefetchDeletedRecords
            .SelectMany(p => p.ReferencedPaths.Count > 0 ? p.ReferencedPaths : ExtractDeletedPathsFromDescription(p.Description))
            .Concat(usnDeletedEvents.Select(e => e.FileName))
            .Select(p => Path.GetFileName(p))
            .Where(n => !string.IsNullOrWhiteSpace(n))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(80)
            .ToList();

        var minecraftRootsForBrowser = report.MinecraftInstallations
            .SelectMany(i => new[] { i.RootPath, i.ModsPath })
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var browserTask = Task.Run(() =>
        {
            var sw = Stopwatch.StartNew();
            var items = _browserScanner.ScanBrowserArtifacts(
                consent.InspectBrowserHistory,
                out var f,
                out var diag,
                deletedFilenamesForBrowser,
                minecraftRootsForBrowser);
            sw.Stop();
            return (Items: items, Findings: f, Diag: diag, Elapsed: sw.Elapsed);
        });

        var fileTask = Task.Run(() =>
        {
            if (!consent.InspectFileDiscovery) return (Skipped: true, Files: new List<DiscoveredFileItem>(), Findings: new List<FindingRecord>(), Notes: new List<string>(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var files = _fileDiscoveryScanner.DiscoverFiles(out var f, out var notes, (idx, total, label) =>
            {
                int subPct = 84 + Math.Min(5, (int)((idx / (double)Math.Max(1, total)) * 5.0));
                progress?.Report(new ScanProgressUpdate { PercentComplete = subPct, CurrentCategory = "File Discovery", CurrentAction = $"Auditing {label}..." });
            });
            sw.Stop();
            return (Skipped: false, Files: files, Findings: f, Notes: notes, Elapsed: sw.Elapsed);
        });

        var svcTask = Task.Run(() =>
        {
            if (!consent.InspectServicesAndDrivers) return (Skipped: true, Records: new List<ServiceOrDriverRecord>(), Findings: new List<FindingRecord>(), Diag: new DiagnosticCheckItem(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var recs = _serviceScanner.ScanServicesAndDrivers(out var f, out var diag);
            sw.Stop();
            return (Skipped: false, Records: recs, Findings: f, Diag: diag, Elapsed: sw.Elapsed);
        });

        var antiTask = Task.Run(() =>
        {
            if (!consent.InspectAntiForensics) return (Skipped: true, Findings: new List<FindingRecord>(), Lims: new List<string>(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var f = _antiForensicScanner.ScanAntiForensicIndicators(out _, out var lims, latestJavawStartUtc);
            sw.Stop();
            return (Skipped: false, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var dnsTask = Task.Run(() =>
        {
            if (!consent.InspectDnsCache) return (Skipped: true, Findings: new List<FindingRecord>(), Diag: new DiagnosticCheckItem(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var f = _dnsCacheScanner.ScanLocalDnsCache(out var diag);
            sw.Stop();
            return (Skipped: false, Findings: f, Diag: diag, Elapsed: sw.Elapsed);
        });

        var altTask = Task.Run(() =>
        {
            var sw = Stopwatch.StartNew();
            var accounts = new AltAccountScanner().ScanAltAccounts(discoveredInstallations);
            sw.Stop();
            return (Accounts: accounts, Elapsed: sw.Elapsed);
        });

        var ntfsDeepTask = Task.Run(() =>
        {
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Findings: new List<FindingRecord>(), Lims: new List<string>(), Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            NtfsDeepInspector.RunScopedChecks(minecraftRootsForBrowser, f, lims);
            sw.Stop();
            return (Skipped: false, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var platformTask = Task.Run(() =>
        {
            var collectors = PlatformCollectorFactory.CreateForCurrentOs();
            var results = new List<(string Name, List<FindingRecord> Findings, List<string> Lims, TimeSpan Elapsed)>();
            foreach (var collector in collectors)
            {
                if (!collector.IsSupported) continue;
                var sw = Stopwatch.StartNew();
                var f = new List<FindingRecord>();
                var lims = new List<string>();
                collector.Collect(f, lims, minecraftRootsForBrowser);
                sw.Stop();
                results.Add((collector.PlatformName, f, lims, sw.Elapsed));
            }
            return results;
        });

        // v5.0.0: Parallel deep collectors (SessionLogCorrelator, HotSpot Metaspace/CoW, VSS, Raw $MFT, Amcache, SRUM, Surviving Artifacts)
        var sessionLogTask = Task.Run(() =>
        {
            var sw = Stopwatch.StartNew();
            var f = new List<FindingRecord>();
            var logs = SessionLogCorrelator.ScanInstances(report.MinecraftInstallations, f);
            sw.Stop();
            return (Logs: logs, Findings: f, Elapsed: sw.Elapsed);
        });

        var metaspaceTask = Task.Run(() =>
        {
            var audits = new List<MetaspaceProcessAuditRecord>();
            var f = new List<FindingRecord>();
            if (!OperatingSystem.IsWindows() || preScannedProcesses == null)
                return (Audits: audits, Findings: f, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            foreach (var proc in preScannedProcesses.Where(p => p.IsGameProcess))
            {
                var openSet = new HashSet<string>(proc.OpenHandleJarPaths ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
                audits.Add(HotSpotMetaspaceScanner.AuditLiveJavaProcess(proc, verifiedDiskInternalClasses, openSet, f));
            }
            sw.Stop();
            return (Audits: audits, Findings: f, Elapsed: sw.Elapsed);
        });

        var vssTask = Task.Run(() =>
        {
            var recs = new List<RecoveredDeletedArtifactRecord>();
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Recs: recs, Findings: f, Lims: lims, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            recs = VssSnapshotInspector.InspectExistingSnapshots(minecraftRootsForBrowser, knownLiveTargetPaths, f, lims);
            sw.Stop();
            return (Skipped: false, Recs: recs, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var mftTask = Task.Run(() =>
        {
            var recs = new List<RecoveredDeletedArtifactRecord>();
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Recs: recs, Findings: f, Lims: lims, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            recs = RawMftScanner.ScanVolumesForDeletedArtifacts(minecraftRootsForBrowser, f, lims);
            sw.Stop();
            return (Skipped: false, Recs: recs, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var amcacheTask = Task.Run(() =>
        {
            var recs = new List<AmcacheEntryRecord>();
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Recs: recs, Findings: f, Lims: lims, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            recs = AmcacheParser.CollectAndEvaluate(f, lims);
            sw.Stop();
            return (Skipped: false, Recs: recs, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var srumTask = Task.Run(() =>
        {
            var recs = new List<SrumEntryRecord>();
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Recs: recs, Findings: f, Lims: lims, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            recs = SrumParser.CollectAndEvaluate(f, lims, latestJavawStartUtc);
            sw.Stop();
            return (Skipped: false, Recs: recs, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        var survivingTask = Task.Run(() =>
        {
            var f = new List<FindingRecord>();
            var lims = new List<string>();
            if (!OperatingSystem.IsWindows())
                return (Skipped: true, Findings: f, Lims: lims, Elapsed: TimeSpan.Zero);
            var sw = Stopwatch.StartNew();
            SurvivingArtifactsScanner.CollectAll(f, lims);
            sw.Stop();
            return (Skipped: false, Findings: f, Lims: lims, Elapsed: sw.Elapsed);
        });

        await Task.WhenAll(regTask, usbTask, browserTask, fileTask, svcTask, antiTask, dnsTask, altTask, ntfsDeepTask, platformTask,
            sessionLogTask, metaspaceTask, vssTask, mftTask, amcacheTask, srumTask, survivingTask);

        // Merge collector results deterministically on the coordinator thread.
        var regRes = regTask.Result;
        if (!regRes.Skipped)
        {
            report.RegistryEvidence.AddRange(regRes.Items);
            report.Findings.AddRange(regRes.Findings);
            foreach (var item in regRes.Items)
            {
                observations.Add(new RawObservation
                {
                    ObservationType = "RegistryObservation",
                    SourceCollector = "RegistryScanner",
                    SourceIdentity = "WindowsRegistry",
                    Provenance = "Registry",
                    TargetEntityId = $"reg:{item.KeyPath.ToLowerInvariant()}:{item.ValueName.ToLowerInvariant()}",
                    Properties = new Dictionary<string, string>
                    {
                        ["KeyPath"] = item.KeyPath,
                        ["ValueName"] = item.ValueName,
                        ["ValueData"] = item.ValueData,
                        ["ArtifactCategory"] = item.Significance
                    }
                });
            }
            outcomes.Add(CollectionOutcome.Succeeded("RegistryScanner", regRes.Items.Count, regRes.Elapsed));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-REGISTRY",
                CheckName = "Windows Registry Artifacts",
                Source = "RegistryScanner",
                Status = CheckStatus.PASSED,
                Reason = $"Audited UserAssist, PCA, and Run registry hives ({regRes.Items.Count} entries collected)."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("RegistryScanner", "Registry inspection excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-REGISTRY",
                CheckName = "Windows Registry Artifacts",
                Source = "RegistryScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Registry artifacts audit was excluded from scan scope."
            });
        }

        var usbRes = usbTask.Result;
        if (!usbRes.Skipped)
        {
            report.UsbEvidence.AddRange(usbRes.Devices);
            report.Findings.AddRange(usbRes.Findings);
            foreach (var usb in usbRes.Devices)
            {
                observations.Add(new RawObservation
                {
                    ObservationType = "UsbObservation",
                    SourceCollector = "UsbHistoryScanner",
                    SourceIdentity = "USBSTOR/VHD",
                    Provenance = "SYSTEM\\CurrentControlSet\\Enum\\USBSTOR",
                    TargetEntityId = $"usb:{usb.SerialNumber.ToLowerInvariant()}",
                    Properties = new Dictionary<string, string>
                    {
                        ["DeviceName"] = usb.DeviceName,
                        ["SerialNumber"] = usb.SerialNumber,
                        ["LastConnected"] = usb.LastConnectedTime?.ToString("O") ?? string.Empty
                    }
                });
            }
            outcomes.Add(CollectionOutcome.Succeeded("UsbHistoryScanner", usbRes.Devices.Count, usbRes.Elapsed));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-USB-HISTORY",
                CheckName = "USB & Virtual Disk (VHD) History",
                Source = "USBSTOR/VHDMP",
                Status = CheckStatus.PASSED,
                Reason = $"Enumerated {usbRes.Devices.Count} historical USB/virtual disk device(s)."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("UsbHistoryScanner", "USB inspection excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-USB-HISTORY",
                CheckName = "USB Storage Device History",
                Source = "USBSTOR",
                Status = CheckStatus.SKIPPED,
                Reason = "USB device history audit was excluded from scan scope."
            });
        }

        var browserRes = browserTask.Result;
        report.BrowserEvidence.AddRange(browserRes.Items);
        report.Findings.AddRange(browserRes.Findings);
        report.DiagnosticChecks.Add(browserRes.Diag);
        if (consent.InspectBrowserHistory)
        {
            foreach (var b in browserRes.Items)
            {
                observations.Add(new RawObservation
                {
                    ObservationType = "BrowserObservation",
                    SourceCollector = "BrowserHistoryScanner",
                    SourceIdentity = b.BrowserName,
                    Provenance = "BrowserHistory",
                    TargetEntityId = $"browser:{b.Domain.ToLowerInvariant()}",
                    Properties = new Dictionary<string, string>
                    {
                        ["Browser"] = b.BrowserName,
                        ["Domain"] = b.Domain,
                        ["Category"] = b.MatchedCheatCategory,
                        ["VisitTime"] = b.VisitTime?.ToString("O") ?? string.Empty
                    }
                });
            }
            outcomes.Add(CollectionOutcome.Succeeded("BrowserHistoryScanner", browserRes.Items.Count, browserRes.Elapsed));
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("BrowserHistoryScanner", "Browser history excluded from scan scope."));
        }

        var fileRes = fileTask.Result;
        if (!fileRes.Skipped)
        {
            report.FileDiscoveries.AddRange(fileRes.Files);
            report.Findings.AddRange(fileRes.Findings);
            foreach (var note in fileRes.Notes)
            {
                if (!report.TechnicalLimitations.Contains(note))
                    report.TechnicalLimitations.Add(note);
            }
            foreach (var df in fileRes.Files)
            {
                observations.Add(RawObservation.CreateFileObservation(
                    "FileDiscoveryScanner",
                    df.FilePath,
                    df.FileSizeBytes,
                    df.Sha256,
                    df.LastModified,
                    df.SuspicionReason));
            }
            outcomes.Add(CollectionOutcome.Succeeded("FileDiscoveryScanner", fileRes.Files.Count, fileRes.Elapsed, fileRes.Notes));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-FILE-DISCOVERY",
                CheckName = "File Discovery & Recycle Bin Audit",
                Source = "FileDiscoveryScanner",
                Status = CheckStatus.PASSED,
                Reason = $"Discovered {fileRes.Files.Count} notable file artifacts in user staging directories ({fileRes.Elapsed.TotalSeconds:F1}s)."
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("FileDiscoveryScanner", "File discovery excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-FILE-DISCOVERY",
                CheckName = "File Discovery & Recycle Bin Audit",
                Source = "FileDiscoveryScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "File discovery audit was excluded from scan scope."
            });
        }

        var svcRes = svcTask.Result;
        if (!svcRes.Skipped)
        {
            report.ServicesAndDrivers.AddRange(svcRes.Records);
            report.Findings.AddRange(svcRes.Findings);
            report.DiagnosticChecks.Add(svcRes.Diag);
            foreach (var s in svcRes.Records)
            {
                observations.Add(new RawObservation
                {
                    ObservationType = "ServiceDriverObservation",
                    SourceCollector = "ServiceAndDriverScanner",
                    SourceIdentity = s.IsDriver ? "Driver" : "Service",
                    Provenance = s.Source,
                    TargetEntityId = $"service:{s.Name.ToLowerInvariant()}",
                    Properties = new Dictionary<string, string>
                    {
                        ["ServiceName"] = s.Name,
                        ["DisplayName"] = s.DisplayName,
                        ["BinaryPath"] = s.ImagePath,
                        ["ServiceType"] = s.ServiceType.ToString()
                    }
                });
            }
            outcomes.Add(CollectionOutcome.Succeeded("ServiceAndDriverScanner", svcRes.Records.Count, svcRes.Elapsed));
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("ServiceAndDriverScanner", "Services and drivers excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-SERVICES-DRIVERS",
                CheckName = "Services & Kernel Drivers",
                Source = "ServiceAndDriverScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Services and drivers audit was excluded from scan scope."
            });
        }

        var antiRes = antiTask.Result;
        if (!antiRes.Skipped)
        {
            report.Findings.AddRange(antiRes.Findings);
            foreach (var lim in antiRes.Lims)
            {
                if (!report.TechnicalLimitations.Contains(lim))
                    report.TechnicalLimitations.Add(lim);
            }
            outcomes.Add(CollectionOutcome.Succeeded("AntiForensicScanner", antiRes.Findings.Count, antiRes.Elapsed, antiRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-ANTIFORENSICS",
                CheckName = "Anti-Forensic & Tampering Indicators",
                Source = "AntiForensicScanner",
                Status = antiRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = antiRes.Findings.Count > 0
                    ? $"Flagged {antiRes.Findings.Count} configuration, service-restart, event-log, or tampering indicator(s)."
                    : "No Prefetch disabling, service restarts, critical log clear, hosts redirect, or IFEO hook indicators observed." +
                      (antiRes.Lims.Count > 0 ? $" ({antiRes.Lims.Count} privileged check(s) unavailable without elevation)" : string.Empty)
            });
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("AntiForensicScanner", "Anti-forensic audit excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-ANTIFORENSICS",
                CheckName = "Anti-Forensic & Tampering Indicators",
                Source = "AntiForensicScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Anti-forensic audit was excluded from scan scope."
            });
        }

        var dnsRes = dnsTask.Result;
        if (!dnsRes.Skipped)
        {
            report.Findings.AddRange(dnsRes.Findings);
            report.DiagnosticChecks.Add(dnsRes.Diag);
            outcomes.Add(dnsRes.Diag.Status == CheckStatus.UNAVAILABLE
                ? CollectionOutcome.SourceUnavailable("DnsCacheScanner", dnsRes.Diag.Reason)
                : CollectionOutcome.Succeeded("DnsCacheScanner", dnsRes.Findings.Count, dnsRes.Elapsed));
        }
        else
        {
            outcomes.Add(CollectionOutcome.SourceUnavailable("DnsCacheScanner", "Local DNS cache audit excluded from scan scope."));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-DNS-CACHE",
                CheckName = "Local Windows DNS Cache Audit",
                Source = "DnsCacheScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Local DNS cache audit was excluded from scan scope."
            });
        }

        // v4.0.0: Alt accounts (usernames/UUIDs/launchers only — strictly zero tokens)
        var altRes = altTask.Result;
        report.AltAccounts.AddRange(altRes.Accounts);
        outcomes.Add(CollectionOutcome.Succeeded("AltAccountScanner", altRes.Accounts.Count, altRes.Elapsed));
        report.DiagnosticChecks.Add(new DiagnosticCheckItem
        {
            CheckId = "CHK-ALT-ACCOUNTS",
            CheckName = "Minecraft Account Inventory (Zero Tokens)",
            Source = "AltAccountScanner",
            Status = CheckStatus.PASSED,
            Reason = $"Discovered {altRes.Accounts.Count} account identifier record(s) (usernames, UUIDs, launcher names only; no tokens read)."
        });

        // v4.0.0: Scoped NTFS deep inspection ($SI vs $FN timestomp, Unicode/RTLO, ADS, OEM cache)
        var ntfsRes = ntfsDeepTask.Result;
        if (!ntfsRes.Skipped)
        {
            report.Findings.AddRange(ntfsRes.Findings);
            foreach (var lim in ntfsRes.Lims)
            {
                if (!report.TechnicalLimitations.Contains(lim))
                    report.TechnicalLimitations.Add(lim);
            }
            outcomes.Add(CollectionOutcome.Succeeded("NtfsDeepInspector", ntfsRes.Findings.Count, ntfsRes.Elapsed, ntfsRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-NTFS-DEEP",
                CheckName = "Scoped NTFS MFT, Unicode & ADS Audit",
                Source = "NtfsDeepInspector",
                Status = ntfsRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = ntfsRes.Findings.Count > 0
                    ? $"Flagged {ntfsRes.Findings.Count} NTFS timestomp, Unicode/RTLO spoofing, ADS, or cache anomaly indicator(s)."
                    : "No scoped NTFS MFT timestomp, Unicode/RTLO spoofing, or ADS anomalies found." +
                      (ntfsRes.Lims.Count > 0 ? $" ({ntfsRes.Lims.Count} check(s) limited without elevation)" : string.Empty)
            });
        }

        // v4.0.0: Cross-platform native collectors (macOS / Linux)
        foreach (var pr in platformTask.Result)
        {
            report.Findings.AddRange(pr.Findings);
            foreach (var lim in pr.Lims)
            {
                if (!report.TechnicalLimitations.Contains(lim))
                    report.TechnicalLimitations.Add(lim);
            }
            outcomes.Add(CollectionOutcome.Succeeded($"PlatformCollector:{pr.Name}", pr.Findings.Count, pr.Elapsed, pr.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = $"CHK-PLATFORM-{pr.Name.ToUpperInvariant()}",
                CheckName = $"{pr.Name} Native Forensic Audit",
                Source = $"PlatformCollector:{pr.Name}",
                Status = pr.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Completed {pr.Name} native forensic sweep ({pr.Findings.Count} finding(s))."
            });
        }

        // v5.0.0: Merge unified deep collectors deterministically
        var slRes = sessionLogTask.Result;
        report.SessionLogCorrelations.AddRange(slRes.Logs);
        report.Findings.AddRange(slRes.Findings);
        outcomes.Add(CollectionOutcome.Succeeded("SessionLogCorrelator", slRes.Logs.Count, slRes.Elapsed));
        report.DiagnosticChecks.Add(new DiagnosticCheckItem
        {
            CheckId = "CHK-SESSION-LOGS",
            CheckName = "Compressed Session Logs (.log.gz + latest.log)",
            Source = "SessionLogCorrelator",
            Status = slRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
            Reason = $"Parsed {slRes.Logs.Count} Minecraft session log(s) ({slRes.Findings.Count} finding(s))."
        });

        var msRes = metaspaceTask.Result;
        report.MetaspaceAudits.AddRange(msRes.Audits);
        report.Findings.AddRange(msRes.Findings);
        if (msRes.Audits.Count > 0)
        {
            outcomes.Add(CollectionOutcome.Succeeded("HotSpotMetaspaceScanner", msRes.Audits.Sum(a => a.TotalClassesEnumerated), msRes.Elapsed));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-HOTSPOT-METASPACE",
                CheckName = "Live HotSpot Metaspace (gHotSpotVMStructs) & CoW .text",
                Source = "HotSpotMetaspaceScanner",
                Status = msRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = string.Join("; ", msRes.Audits.Select(a => $"PID {a.ProcessId}: {a.Status} ({a.TotalClassesEnumerated} classes, {a.OrphanGameClasses.Count} unverified)"))
            });
        }

        var vssRes = vssTask.Result;
        if (!vssRes.Skipped)
        {
            report.RecoveredArtifacts.AddRange(vssRes.Recs);
            report.Findings.AddRange(vssRes.Findings);
            foreach (var lim in vssRes.Lims)
                if (!report.TechnicalLimitations.Contains(lim)) report.TechnicalLimitations.Add(lim);
            outcomes.Add(CollectionOutcome.Succeeded("VssSnapshotInspector", vssRes.Recs.Count, vssRes.Elapsed, vssRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-VSS-RECOVERY",
                CheckName = "Volume Shadow Copy Read-Only Recovery",
                Source = "VssSnapshotInspector",
                Status = vssRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Recovered/inspected {vssRes.Recs.Count} snapshot artifact(s)" + (vssRes.Lims.Count > 0 ? $" ({vssRes.Lims.Count} note(s))" : ".")
            });
        }

        var mftRes = mftTask.Result;
        if (!mftRes.Skipped)
        {
            report.RecoveredArtifacts.AddRange(mftRes.Recs);
            report.Findings.AddRange(mftRes.Findings);
            foreach (var lim in mftRes.Lims)
                if (!report.TechnicalLimitations.Contains(lim)) report.TechnicalLimitations.Add(lim);
            outcomes.Add(CollectionOutcome.Succeeded("RawMftScanner", mftRes.Recs.Count, mftRes.Elapsed, mftRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-RAW-MFT",
                CheckName = "Raw NTFS $MFT & TRIM-Aware Recovery",
                Source = "RawMftScanner",
                Status = mftRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Inspected deleted $MFT records ({mftRes.Recs.Count} candidate(s))" + (mftRes.Lims.Count > 0 ? $" ({mftRes.Lims.Count} note(s))" : ".")
            });
        }

        var amcRes = amcacheTask.Result;
        if (!amcRes.Skipped)
        {
            report.AmcacheEntries.AddRange(amcRes.Recs);
            report.Findings.AddRange(amcRes.Findings);
            foreach (var lim in amcRes.Lims)
                if (!report.TechnicalLimitations.Contains(lim)) report.TechnicalLimitations.Add(lim);
            outcomes.Add(CollectionOutcome.Succeeded("AmcacheParser", amcRes.Recs.Count, amcRes.Elapsed, amcRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-AMCACHE-REGF",
                CheckName = "Amcache.hve Structured Regf & SHA-1 Audit",
                Source = "AmcacheParser",
                Status = amcRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Parsed {amcRes.Recs.Count} Amcache entry/entries ({amcRes.Findings.Count} finding(s))."
            });
        }

        var srumRes = srumTask.Result;
        if (!srumRes.Skipped)
        {
            report.SrumEntries.AddRange(srumRes.Recs);
            report.Findings.AddRange(srumRes.Findings);
            foreach (var lim in srumRes.Lims)
                if (!report.TechnicalLimitations.Contains(lim)) report.TechnicalLimitations.Add(lim);
            outcomes.Add(CollectionOutcome.Succeeded("SrumParser", srumRes.Recs.Count, srumRes.Elapsed, srumRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-SRUM-DB",
                CheckName = "SRUM Execution & Network Telemetry (SRUDB.dat)",
                Source = "SrumParser",
                Status = srumRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Parsed {srumRes.Recs.Count} relevant SRUM row(s) ({srumRes.Findings.Count} finding(s))."
            });
        }

        var survRes = survivingTask.Result;
        if (!survRes.Skipped)
        {
            report.Findings.AddRange(survRes.Findings);
            foreach (var lim in survRes.Lims)
                if (!report.TechnicalLimitations.Contains(lim)) report.TechnicalLimitations.Add(lim);
            outcomes.Add(CollectionOutcome.Succeeded("SurvivingArtifactsScanner", survRes.Findings.Count, survRes.Elapsed, survRes.Lims));
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-SURVIVING-ARTIFACTS",
                CheckName = "ActivitiesCache, WER Crash Modules & Search Index",
                Source = "SurvivingArtifactsScanner",
                Status = survRes.Findings.Count > 0 ? CheckStatus.FLAGGED : CheckStatus.PASSED,
                Reason = $"Completed surviving-artifact sweep ({survRes.Findings.Count} finding(s))."
            });
        }

        // Workstream A (F-001, F-002, F-003, F-014, F-015, F-016):
        // Attach observations, collection outcomes, and build in-memory Evidence Graph
        update.PercentComplete = 98;
        progress?.Report(update);
        report.RawObservations = observations;
        report.CollectionOutcomes = outcomes;

        var graphBridge = new GraphSerializationBridge();
        report.EvidenceGraph = graphBridge.BuildGraphFromObservations(observations, report);

        // Validate Evidence Graph and record diagnostic check
        if (report.EvidenceGraph == null || !report.EvidenceGraph.IsValid || report.EvidenceGraph.IsResourceBounded)
        {
            string err = report.EvidenceGraph?.IsResourceBounded == true
                ? "Evidence Graph exceeded maximum node or edge resource limits; scan graph is incomplete."
                : (report.EvidenceGraph != null && !report.EvidenceGraph.IsValid
                    ? $"Evidence Graph validation failed: {string.Join("; ", report.EvidenceGraph.ValidationErrors)}"
                    : "Evidence Graph construction failed.");

            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-EVIDENCE-GRAPH",
                CheckName = "Evidence Graph Integrity & Bounds",
                Source = "EvidenceGraph",
                Status = CheckStatus.ERROR,
                Reason = err
            });
        }
        else
        {
            report.DiagnosticChecks.Add(new DiagnosticCheckItem
            {
                CheckId = "CHK-EVIDENCE-GRAPH",
                CheckName = "Evidence Graph Integrity & Bounds",
                Source = "EvidenceGraph",
                Status = CheckStatus.PASSED,
                Reason = $"Constructed and validated Directed Attributed Evidence Graph ({report.EvidenceGraph.NodeCount} nodes, {report.EvidenceGraph.EdgeCount} edges)."
            });
        }

        // Document any restricted or unavailable collector outcomes into technical limitations
        foreach (var outcome in outcomes.Where(o => o.Status != CollectionStatus.Success))
        {
            string lim = $"{outcome.CollectorName} ({outcome.Status}): {outcome.Reason ?? "Scope restricted or unavailable"}";
            if (!report.TechnicalLimitations.Contains(lim))
            {
                report.TechnicalLimitations.Add(lim);
            }
        }

        // 10. Multi-Source Evidence Correlation & Software State Assessment
        var correlatedAssessments = _correlationEngine.Correlate(report, activePolicy);
        report.CorrelatedAssessments.AddRange(correlatedAssessments);

        // Add or update policy violation findings identified through correlation
        foreach (var assessment in correlatedAssessments.Where(a => a.IsPolicyViolation))
        {
            var existing = report.Findings.FirstOrDefault(f => f.DetectionName.Contains(assessment.SoftwareName, StringComparison.OrdinalIgnoreCase));
            if (existing != null)
            {
                existing.PolicyViolationScope = assessment.Policy.ToString();
                if (assessment.Policy == GameplayPolicy.PROHIBITED_POSSESSION && existing.Severity < Severity.High)
                {
                    existing.Severity = Severity.High;
                }
                existing.TechnicalExplanation += $" • Policy Violation: {assessment.PolicyEvaluationExplanation}";
            }
            else
            {
                var evidenceCat = assessment.State == SoftwareEvidenceState.SoftwarePresent ? EvidenceCategory.Disk :
                                  assessment.State == SoftwareEvidenceState.SoftwareActiveDuringSession ? EvidenceCategory.ActiveInScanWindow :
                                  assessment.State == SoftwareEvidenceState.SoftwareInteractingWithMinecraft ? EvidenceCategory.Injected :
                                  assessment.State == SoftwareEvidenceState.SoftwareExecuted ? EvidenceCategory.RunningProcess :
                                  EvidenceCategory.PolicyViolation;

                // Forensic Correctness (FND-005): Possession violation of idle file on disk is StrongIndicator, NOT ConfirmedCheatArtifact
                var classification = (assessment.Policy == GameplayPolicy.PROHIBITED_POSSESSION && assessment.State == SoftwareEvidenceState.SoftwarePresent)
                    ? FindingClassification.StrongIndicator
                    : (evidenceCat == EvidenceCategory.ActiveInScanWindow ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator);

                var evState = (classification == FindingClassification.ConfirmedCheatArtifact && assessment.Confidence == ConfidenceLevel.Certain)
                    ? EvidenceState.CONFIRMED
                    : EvidenceState.STRONG_INDICATOR;

                report.Findings.Add(new FindingRecord
                {
                    RuleId = assessment.Policy == GameplayPolicy.PROHIBITED_POSSESSION ? "POLICY-POSSESSION-VIOLATION" : "POLICY-CORRELATED-VIOLATION",
                    DetectionName = $"Policy Violation ({assessment.Policy}): {assessment.SoftwareName}",
                    FindingTitle = $"Policy Violation ({assessment.Policy}): {assessment.SoftwareName}",
                    Category = FindingCategory.PolicyViolation,
                    EvidenceCategory = evidenceCat,
                    Classification = classification,
                    Severity = (evidenceCat == EvidenceCategory.ActiveInScanWindow || evidenceCat == EvidenceCategory.Injected) ? Severity.Critical : Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = assessment.Confidence,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceState = evState,
                    SoftwareState = assessment.State,
                    SoftwareStateDescription = assessment.StateDescription,
                    PolicyViolationScope = assessment.Policy.ToString(),
                    EvidenceSource = "EvidenceCorrelationEngine",
                    FilePath = assessment.FilePath,
                    FileSha256 = assessment.Sha256,
                    IsInScanWindow = evidenceCat == EvidenceCategory.ActiveInScanWindow || evidenceCat == EvidenceCategory.Injected,
                    EvidenceClusterId = "CLUSTER-" + assessment.SoftwareName.ToLowerInvariant().Replace(" ", "-"),
                    Interpretation = assessment.WhatIsProven,
                    TechnicalExplanation = assessment.PolicyEvaluationExplanation,
                    WhyItMatters = $"Server policy for {activePolicy.Gamemode} prohibits {assessment.Policy.ToString().ToLowerInvariant().Replace('_', ' ')} of this software.",
                    AlternativeLegitimateExplanations = assessment.AlternativeLegitimateExplanations,
                    WhatIsProven = assessment.WhatIsProven,
                    WhatIsNotProven = assessment.WhatIsNotProven,
                    Limitations = "Possession on disk violates server policy; does not prove execution, injection, or active gameplay use.",
                    RecommendedReview = "Review policy documentation and player history.",
                    RelatedEvidenceIds = assessment.SupportingEvidenceIds
                });
            }
        }

        // Guardrail #1: Behaviorally correlate unverified MOD-EMBEDDED-EXECUTABLE JARs to unsigned
        // temp DLLs actively loaded inside javaw.exe (zero hardcoded DLL names).
        CorrelateEmbeddedModToLoadedTempDlls(report);

        // v3.3.2: Smart escalation & session-log cross-check for deleted Prefetch/USN mod JARs and Temp DLLs.
        EvaluateAndEmitPrefetchDeletedTargets(report, pendingPrefetchDeletedRecords, usnDeletedEvents, latestJavawStartUtc);

        // v5.0.0: Enrich deleted mod JAR findings with multi-session .log.gz corroboration notes (only if not already cross-checked!)
        if (report.SessionLogCorrelations.Count > 0)
        {
            foreach (var f in report.Findings.Where(x =>
                x.RuleId is "EXEC-PREFETCH-DELETED-TARGET" or "RECOVERED-MFT-METADATA-ONLY" &&
                !string.IsNullOrWhiteSpace(x.FilePath) &&
                x.FilePath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) &&
                !x.Interpretation.Contains("Session log cross-check", StringComparison.OrdinalIgnoreCase)))
            {
                string corr = SessionLogCorrelator.CorrelateDeletedJarToSessions(f.FilePath!, f.ObservedTimestamp, report.SessionLogCorrelations);
                if (!string.IsNullOrWhiteSpace(corr))
                    f.Interpretation += $" • Session log cross-check: {corr}";
            }
        }

        // v5.0.0: Systemic Authenticode publisher gate, Audit/SS Utility tagging, and temp-installer hygiene pass
        ApplySystemicFalsePositiveHygienePass(report, latestJavawStartUtc);

        // Conclude and seal report
        stopwatch.Stop();
        report.ScanCompletedAt = DateTimeOffset.UtcNow;
        report.ScanDurationMs = stopwatch.ElapsedMilliseconds;

        // Formulate Differentiated Investigation Verdict (F-009)
        report.RecomputeSummaryCounts();

        bool hasMinecraftAssociatedCheat = report.Findings.Any(f =>
            (f.Classification == FindingClassification.ConfirmedCheatArtifact || f.Severity == Severity.Critical) &&
            (f.EvidenceCategory == EvidenceCategory.Injected ||
             (f.EvidenceCategory == EvidenceCategory.ActiveInScanWindow && f.RuleId != "PROC-CHEAT-PROCESS-RUNNING") ||
             (f.TargetProcessName != null && f.TargetProcessName.Contains("javaw", StringComparison.OrdinalIgnoreCase) && f.EvidenceCategory != EvidenceCategory.Disk && f.EvidenceCategory != EvidenceCategory.RunningProcess)));

        bool hasSuspiciousRuntime = report.Findings.Any(f =>
            (f.Classification == FindingClassification.Suspicious || f.Classification == FindingClassification.NeedsReview || f.Severity >= Severity.Medium) &&
            (f.EvidenceCategory == EvidenceCategory.RunningProcess ||
             f.EvidenceCategory == EvidenceCategory.LoadedModule ||
             f.EvidenceCategory == EvidenceCategory.Injected ||
             f.EvidenceCategory == EvidenceCategory.ActiveInScanWindow));

        bool hasProhibitedArtifactDiskOrHistory = report.Findings.Any(f =>
            (f.Classification == FindingClassification.ConfirmedCheatArtifact || f.Severity >= Severity.Medium) &&
            (f.EvidenceCategory == EvidenceCategory.Disk || f.EvidenceCategory == EvidenceCategory.Historical || f.EvidenceCategory == EvidenceCategory.FileDeletion));

        var requiredCheckIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "CHK-INSTALLATIONS",
            "CHK-MOD-INVENTORY",
            "CHK-PROCESS-MODULES",
            "CHK-FILE-DISCOVERY",
            "CHK-EVIDENCE-GRAPH"
        };

        bool hasUnavailableRequiredTelemetry =
            report.DiagnosticChecks.Any(c => requiredCheckIds.Contains(c.CheckId) && c.Status != CheckStatus.PASSED) ||
            report.CollectionOutcomes.Any(o =>
                (o.CollectorName is "InstallationLocator" or "ModInspection" or "ProcessScanner" or "FileDiscoveryScanner") &&
                o.Status is not (CollectionStatus.Success or CollectionStatus.PartialSuccess)) ||
            report.CollectionOutcomes.Any(o =>
                (o.CollectorName is "InstallationLocator" or "ModInspection" or "ProcessScanner" or "FileDiscoveryScanner") &&
                o.Status == CollectionStatus.PartialSuccess) ||
            report.RunningProcesses.Any(p => p.ModuleStatus != ModuleEnumerationStatus.Complete) ||
            report.DiagnosticChecks.Any(c => c.CheckId == "CHK-EVIDENCE-GRAPH" && (c.Status == CheckStatus.FLAGGED || c.Status == CheckStatus.ERROR)) ||
            (report.EvidenceGraph == null || !report.EvidenceGraph.IsValid || report.EvidenceGraph.IsResourceBounded);

        if (hasMinecraftAssociatedCheat)
        {
            report.Verdict.OverallAssessment = InvestigationVerdict.StrongEvidenceMinecraft;
            report.Verdict.Recommendation = "Confirmed prohibited cheat artifact with direct runtime association to the Minecraft process. Immediate review required.";
            report.Verdict.KeyTakeaways.Add("Verified technical connection (Java agent, memory module, or active session loading) between cheat software and Minecraft.");
        }
        else if (hasUnavailableRequiredTelemetry)
        {
            report.Verdict.OverallAssessment = InvestigationVerdict.InconclusiveTelemetry;
            report.Verdict.Recommendation = "Critical forensic telemetry was restricted, incomplete, skipped, or inaccessible in current scan context. Investigation is inconclusive; disk/history observations remain independently reportable.";
            report.Verdict.KeyTakeaways.Add("One or more required collectors did not complete; findings in this report do not represent full requested coverage.");
        }
        else if (hasSuspiciousRuntime)
        {
            report.Verdict.OverallAssessment = InvestigationVerdict.SuspiciousRuntimeReview;
            report.Verdict.Recommendation = "Identified suspicious runtime processes or unverified memory modules executing during scan. Human staff review required.";
            report.Verdict.KeyTakeaways.Add("Runtime observations require verification of module provenance and active process behavior.");
        }
        else if (hasProhibitedArtifactDiskOrHistory)
        {
            report.Verdict.OverallAssessment = InvestigationVerdict.ProhibitedArtifactNotActive;
            report.Verdict.Recommendation = "Prohibited software artifact or historical execution trace identified on system. No active runtime association with Minecraft was observed during this scan.";
            report.Verdict.KeyTakeaways.Add("Confirmed file on disk or historical execution artifact; no proof of runtime activity in the inspected Minecraft session.");
            report.Verdict.UnansweredQuestions.Add("Did the player use this software during earlier unmonitored matches or outside this server?");
        }
        else
        {
            report.Verdict.OverallAssessment = InvestigationVerdict.NoProhibitedIndicators;
            report.Verdict.Recommendation = "All evaluated checks completed normally. No known prohibited cheat software, suspicious temp injections, or policy violations found in inspected scope.";
            report.Verdict.KeyTakeaways.Add("No confirmed signatures or anomalous runtime modules detected within tested coverage.");
        }

        // Build chronological forensic timeline across processes, findings, and execution history
        PopulateTimelineEvents(report);

        // v5.1.0: Determine explicit per-instance "Hack Loaded in Instance?" verdict
        EvaluateInstanceHackLoadedVerdicts(report);

        // Compute calibrated cheating likelihood score with transparent breakdown
        var likelihood = CheatingLikelihoodCalculator.Evaluate(report, hasUnavailableRequiredTelemetry);
        report.Verdict.LikelihoodScorePercent = likelihood.ScorePercent;
        report.Verdict.ActiveSessionRiskPercent = likelihood.ActiveSessionRiskPercent;
        report.Verdict.HistoricalExternalRiskPercent = likelihood.HistoricalExternalRiskPercent;
        report.Verdict.LikelihoodBand = likelihood.Band;
        report.Verdict.LikelihoodSummary = likelihood.Summary;
        report.Verdict.LikelihoodFactors = likelihood.Factors.ToList();
        report.Verdict.ScoreBreakdown = likelihood.ScoreBreakdown?.ToList() ?? new List<string>();

        // Cryptographic Seal
        report.ReportIntegrityHash = ReportIntegrityValidator.ComputeReportSeal(report);

        update.PercentComplete = 100;
        update.CurrentCategory = "Scan Complete";
        update.CurrentAction = "Forensic report sealed and ready.";
        progress?.Report(update);

        return report;
        }
        finally
        {
            _onlineConsentActive = false;
        }
    }

    private static void EmitDeepModFindings(
        StandaloneReport report,
        ModMetadata meta,
        ModVerificationResult verResult,
        DiscoveredModItem modItem,
        string instanceId,
        string instanceName,
        string jarPath,
        Hashing.FileHashResult hashResult,
        bool isPolicyProhibited = false)
    {
        bool isVerifiedCatalogRelease = verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE &&
                                        meta.MatchedCheatSignatures.Count == 0 &&
                                        !isPolicyProhibited;

        if (meta.EmbeddedExecutables.Count > 0)
        {
            bool isCheatNativeOrMatched = meta.MatchedCheatSignatures.Count > 0 ||
                meta.EmbeddedExecutables.Any(e =>
                    Cheats.CheatDetectionDatabase.MatchFileName(Path.GetFileName(e)) != null ||
                    e.Contains("imgui", StringComparison.OrdinalIgnoreCase));
            bool downgradeVerified = isVerifiedCatalogRelease && !isCheatNativeOrMatched;
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-EMBEDDED-EXECUTABLE",
                DetectionName = downgradeVerified
                    ? $"Embedded Native Helper in Verified Mod JAR: {modItem.Name}"
                    : $"Executable Payload Embedded in Mod JAR: {modItem.Name}",
                FindingTitle = downgradeVerified
                    ? $"Verified Mod Native Helper: {modItem.Name}"
                    : $"Executable Payload Embedded in Mod JAR: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.Disk,
                Classification = downgradeVerified
                    ? FindingClassification.Informational
                    : (isCheatNativeOrMatched ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator),
                Severity = downgradeVerified
                    ? Severity.Informational
                    : (isCheatNativeOrMatched ? Severity.Critical : Severity.High),
                EvidenceStrength = downgradeVerified ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = DetectionMethod.BytecodeStructure,
                EvidenceState = downgradeVerified ? EvidenceState.INCONCLUSIVE : (isCheatNativeOrMatched ? EvidenceState.CONFIRMED : EvidenceState.STRONG_INDICATOR),
                EvidenceTier = isCheatNativeOrMatched ? EvidenceTier.VerifiedProof : EvidenceTier.ContextualReview,
                EvidenceTierExplicitlySet = true,
                SoftwareState = downgradeVerified ? SoftwareEvidenceState.SoftwarePresent : SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = downgradeVerified
                    ? $"Hash-verified official Modrinth/CurseForge release '{modItem.FileName}' bundles native/helper file(s): {string.Join(", ", meta.EmbeddedExecutables.Take(8))} (e.g., profiler/audio/graphics helpers). Noted for transparency only."
                    : $"Mod archive '{modItem.FileName}' embeds Windows executable/script files: {string.Join(", ", meta.EmbeddedExecutables.Take(8))}.",
                TechnicalExplanation = $"Found {meta.EmbeddedExecutables.Count} embedded native/script executable entries (including MZ header or executable extensions) inside JAR.",
                WhyItMatters = "Minecraft mods rarely embed raw Windows executables/scripts unless wrapping native JNI helpers or droppers.",
                AlternativeLegitimateExplanations = "Some cross-platform mods (e.g. spark profiler, voice chat, LWJGL wrappers) bundle OS-specific native .dll helpers under natives/.",
                WhatIsProven = "The listed executable entries physically exist inside the JAR archive.",
                WhatIsNotProven = "Does not independently prove the embedded executable was extracted or executed without process/disk evidence.",
                Limitations = "Static archive inspection only.",
                RecommendedReview = downgradeVerified ? "No action required — exact hash matches official release." : "Inspect embedded entries and verify whether they belong to an official signed release."
            });
        }

        if (meta.DisguisedMagicEntries.Count > 0 || meta.HiddenZipHeaderDelta >= 2)
        {
            bool hasMatchedCheat = meta.MatchedCheatSignatures.Count > 0;
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-DISGUISED-OR-POLYGLOT-ARCHIVE",
                DetectionName = isVerifiedCatalogRelease
                    ? $"Packaging / Nested Container Note (Verified Mod): {modItem.Name}"
                    : $"Concealed Archive / Polyglot ZIP Anomaly: {modItem.Name}",
                FindingTitle = isVerifiedCatalogRelease
                    ? $"Verified Mod Packaging Note: {modItem.Name}"
                    : $"Concealed Archive / Polyglot ZIP Anomaly: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = isVerifiedCatalogRelease
                    ? FindingClassification.Informational
                    : (hasMatchedCheat ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview),
                Severity = isVerifiedCatalogRelease
                    ? Severity.Informational
                    : (hasMatchedCheat ? Severity.Critical : Severity.Medium),
                EvidenceStrength = isVerifiedCatalogRelease ? EvidenceStrength.Weak : (hasMatchedCheat ? EvidenceStrength.Strong : EvidenceStrength.Moderate),
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.Heuristic,
                EvidenceState = isVerifiedCatalogRelease ? EvidenceState.INCONCLUSIVE : EvidenceState.STRONG_INDICATOR,
                SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = isVerifiedCatalogRelease
                    ? $"Hash-verified official release '{modItem.FileName}' contains multi-release/nested binary entries ({meta.DisguisedMagicEntries.Count}, PK delta +{meta.HiddenZipHeaderDelta}). Noted for transparency only."
                    : $"Archive '{modItem.FileName}' contains disguised binary entries ({meta.DisguisedMagicEntries.Count}) or unindexed PK headers (+{meta.HiddenZipHeaderDelta}).",
                TechnicalExplanation = $"Disguised magic entries: [{string.Join(", ", meta.DisguisedMagicEntries.Take(8))}]; Central-Directory vs Local-PK delta: {meta.HiddenZipHeaderDelta}.",
                WhyItMatters = "Resource assets renamed from .zip/.class/.exe or polyglot ZIP headers can conceal payloads from extension-based filters.",
                AlternativeLegitimateExplanations = "Bundled game asset fonts, custom resource containers, or multi-release packaging.",
                WhatIsProven = "Disguised magic bytes or extra unindexed PK headers were observed inside the file stream.",
                WhatIsNotProven = "Does not establish malicious behavior or runtime loading without decompilation.",
                Limitations = "Magic-byte probe inspects first 4 bytes of suspiciously named resources.",
                RecommendedReview = isVerifiedCatalogRelease ? "No action required — exact hash matches official release." : "Extract and inspect the disguised entries."
            });
        }

        if (meta.UndeclaredNestedJars.Count > 0)
        {
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-UNDECLARED-NESTED-JAR",
                DetectionName = isVerifiedCatalogRelease
                    ? $"Bundled Nested JAR(s) in Verified Mod: {modItem.Name}"
                    : $"Undeclared Nested JAR(s) Inside Mod: {modItem.Name}",
                FindingTitle = isVerifiedCatalogRelease
                    ? $"Verified Mod Bundled JAR(s): {modItem.Name}"
                    : $"Undeclared Nested JAR(s) Inside Mod: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = isVerifiedCatalogRelease ? FindingClassification.Informational : FindingClassification.NeedsReview,
                Severity = isVerifiedCatalogRelease ? Severity.Informational : Severity.Medium,
                EvidenceStrength = isVerifiedCatalogRelease ? EvidenceStrength.Weak : EvidenceStrength.Moderate,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.BytecodeStructure,
                EvidenceState = isVerifiedCatalogRelease ? EvidenceState.INCONCLUSIVE : EvidenceState.STRONG_INDICATOR,
                SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = isVerifiedCatalogRelease
                    ? $"Hash-verified official release '{modItem.FileName}' bundles nested JAR(s) outside fabric.mod.json/jarjar metadata: {string.Join(", ", meta.UndeclaredNestedJars.Take(8))}."
                    : $"Archive contains nested JAR(s) not declared in fabric.mod.json/jarjar metadata: {string.Join(", ", meta.UndeclaredNestedJars.Take(8))}.",
                TechnicalExplanation = $"Nested archives inspected recursively up to depth 4; {meta.UndeclaredNestedJars.Count} nested archive(s) lacked formal JiJ declarations.",
                WhyItMatters = "Undeclared nested JARs may be loaded dynamically via URLClassLoader at runtime to evade static scanners.",
                AlternativeLegitimateExplanations = "Custom plugin library shading or non-Fabric library bundling.",
                WhatIsProven = "Nested JAR files exist inside the archive outside standard Fabric/NeoForge JiJ declarations.",
                WhatIsNotProven = "Does not prove dynamic loading occurred or that nested classes are malicious.",
                Limitations = "Inspection stopped at depth 4 to maintain resource safety.",
                RecommendedReview = isVerifiedCatalogRelease ? "No action required — exact hash matches official release." : "Verify nested JAR purpose and check security flags for classloader invocation."
            });
        }

        if (meta.SecurityBehaviorFlags.Count > 0)
        {
            bool isHighTrustVerifiedMod = isVerifiedCatalogRelease && (verResult.DownloadCount ?? 0) >= 5000;

            bool hasSevereMalwareFlag = meta.SecurityBehaviorFlags.Any(f =>
                f.Contains("Webhook", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("Attach API", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("Runtime.exec", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("Shell downloader", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("POST+", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("JDK namespace", StringComparison.OrdinalIgnoreCase) ||
                (!isHighTrustVerifiedMod && f.Contains("Encrypted/encoded", StringComparison.OrdinalIgnoreCase)));

            bool hasRemoteDownload = meta.SecurityBehaviorFlags.Any(f => f.Contains("remote file download", StringComparison.OrdinalIgnoreCase));
            bool hasDynamicLoad = meta.SecurityBehaviorFlags.Any(f =>
                f.Contains("defineClass", StringComparison.OrdinalIgnoreCase) ||
                f.Contains("Reflective classloader", StringComparison.OrdinalIgnoreCase));

            // Require corroborating suspicious context (obfuscation, hollow shell, cheat signature, or download+dynamicClassLoad)
            // when offline so benign open-source mod updaters/Mixin utilities (e.g. Iris, Dynamic FPS, OptiGUI, Ksyxis, ImmediatelyFast) do not false-flag.
            bool hasSuspiciousContext =
                meta.ObfuscationFlags.Count > 0 ||
                meta.HasHollowShellPattern ||
                meta.EmbeddedExecutables.Count > 0 ||
                meta.MatchedCheatSignatures.Count > 0 ||
                isPolicyProhibited ||
                (hasRemoteDownload && hasDynamicLoad);

            if (isHighTrustVerifiedMod || (!hasSevereMalwareFlag && !hasSuspiciousContext))
            {
                // Benign updater / mixin / script / reflection symbols in unobfuscated utility mods or verified popular Modrinth releases
            }
            else
            {
                bool highRisk = hasSevereMalwareFlag ||
                    meta.SecurityBehaviorFlags.Any(f =>
                        f.Contains("remote file download", StringComparison.OrdinalIgnoreCase) ||
                        f.Contains("Encrypted/encoded", StringComparison.OrdinalIgnoreCase) ||
                        f.Contains("defineClass", StringComparison.OrdinalIgnoreCase));

                bool onlyCommonUtilityFlags = !highRisk && meta.SecurityBehaviorFlags.All(f =>
                    f.Contains("Mixins.addConfiguration", StringComparison.OrdinalIgnoreCase) ||
                    f.Contains("ScriptEngineManager", StringComparison.OrdinalIgnoreCase) ||
                    f.Contains("lenni0451 reflect", StringComparison.OrdinalIgnoreCase));

                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-SECURITY-PRIMITIVE",
                    DetectionName = $"Sensitive Bytecode Capabilities ({meta.SecurityBehaviorFlags.Count}): {modItem.Name}",
                    FindingTitle = $"Sensitive Bytecode Capabilities ({meta.SecurityBehaviorFlags.Count}): {modItem.Name}",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = onlyCommonUtilityFlags ? FindingClassification.Informational : FindingClassification.NeedsReview,
                    Severity = hasSevereMalwareFlag ? Severity.High : (onlyCommonUtilityFlags ? Severity.Low : Severity.Medium),
                    EvidenceStrength = onlyCommonUtilityFlags ? EvidenceStrength.Weak : EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.BytecodeStructure,
                    EvidenceState = onlyCommonUtilityFlags ? EvidenceState.INCONCLUSIVE : EvidenceState.STRONG_INDICATOR,
                    SoftwareState = onlyCommonUtilityFlags ? SoftwareEvidenceState.SoftwarePresent : SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                    EvidenceSource = "StaticBytecodeAnalyzer",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    FileSizeBytes = hashResult.FileSizeBytes,
                    Interpretation = $"Bytecode references sensitive runtime APIs: {string.Join("; ", meta.SecurityBehaviorFlags)}.",
                    TechnicalExplanation = $"Constant pool class/method references matched security capability patterns: {string.Join(" | ", meta.SecurityBehaviorFlags)}.",
                    WhyItMatters = "Dynamic class loading, JVM Attach API usage, external command execution, or webhook/file drop patterns warrant security review.",
                    AlternativeLegitimateExplanations = "Crash uploaders, auto-updaters, Mixin/ScriptEngine utilities, or reflection libraries legitimately invoke these APIs.",
                    WhatIsProven = "Class constant pools contain symbolic references to the listed Java/JVM APIs.",
                    WhatIsNotProven = "Presence of API symbols does NOT prove malicious execution or cheating.",
                    Limitations = "Constant pool inspection does not execute control-flow or taint analysis.",
                    RecommendedReview = "Review the referenced classes in a Java decompiler before concluding malicious intent."
                });
            }
        }

        if (meta.IsFakePopularModIdentity)
        {
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-FAKE-IDENTITY-HEURISTIC",
                DetectionName = $"Unverified Tiny Mod Claiming Popular Mod ID: {modItem.Name}",
                FindingTitle = $"Unverified Tiny Mod Claiming Popular Mod ID: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.Disk,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.Medium,
                EvidenceStrength = EvidenceStrength.Moderate,
                Confidence = ConfidenceLevel.Medium,
                DetectionMethod = DetectionMethod.MetadataRule,
                EvidenceState = EvidenceState.STRONG_INDICATOR,
                SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = $"Tiny archive ({hashResult.FileSizeBytes} bytes, {meta.BytecodeAnalysis?.TotalClassesAnalyzed ?? 0} classes) declares popular mod ID '{meta.ModId}'.",
                TechnicalExplanation = "Known spoof pattern where small custom loaders/cheats reuse popular optimization mod IDs (e.g., sodium, lithium, vmp, viafabric).",
                WhyItMatters = "Spoofed mod IDs disguise unlisted mods in launcher mod lists.",
                AlternativeLegitimateExplanations = "Minimal compatibility stub or custom resource-only wrapper mod.",
                WhatIsProven = "Archive metadata declares a well-known mod ID while exhibiting unusually small class/byte footprint.",
                WhatIsNotProven = "Does not establish cheating without online hash mismatch or bytecode signature confirmation.",
                Limitations = "Structural heuristic; enable --online verification to check cryptographic Modrinth/CurseForge hashes.",
                RecommendedReview = "Compare SHA-256 hash against official release or inspect class entries."
            });
        }

        if (meta.HasHollowShellPattern)
        {
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-HOLLOW-SHELL",
                DetectionName = $"Hollow Mod Shell / Tiny Payload Pattern: {modItem.Name}",
                FindingTitle = $"Hollow Mod Shell / Tiny Payload Pattern: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = FindingClassification.NeedsReview,
                Severity = Severity.Medium,
                EvidenceStrength = EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.Low,
                DetectionMethod = DetectionMethod.Heuristic,
                EvidenceState = EvidenceState.INCONCLUSIVE,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = $"Archive '{modItem.FileName}' contains very few classes ({meta.BytecodeAnalysis?.TotalClassesAnalyzed ?? 0}) despite nested archives or stub metadata.",
                TechnicalExplanation = "Matches hollow-shell pattern used to hide secondary loaders inside minimal mod wrappers.",
                WhyItMatters = "Wrapper JARs sometimes load external payloads from resources or temp storage.",
                AlternativeLegitimateExplanations = "Minimal Fabric API bridge, datapack-only mod, or mixin config stub.",
                WhatIsProven = "Class count and structural composition match thin-wrapper profile.",
                WhatIsNotProven = "Does not prove external payload loading or prohibited gameplay features.",
                RecommendedReview = "Verify mod purpose via Modrinth hash or inspect entrypoint class."
            });
        }

        bool highTrustMod = verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE &&
                            (verResult.DownloadCount ?? 0) >= 5000 &&
                            meta.MatchedCheatSignatures.Count == 0 &&
                            !isPolicyProhibited;

        if ((meta.DuplicateZipEntryCount > 0 && !highTrustMod) || meta.UnreadableEntryCount > 0)
        {
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-ARCHIVE-ANOMALY",
                DetectionName = $"ZIP Container Integrity Anomaly: {modItem.Name}",
                FindingTitle = $"ZIP Container Integrity Anomaly: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = FindingClassification.NeedsReview,
                Severity = meta.UnreadableEntryCount > 0 ? Severity.Medium : Severity.Low,
                EvidenceStrength = EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.Heuristic,
                EvidenceState = EvidenceState.INCONCLUSIVE,
                SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                EvidenceSource = "SafeArchiveInspector",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = $"ZIP archive has {meta.DuplicateZipEntryCount} duplicate entry path(s) and {meta.UnreadableEntryCount} unreadable/encrypted entry(s).",
                TechnicalExplanation = "Duplicate ZIP entry names or encrypted entries can cause scanners and the JVM classloader to read different entry streams.",
                AlternativeLegitimateExplanations = "Broken third-party Gradle repackaging or asset merge artifacts.",
                WhatIsProven = "ZIP directory structure contains duplicate paths or unreadable entry streams.",
                WhatIsNotProven = "Does not prove intentional evasion or cheat functionality.",
                RecommendedReview = "Re-hash against official upstream release."
            });
        }

        if (!highTrustMod && meta.BytecodeAnalysis != null)
        {
            foreach (var hit in meta.BytecodeAnalysis.SingleFeatureRuleHits)
            {
                bool isVerifiedCheat = hit.RuleId is "MOD-SINGLE-FEATURE-REACH" or "MOD-SINGLE-FEATURE-TIMER-SPEED" or
                    "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER";
                report.Findings.Add(new FindingRecord
                {
                    RuleId = hit.RuleId,
                    DetectionName = $"Single-Feature Cheat Bytecode ({hit.Category}): {modItem.Name}",
                    FindingTitle = $"{hit.Category} Pattern: {modItem.Name}",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = isVerifiedCheat ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                    Severity = hit.Severity,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.BytecodeStructure,
                    EvidenceTier = EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = true,
                    EvidenceBasis = "Verified Proof — unverified JAR JVM instruction/annotation bytecode match (dual Intermediary + Mojmap rule).",
                    SoftwareState = SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                    EvidenceSource = "StaticBytecodeAnalyzer:DualMapping",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    FileSizeBytes = hashResult.FileSizeBytes,
                    Interpretation = $"Unverified mod '{modItem.FileName}' matched dual-mapping bytecode rule [{hit.Category}]: {hit.EvidenceDetail}",
                    WhyItMatters = "Standalone single-feature Fabric/Forge/NeoForge cheat JARs bypass name/hash blacklists but must still patch targeted Minecraft methods/fields.",
                    AlternativeLegitimateExplanations = "Unlisted custom/private developer mod modifying the exact same Minecraft combat/render internals.",
                    WhatIsProven = $"Exact bytecode/annotation pattern matched: {hit.EvidenceDetail}",
                    WhatIsNotProven = "Does not establish in-match activation without session/server telemetry."
                });
            }

            if (meta.HighEntropyUnreferencedAssets.Count > 0)
            {
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-HIGH-ENTROPY-PADDING",
                    DetectionName = $"Unreferenced High-Entropy Asset Blob(s): {modItem.Name}",
                    FindingTitle = $"High-Entropy Unreferenced Blob: {modItem.Name}",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.BytecodeStructure,
                    EvidenceTier = EvidenceTier.ContextualReview,
                    EvidenceTierExplicitlySet = true,
                    EvidenceSource = "SafeArchiveInspector:Entropy",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    Interpretation = $"Unverified JAR contains unreferenced high-entropy (>=7.90) binary asset(s): {string.Join(", ", meta.HighEntropyUnreferencedAssets)}."
                });
            }

            if (meta.HasDualModAndMainEntrypoint)
            {
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-DUAL-ENTRYPOINT",
                    DetectionName = $"Dual Mod + Main/Agent Entrypoint: {modItem.Name}",
                    FindingTitle = $"Dual Mod & Main/Agent Entrypoint: {modItem.Name}",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceTier = EvidenceTier.ContextualReview,
                    EvidenceTierExplicitlySet = true,
                    EvidenceSource = "SafeArchiveInspector:Manifest",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    Interpretation = $"Unverified {meta.Loader} mod JAR also declares standalone Main-Class/Premain-Class/Agent-Class in META-INF/MANIFEST.MF."
                });
            }

            string? behavioralCombatFlag = meta.BytecodeAnalysis.SecurityFlags
                .FirstOrDefault(f => f.Contains("Behavioral combat/evasion + obfuscation", StringComparison.OrdinalIgnoreCase));
            bool hasInvisibleAntiAudit = meta.BytecodeAnalysis.InvisibleClassCount >= 2;
            bool hasInstrumentation = meta.BytecodeAnalysis.HasInstrumentationApi;

            if (behavioralCombatFlag != null || hasInvisibleAntiAudit || hasInstrumentation)
            {
                int traitCount =
                    (meta.BytecodeAnalysis.HasAutomationCapabilities || meta.BytecodeAnalysis.CombatMixinTargetHits.Count > 0 ? 1 : 0) +
                    (meta.BytecodeAnalysis.DeepObfuscatedPathClassCount >= 3 || meta.BytecodeAnalysis.NonAsciiClassCount >= 3 || hasInvisibleAntiAudit || meta.BytecodeAnalysis.MatchedObfuscators.Count > 0 ? 1 : 0) +
                    (meta.BytecodeAnalysis.HasDynamicClassDefinition || meta.BytecodeAnalysis.HasCryptoDynamicLoader || hasInstrumentation || meta.BytecodeAnalysis.HasUnsafeMemoryAccess ? 1 : 0);

                string detail = behavioralCombatFlag
                    ?? (hasInvisibleAntiAudit
                        ? $"Invisible/zero-width Unicode characters in {meta.BytecodeAnalysis.InvisibleClassCount} class name(s)."
                        : "Java Instrumentation API (retransformClasses / redefineClasses) referenced inside unverified JAR.");

                bool onlyBareInstrumentation = behavioralCombatFlag == null && !hasInvisibleAntiAudit &&
                    hasInstrumentation &&
                    meta.BytecodeAnalysis.DeepObfuscatedPathClassCount < 3 &&
                    meta.BytecodeAnalysis.MatchedObfuscators.Count == 0 &&
                    meta.BytecodeAnalysis.CombatMixinTargetHits.Count == 0 &&
                    !meta.BytecodeAnalysis.HasAutomationCapabilities;

                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-BEHAVIORAL-COMBAT-CLIENT",
                    DetectionName = onlyBareInstrumentation
                        ? $"Unverified Mod References Java Instrumentation API: {modItem.Name}"
                        : $"Unverified Mod Matches Behavioral Cheat Pattern: {modItem.Name}",
                    FindingTitle = onlyBareInstrumentation
                        ? $"Java Instrumentation API (Unverified Mod): {modItem.Name}"
                        : $"Behavioral Pure-Java Cheat Pattern: {modItem.Name}",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = traitCount >= 3
                        ? FindingClassification.StrongIndicator
                        : (onlyBareInstrumentation ? FindingClassification.NeedsReview : FindingClassification.Suspicious),
                    Severity = traitCount >= 3
                        ? Severity.Critical
                        : (onlyBareInstrumentation ? Severity.Medium : Severity.High),
                    EvidenceStrength = onlyBareInstrumentation ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.BytecodeStructure,
                    EvidenceTier = onlyBareInstrumentation ? EvidenceTier.ContextualReview : EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = onlyBareInstrumentation,
                    EvidenceState = EvidenceState.STRONG_INDICATOR,
                    SoftwareState = SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities,
                    EvidenceSource = "StaticBytecodeAnalyzer",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    FileSizeBytes = hashResult.FileSizeBytes,
                    Interpretation = $"Unverified mod '{modItem.FileName}' (not hash-verified on Modrinth/CurseForge) triggered universal behavioral heuristics: {detail}",
                    WhyItMatters = "Private, renamed, or brand-new pure-Java clients bypass name/hash blacklists but still combine obfuscation with combat/packet Mixin targets or dynamic class injection.",
                    AlternativeLegitimateExplanations = "Closed-source private utility/cosmetic mod obfuscated by its author.",
                    WhatIsProven = "Unverified JAR contains the listed obfuscation and combat/injection bytecode traits.",
                    WhatIsNotProven = "Behavioral heuristics do not identify a specific cheat product name without reverse engineering.",
                    RecommendedReview = "Check mod origin, verify whether an official Modrinth/CurseForge build exists, and inspect decompiled entrypoints."
                });
            }
        }

        if (meta.ObfuscationFlags.Count > 0 && !highTrustMod)
        {
            bool heavyNonAsciiOrCrypto = meta.BytecodeAnalysis != null &&
                                        (meta.BytecodeAnalysis.NonAsciiClassCount >= 3 ||
                                         meta.BytecodeAnalysis.InvisibleClassCount >= 2 ||
                                         meta.BytecodeAnalysis.HasCryptoDynamicLoader);
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-OBFUSCATED-BYTECODE",
                DetectionName = $"Obfuscated / Non-Standard Java Bytecode: {modItem.Name}",
                FindingTitle = $"Obfuscated / Non-Standard Java Bytecode: {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = heavyNonAsciiOrCrypto ? FindingClassification.Suspicious : FindingClassification.NeedsReview,
                Severity = heavyNonAsciiOrCrypto ? Severity.Medium : Severity.Low,
                EvidenceStrength = EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.BytecodeStructure,
                EvidenceState = EvidenceState.STRONG_INDICATOR,
                EvidenceSource = "StaticBytecodeAnalyzer",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = $"Class structure shows obfuscation markers: {string.Join("; ", meta.ObfuscationFlags)}.",
                TechnicalExplanation = $"Detected obfuscation or identifier anomalies: {string.Join(", ", meta.ObfuscationFlags)}.",
                WhyItMatters = "Heavily obfuscated mods are harder to audit statically.",
                AlternativeLegitimateExplanations = "Commercial utility mods, server-side cosmetic clients, and DRM tools routinely obfuscate class names.",
                WhatIsProven = "Class names or obfuscator signatures deviate from standard un-obfuscated Java naming.",
                WhatIsNotProven = "Obfuscation alone is NOT proof of cheating or malicious behavior.",
                Limitations = "Commercial mods and closed-source cosmetics can trigger obfuscation indicators.",
                RecommendedReview = "Check --online verification against trusted Modrinth/CurseForge hashes or ask player for mod source."
            });
        }

        if (verResult.State == ModVerificationState.VERIFIED_EXACT_RELEASE && verResult.DownloadCount is < 500)
        {
            report.Findings.Add(new FindingRecord
            {
                RuleId = "MOD-MODRINTH-LOW-DOWNLOADS",
                DetectionName = $"Low-Download Modrinth Project ({verResult.DownloadCount:N0} downloads): {modItem.Name}",
                FindingTitle = $"Low-Download Modrinth Project ({verResult.DownloadCount:N0} downloads): {modItem.Name}",
                Category = FindingCategory.ModIntegrity,
                EvidenceCategory = EvidenceCategory.ModIntegrity,
                Classification = FindingClassification.Informational,
                Severity = Severity.Low,
                EvidenceStrength = EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.HashMatch,
                EvidenceState = EvidenceState.INCONCLUSIVE,
                EvidenceSource = "ModrinthVerificationProvider",
                MinecraftInstanceId = instanceId,
                MinecraftInstanceName = instanceName,
                FilePath = jarPath,
                FileSha256 = hashResult.Sha256,
                FileSizeBytes = hashResult.FileSizeBytes,
                Interpretation = $"SHA-512 matches Modrinth project '{verResult.ProjectName ?? verResult.ProjectId}', which currently has only {verResult.DownloadCount:N0} downloads.",
                TechnicalExplanation = "An exact Modrinth hash confirms identity with the uploaded Modrinth file, not community safety or server rule compliance.",
                AlternativeLegitimateExplanations = "Brand-new mod release, personal fork, or private SMP mod.",
                WhatIsProven = "File matches a published Modrinth version with under 500 downloads.",
                WhatIsNotProven = "Does not prove the upload is a cheat.",
                RecommendedReview = "Inspect the Modrinth project page directly if unverified."
            });
        }

        if ((meta.ManifestAttributes.ContainsKey("Premain-Class") || meta.ManifestAttributes.ContainsKey("Agent-Class")) &&
            !modItem.Verified)
        {
            meta.ManifestAttributes.TryGetValue("Premain-Class", out var premain);
            meta.ManifestAttributes.TryGetValue("Agent-Class", out var agentCls);
            string clsVal = premain ?? agentCls ?? string.Empty;
            bool isKnownLib = clsVal.Contains("kotlinx", StringComparison.OrdinalIgnoreCase) ||
                              clsVal.Contains("bytebuddy", StringComparison.OrdinalIgnoreCase) ||
                              clsVal.Contains("spongepowered", StringComparison.OrdinalIgnoreCase);
            if (!isKnownLib)
            {
                bool hasMatchedCheat = meta.MatchedCheatSignatures.Count > 0;
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-MANIFEST-AGENT",
                    DetectionName = $"Mod Declares JVM Agent Entrypoint ({clsVal}): {modItem.Name}",
                    FindingTitle = $"Mod Declares JVM Agent Entrypoint: {modItem.Name}",
                    Category = FindingCategory.JvmEnvironment,
                    EvidenceCategory = EvidenceCategory.ModIntegrity,
                    Classification = hasMatchedCheat ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                    Severity = hasMatchedCheat ? Severity.Critical : Severity.Low,
                    EvidenceStrength = hasMatchedCheat ? EvidenceStrength.Strong : EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                    EvidenceSource = "SafeArchiveInspector:MANIFEST",
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    FilePath = jarPath,
                    FileSha256 = hashResult.Sha256,
                    Interpretation = $"MANIFEST.MF declares Premain-Class/Agent-Class '{clsVal}', allowing the archive to act as a -javaagent bytecode transformer.",
                    AlternativeLegitimateExplanations = "Bundled runtime instrumentation library or diagnostic helper.",
                    WhatIsProven = "MANIFEST.MF contains Java agent attributes.",
                    WhatIsNotProven = "Does not establish -javaagent execution or cheating without JVM process/arg correlation.",
                    RecommendedReview = "Verify whether -javaagent points to this archive."
                });
            }
        }
    }

    private static void ScanInstanceLibrariesAndLogs(
        List<DiscoveredInstallation> installations,
        StandaloneReport report,
        CancellationToken ct)
    {
        int libBudget = 250;
        foreach (var inst in installations)
        {
            ct.ThrowIfCancellationRequested();

            // Check latest.log read-only / hidden attribute tampering
            if (!string.IsNullOrEmpty(inst.LogsPath))
            {
                string latestLog = Path.Combine(inst.LogsPath, "latest.log");
                try
                {
                    if (File.Exists(latestLog))
                    {
                        var attrs = File.GetAttributes(latestLog);
                        if ((attrs & FileAttributes.ReadOnly) != 0 || (attrs & FileAttributes.Hidden) != 0)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "ANTIFORENSIC-LOG-TAMPERING",
                                DetectionName = $"Minecraft latest.log Marked ReadOnly/Hidden ({inst.Name})",
                                FindingTitle = $"Minecraft latest.log Marked ReadOnly/Hidden",
                                Category = FindingCategory.ModIntegrity,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = FindingClassification.Suspicious,
                                Severity = Severity.Medium,
                                EvidenceStrength = EvidenceStrength.Moderate,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                EvidenceSource = "FileSystem:MinecraftLogs",
                                MinecraftInstanceId = inst.InstanceId,
                                MinecraftInstanceName = inst.Name,
                                FilePath = latestLog,
                                Interpretation = $"Log file '{latestLog}' has attributes '{attrs}', blocking normal Minecraft log writes.",
                                AlternativeLegitimateExplanations = "Manual permissions edit or sync lock.",
                                WhatIsProven = $"latest.log carries filesystem attributes {attrs}.",
                                WhatIsNotProven = "Does not establish cheat execution.",
                                RecommendedReview = "Check permissions and recent timestamps in logs folder."
                            });
                        }

                        // Scan non-CHAT modloader/mixin/stacktrace lines in latest.log for known cheat package references
                        InspectLatestLogNonChatCheatTraces(latestLog, inst, report);
                    }
                }
                catch { }
            }

            // Also inspect launcher-level logs, resourcepacks, shaderpacks & disguised payloads inside game directory
            if (!string.IsNullOrEmpty(inst.GameDirectory))
            {
                string launcherLog = Path.Combine(inst.GameDirectory, "launcher_log.txt");
                if (File.Exists(launcherLog))
                    InspectLatestLogNonChatCheatTraces(launcherLog, inst, report);

                InspectInstancePacksAndExtraFolders(inst, report);
            }

            if (libBudget <= 0 || string.IsNullOrEmpty(inst.GameDirectory)) continue;
            string libDir = Path.Combine(inst.GameDirectory, "libraries");
            if (!Directory.Exists(libDir)) continue;

            try
            {
                foreach (var jarPath in Directory.EnumerateFiles(libDir, "*.jar", SearchOption.AllDirectories))
                {
                    if (libBudget-- <= 0 || ct.IsCancellationRequested) break;

                    string rel = Path.GetRelativePath(libDir, jarPath);
                    if (rel.StartsWith(@"net\fabricmc\", StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith(@"org\quiltmc\", StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith(@"net\minecraftforge\", StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith(@"net\neoforged\", StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith(@"org\spongepowered\", StringComparison.OrdinalIgnoreCase) ||
                        rel.StartsWith(@"io\github\llamalad7\", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    try
                    {
                        using var fs = new FileStream(jarPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        using var zip = new System.IO.Compression.ZipArchive(fs, System.IO.Compression.ZipArchiveMode.Read);
                        bool hasModManifest = false;
                        string? cheatClass = null;

                        foreach (var entry in zip.Entries)
                        {
                            if (entry.FullName.Equals("fabric.mod.json", StringComparison.OrdinalIgnoreCase) ||
                                entry.FullName.Equals("quilt.mod.json", StringComparison.OrdinalIgnoreCase) ||
                                entry.FullName.Equals("META-INF/mods.toml", StringComparison.OrdinalIgnoreCase) ||
                                entry.FullName.Equals("META-INF/neoforge.mods.toml", StringComparison.OrdinalIgnoreCase))
                            {
                                hasModManifest = true;
                            }
                            else if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                            {
                                var sig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
                                if (sig != null)
                                {
                                    cheatClass = $"{sig.Name} ({entry.FullName})";
                                    break;
                                }
                            }
                        }

                        if (cheatClass != null || hasModManifest)
                        {
                            report.Findings.Add(new FindingRecord
                            {
                                RuleId = "MOD-LIBRARY-TAMPER",
                                DetectionName = cheatClass != null
                                    ? $"Cheat Class Inside Vanilla/Runtime Library JAR: {Path.GetFileName(jarPath)}"
                                    : $"Unexpected Mod Manifest Inside Library JAR: {Path.GetFileName(jarPath)}",
                                FindingTitle = cheatClass != null
                                    ? $"Cheat Class Inside Library JAR: {Path.GetFileName(jarPath)}"
                                    : $"Unexpected Mod Manifest Inside Library JAR: {Path.GetFileName(jarPath)}",
                                Category = FindingCategory.ModIntegrity,
                                EvidenceCategory = EvidenceCategory.Disk,
                                Classification = cheatClass != null ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.Suspicious,
                                Severity = Severity.High,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.MetadataRule,
                                SoftwareState = cheatClass != null ? SoftwareEvidenceState.SoftwareContainsProhibitedCapabilities : SoftwareEvidenceState.SoftwareInstalled,
                                EvidenceSource = "LibrariesIntegrityCheck",
                                MinecraftInstanceId = inst.InstanceId,
                                MinecraftInstanceName = inst.Name,
                                FilePath = jarPath,
                                Interpretation = cheatClass != null
                                    ? $"Library JAR under libraries/ contains cheat bytecode class match: {cheatClass}."
                                    : $"Library JAR '{rel}' under libraries/ embeds an unexpected mod loader manifest (fabric.mod.json / mods.toml).",
                                AlternativeLegitimateExplanations = "Custom manually bundled dependency library.",
                                WhatIsProven = "Tampered/mod manifest entry observed inside instance libraries/ directory.",
                                WhatIsNotProven = "Does not establish whether this specific library JAR was loaded during the inspected match.",
                                RecommendedReview = "Compare JAR SHA-256 against official Mojang library manifest."
                            });
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    private static void ScanJvmCrashLogs(List<DiscoveredInstallation> installations, StandaloneReport report)
    {
        var searchDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var inst in installations)
            if (!string.IsNullOrEmpty(inst.GameDirectory) && Directory.Exists(inst.GameDirectory))
                searchDirs.Add(inst.GameDirectory);

        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.Desktop);
        if (!string.IsNullOrEmpty(desktop) && Directory.Exists(desktop)) searchDirs.Add(desktop);

        var crashLogs = new List<FileInfo>();
        foreach (var dir in searchDirs)
        {
            try
            {
                foreach (var p in Directory.GetFiles(dir, "hs_err_pid*.log", SearchOption.TopDirectoryOnly))
                {
                    var fi = new FileInfo(p);
                    if (fi.Length <= 2 * 1024 * 1024) crashLogs.Add(fi);
                }
            }
            catch { }
        }

        foreach (var fi in crashLogs.OrderByDescending(f => f.LastWriteTimeUtc).Take(5))
        {
            try
            {
                using var fs = new FileStream(fi.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var sr = new StreamReader(fs);
                string content = sr.ReadToEnd();
                bool hasAgent = content.Contains("Agent_OnLoad", StringComparison.OrdinalIgnoreCase) ||
                                content.Contains("Agent_OnAttach", StringComparison.OrdinalIgnoreCase) ||
                                content.Contains("-javaagent:", StringComparison.OrdinalIgnoreCase);
                bool hasCheatToken = CheatDetectionDatabase.HighSpecificityMemoryIndicators.Any(ind =>
                    content.Contains(ind, StringComparison.OrdinalIgnoreCase));

                if (hasAgent || hasCheatToken)
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "PROC-JVM-CRASHLOG-AGENT",
                        DetectionName = $"JVM Crash Dump References Agent or Flagged Token: {fi.Name}",
                        FindingTitle = $"JVM Crash Dump References Agent or Flagged Token: {fi.Name}",
                        Category = FindingCategory.JvmEnvironment,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = hasCheatToken ? Severity.High : Severity.Low,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = "FileSystem:JVM_CrashLog",
                        FilePath = fi.FullName,
                        ObservedTimestamp = fi.LastWriteTimeUtc,
                        Interpretation = $"HotSpot JVM error log '{fi.Name}' contains {(hasCheatToken ? "flagged client indicators" : "native/Java agent telemetry (Agent_OnLoad/OnAttach/-javaagent)")}.",
                        AlternativeLegitimateExplanations = "Crash during legitimate debugging or profiler instrumentation.",
                        WhatIsProven = $"JVM crash log on disk records listed agent/symbol at {ForensicTimeFormatter.FormatIstDateTime(fi.LastWriteTimeUtc)}.",
                        WhatIsNotProven = "Crash logs are historical snapshots and do not apply to a clean running session.",
                        RecommendedReview = "Inspect VM Arguments section inside the hs_err_pid log."
                    });
                }
            }
            catch { }
        }
    }

    private static IEnumerable<string> EnumerateFilesBounded(string rootDir, int maxDepth, Func<string, bool> predicate, int maxFiles)
    {
        var results = new List<string>();
        if (string.IsNullOrWhiteSpace(rootDir) || !Directory.Exists(rootDir))
            return results;

        var queue = new Queue<(string Dir, int Depth)>();
        queue.Enqueue((rootDir, 0));

        while (queue.Count > 0 && results.Count < maxFiles)
        {
            var (cur, depth) = queue.Dequeue();
            try
            {
                foreach (var file in Directory.EnumerateFiles(cur, "*", SearchOption.TopDirectoryOnly))
                {
                    if (predicate(file))
                    {
                        results.Add(file);
                        if (results.Count >= maxFiles) break;
                    }
                }

                if (depth < maxDepth && results.Count < maxFiles)
                {
                    foreach (var sub in Directory.EnumerateDirectories(cur))
                    {
                        try
                        {
                            if ((File.GetAttributes(sub) & FileAttributes.ReparsePoint) != 0) continue;
                            queue.Enqueue((sub, depth + 1));
                        }
                        catch { }
                    }
                }
            }
            catch { }
        }

        return results;
    }

    private static bool IsSpoofedWindowsSystemProcess(string processName, string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(processName) || string.IsNullOrWhiteSpace(executablePath))
            return false;

        string clean = Path.GetFileNameWithoutExtension(processName).ToLowerInvariant();
        if (clean is not ("svchost" or "csrss" or "lsass" or "runtimebroker" or "conhost" or "services" or "smss"))
            return false;

        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd(Path.DirectorySeparatorChar);
        if (string.IsNullOrEmpty(winDir)) return false;

        string sys32 = Path.Combine(winDir, "System32") + Path.DirectorySeparatorChar;
        string sysWow = Path.Combine(winDir, "SysWOW64") + Path.DirectorySeparatorChar;
        return !executablePath.StartsWith(sys32, StringComparison.OrdinalIgnoreCase) &&
               !executablePath.StartsWith(sysWow, StringComparison.OrdinalIgnoreCase);
    }

    private static void InspectInstancePacksAndExtraFolders(DiscoveredInstallation inst, StandaloneReport report)
    {
        InspectPackFolder(inst, Path.Combine(inst.GameDirectory, "resourcepacks"), isShaderPack: false, report);
        InspectPackFolder(inst, Path.Combine(inst.GameDirectory, "shaderpacks"), isShaderPack: true, report);
        InspectActiveResourcePacksFromOptions(inst, report);
        InspectExtraGameSubfolders(inst, report);
    }

    public static void InspectActiveResourcePacksFromOptions(DiscoveredInstallation inst, StandaloneReport report)
    {
        if (string.IsNullOrWhiteSpace(inst.GameDirectory)) return;
        string optionsPath = Path.Combine(inst.GameDirectory, "options.txt");
        if (!File.Exists(optionsPath)) return;

        try
        {
            string? rpLine = File.ReadLines(optionsPath)
                .FirstOrDefault(l => l.StartsWith("resourcePacks:", StringComparison.OrdinalIgnoreCase));
            if (string.IsNullOrWhiteSpace(rpLine)) return;

            string packsDir = Path.Combine(inst.GameDirectory, "resourcepacks");
            foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(rpLine, "\"file/([^\"]+)\""))
            {
                string packName = m.Groups[1].Value.Trim();
                if (string.IsNullOrEmpty(packName)) continue;
                string lowerName = packName.ToLowerInvariant();
                string fullPath = Path.Combine(packsDir, packName);

                bool nameHit = lowerName.Contains("xray", StringComparison.Ordinal) ||
                               lowerName.Contains("x-ray", StringComparison.Ordinal) ||
                               lowerName.Contains("orefinder", StringComparison.Ordinal) ||
                               lowerName.Contains("ore_finder", StringComparison.Ordinal) ||
                               lowerName.Contains("cavefinder", StringComparison.Ordinal) ||
                               (lowerName.Contains("transparent", StringComparison.Ordinal) && lowerName.Contains("block", StringComparison.Ordinal));

                string? textureReason = null;
                if (File.Exists(fullPath) && fullPath.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    textureReason = InspectZipForTransparentTerrainHeuristic(fullPath);
                }

                if (nameHit || textureReason != null)
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "MOD-ACTIVE-XRAY-RESOURCEPACK",
                        DetectionName = $"Active X-Ray / Transparent Resource Pack Enabled in options.txt: {packName}",
                        FindingTitle = $"Active X-Ray Resource Pack: {packName}",
                        Category = FindingCategory.PolicyViolation,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.StrongIndicator,
                        Severity = Severity.High,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = "MinecraftOptions:resourcePacks",
                        MinecraftInstanceId = inst.InstanceId,
                        MinecraftInstanceName = inst.Name,
                        FilePath = File.Exists(fullPath) ? fullPath : optionsPath,
                        ObservedTimestamp = File.GetLastWriteTimeUtc(optionsPath),
                        Interpretation = $"Profile '{inst.Name}' lists '{packName}' as actively enabled in options.txt" +
                            (textureReason != null ? $" ({textureReason})." : " (name matches X-Ray/ore-finder pack)."),
                        WhyItMatters = "Unlike dormant ZIP files on disk, an entry inside options.txt resourcePacks:[...] indicates Minecraft is configured to actively load the pack.",
                        AlternativeLegitimateExplanations = "Custom minimalist pack overriding stone/deepslate textures for building or testing.",
                        WhatIsProven = $"options.txt explicitly enables 'file/{packName}'.",
                        WhatIsNotProven = "Pack presence in options.txt does not confirm continuous use during a specific PvP fight if toggled off later."
                    });
                }
            }
        }
        catch { }
    }

    private static string? InspectZipForTransparentTerrainHeuristic(string zipPath)
    {
        try
        {
            using var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new System.IO.Compression.ZipArchive(fs, System.IO.Compression.ZipArchiveMode.Read);
            string[] terrainTargets =
            {
                "assets/minecraft/textures/block/stone.png",
                "assets/minecraft/textures/block/deepslate.png",
                "assets/minecraft/textures/block/netherrack.png",
                "assets/minecraft/textures/block/dirt.png"
            };
            int tinyStubCount = 0;
            foreach (string target in terrainTargets)
            {
                var entry = zip.GetEntry(target);
                if (entry != null && entry.Length > 0 && entry.Length < 110)
                    tinyStubCount++;
            }
            if (tinyStubCount >= 2)
                return $"{tinyStubCount} core terrain textures (stone/deepslate/netherrack/dirt) are tiny (<110 B) transparent stubs";

            var stoneModel = zip.GetEntry("assets/minecraft/models/block/stone.json");
            if (stoneModel != null && stoneModel.Length > 0 && stoneModel.Length <= 2048)
            {
                using var sr = new StreamReader(stoneModel.Open());
                string json = sr.ReadToEnd();
                if (json.Contains("\"elements\":[]", StringComparison.OrdinalIgnoreCase) ||
                    json.Contains("\"elements\": []", StringComparison.OrdinalIgnoreCase))
                {
                    return "stone.json block model defines empty elements (invisible terrain)";
                }
            }
        }
        catch { }
        return null;
    }

    public static bool IsSessionDeletedStagingExecutable(string path, DateTimeOffset execTimeUtc, StandaloneReport report)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string lower = path.ToLowerInvariant();
        if (!lower.EndsWith(".exe", StringComparison.Ordinal)) return false;
        bool inStaging = lower.Contains(@"\temp\", StringComparison.Ordinal) ||
                         lower.Contains(@"\downloads\", StringComparison.Ordinal) ||
                         lower.Contains(@"\desktop\", StringComparison.Ordinal);
        if (!inStaging) return false;

        string[] benignTokens =
        {
            "setup", "install", "update", "unins", "minecraftssforensics", "chromesetup",
            "discord", "sklauncher", "javaw", "java.exe", "dotnet", "code.exe",
            "wiztree", "stremio", "roblox", "vc_redist", "vcredist", "edge", "brave"
        };
        string fileName = Path.GetFileName(lower);
        if (benignTokens.Any(t => fileName.Contains(t, StringComparison.Ordinal)))
            return false;

        DateTimeOffset? javawStart = report.RunningProcesses
            .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
            .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
            .OrderByDescending(t => t)
            .FirstOrDefault();

        DateTimeOffset refScan = report.ScanStartedAt != default ? report.ScanStartedAt : DateTimeOffset.UtcNow;
        bool duringSession = javawStart.HasValue
            ? execTimeUtc >= javawStart.Value.AddMinutes(-2) && execTimeUtc <= refScan.AddMinutes(1)
            : (refScan - execTimeUtc).TotalMinutes <= 30 && (refScan - execTimeUtc).TotalSeconds >= -60;

        if (!duringSession) return false;
        return !File.Exists(path);
    }

    private static void InspectPackFolder(DiscoveredInstallation inst, string packDir, bool isShaderPack, StandaloneReport report)
    {
        if (!Directory.Exists(packDir)) return;
        string folderLabel = isShaderPack ? "shaderpacks" : "resourcepacks";
        string[] cloakedExts = { ".jar", ".class", ".dll", ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".ahk", ".lua" };

        try
        {
            foreach (var file in Directory.EnumerateFiles(packDir, "*", SearchOption.TopDirectoryOnly).Take(35))
            {
                string fileName = Path.GetFileName(file);
                string nameLower = fileName.ToLowerInvariant();

                if (!file.EndsWith(".zip", StringComparison.OrdinalIgnoreCase))
                {
                    if (BinaryMagicDetector.HasVerifiedPeHeader(file))
                    {
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "FILE-DISGUISED-PAYLOAD",
                            DetectionName = $"Disguised PE Executable in {folderLabel}: {fileName}",
                            FindingTitle = $"Disguised Executable in {folderLabel}: {fileName}",
                            Category = FindingCategory.CheatArtifact,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.BytecodeStructure,
                            SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                            EvidenceSource = $"FileSystem:{folderLabel}",
                            MinecraftInstanceId = inst.InstanceId,
                            MinecraftInstanceName = inst.Name,
                            FilePath = file,
                            ObservedTimestamp = File.GetLastWriteTimeUtc(file),
                            Interpretation = $"File '{fileName}' in '{packDir}' contains a valid Windows PE (MZ+PE) executable header.",
                            AlternativeLegitimateExplanations = "Misplaced executable stored inside pack folder.",
                            WhatIsProven = $"PE executable header present in '{file}'.",
                            WhatIsNotProven = "Does not establish execution or Minecraft injection by itself.",
                            RecommendedReview = "Check Prefetch/BAM and delete or quarantine unrecognized executables."
                        });
                    }
                    continue;
                }

                bool suspiciousName = nameLower.Contains("xray", StringComparison.Ordinal) ||
                                      nameLower.Contains("x-ray", StringComparison.Ordinal) ||
                                      (nameLower.Contains("fullbright", StringComparison.Ordinal) && nameLower.Contains("ore", StringComparison.Ordinal));

                var cloakedHits = new List<string>();
                bool internalXrayHint = false;
                try
                {
                    using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var zip = new System.IO.Compression.ZipArchive(fs, System.IO.Compression.ZipArchiveMode.Read);
                    int entryCount = 0;
                    foreach (var entry in zip.Entries)
                    {
                        if (++entryCount > 4000) break;
                        string eLower = entry.FullName.ToLowerInvariant();
                        if (cloakedExts.Any(ext => eLower.EndsWith(ext, StringComparison.Ordinal)))
                        {
                            cloakedHits.Add(entry.FullName);
                            if (cloakedHits.Count >= 8) break;
                        }
                        if (!internalXrayHint && (eLower.Contains("/xray/") || eLower.Contains("ore_finder") || eLower.Contains("block_esp")))
                        {
                            internalXrayHint = true;
                        }
                    }
                }
                catch { }

                if (cloakedHits.Count > 0)
                {
                    bool hasNativeOrJava = cloakedHits.Any(h =>
                        h.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                        h.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ||
                        h.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                        h.EndsWith(".exe", StringComparison.OrdinalIgnoreCase));

                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = "MOD-PACK-CLOAKED-PAYLOAD",
                        DetectionName = $"Cloaked Executable/Code Inside {folderLabel} Archive: {fileName}",
                        FindingTitle = $"Cloaked Code/Binary Inside {fileName} ({folderLabel})",
                        Category = FindingCategory.ModIntegrity,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = hasNativeOrJava ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = hasNativeOrJava ? Severity.High : Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Strong,
                        Confidence = ConfidenceLevel.Certain,
                        DetectionMethod = DetectionMethod.BytecodeStructure,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = $"SafeArchiveInspector:{folderLabel}",
                        MinecraftInstanceId = inst.InstanceId,
                        MinecraftInstanceName = inst.Name,
                        FilePath = file,
                        ObservedTimestamp = File.GetLastWriteTimeUtc(file),
                        Interpretation = $"Pack archive '{fileName}' embeds unexpected executable/code entries: {string.Join(", ", cloakedHits)}.",
                        AlternativeLegitimateExplanations = "Archival backup or bundled setup tool zipped together with assets.",
                        WhatIsProven = $"Archive '{file}' contains listed executable/code files.",
                        WhatIsNotProven = "Minecraft resource packs and shaders do not execute .jar/.dll/.exe directly; external launching or loading is required.",
                        RecommendedReview = "Inspect extracted entries against known cheat archives or active Prefetch/BAM entries."
                    });
                }

                if (suspiciousName || internalXrayHint)
                {
                    report.Findings.Add(new FindingRecord
                    {
                        RuleId = isShaderPack ? "MOD-SHADERPACK-XRAY" : "MOD-RESOURCEPACK-XRAY",
                        DetectionName = $"X-Ray / Ore-Finder {(isShaderPack ? "Shader Pack" : "Resource Pack")} Detected: {fileName}",
                        FindingTitle = $"X-Ray {(isShaderPack ? "Shader" : "Resource")} Pack: {fileName}",
                        Category = FindingCategory.PolicyViolation,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceStrength = EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.MetadataRule,
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        EvidenceSource = $"FileSystem:{folderLabel}",
                        MinecraftInstanceId = inst.InstanceId,
                        MinecraftInstanceName = inst.Name,
                        FilePath = file,
                        ObservedTimestamp = File.GetLastWriteTimeUtc(file),
                        Interpretation = $"{(isShaderPack ? "Shader pack" : "Resource pack")} '{fileName}' in '{packDir}' matches X-Ray / ore-visibility indicators.",
                        AlternativeLegitimateExplanations = "Used in singleplayer creative testing or servers allowing X-Ray packs.",
                        WhatIsProven = $"Archive '{fileName}' exists in instance {folderLabel}/ folder.",
                        WhatIsNotProven = "Pack presence on disk does not prove it was enabled in options.txt during competition.",
                        RecommendedReview = "Check options.txt resourcePacks / shaderpack settings and match timeline."
                    });
                }
            }
        }
        catch { }
    }

    private static void InspectExtraGameSubfolders(DiscoveredInstallation inst, StandaloneReport report)
    {
        string[] subFolders = { "config", "screenshots", "crash-reports", "saves" };
        int checkedCount = 0;

        foreach (var sub in subFolders)
        {
            string dir = Path.Combine(inst.GameDirectory, sub);
            if (!Directory.Exists(dir)) continue;

            foreach (var fp in EnumerateFilesBounded(dir, maxDepth: 1, _ => true, maxFiles: 40))
            {
                if (++checkedCount > 100) return;
                try
                {
                    var fi = new FileInfo(fp);
                    if (fi.Length < 64 || fi.Length > 25 * 1024 * 1024) continue;
                    string ext = fi.Extension.ToLowerInvariant();

                    if (ext is ".png" or ".jpg" or ".jpeg" or ".dat" or ".bin" or ".tmp" or ".ogg" or ".txt" or ".json" or ".cfg")
                    {
                        bool isPe = BinaryMagicDetector.HasVerifiedPeHeader(fp);
                        bool isZip = !isPe && (ext is ".png" or ".jpg" or ".jpeg" or ".ogg" or ".dat") && BinaryMagicDetector.HasZipArchiveHeader(fp);
                        if (!isPe && !isZip) continue;

                        string kind = isPe ? "PE Executable/DLL (MZ+PE)" : "ZIP/JAR Archive (PK)";
                        report.Findings.Add(new FindingRecord
                        {
                            RuleId = "FILE-DISGUISED-PAYLOAD",
                            DetectionName = $"Disguised {kind} in instance/{sub}: {fi.Name}",
                            FindingTitle = $"Disguised Binary in instance/{sub}: {fi.Name}",
                            Category = FindingCategory.CheatArtifact,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = isPe ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                            Severity = isPe ? Severity.High : Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Strong,
                            Confidence = ConfidenceLevel.Certain,
                            DetectionMethod = DetectionMethod.BytecodeStructure,
                            SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                            EvidenceSource = $"FileSystem:Instance/{sub}",
                            MinecraftInstanceId = inst.InstanceId,
                            MinecraftInstanceName = inst.Name,
                            FilePath = fp,
                            FileSizeBytes = fi.Length,
                            ObservedTimestamp = fi.LastWriteTimeUtc,
                            Interpretation = $"File '{fi.Name}' stored under instance '{sub}/' uses benign extension '{ext}' while matching a valid {kind}.",
                            AlternativeLegitimateExplanations = "Corrupt export or backup saved with non-standard extension.",
                            WhatIsProven = $"Valid {kind} header confirmed at '{fp}'.",
                            WhatIsNotProven = "Disk presence inside a game subfolder does not prove runtime execution or injection.",
                            RecommendedReview = "Inspect binary/archive contents and check Prefetch/BAM timestamps."
                        });
                    }
                }
                catch { }
            }
        }
    }

    private static void PopulateTimelineEvents(StandaloneReport report)
    {
        var events = new List<TimelineEventRecord>();

        foreach (var proc in report.RunningProcesses.Where(p => p.StartTime.HasValue))
        {
            events.Add(new TimelineEventRecord
            {
                Timestamp = proc.StartTime!.Value.ToUniversalTime(),
                Source = "ProcessStart",
                Category = "Runtime",
                Description = $"Started {proc.ProcessName} (PID {proc.ProcessId})",
                Confidence = ConfidenceLevel.Certain
            });
        }

        foreach (var f in report.Findings.Where(x => x.ObservedTimestamp.HasValue))
        {
            events.Add(new TimelineEventRecord
            {
                Timestamp = f.ObservedTimestamp!.Value.ToUniversalTime(),
                Source = f.RuleId,
                Category = f.Severity.ToString(),
                Description = f.FindingTitle,
                Confidence = f.Confidence
            });
        }

        foreach (var h in report.ExecutionHistory.Where(x => x.LastExecutionTime.HasValue).Take(25))
        {
            events.Add(new TimelineEventRecord
            {
                Timestamp = h.LastExecutionTime!.Value.ToUniversalTime(),
                Source = h.Source,
                Category = "History",
                Description = string.IsNullOrWhiteSpace(h.ApplicationName) ? h.Details : $"{h.ApplicationName}: {h.Details}",
                Confidence = ConfidenceLevel.High
            });
        }

        report.TimelineEvents = events
            .OrderByDescending(e => e.Timestamp)
            .Take(35)
            .ToList();
    }

    public sealed record SessionLoadedModList(
        string LogFileName,
        DateTimeOffset? LogTimestampUtc,
        string LoaderLabel,
        HashSet<string> ModIds,
        HashSet<string> RawJarMentions,
        string RawLowerText);

    private static readonly HashSet<string> GenericModPrefixStopWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "mod", "mods", "lib", "api", "core", "client", "hack", "cheat", "loader",
        "test", "main", "patch", "fix", "mc", "fabric", "forge", "neoforge", "quilt", "jar"
    };

    private static readonly HashSet<string> LoaderSuffixMarkers = new(StringComparer.OrdinalIgnoreCase)
    {
        "fabric", "forge", "neoforge", "quilt", "universal", "all", "snapshot", "beta", "alpha", "release"
    };

    /// <summary>
    /// Extracts a normalized mod name prefix from a JAR filename for version-bump sibling matching
    /// and Fabric/Forge session-log mod ID cross-checks. Returns empty string for numeric/tiny/generic names
    /// (e.g., "1.jar", "a.jar", "mod-1.0.jar") so unrelated files never match as updates.
    /// </summary>
    public static string ExtractModNamePrefix(string jarFileName)
    {
        if (string.IsNullOrWhiteSpace(jarFileName)) return string.Empty;
        string stem = Path.GetFileNameWithoutExtension(jarFileName).Trim();
        if (stem.Length < 3) return string.Empty;

        string[] parts = stem.Split(new[] { '-', '_', '+' }, StringSplitOptions.RemoveEmptyEntries);
        var kept = new List<string>();
        for (int i = 0; i < parts.Length; i++)
        {
            string seg = parts[i].Trim();
            if (seg.Length == 0) continue;

            bool startsWithDigit = char.IsDigit(seg[0]);
            bool isVersionToken = startsWithDigit ||
                (seg.Length >= 2 && (seg[0] is 'v' or 'V') && char.IsDigit(seg[1])) ||
                (seg.Length >= 3 && seg.StartsWith("mc", StringComparison.OrdinalIgnoreCase) && char.IsDigit(seg[2]));

            if (isVersionToken)
                break;

            if (i >= 1 && LoaderSuffixMarkers.Contains(seg))
                break;

            kept.Add(seg.ToLowerInvariant());
            if (kept.Count >= 3) break;
        }

        if (kept.Count == 0) return string.Empty;
        string prefix = string.Join("-", kept);
        int letterCount = prefix.Count(c => (c >= 'a' && c <= 'z'));
        if (letterCount < 3 || GenericModPrefixStopWords.Contains(prefix))
            return string.Empty;

        return prefix;
    }

    public static bool HasUpdatedModSibling(string deletedJarPath, IReadOnlyCollection<string>? existingJarFileNamesInModsDir)
    {
        if (string.IsNullOrWhiteSpace(deletedJarPath) || existingJarFileNamesInModsDir == null || existingJarFileNamesInModsDir.Count == 0)
            return false;

        string deletedName = Path.GetFileName(deletedJarPath);
        string deletedPrefix = ExtractModNamePrefix(deletedName);
        if (string.IsNullOrEmpty(deletedPrefix)) return false;

        string deletedCompact = deletedPrefix.Replace("-", string.Empty);
        foreach (string candidate in existingJarFileNamesInModsDir)
        {
            string candName = Path.GetFileName(candidate);
            if (string.IsNullOrWhiteSpace(candName) || candName.Equals(deletedName, StringComparison.OrdinalIgnoreCase))
                continue;
            if (!candName.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                continue;

            string candPrefix = ExtractModNamePrefix(candName);
            if (string.IsNullOrEmpty(candPrefix)) continue;

            string candCompact = candPrefix.Replace("-", string.Empty);
            if (deletedPrefix.Equals(candPrefix, StringComparison.OrdinalIgnoreCase) ||
                deletedCompact.Equals(candCompact, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static SessionLoadedModList? ParseSessionLoadedModList(string logText, string logFileName, DateTimeOffset? logTimestampUtc)
    {
        if (string.IsNullOrWhiteSpace(logText)) return null;

        var modIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var jarMentions = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string loaderLabel = "Minecraft loader";
        bool foundLoaderBlock = false;

        using (var reader = new StringReader(logText))
        {
            bool inFabricModBlock = false;
            string? line;
            while ((line = reader.ReadLine()) != null)
            {
                if (line.Contains("with Fabric Loader", StringComparison.OrdinalIgnoreCase))
                    loaderLabel = "Fabric Loader";
                else if (line.Contains("with Quilt Loader", StringComparison.OrdinalIgnoreCase))
                    loaderLabel = "Quilt Loader";
                else if (line.Contains("NeoForge", StringComparison.OrdinalIgnoreCase) && line.Contains("initialized", StringComparison.OrdinalIgnoreCase))
                    loaderLabel = "NeoForge";
                else if (line.Contains("MinecraftForge", StringComparison.OrdinalIgnoreCase))
                    loaderLabel = "Forge";

                // Fabric/Quilt "Loading N mods:" section
                if (System.Text.RegularExpressions.Regex.IsMatch(line, @"Loading\s+\d+\s+mods?\s*:", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                {
                    inFabricModBlock = true;
                    foundLoaderBlock = true;
                    continue;
                }

                if (inFabricModBlock)
                {
                    var fm = System.Text.RegularExpressions.Regex.Match(line, @"^\s*(?:\\?--|\|--|-)\s*([a-zA-Z0-9_.\-]{2,64})(?:[@\s]|$)");
                    if (fm.Success)
                    {
                        modIds.Add(fm.Groups[1].Value.ToLowerInvariant());
                        continue;
                    }
                    if (!string.IsNullOrWhiteSpace(line) && !line.StartsWith(" ") && !line.StartsWith("\t"))
                    {
                        inFabricModBlock = false;
                    }
                    else if (line.Contains("]:", StringComparison.Ordinal))
                    {
                        inFabricModBlock = false;
                    }
                }

                // Forge/NeoForge "Found mod file foo.jar of type MOD"
                var fgMatch = System.Text.RegularExpressions.Regex.Match(line, @"Found mod file\s+([^\s]+\.jar)\s+of type MOD", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
                if (fgMatch.Success)
                {
                    foundLoaderBlock = true;
                    string jar = Path.GetFileName(fgMatch.Groups[1].Value);
                    jarMentions.Add(jar);
                    string pfx = ExtractModNamePrefix(jar);
                    if (!string.IsNullOrEmpty(pfx)) modIds.Add(pfx);
                    continue;
                }

                // Forge/NeoForge Mod List table "|modid|" or "Loading mod: modid"
                var tableMatch = System.Text.RegularExpressions.Regex.Match(line, @"^\s*\|\s*([a-zA-Z0-9_\-]{2,48})\s*\|");
                if (tableMatch.Success && !tableMatch.Groups[1].Value.Equals("Mod", StringComparison.OrdinalIgnoreCase))
                {
                    string id = tableMatch.Groups[1].Value.ToLowerInvariant();
                    if (id is not "id" and not "name" and not "version" and not "file")
                    {
                        foundLoaderBlock = true;
                        modIds.Add(id);
                    }
                }
            }
        }

        if (!foundLoaderBlock && modIds.Count == 0 && jarMentions.Count == 0)
            return null;

        return new SessionLoadedModList(logFileName, logTimestampUtc, loaderLabel, modIds, jarMentions, logText.ToLowerInvariant());
    }

    public static string CrossCheckDeletedJarAgainstSessionLogs(
        string deletedJarPath,
        StandaloneReport report,
        Dictionary<string, SessionLoadedModList?> cache)
    {
        if (string.IsNullOrWhiteSpace(deletedJarPath) || !deletedJarPath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
            return string.Empty;

        string? logsDir = ResolveLogsDirectoryForModPath(deletedJarPath, report.MinecraftInstallations);
        if (string.IsNullOrWhiteSpace(logsDir))
            return string.Empty;

        if (!cache.TryGetValue(logsDir, out SessionLoadedModList? parsedLog))
        {
            parsedLog = LoadMostRecentSessionModList(logsDir);
            cache[logsDir] = parsedLog;
        }

        if (parsedLog == null)
            return $"Session log cross-check: no loader mod list found in '{logsDir}'.";

        string fileName = Path.GetFileName(deletedJarPath);
        string prefix = ExtractModNamePrefix(fileName);
        string compactPrefix = prefix.Replace("-", string.Empty);
        string? matchedId = null;

        if (parsedLog.RawJarMentions.Contains(fileName) || parsedLog.RawLowerText.Contains(fileName.ToLowerInvariant(), StringComparison.Ordinal))
        {
            matchedId = fileName;
        }
        else if (!string.IsNullOrEmpty(prefix))
        {
            matchedId = parsedLog.ModIds.FirstOrDefault(id =>
                id.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                id.Replace("-", string.Empty).Replace("_", string.Empty).Equals(compactPrefix, StringComparison.OrdinalIgnoreCase));
        }

        string logStamp = parsedLog.LogTimestampUtc.HasValue
            ? $" ({ForensicTimeFormatter.FormatIstDateTime(parsedLog.LogTimestampUtc.Value)})"
            : string.Empty;

        if (matchedId != null)
        {
            return $"Session log cross-check ({parsedLog.LogFileName}{logStamp}): '{matchedId}' WAS listed in {parsedLog.LoaderLabel}'s loaded mod list ({parsedLog.ModIds.Count} mods logged) — consistent with a normal mod entry, though verify it is not a spoofed mod ID.";
        }

        return $"Session log cross-check ({parsedLog.LogFileName}{logStamp}): '{(string.IsNullOrEmpty(prefix) ? fileName : prefix)}' was ABSENT/hidden from {parsedLog.LoaderLabel}'s loaded mod list ({parsedLog.ModIds.Count} mods logged) — notable for self-destructing/injected JARs or if this log belongs to a different session.";
    }

    private static string? ResolveLogsDirectoryForModPath(string modJarPath, IReadOnlyList<MinecraftInstallationInfo> installations)
    {
        string? modsDir = Path.GetDirectoryName(modJarPath);
        if (string.IsNullOrWhiteSpace(modsDir)) return null;

        foreach (var inst in installations)
        {
            if (!string.IsNullOrWhiteSpace(inst.ModsPath) &&
                string.Equals(inst.ModsPath.TrimEnd('\\'), modsDir.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
            {
                if (!string.IsNullOrWhiteSpace(inst.LogsPath))
                    return inst.LogsPath;
                if (!string.IsNullOrWhiteSpace(inst.RootPath))
                    return Path.Combine(inst.RootPath, "logs");
            }
        }

        string? parentRoot = Path.GetDirectoryName(modsDir);
        if (!string.IsNullOrWhiteSpace(parentRoot))
            return Path.Combine(parentRoot, "logs");

        return null;
    }

    private static SessionLoadedModList? LoadMostRecentSessionModList(string logsDir)
    {
        if (!Directory.Exists(logsDir)) return null;

        var candidates = new List<(string Path, bool IsGzip, DateTimeOffset LastWriteUtc)>();
        try
        {
            string latestLog = Path.Combine(logsDir, "latest.log");
            if (File.Exists(latestLog))
                candidates.Add((latestLog, false, File.GetLastWriteTimeUtc(latestLog)));

            var newestGz = Directory.EnumerateFiles(logsDir, "*.log.gz", SearchOption.TopDirectoryOnly)
                .Select(p => new FileInfo(p))
                .OrderByDescending(fi => fi.LastWriteTimeUtc)
                .FirstOrDefault();
            if (newestGz != null)
                candidates.Add((newestGz.FullName, true, newestGz.LastWriteTimeUtc));
        }
        catch { return null; }

        foreach (var (logPath, isGz, mtime) in candidates.OrderByDescending(c => c.LastWriteUtc))
        {
            try
            {
                using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                string text;
                if (isGz)
                {
                    using var gz = new System.IO.Compression.GZipStream(fs, System.IO.Compression.CompressionMode.Decompress);
                    text = ReadBoundedUtf8(gz, 8 * 1024 * 1024);
                }
                else
                {
                    text = ReadBoundedUtf8(fs, 4 * 1024 * 1024);
                }

                var parsed = ParseSessionLoadedModList(text, Path.GetFileName(logPath), mtime);
                if (parsed != null) return parsed;
            }
            catch { }
        }

        return null;
    }

    private static string ReadBoundedUtf8(Stream stream, int maxBytes)
    {
        using var ms = new MemoryStream();
        byte[] buf = new byte[16 * 1024];
        int total = 0;
        while (total < maxBytes)
        {
            int toRead = Math.Min(buf.Length, maxBytes - total);
            int n = stream.Read(buf, 0, toRead);
            if (n <= 0) break;
            ms.Write(buf, 0, n);
            total += n;
        }
        return System.Text.Encoding.UTF8.GetString(ms.ToArray());
    }

    private static List<string> ExtractDeletedPathsFromDescription(string description)
    {
        var result = new List<string>();
        if (string.IsNullOrWhiteSpace(description)) return result;
        int colonIdx = description.IndexOf("): ", StringComparison.Ordinal);
        if (colonIdx < 0) return result;
        string tail = description[(colonIdx + 3)..];
        foreach (string part in tail.Split(';', StringSplitOptions.RemoveEmptyEntries))
        {
            string trimmed = part.Trim();
            if (!string.IsNullOrWhiteSpace(trimmed))
                result.Add(trimmed);
        }
        return result;
    }

    /// <summary>
    /// v3.3.2 Smart Escalation for EXEC-PREFETCH-DELETED-TARGET:
    /// - Default isolated deleted mods\*.jar / Temp\*.dll -> Medium ("Suspicious / Needs Review").
    /// - Deleted mods\*.jar with a newer/sibling JAR matching the same mod prefix in the same mods\ folder -> Low / Informational.
    /// - Escalate to High ("Anti-Forensic Tampering") ONLY when corroborated by:
    ///   (a) USN Journal delete/overwrite/truncate/rename within 60 min of scan or after javaw.exe started, OR
    ///   (b) Paired unknown deleted AppData\Local\Temp\*.dll from the same Prefetch/USN timeframe, OR
    ///   (c) Matching cheat artifact, overlapping Defender exclusion / Event 5007, core service restart, or log clear.
    private static string CrossPlatformFileName(string path)
    {
        if (string.IsNullOrEmpty(path)) return string.Empty;
        int sep = path.LastIndexOfAny(new[] { '\\', '/' });
        return sep >= 0 ? path[(sep + 1)..] : path;
    }

    private static string CrossPlatformFileNameWithoutExtension(string path)
    {
        string name = CrossPlatformFileName(path);
        int dot = name.LastIndexOf('.');
        return dot > 0 ? name[..dot] : name;
    }

    /// <summary>
    /// Computes an explicit per-instance "Did a hack load in this instance?" verdict separating
    /// live/installed instance evidence from external/historical traces (e.g., Windows.old or Edge downloads).
    /// </summary>
    public static void EvaluateInstanceHackLoadedVerdicts(StandaloneReport report)
    {
        if (report?.MinecraftInstallations == null)
            return;

        var activeJavaws = report.RunningProcesses
            .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase))
            .ToList();

        var externalHistoricalHits = report.Findings
            .Where(f => f.Classification != FindingClassification.Informational &&
                        f.Severity >= Severity.Medium &&
                        (f.RuleId is "BROWSER-CHEAT-DOWNLOAD" or "HIST-SEARCHINDEX-HIT" or "REG-SHIMCACHE-CHEAT" or "MEM-EXPLORER-CHEAT-TRACE" or "MEM-DPS-CHEAT-TRACE"))
            .ToList();

        foreach (var inst in report.MinecraftInstallations)
        {
            var instMods = report.ModInventory
                .Where(m => string.Equals(m.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase))
                .ToList();

            inst.ModsInspected = instMods.Count;
            inst.VerifiedModsCount = instMods.Count(m => m.Verified);
            inst.UnverifiedModsCount = instMods.Count(m => !m.Verified);
            inst.ProhibitedModsCount = instMods.Count(m => m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase));

            var matchedProc = activeJavaws.FirstOrDefault(p =>
            {
                if (!string.IsNullOrWhiteSpace(inst.RootPath) &&
                    !string.IsNullOrWhiteSpace(p.SanitizedCommandLine) &&
                    p.SanitizedCommandLine.Contains(inst.RootPath, StringComparison.OrdinalIgnoreCase))
                    return true;
                if (!string.IsNullOrWhiteSpace(inst.RootPath) &&
                    !string.IsNullOrWhiteSpace(p.ExecutablePath) &&
                    inst.RootPath.Contains("OneClient", StringComparison.OrdinalIgnoreCase) &&
                    p.ExecutablePath.Contains("OneClient", StringComparison.OrdinalIgnoreCase) &&
                    instMods.Count > 0)
                    return true;
                return false;
            });

            if (matchedProc != null)
            {
                inst.IsActiveProcessInstance = true;
                inst.ActiveProcessId = matchedProc.ProcessId;
            }

            string rootLower = (inst.RootPath ?? string.Empty).ToLowerInvariant();
            string modsLower = (inst.ModsPath ?? string.Empty).ToLowerInvariant();

            var instFindings = report.Findings.Where(f =>
                f.Classification != FindingClassification.Informational &&
                (string.Equals(f.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase) ||
                 (!string.IsNullOrEmpty(rootLower) && !string.IsNullOrEmpty(f.FilePath) && f.FilePath.StartsWith(rootLower, StringComparison.OrdinalIgnoreCase)) ||
                 (!string.IsNullOrEmpty(modsLower) && !string.IsNullOrEmpty(f.FilePath) && f.FilePath.StartsWith(modsLower, StringComparison.OrdinalIgnoreCase)) ||
                 (matchedProc != null && f.ProcessId == matchedProc.ProcessId))).ToList();

            var verifiedLoadedHits = instFindings.Where(f =>
                f.RuleId is "CHEAT-BYTECODE-CLASS" or "PROC-ACTIVE-EMBEDDED-DLL-INJECTION" or
                    "PROC-METASPACE-ORPHAN-CLASS" or "PROC-MANUAL-MAPPED-PE" or "PROC-ZEROED-PE-HEADER" or
                    "PROC-COW-TEXT-PATCH" or "PROC-INJECTED-JNI-DLL" or "MOD-SINGLE-FEATURE-REACH" or
                    "MOD-SINGLE-FEATURE-TIMER-SPEED" or "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" or
                    "MOD-PROHIBITED-POLICY" or "CHEAT-LOGGZ-HISTORY" or "CHEAT-LOG-LATEST-MATCH").ToList();

            var reviewHits = instFindings.Where(f =>
                f.Severity >= Severity.Medium &&
                (f.RuleId is "MOD-EMBEDDED-EXECUTABLE" or "MOD-RESOURCEPACK-XRAY" or "MOD-ACTIVE-XRAY-RESOURCEPACK" or
                    "MOD-BEHAVIORAL-COMBAT-CLIENT" or "PROC-SUSP-TEMP-MODULE" or "PROC-UNBACKED-THREAD" or
                    "PROC-PEB-UNLINKED-DLL" ||
                 (f.RuleId == "EXEC-PREFETCH-DELETED-TARGET" && f.Severity >= Severity.High))).ToList();

            string extNote = externalHistoricalHits.Count > 0
                ? $" ({externalHistoricalHits.Count} external/previous-OS lead(s) found outside this instance — see History tab.)"
                : string.Empty;

            if (verifiedLoadedHits.Count > 0)
            {
                inst.HackLoadedStatus = "YES - VERIFIED LOADED";
                inst.HackLoadedReason = $"Confirmed cheat/injection evidence in instance: {string.Join(", ", verifiedLoadedHits.Select(h => h.FindingTitle).Distinct().Take(3))}.";
            }
            else if (reviewHits.Count > 0)
            {
                inst.HackLoadedStatus = "POSSIBLE - REVIEW";
                inst.HackLoadedReason = $"Suspicious item(s) tied to instance (not confirmed cheat bytecode): {string.Join(", ", reviewHits.Select(h => h.FindingTitle).Distinct().Take(3))}.{extNote}";
            }
            else if (!inst.IsAccessible || (matchedProc != null && matchedProc.ModuleStatus != ModuleEnumerationStatus.Complete))
            {
                inst.HackLoadedStatus = "UNVERIFIED - INCOMPLETE";
                inst.HackLoadedReason = !inst.IsAccessible
                    ? $"Instance directory was inaccessible ({inst.AvailabilityNote ?? "restricted"})."
                    : "Active JVM module enumeration was incomplete; cannot rule out hidden loaded modules.";
            }
            else if (instMods.Count == 0 && matchedProc != null)
            {
                inst.HackLoadedStatus = "UNVERIFIED - NO MODS FOUND";
                inst.HackLoadedReason = $"Active javaw.exe PID {matchedProc.ProcessId} mapped here, but 0 JARs were found in mods/ (check launcher cluster path or vanilla session).{extNote}";
            }
            else
            {
                inst.HackLoadedStatus = "NO - CLEAN";
                inst.HackLoadedReason = instMods.Count > 0
                    ? $"Inspected {instMods.Count} mod JAR(s) ({inst.VerifiedModsCount} hash-verified) with zero cheat bytecode, injection, or cheat-log matches.{extNote}"
                    : $"No mods installed and no cheat/injection evidence tied to this instance.{extNote}";
            }
        }
    }

    /// <summary>
    /// Systemic post-correlation false-positive hygiene pass:
    /// 1) Auto-downgrades validly Authenticode-signed trusted-publisher binaries (excluding BYOVD and explicit cheat/injection proof).
    /// 2) Classifies known screenshare/audit tools as Informational ("Audit/SS Utility").
    /// 3) Downgrades non-cheat ephemeral temp installers/updaters (.exe only, never .dll/.jar) executed outside a Minecraft session window.
    /// </summary>
    public static void ApplySystemicFalsePositiveHygienePass(
        StandaloneReport report,
        DateTimeOffset? latestJavawStartUtc = null)
    {
        if (report?.Findings == null || report.Findings.Count == 0)
            return;

        foreach (var f in report.Findings)
        {
            if (f == null) continue;
            if (f.Classification == FindingClassification.Informational && f.Severity == Severity.Informational)
                continue;

            bool isProtectedCheatOrInjection =
                f.RuleId is "CHEAT-BYTECODE-CLASS" or "PROC-ACTIVE-EMBEDDED-DLL-INJECTION" or
                    "RECOVERED-VSS-CHEAT" or "RECOVERED-MFT-CHEAT" or "HIST-DEFENDER-EVENT-DETECTION" or
                    "PROC-COW-TEXT-PATCH" or "HIST-USN-SECURE-WIPE" or "MOD-SINGLE-FEATURE-REACH" or
                    "MOD-SINGLE-FEATURE-TIMER-SPEED" or "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" or
                    "MOD-EMBEDDED-EXECUTABLE" or "MOD-BEHAVIORAL-COMBAT-CLIENT" or "CHEAT-LOGGZ-HISTORY" or
                    "CHEAT-LOG-LATEST-MATCH" or "MOD-ACTIVE-XRAY-RESOURCEPACK" or "HIST-AMCACHE-SHA1-VERIFIED" or
                    "HIST-CI-HASH-MATCH" or "PROC-METASPACE-ORPHAN-CLASS" or "PROC-MANUAL-MAPPED-PE" or
                    "PROC-ZEROED-PE-HEADER" or "PROC-UNBACKED-THREAD" or "PROC-INJECTED-JNI-DLL" or
                    "PROC-OPENGL-RENDER-HOOK" or "PROC-HANDLE-STRIPPING" ||
                f.RuleId.StartsWith("KERNEL-BYOVD", StringComparison.OrdinalIgnoreCase);

            // 1. Authenticode trusted-publisher gate (including backstop on PEB-unlinked signed OS/GPU drivers; skips BYOVD & explicit proof).
            if (!isProtectedCheatOrInjection)
            {
                if (AuthenticodeTrustValidator.TryDowngradeTrustedSignedBinaryFinding(f))
                    continue;
            }

            bool isAntiForensicRule =
                f.RuleId.StartsWith("ANTIFORENSIC-", StringComparison.OrdinalIgnoreCase) ||
                f.RuleId is "HIST-USN-JOURNAL-RESET" or "HIST-SHIMCACHE-TAMPER" or "HIST-LOGGZ-GAP" or "KERNEL-DSE-DISABLED";

            if (isProtectedCheatOrInjection || isAntiForensicRule)
                continue;

            // 2. Known screenshare / forensic audit utilities -> Informational ("Audit/SS Utility").
            bool isAuditUtility =
                (!string.IsNullOrWhiteSpace(f.FilePath) && CheatDetectionDatabase.IsKnownAuditOrSsTool(f.FilePath)) ||
                (!string.IsNullOrWhiteSpace(f.FindingTitle) && CheatDetectionDatabase.IsKnownAuditOrSsTool(f.FindingTitle));
            if (isAuditUtility)
            {
                f.Severity = Severity.Informational;
                f.Classification = FindingClassification.Informational;
                f.EvidenceTier = EvidenceTier.ContextualReview;
                f.EvidenceTierExplicitlySet = true;
                f.EvidenceBasis = "Audit/SS Utility — known screenshare or forensic diagnostic tool (excluded from cheat risk score).";
                if (!f.DetectionName.Contains("Audit/SS Utility", StringComparison.OrdinalIgnoreCase))
                    f.DetectionName = $"Audit/SS Utility: {f.DetectionName}";
                continue;
            }

            // 3. Ephemeral temp installers/updaters (.exe only, never .dll/.jar, never cheat-matched, never within 2h of javaw start).
            if (f.RuleId is "HIST-SRUM-DELETED-EXE" or "EXEC-PREFETCH-DELETED-TARGET" or "EXEC-BAM-CHEAT" or
                    "EXEC-PCA-LOG-CHEAT" or "EXEC-AMCACHE-CHEAT" or "HIST-USN-DELETION-TRACE" &&
                f.EvidenceTier != EvidenceTier.VerifiedProof &&
                !string.IsNullOrWhiteSpace(f.FilePath) &&
                f.FilePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) &&
                CheatDetectionDatabase.MatchFileName(f.FilePath) == null &&
                CheatDetectionDatabase.IsTempInstallerOrUpdater(f.FilePath))
            {
                bool ranNearMcSession = latestJavawStartUtc.HasValue && f.ObservedTimestamp.HasValue &&
                    Math.Abs((f.ObservedTimestamp.Value.ToUniversalTime() - latestJavawStartUtc.Value.ToUniversalTime()).TotalHours) <= 2.0;

                if (!ranNearMcSession)
                {
                    f.Severity = Severity.Informational;
                    f.Classification = FindingClassification.Informational;
                    f.EvidenceTier = EvidenceTier.ContextualReview;
                    f.EvidenceTierExplicitlySet = true;
                    f.EvidenceBasis = "Informational — ephemeral temp installer/updater outside Minecraft session window with no cheat signature.";
                    f.Interpretation = $"{f.Interpretation} [Auto-downgraded: ephemeral temp installer/updater outside MC session window.]";
                }
            }
        }
    }

    /// Also cross-checks deleted mods\*.jar (from Prefetch or USN) against the corresponding profile's latest.log / newest .log.gz.
    /// </summary>
    public static void EvaluateAndEmitPrefetchDeletedTargets(
        StandaloneReport report,
        IReadOnlyList<HistoricalArtifactRecord> prefetchDeletedRecords,
        IReadOnlyList<UsnDeletedFileEvent> usnEvents,
        DateTimeOffset? latestJavawStartUtc,
        Dictionary<string, IReadOnlyCollection<string>>? modsDirJarsOverride = null)
    {
        if (report == null) return;

        DateTimeOffset scanTimeUtc = report.ScanStartedAt != default ? report.ScanStartedAt : DateTimeOffset.UtcNow;
        var sessionLogCache = new Dictionary<string, SessionLoadedModList?>(StringComparer.OrdinalIgnoreCase);
        var dirJarCache = new Dictionary<string, IReadOnlyCollection<string>>(StringComparer.OrdinalIgnoreCase);

        IReadOnlyCollection<string> GetExistingJars(string modsDir)
        {
            if (modsDirJarsOverride != null && modsDirJarsOverride.TryGetValue(modsDir, out var overridden))
                return overridden;
            if (dirJarCache.TryGetValue(modsDir, out var cached))
                return cached;

            IReadOnlyCollection<string> list = Array.Empty<string>();
            try
            {
                if (Directory.Exists(modsDir))
                {
                    list = Directory.GetFiles(modsDir, "*.jar", SearchOption.TopDirectoryOnly)
                        .Select(p => Path.GetFileName(p))
                        .ToList();
                }
            }
            catch { }

            dirJarCache[modsDir] = list;
            return list;
        }

        // Gather global tampering signals for trigger (c)
        bool hasCoreServiceRestart = report.Findings.Any(f =>
            f.RuleId.Equals("ANTIFORENSIC-SERVICE-RESTARTED", StringComparison.OrdinalIgnoreCase));
        bool hasLogClear = report.Findings.Any(f =>
            f.RuleId is "ANTIFORENSIC-EVENTLOG-CLEARED" or "ANTIFORENSIC-AUDITLOG-CLEARED" or
                "ANTIFORENSIC-USN-TAMPERED" or "ANTIFORENSIC-LOG-WIPED" or "ANTIFORENSIC-USN-DELETED");
        bool hasRecentDefender5007 = report.Findings.Any(f =>
            f.RuleId.Equals("ANTIFORENSIC-DEFENDER-EVENT-5007", StringComparison.OrdinalIgnoreCase) && f.Severity >= Severity.High);
        var defenderExclusions = report.Findings
            .Where(f => f.RuleId.Equals("ANTIFORENSIC-DEFENDER-EXCLUSION", StringComparison.OrdinalIgnoreCase))
            .Select(f => $"{f.FilePath} {f.Interpretation}".ToLowerInvariant())
            .ToList();

        // Track temp DLLs found in USN within the active window
        var usnDeletedTempDlls = usnEvents
            .Where(e => e.FullPath.Contains(@"\appdata\local\temp\", StringComparison.OrdinalIgnoreCase) &&
                        e.FileName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                        HistoricalEvidenceScanner.IsCandidateDeletedModOrTempDll(e.FullPath))
            .ToList();

        var checkedPrefetchJars = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var hr in prefetchDeletedRecords)
        {
            var missingPaths = hr.ReferencedPaths.Count > 0
                ? hr.ReferencedPaths
                : ExtractDeletedPathsFromDescription(hr.Description);
            if (missingPaths.Count == 0) continue;

            DateTimeOffset? obsTs = hr.Timestamp.HasValue
                ? new DateTimeOffset(DateTime.SpecifyKind(hr.Timestamp.Value, DateTimeKind.Utc), TimeSpan.Zero)
                : null;

            bool prefetchHasModJar = missingPaths.Any(p => p.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) && p.EndsWith(".jar", StringComparison.OrdinalIgnoreCase));
            bool prefetchHasTempDll = missingPaths.Any(p => p.Contains(@"\appdata\local\temp\", StringComparison.OrdinalIgnoreCase) && p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase));

            foreach (string missingPath in missingPaths)
            {
                if (CheatDetectionDatabase.IsBenignInstallerTempPath(missingPath))
                    continue;

                string fileName = CrossPlatformFileName(missingPath);
                bool isModJar = missingPath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) &&
                                missingPath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase);
                bool isTempDll = missingPath.Contains(@"\appdata\local\temp\", StringComparison.OrdinalIgnoreCase) &&
                                 missingPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
                if (isModJar) checkedPrefetchJars.Add(missingPath);

                var reasons = new List<string>();

                // (a) USN Journal delete/overwrite/truncate/rename within 60 min of scan or after javaw.exe started
                var matchingUsn = usnEvents.FirstOrDefault(e =>
                {
                    bool sameTarget = e.FileName.Equals(fileName, StringComparison.OrdinalIgnoreCase) ||
                                      (!string.IsNullOrEmpty(e.FullPath) && e.FullPath.Equals(missingPath, StringComparison.OrdinalIgnoreCase));
                    if (!sameTarget) return false;

                    var tsUtc = new DateTimeOffset(DateTime.SpecifyKind(e.TimestampUtc, DateTimeKind.Utc), TimeSpan.Zero);
                    double minsBeforeScan = (scanTimeUtc - tsUtc).TotalMinutes;
                    bool within60m = minsBeforeScan <= 60.0 && minsBeforeScan >= -1.0;
                    bool afterJavaw = latestJavawStartUtc.HasValue && tsUtc >= latestJavawStartUtc.Value.AddSeconds(-15);
                    bool relevantOp = e.ActionTag is "Deleted" or "RenamedFrom" or "RenamedTo" or "Truncated" or "Overwritten" or "DataOverwrite";
                    return relevantOp && (within60m || afterJavaw);
                });
                if (matchingUsn != null)
                {
                    reasons.Add($"USN Journal recorded '{matchingUsn.ActionTag}' for '{fileName}' at {ForensicTimeFormatter.FormatIstDateTime(matchingUsn.TimestampUtc)}");
                }

                // (b) Paired unknown deleted AppData\Local\Temp\*.dll from same Prefetch or USN timeframe (<=60m)
                bool pairedTempDll = false;
                if (isModJar && prefetchHasTempDll)
                {
                    pairedTempDll = true;
                    reasons.Add("paired with unknown deleted AppData\\Local\\Temp DLL in the same Prefetch record");
                }
                else if (isTempDll && prefetchHasModJar)
                {
                    pairedTempDll = true;
                    reasons.Add("paired with deleted mods\\*.jar in the same Prefetch record");
                }
                else if (isModJar && usnDeletedTempDlls.Any(d =>
                {
                    var dTs = new DateTimeOffset(DateTime.SpecifyKind(d.TimestampUtc, DateTimeKind.Utc), TimeSpan.Zero);
                    if (obsTs.HasValue && Math.Abs((dTs - obsTs.Value).TotalMinutes) <= 60.0) return true;
                    return (scanTimeUtc - dTs).TotalMinutes <= 60.0;
                }))
                {
                    pairedTempDll = true;
                    reasons.Add("paired with unknown deleted AppData\\Local\\Temp DLL in the same USN timeframe");
                }

                // (c) Matching cheat artifact, overlapping Defender exclusion / Event 5007, core service restart, or log clear
                bool hasCheatMatch = Cheats.CheatDetectionDatabase.MatchFileName(fileName) != null ||
                    report.Findings.Any(f =>
                        f.RuleId is "CHEAT-LOGGZ-HISTORY" or "REG-DIALOG-MRU-CHEAT" or "FILE-RECENT-LNK-CHEAT" or
                            "HIST-USN-DELETION-TRACE" or "EXEC-PREFETCH-CHEAT" or "BROWSER-CHEAT-DOWNLOAD" or
                            "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "HIST-DEFENDER-EVENT-DETECTION" &&
                        ((!string.IsNullOrEmpty(f.FilePath) &&
                          (string.Equals(Path.GetFileName(f.FilePath), fileName, StringComparison.OrdinalIgnoreCase) ||
                           string.Equals(f.FilePath, missingPath, StringComparison.OrdinalIgnoreCase))) ||
                         (!string.IsNullOrEmpty(f.FindingTitle) &&
                          CheatDetectionDatabase.ContainsBoundedToken(f.FindingTitle, fileName))));
                if (hasCheatMatch)
                    reasons.Add($"matches a known cheat indicator/artifact for '{fileName}'");

                string? modsDir = Path.GetDirectoryName(missingPath);
                string parentLower = (modsDir ?? string.Empty).ToLowerInvariant();
                bool hasRelevantDefenderExclusion = hasRecentDefender5007 ||
                    defenderExclusions.Any(ex =>
                        (!string.IsNullOrEmpty(parentLower) && ex.Contains(parentLower, StringComparison.Ordinal)) ||
                        ex.Contains(@"\.minecraft", StringComparison.Ordinal) ||
                        ex.Contains(@"\.sklauncher", StringComparison.Ordinal) ||
                        ex.Contains(@"\mods", StringComparison.Ordinal) ||
                        (isTempDll && ex.Contains(@"\temp", StringComparison.Ordinal)));
                if (hasRelevantDefenderExclusion)
                    reasons.Add(hasRecentDefender5007 ? "corroborated by recent Defender Event 5007 tampering" : "corroborated by overlapping Defender exclusion");

                if (hasCoreServiceRestart)
                    reasons.Add("corroborated by core forensic service restart");
                if (hasLogClear)
                    reasons.Add("corroborated by Event/USN/game log clear");

                bool hasCorroboration = reasons.Count > 0;
                bool isUpdatedModSibling = isModJar && !string.IsNullOrWhiteSpace(modsDir) &&
                    HasUpdatedModSibling(missingPath, GetExistingJars(modsDir));

                // Cross-check deleted mods\*.jar against profile's latest.log / newest .log.gz
                string logCrossCheckNote = isModJar
                    ? CrossCheckDeletedJarAgainstSessionLogs(missingPath, report, sessionLogCache)
                    : string.Empty;
                bool listedInSessionLog = logCrossCheckNote.Contains("WAS listed in", StringComparison.OrdinalIgnoreCase);

                // If the deleted JAR was literally listed as a loaded mod in Fabric/Forge's own log AND the only
                // escalation reason was an unrelated Temp DLL in the same 60-min window, do NOT scream High/Tampering!
                bool onlyUnrelatedTempDll = reasons.Count == 1 && pairedTempDll;
                bool downgradeListedMod = listedInSessionLog && onlyUnrelatedTempDll && !hasCheatMatch;

                Severity severity;
                FindingClassification classification;
                EvidenceStrength strength;
                string escalationSummary;

                if (hasCorroboration && !downgradeListedMod)
                {
                    severity = Severity.High;
                    classification = FindingClassification.StrongIndicator;
                    strength = EvidenceStrength.Strong;
                    escalationSummary = $"Escalated to High (Anti-Forensic Tampering): {string.Join("; ", reasons)}.";
                }
                else if (downgradeListedMod)
                {
                    severity = Severity.Medium;
                    classification = FindingClassification.NeedsReview;
                    strength = EvidenceStrength.Weak;
                    escalationSummary = "Listed in loader's own session mod list; unrelated Temp DLL cleanup in the same window does not prove self-destruct cheating — categorized as Needs Review.";
                }
                else if (isUpdatedModSibling)
                {
                    severity = Severity.Low;
                    classification = FindingClassification.Informational;
                    strength = EvidenceStrength.Weak;
                    escalationSummary = $"Downgraded to Low/Informational: another JAR with matching mod prefix '{ExtractModNamePrefix(fileName)}' exists in the same mods\\ folder (consistent with a normal mod update/version bump).";
                }
                else
                {
                    severity = Severity.Medium;
                    classification = FindingClassification.NeedsReview;
                    strength = EvidenceStrength.Moderate;
                    escalationSummary = "Isolated deleted reference without USN session-window deletion, paired Temp DLL, cheat match, or tampering — categorized as Suspicious / Needs Review.";
                }

                string pfName = Path.GetFileName(hr.Path);
                string desc = $"Prefetch ({pfName}, Run Count: {hr.RunCount ?? 0}) referenced '{missingPath}', which is no longer on disk. {escalationSummary}" +
                    (obsTs.HasValue ? $" (Last run: {ForensicTimeFormatter.FormatIstDateTime(obsTs.Value)})" : string.Empty) +
                    (!string.IsNullOrEmpty(logCrossCheckNote) ? $" • {logCrossCheckNote}" : string.Empty);

                report.Findings.Add(new FindingRecord
                {
                    RuleId = "EXEC-PREFETCH-DELETED-TARGET",
                    DetectionName = hasCorroboration
                        ? $"Corroborated Deleted Mod/Temp DLL in Prefetch: {fileName}"
                        : isUpdatedModSibling
                            ? $"Likely Updated/Replaced Mod JAR in Prefetch: {fileName}"
                            : $"Deleted Mod JAR / Temp DLL in Prefetch: {fileName}",
                    FindingTitle = isUpdatedModSibling && !hasCorroboration
                        ? $"Replaced/Updated Mod JAR: {fileName}"
                        : $"Deleted Mod JAR / Temp DLL: {fileName}",
                    Category = FindingCategory.FileDeletion,
                    EvidenceCategory = EvidenceCategory.FileDeletion,
                    Classification = classification,
                    Severity = severity,
                    EvidenceStrength = strength,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                    EvidenceSource = "WindowsPrefetch",
                    FilePath = missingPath,
                    ObservedTimestamp = obsTs,
                    IsInScanWindow = false,
                    Interpretation = desc,
                    WhyItMatters = hasCorroboration
                        ? "A missing mods\\*.jar or Temp\\*.dll corroborated by timing, paired Temp DLL, cheat indicator, or tampering is consistent with post-session self-destruct or manual cleanup."
                        : "Prefetch records removed mods/DLLs without being able to inspect their deleted bytecode. Isolated entries are common after normal mod updates or cleanup.",
                    AlternativeLegitimateExplanations = pairedTempDll
                        ? "Unusual legitimate mod loader that removes extracted native DLLs on exit alongside a mod update."
                        : "User removed or updated an older mod JAR or cleaned temporary native DLLs.",
                    WhatIsProven = $"Windows Prefetch recorded '{pfName}' referencing '{missingPath}', which does not currently exist on disk.",
                    WhatIsNotProven = "Absence on disk alone does not prove the deleted JAR/DLL contained cheat code.",
                    RecommendedReview = "Review the session-log cross-check, USN deletion timestamp, Defender 5007/1116/1117 events, and Chromium download metadata."
                });
            }
        }

        // Also cross-check deleted mods\*.jar events discovered via USN Journal (not already checked via Prefetch)
        var usnOnlyModNotes = new List<string>();
        foreach (var evt in usnEvents.Where(e =>
                     e.FullPath.Contains(@"\mods\", StringComparison.OrdinalIgnoreCase) &&
                     e.FileName.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) &&
                     e.ActionTag is "Deleted" or "RenamedFrom" &&
                     !checkedPrefetchJars.Contains(e.FullPath)).Take(6))
        {
            string note = CrossCheckDeletedJarAgainstSessionLogs(evt.FullPath, report, sessionLogCache);
            if (!string.IsNullOrEmpty(note))
                usnOnlyModNotes.Add($"{evt.FileName}: {note}");
        }

        if (usnOnlyModNotes.Count > 0)
        {
            var scopedFinding = report.Findings.FirstOrDefault(f => f.RuleId.Equals("HIST-USN-SCOPED-DELETION", StringComparison.OrdinalIgnoreCase));
            if (scopedFinding != null)
            {
                scopedFinding.Interpretation += " • " + string.Join(" | ", usnOnlyModNotes);
            }
        }
    }

    /// <summary>
    /// Guardrail #1 (purely behavioral, zero hardcoded DLL names):
    /// Escalates MOD-EMBEDDED-EXECUTABLE + PROC-SUSP-TEMP-MODULE to Active Injection / Payload
    /// ONLY when the parent JAR is NOT hash-verified on Modrinth/CurseForge (and not a known benign
    /// LWJGL/JNA/Opus/VoiceChat/SQLite/Discord-RPC wrapper) AND the loaded temp DLL is unsigned.
    /// </summary>
    public static void CorrelateEmbeddedModToLoadedTempDlls(
        StandaloneReport report,
        IReadOnlyList<DiscoveredProcess>? openHandleProcesses = null)
    {
        if (report == null) return;

        var embeddedModFindings = report.Findings
            .Where(f => string.Equals(f.RuleId, "MOD-EMBEDDED-EXECUTABLE", StringComparison.OrdinalIgnoreCase))
            .ToList();
        var tempDllFindings = report.Findings
            .Where(f => string.Equals(f.RuleId, "PROC-SUSP-TEMP-MODULE", StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (embeddedModFindings.Count == 0 || tempDllFindings.Count == 0)
            return;

        string[] benignNativeWrappers = { "lwjgl", "jna", "opus", "voicechat", "sqlite", "discord-rpc", "discord_game_sdk", "openal", "freetype" };
        var existingEscalations = new HashSet<string>(
            report.Findings.Where(f => f.RuleId == "PROC-ACTIVE-EMBEDDED-DLL-INJECTION")
                           .Select(f => f.FilePath ?? string.Empty),
            StringComparer.OrdinalIgnoreCase);

        foreach (var modF in embeddedModFindings)
        {
            string jarPath = modF.FilePath ?? string.Empty;
            var modItem = report.ModInventory.FirstOrDefault(m =>
                !string.IsNullOrEmpty(jarPath) && string.Equals(m.FullPath, jarPath, StringComparison.OrdinalIgnoreCase));

            // Guardrail #1: never escalate Modrinth/CurseForge hash-verified mods or known benign native wrappers
            if (modItem != null && modItem.Verified)
                continue;
            string modIdAndName = $"{modItem?.ModId} {modItem?.Name} {CrossPlatformFileName(jarPath)}".ToLowerInvariant();
            if (benignNativeWrappers.Any(tok => modIdAndName.Contains(tok, StringComparison.Ordinal)))
                continue;

            // Extract embedded DLL base stems declared in the finding interpretation (e.g., 'natives/foo.dll' -> 'foo')
            var embeddedDllStems = new List<string>();
            if (!string.IsNullOrEmpty(modF.Interpretation))
            {
                foreach (System.Text.RegularExpressions.Match m in System.Text.RegularExpressions.Regex.Matches(
                             modF.Interpretation, @"([A-Za-z0-9_\-\.]{3,64})\.dll", System.Text.RegularExpressions.RegexOptions.IgnoreCase))
                {
                    embeddedDllStems.Add(m.Groups[1].Value.ToLowerInvariant());
                }
            }

            foreach (var dllF in tempDllFindings)
            {
                string dllPath = dllF.FilePath ?? string.Empty;
                if (string.IsNullOrWhiteSpace(dllPath) || existingEscalations.Contains(dllPath))
                    continue;
                string dllNameLower = CrossPlatformFileNameWithoutExtension(dllPath).ToLowerInvariant();
                if (benignNativeWrappers.Any(tok => dllNameLower.Contains(tok, StringComparison.Ordinal)))
                    continue;

                // Ensure the actual module record in report.LoadedModules is unsigned and not recognized Java native provenance
                var modTelemetry = report.LoadedModules.FirstOrDefault(m =>
                    (!dllF.ProcessId.HasValue || m.ProcessId == dllF.ProcessId.Value) &&
                    string.Equals(m.ModulePath, dllPath, StringComparison.OrdinalIgnoreCase));

                if (modTelemetry != null && (modTelemetry.IsSigned || modTelemetry.IsTrustedSignature || modTelemetry.IsRecognizedJavaNativeLibrary))
                    continue;

                bool stemMatches = embeddedDllStems.Any(stem =>
                    stem.Length >= 4 && dllNameLower.StartsWith(stem, StringComparison.Ordinal));
                bool jarOpenedBySameProcess = openHandleProcesses != null &&
                    !string.IsNullOrEmpty(jarPath) &&
                    openHandleProcesses.Any(p =>
                        p.IsGameProcess &&
                        (!dllF.ProcessId.HasValue || p.ProcessId == dllF.ProcessId.Value) &&
                        p.OpenHandleJarPaths.Any(hp => string.Equals(hp, jarPath, StringComparison.OrdinalIgnoreCase)));

                if (!stemMatches && !jarOpenedBySameProcess)
                    continue;

                existingEscalations.Add(dllPath);
                int? pid = dllF.ProcessId ?? modTelemetry?.ProcessId;
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "PROC-ACTIVE-EMBEDDED-DLL-INJECTION",
                    DetectionName = $"Unverified Mod Extracted Unsigned DLL Loaded into javaw.exe: {Path.GetFileName(dllPath)}",
                    FindingTitle = $"Active Unverified Native DLL Injection: {Path.GetFileName(dllPath)}",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Injected,
                    Classification = FindingClassification.ConfirmedCheatArtifact,
                    Severity = Severity.Critical,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.Certain,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    SoftwareState = SoftwareEvidenceState.SoftwareInteractingWithMinecraft,
                    ExecutionState = ExecutionEvidenceState.ProcessLoadedModule,
                    EvidenceSource = "Correlation:ModArchive+LoadedTempDll",
                    MinecraftInstanceId = modF.MinecraftInstanceId,
                    MinecraftInstanceName = modF.MinecraftInstanceName,
                    FilePath = dllPath,
                    FileSha256 = dllF.FileSha256,
                    ProcessId = pid,
                    ProcessName = dllF.ProcessName ?? "javaw.exe",
                    ObservedTimestamp = DateTimeOffset.UtcNow,
                    IsInScanWindow = true,
                    EvidenceClusterId = $"CLUSTER-ACTIVE-JAR-DLL-{dllNameLower}",
                    Interpretation = $"Unverified JAR '{Path.GetFileName(jarPath)}' (not hash-verified on Modrinth/CurseForge) embeds native payload(s) correlated with unsigned temp DLL '{dllPath}' actively loaded inside javaw.exe" + (pid.HasValue ? $" (PID {pid})." : "."),
                    WhyItMatters = "Modern injectable clients and loaders disguise themselves as unverified mod JARs that unpack an unsigned native DLL into %TEMP% and load it straight into Minecraft's JVM.",
                    AlternativeLegitimateExplanations = "Custom privately compiled native mod not published to Modrinth/CurseForge.",
                    WhatIsProven = $"Unverified archive '{jarPath}' and unsigned loaded module '{dllPath}' correlate inside the active Minecraft process.",
                    WhatIsNotProven = "Behavioral correlation establishes active loading of unverified native code; reverse-engineering is required to confirm specific cheat modules.",
                    RecommendedReview = "Preserve both the JAR and temp DLL SHA-256 hashes and inspect loaded classes/native exports."
                });
            }
        }
    }

    /// <summary>
    /// Scans up to 10 recent rotated .log.gz archives (last 10 days) per profile to catch
    /// cheaters who restart Minecraft to push cheat load lines out of latest.log.
    /// </summary>
    private static void ScanRotatedLogGzHistory(List<DiscoveredInstallation> installations, StandaloneReport report)
    {
        DateTime cutoffUtc = DateTime.UtcNow.AddDays(-10);
        var seenHits = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var inst in installations)
        {
            if (string.IsNullOrWhiteSpace(inst.LogsPath) || !Directory.Exists(inst.LogsPath))
                continue;

            try
            {
                var gzFiles = new DirectoryInfo(inst.LogsPath)
                    .GetFiles("*.log.gz", SearchOption.TopDirectoryOnly)
                    .Where(f => f.LastWriteTimeUtc >= cutoffUtc && f.Length > 0 && f.Length <= 4 * 1024 * 1024)
                    .OrderByDescending(f => f.LastWriteTimeUtc)
                    .Take(10);

                foreach (var gz in gzFiles)
                {
                    try
                    {
                        using var fs = new FileStream(gz.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                        using var gzs = new System.IO.Compression.GZipStream(fs, System.IO.Compression.CompressionMode.Decompress);
                        using var sr = new StreamReader(gzs, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

                        int linesRead = 0;
                        int bytesRead = 0;
                        string? line;
                        while ((line = sr.ReadLine()) != null && linesRead++ < 8000 && bytesRead < 2 * 1024 * 1024)
                        {
                            bytesRead += line.Length;
                            bool isChat = line.Contains("[CHAT]", StringComparison.OrdinalIgnoreCase) ||
                                          line.Contains("joined the game", StringComparison.OrdinalIgnoreCase) ||
                                          line.Contains("left the game", StringComparison.OrdinalIgnoreCase) ||
                                          line.Contains("anticheat", StringComparison.OrdinalIgnoreCase) ||
                                          line.Contains("]: <", StringComparison.OrdinalIgnoreCase);
                            if (isChat) continue;

                            string? hiSpec = CheatDetectionDatabase.HighSpecificityMemoryIndicators.FirstOrDefault(tok =>
                                (tok.Contains('/') || tok.Contains('.') || tok.Contains('_')) &&
                                line.Contains(tok, StringComparison.OrdinalIgnoreCase));
                            if (hiSpec != null)
                            {
                                string key = $"{inst.InstanceId}:{gz.Name}:{hiSpec}";
                                if (seenHits.Add(key) && seenHits.Count <= 8)
                                {
                                    report.Findings.Add(new FindingRecord
                                    {
                                        RuleId = "CHEAT-LOGGZ-HISTORY",
                                        DetectionName = $"Rotated Minecraft Log Archive Matches Cheat ({hiSpec}): {gz.Name}",
                                        FindingTitle = $"Rotated Log Archive Match: {hiSpec}",
                                        Category = FindingCategory.CheatArtifact,
                                        EvidenceCategory = EvidenceCategory.Historical,
                                        Classification = FindingClassification.ConfirmedCheatArtifact,
                                        Severity = Severity.Critical,
                                        EvidenceStrength = EvidenceStrength.Strong,
                                        Confidence = ConfidenceLevel.High,
                                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                                        SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                                        EvidenceSource = "MinecraftLogArchive (.log.gz)",
                                        MinecraftInstanceId = inst.InstanceId,
                                        MinecraftInstanceName = inst.Name,
                                        FilePath = gz.FullName,
                                        ObservedTimestamp = new DateTimeOffset(gz.LastWriteTimeUtc, TimeSpan.Zero),
                                        Interpretation = $"Non-chat line in rotated Minecraft log '{gz.Name}' ({ForensicTimeFormatter.FormatIstDateTime(gz.LastWriteTimeUtc)}) references '{hiSpec}'. Restarting Minecraft rotates latest.log into .log.gz.",
                                        AlternativeLegitimateExplanations = "Stacktrace or modpack error message mentioning the token.",
                                        WhatIsProven = $"Compressed log archive '{gz.Name}' records non-chat indicator '{hiSpec}'.",
                                        WhatIsNotProven = "Historical log archive reflects a previous session, not necessarily the live match."
                                    });
                                }
                            }
                        }
                    }
                    catch { }
                }
            }
            catch { }
        }
    }

    public static void InspectLatestLogNonChatCheatTraces(
        string latestLogPath,
        DiscoveredInstallation inst,
        StandaloneReport report)
    {
        try
        {
            if (!File.Exists(latestLogPath)) return;
            using var fs = new FileStream(latestLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length == 0) return;
            if (fs.Length > 2 * 1024 * 1024)
                fs.Seek(-2 * 1024 * 1024, SeekOrigin.End);

            using var sr = new StreamReader(fs, System.Text.Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var matched = new List<string>();
            string? line;
            while ((line = sr.ReadLine()) != null && matched.Count < 8)
            {
                bool isChatOrPlayerLine =
                    line.Contains("[CHAT]", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("joined the game", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("left the game", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("UUID of player", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("logged in with entity id", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("anticheat", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains('<');
                if (isChatOrPlayerLine) continue;

                // Match explicit high-specificity mixin/accesswidener tokens on non-chat lines
                string? hiSpec = CheatDetectionDatabase.HighSpecificityMemoryIndicators.FirstOrDefault(tok =>
                    (tok.Contains('/') || tok.Contains('.') || tok.Contains('_')) &&
                    line.Contains(tok, StringComparison.OrdinalIgnoreCase));

                if (hiSpec != null)
                {
                    matched.Add($"Token '{hiSpec}'");
                    continue;
                }

                // Extract dotted/slashed package/class tokens from Mixin / stacktrace / loader lines
                foreach (var rawTok in line.Split(new[] { ' ', '\t', '(', ')', ':', ',', ';', '[', ']', '"', '\'' }, StringSplitOptions.RemoveEmptyEntries))
                {
                    if (rawTok.Length < 8 || (!rawTok.Contains('.') && !rawTok.Contains('/'))) continue;
                    string candidate = rawTok.Replace('.', '/').TrimEnd('/');
                    if (!candidate.Contains('/')) continue;
                    if (!candidate.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                        candidate += ".class";

                    var sig = CheatDetectionDatabase.MatchClassOrPackage(candidate);
                    if (sig != null && !matched.Any(m => m.Contains(sig.Name, StringComparison.OrdinalIgnoreCase)))
                    {
                        matched.Add($"{sig.Name} ({rawTok})");
                        break;
                    }
                }
            }

            if (matched.Count > 0)
            {
                report.Findings.Add(new FindingRecord
                {
                    RuleId = "MOD-LOG-CHEAT-REFERENCE",
                    DetectionName = $"Minecraft latest.log References Known Cheat Package(s) ({inst.Name})",
                    FindingTitle = $"Minecraft latest.log References Known Cheat Package(s) ({inst.Name})",
                    Category = FindingCategory.ModIntegrity,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    SoftwareState = SoftwareEvidenceState.SoftwareInstalled,
                    EvidenceSource = "MinecraftLogs:latest.log",
                    MinecraftInstanceId = inst.InstanceId,
                    MinecraftInstanceName = inst.Name,
                    FilePath = latestLogPath,
                    ObservedTimestamp = File.GetLastWriteTimeUtc(latestLogPath),
                    IsInScanWindow = false,
                    Interpretation = $"Non-chat loader/exception lines in '{latestLogPath}' reference known cheat package/mixin tokens: {string.Join("; ", matched)}.",
                    TechnicalExplanation = "Chat, join/leave, and player-name lines were explicitly excluded before scanning Fabric/Mixin/JVM log lines.",
                    AlternativeLegitimateExplanations = "Crash report debugging a third-party modpack or older troubleshooting session if latest.log is from an earlier launch.",
                    WhatIsProven = $"Listed non-chat class/mixin references appear in '{latestLogPath}'.",
                    WhatIsNotProven = "Log entries alone do not confirm in-match feature toggling without process/file corroboration.",
                    RecommendedReview = "Compare latest.log startup timestamp against active javaw.exe start time and mods/ contents."
                });
            }
        }
        catch { }
    }

}
