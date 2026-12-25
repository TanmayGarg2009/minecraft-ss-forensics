using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Text;
using MinecraftSsForensics.Scanner.Archive;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Strictly read-only Volume Shadow Copy (VSS) inspector.
/// Enumerates existing snapshots via WMI and opens files directly through
/// \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN\ paths without creating snapshots or symlinks.
/// </summary>
public static class VssSnapshotInspector
{
    private const int MaxSnapshots = 4;
    private const int MaxFilesChecked = 120;
    private const int MaxNonCheatFindings = 12;
    private const long MaxHashFileBytes = 64L * 1024 * 1024;
    private const long MaxJarMemoryFallbackBytes = 32L * 1024 * 1024;
    private const int MaxBinaryProbeBytes = 4 * 1024 * 1024;
    private const int MaxEntriesPerDirectory = 250;

    private static readonly HashSet<string> TargetExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".jar", ".exe", ".dll"
    };

    private sealed record ShadowCopyDescriptor(
        string Id,
        string DeviceObject,
        string VolumeName,
        DateTimeOffset? InstallDateUtc,
        string State,
        int SortIndex);

    private sealed record BinaryProbeOutcome(
        bool HasPeHeader,
        bool HasZipHeader,
        string? MatchedMemoryIndicator);

    public static List<RecoveredDeletedArtifactRecord> InspectExistingSnapshots(
        IEnumerable<string> liveTargetDirectories,
        IReadOnlySet<string> knownLivePaths,
        List<FindingRecord> findings,
        List<string> limitations,
        int maxBudgetMs = 25000)
    {
        var recovered = new List<RecoveredDeletedArtifactRecord>();
        if (!OperatingSystem.IsWindows())
            return recovered;

        if (maxBudgetMs <= 0)
            return recovered;

        var sw = Stopwatch.StartNew();

        List<ShadowCopyDescriptor> snapshots = EnumerateExistingSnapshots(limitations);
        if (snapshots.Count == 0)
            return recovered;

        Dictionary<string, string> volumeGuidToDrive = BuildVolumeGuidToDriveMap();
        List<string> candidateDirs = BuildTargetDirectoryList(liveTargetDirectories);
        if (candidateDirs.Count == 0)
            return recovered;

        var liveHashCache = new Dictionary<string, (long Size, string Sha256)>(StringComparer.OrdinalIgnoreCase);
        var seenRecovered = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int filesChecked = 0;
        int nonCheatFindingsEmitted = 0;
        int accessDeniedCount = 0;

        foreach (ShadowCopyDescriptor snap in snapshots)
        {
            if (sw.ElapsedMilliseconds >= maxBudgetMs || filesChecked >= MaxFilesChecked)
                break;

            string? driveRoot = ResolveDriveForVolume(snap.VolumeName, volumeGuidToDrive);
            if (string.IsNullOrEmpty(driveRoot))
                continue;

            string deviceBase = snap.DeviceObject.TrimEnd('\\');

            foreach (string liveDir in candidateDirs)
            {
                if (sw.ElapsedMilliseconds >= maxBudgetMs || filesChecked >= MaxFilesChecked)
                    break;

                string? liveRoot = TryGetDrivePrefix(liveDir);
                if (liveRoot == null || !liveRoot.Equals(driveRoot, StringComparison.OrdinalIgnoreCase))
                    continue;

                string relativeDir = liveDir.Length > liveRoot.Length
                    ? liveDir[liveRoot.Length..].TrimStart('\\', '/')
                    : string.Empty;

                string snapDirPath = string.IsNullOrEmpty(relativeDir)
                    ? deviceBase + "\\"
                    : deviceBase + "\\" + relativeDir;

                IEnumerable<string> snapFiles;
                try
                {
                    if (!Directory.Exists(snapDirPath))
                        continue;
                    snapFiles = Directory.EnumerateFiles(snapDirPath, "*.*", SearchOption.TopDirectoryOnly)
                        .Take(MaxEntriesPerDirectory)
                        .ToList();
                }
                catch (UnauthorizedAccessException)
                {
                    accessDeniedCount++;
                    continue;
                }
                catch
                {
                    continue;
                }

                foreach (string snapFilePath in snapFiles)
                {
                    if (sw.ElapsedMilliseconds >= maxBudgetMs || filesChecked >= MaxFilesChecked)
                        break;

                    string fileName = ExtractLeafName(snapFilePath);
                    string ext = Path.GetExtension(fileName);
                    if (!TargetExtensions.Contains(ext))
                        continue;

                    string originalLivePath = Path.Combine(liveDir, fileName);
                    long snapSize;
                    DateTimeOffset? snapLastWriteUtc;
                    try
                    {
                        var info = TryGetFileMetadata(snapFilePath);
                        if (info == null)
                            continue;
                        snapSize = info.Value.Length;
                        snapLastWriteUtc = info.Value.LastWriteUtc;
                    }
                    catch (UnauthorizedAccessException)
                    {
                        accessDeniedCount++;
                        continue;
                    }
                    catch
                    {
                        continue;
                    }

                    if (snapSize <= 0 || snapSize > MaxHashFileBytes)
                        continue;

                    bool existsLive = knownLivePaths.Contains(originalLivePath) || SafeFileExists(originalLivePath);
                    string? snapSha256 = null;
                    string? snapSha512 = null;
                    bool isHashMismatch = false;

                    filesChecked++;

                    if (existsLive)
                    {
                        var liveMeta = GetOrComputeLiveHash(originalLivePath, liveHashCache);
                        if (liveMeta == null)
                            continue;

                        if (liveMeta.Value.Size == snapSize)
                        {
                            // Compute snapshot hash to catch same-size mod replacements.
                            (snapSha256, snapSha512) = ComputeStreamHashes(snapFilePath, MaxHashFileBytes);
                            if (snapSha256 == null)
                                continue;
                            if (snapSha256.Equals(liveMeta.Value.Sha256, StringComparison.OrdinalIgnoreCase))
                                continue;
                            isHashMismatch = true;
                        }
                        else
                        {
                            (snapSha256, snapSha512) = ComputeStreamHashes(snapFilePath, MaxHashFileBytes);
                            if (snapSha256 == null)
                                continue;
                            isHashMismatch = true;
                        }
                    }
                    else
                    {
                        (snapSha256, snapSha512) = ComputeStreamHashes(snapFilePath, MaxHashFileBytes);
                        if (snapSha256 == null)
                            continue;
                    }

                    string dedupKey = $"{originalLivePath}|{snapSha256}";
                    if (!seenRecovered.Add(dedupKey))
                        continue;

                    string statusLabel = existsLive && isHashMismatch ? "modified vs live copy" : "deleted from live filesystem";
                    string snapLabel = snap.InstallDateUtc.HasValue
                        ? $"VSS snapshot {snap.InstallDateUtc.Value:u}"
                        : $"VSS snapshot {snap.DeviceObject}";

                    AnalyzeRecoveredSnapshotFile(
                        snapFilePath,
                        originalLivePath,
                        fileName,
                        ext,
                        snapSize,
                        snapSha256,
                        snapSha512,
                        snap.InstallDateUtc ?? snapLastWriteUtc,
                        snapLabel,
                        statusLabel,
                        recovered,
                        findings,
                        ref nonCheatFindingsEmitted);
                }
            }
        }

        if (accessDeniedCount > 0)
        {
            limitations.Add($"VSS inspection encountered access-denied errors on {accessDeniedCount} snapshot path(s); run elevated as Administrator for full shadow-copy coverage.");
        }
        if (sw.ElapsedMilliseconds >= maxBudgetMs)
        {
            limitations.Add($"VSS snapshot inspection stopped after reaching its {maxBudgetMs} ms wall-clock budget ({filesChecked} file(s) checked).");
        }

        return recovered;
    }

    [SupportedOSPlatform("windows")]
    private static List<ShadowCopyDescriptor> EnumerateExistingSnapshots(List<string> limitations)
    {
        var results = new List<ShadowCopyDescriptor>();
        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\cimv2",
                "SELECT ID, DeviceObject, VolumeName, InstallDate, State FROM Win32_ShadowCopy");
            using var collection = searcher.Get();

            foreach (ManagementBaseObject baseObj in collection)
            {
                using (baseObj)
                {
                    if (baseObj is not ManagementObject obj)
                        continue;

                    string deviceObject = obj["DeviceObject"]?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(deviceObject) ||
                        !deviceObject.StartsWith(@"\\?\GLOBALROOT\Device\", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    string id = obj["ID"]?.ToString() ?? string.Empty;
                    string volumeName = obj["VolumeName"]?.ToString() ?? string.Empty;
                    string state = obj["State"]?.ToString() ?? string.Empty;
                    DateTimeOffset? installUtc = TryParseDmtfUtc(obj["InstallDate"]?.ToString());
                    int sortIndex = ParseTrailingDigits(deviceObject);

                    results.Add(new ShadowCopyDescriptor(id, deviceObject, volumeName, installUtc, state, sortIndex));
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("VSS snapshot enumeration (Win32_ShadowCopy) requires Administrator privileges.");
            return results;
        }
        catch (ManagementException ex)
        {
            limitations.Add($"VSS snapshot enumeration via WMI unavailable: {ex.Message}");
            return results;
        }
        catch (COMException ex)
        {
            limitations.Add($"VSS WMI COM interface unavailable: {ex.Message}");
            return results;
        }
        catch (Exception ex)
        {
            limitations.Add($"VSS snapshot enumeration failed: {ex.Message}");
            return results;
        }

        if (results.Count == 0)
        {
            limitations.Add("No existing Volume Shadow Copies (VSS) were present on this system.");
            return results;
        }

        return results
            .OrderByDescending(s => s.InstallDateUtc ?? DateTimeOffset.MinValue)
            .ThenByDescending(s => s.SortIndex)
            .Take(MaxSnapshots)
            .ToList();
    }

    [SupportedOSPlatform("windows")]
    private static Dictionary<string, string> BuildVolumeGuidToDriveMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var searcher = new ManagementObjectSearcher(
                @"root\cimv2",
                "SELECT DriveLetter, DeviceID FROM Win32_Volume");
            using var collection = searcher.Get();
            foreach (ManagementBaseObject baseObj in collection)
            {
                using (baseObj)
                {
                    string? drive = baseObj["DriveLetter"]?.ToString()?.Trim();
                    string? deviceId = baseObj["DeviceID"]?.ToString()?.Trim();
                    if (!string.IsNullOrEmpty(drive) && !string.IsNullOrEmpty(deviceId))
                    {
                        map[NormalizeVolumeKey(deviceId)] = drive.TrimEnd('\\');
                    }
                }
            }
        }
        catch
        {
            // Fallback below uses Win32 GetVolumeNameForVolumeMountPointW.
        }

        try
        {
            var sb = new StringBuilder(128);
            foreach (DriveInfo di in DriveInfo.GetDrives())
            {
                if (!di.IsReady || string.IsNullOrEmpty(di.Name))
                    continue;

                string mount = di.Name.EndsWith("\\", StringComparison.Ordinal) ? di.Name : di.Name + "\\";
                string drivePrefix = mount.TrimEnd('\\');
                if (drivePrefix.Length != 2 || drivePrefix[1] != ':')
                    continue;

                sb.Clear();
                if (GetVolumeNameForVolumeMountPointW(mount, sb, (uint)sb.Capacity))
                {
                    string key = NormalizeVolumeKey(sb.ToString());
                    if (!map.ContainsKey(key))
                        map[key] = drivePrefix;
                }
            }
        }
        catch { }

        return map;
    }

    private static List<string> BuildTargetDirectoryList(IEnumerable<string> liveTargetDirectories)
    {
        var dirs = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void TryAdd(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
                return;
            try
            {
                string trimmed = path.Trim().TrimEnd('\\', '/');
                if (trimmed.Length < 3 || !char.IsAsciiLetter(trimmed[0]) || trimmed[1] != ':')
                    return;
                string full = Path.GetFullPath(trimmed).TrimEnd('\\');
                if (seen.Add(full))
                    dirs.Add(full);
            }
            catch { }
        }

        foreach (string d in liveTargetDirectories)
            TryAdd(d);

        TryAdd(Path.GetTempPath());
        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!string.IsNullOrEmpty(userProfile))
            TryAdd(Path.Combine(userProfile, "Downloads"));

        return dirs;
    }

    private static void AnalyzeRecoveredSnapshotFile(
        string snapFilePath,
        string originalLivePath,
        string fileName,
        string ext,
        long fileSize,
        string sha256,
        string? sha512,
        DateTimeOffset? observedUtc,
        string snapLabel,
        string statusLabel,
        List<RecoveredDeletedArtifactRecord> recovered,
        List<FindingRecord> findings,
        ref int nonCheatFindingsEmitted)
    {
        CheatSignature? fileNameCheat = CheatDetectionDatabase.MatchFileName(fileName);
        bool isJar = ext.Equals(".jar", StringComparison.OrdinalIgnoreCase);

        bool isCheatMatch = false;
        bool isHighSeverity = false;
        bool isVerifiedCleanJar = false;
        DetectionMethod detectionMethod = DetectionMethod.BytecodeStructure;
        string? matchedLabel = null;
        string summary;

        if (isJar)
        {
            ModMetadata? meta = InspectJarFromSnapshot(snapFilePath);
            if (meta != null && meta.ParseSuccess)
            {
                var reasons = new List<string>();
                if (meta.MatchedCheatSignatures.Count > 0)
                {
                    reasons.Add($"cheat signature(s): {string.Join(", ", meta.MatchedCheatSignatures.Take(3))}");
                    isCheatMatch = true;
                    isHighSeverity = true;
                    matchedLabel = meta.MatchedCheatSignatures[0];
                }
                if (meta.EmbeddedExecutables.Count > 0)
                {
                    reasons.Add($"embedded executable(s): {string.Join(", ", meta.EmbeddedExecutables.Take(3))}");
                    isCheatMatch = true;
                    isHighSeverity = true;
                    matchedLabel ??= $"Embedded executable: {meta.EmbeddedExecutables[0]}";
                }
                if (meta.DisguisedMagicEntries.Count > 0)
                {
                    reasons.Add($"disguised magic entries ({meta.DisguisedMagicEntries.Count})");
                    isCheatMatch = true;
                    matchedLabel ??= "Disguised class/archive magic";
                }
                if (meta.IsFakePopularModIdentity)
                {
                    reasons.Add($"fake popular mod identity '{meta.ModId}'");
                    isCheatMatch = true;
                    isHighSeverity = true;
                    matchedLabel ??= $"Fake mod identity ({meta.ModId})";
                }
                bool hasHighConfidenceSingleFeature = meta.BytecodeAnalysis.SingleFeatureRuleHits
                    .Any(h => !string.Equals(h.RuleId, "MOD-LOOKALIKE-PACKAGE", StringComparison.OrdinalIgnoreCase));
                bool hasBehavioralCombatFlag = meta.SecurityBehaviorFlags
                    .Any(f => f.Contains("Behavioral combat/evasion", StringComparison.OrdinalIgnoreCase));
                if (hasHighConfidenceSingleFeature || hasBehavioralCombatFlag ||
                    (meta.BytecodeAnalysis.HasAutomationCapabilities && meta.ObfuscationFlags.Count > 0))
                {
                    var caps = new List<string>();
                    if (hasHighConfidenceSingleFeature)
                        caps.Add(string.Join(", ", meta.BytecodeAnalysis.SingleFeatureRuleHits
                            .Where(h => !string.Equals(h.RuleId, "MOD-LOOKALIKE-PACKAGE", StringComparison.OrdinalIgnoreCase))
                            .Select(h => h.RuleId).Distinct().Take(3)));
                    if (meta.BytecodeAnalysis.HasAutomationCapabilities && meta.ObfuscationFlags.Count > 0)
                        caps.Add(string.Join(", ", meta.BytecodeAnalysis.DetectedCapabilities.Select(c => c.CapabilityType.ToString()).Distinct().Take(3)));
                    if (hasBehavioralCombatFlag)
                        caps.Add("behavioral combat/evasion");
                    reasons.Add($"bytecode rules: {string.Join("; ", caps)}");
                    isCheatMatch = true;
                    matchedLabel ??= string.Join("; ", caps);
                }

                // Bare JVM API symbols (webhooks in screenshot mods, process APIs in libraries) are NOT standalone cheat proof
                // unless accompanied by obfuscation, a hollow shell, or cheat signatures.
                var highRiskFlags = meta.SecurityBehaviorFlags
                    .Where(f =>
                        f.Contains("Behavioral combat/evasion", StringComparison.OrdinalIgnoreCase) ||
                        (meta.ObfuscationFlags.Count > 0 &&
                         (f.Contains("JVM Attach", StringComparison.OrdinalIgnoreCase) ||
                          f.Contains("Encrypted/encoded", StringComparison.OrdinalIgnoreCase) ||
                          f.Contains("Instrumentation", StringComparison.OrdinalIgnoreCase) ||
                          f.Contains("Runtime.exec", StringComparison.OrdinalIgnoreCase) ||
                          f.Contains("Shell downloader", StringComparison.OrdinalIgnoreCase))))
                    .Take(3)
                    .ToList();

                if (highRiskFlags.Count > 0)
                {
                    reasons.Add($"security behavior: {string.Join(" | ", highRiskFlags)}");
                    isCheatMatch = true;
                    matchedLabel ??= highRiskFlags[0];
                }

                bool hasAnySuspicion = isCheatMatch ||
                                       meta.HasSuspiciousEntrypoints ||
                                       meta.HasHollowShellPattern ||
                                       meta.ObfuscationFlags.Count > 0 ||
                                       fileNameCheat != null;

                if (isCheatMatch)
                {
                    summary = $"Recovered JAR ({statusLabel}) from {snapLabel} triggered verified inspection: {string.Join("; ", reasons)}.";
                }
                else if (!hasAnySuspicion && (!string.IsNullOrWhiteSpace(meta.ModId) || meta.BytecodeAnalysis.TotalClassesAnalyzed > 0))
                {
                    isVerifiedCleanJar = true;
                    summary = $"Recovered JAR ({statusLabel}) from {snapLabel}; read-only archive and bytecode inspection found no cheat signatures, embedded executables, or suspicious behaviors (modId='{meta.ModId ?? "unknown"}').";
                }
                else
                {
                    var notes = new List<string>();
                    if (fileNameCheat != null)
                        notes.Add($"filename matched '{fileNameCheat.Name}' (bytecode did not confirm payload)");
                    if (meta.HasHollowShellPattern)
                        notes.Add("hollow shell nested JAR structure");
                    if (meta.ObfuscationFlags.Count > 0)
                        notes.Add($"obfuscation marker(s): {meta.ObfuscationFlags.Count}");
                    if (meta.HasSuspiciousEntrypoints)
                        notes.Add("suspicious manifest/entrypoint");
                    matchedLabel = fileNameCheat?.Name;
                    summary = $"Recovered JAR ({statusLabel}) from {snapLabel} requires review: {(notes.Count > 0 ? string.Join("; ", notes) : "inconclusive metadata")}.";
                }
            }
            else
            {
                string parseNote = meta?.ParseError ?? "archive unreadable";
                if (fileNameCheat != null)
                    matchedLabel = fileNameCheat.Name;
                summary = $"Recovered JAR ({statusLabel}) from {snapLabel} could not be parsed cleanly ({parseNote}).";
            }
        }
        else
        {
            BinaryProbeOutcome probe = ProbeBinaryStrings(snapFilePath);
            if (probe.MatchedMemoryIndicator != null)
            {
                isCheatMatch = true;
                isHighSeverity = true;
                matchedLabel = probe.MatchedMemoryIndicator;
                detectionMethod = DetectionMethod.BytecodeStructure;
                summary = $"Recovered {ext.ToUpperInvariant()} ({statusLabel}) from {snapLabel} matched high-specificity cheat/injector indicator '{probe.MatchedMemoryIndicator}' in bounded binary string probe (PE={probe.HasPeHeader}).";
            }
            else if (fileNameCheat != null)
            {
                matchedLabel = fileNameCheat.Name;
                summary = $"Recovered {ext.ToUpperInvariant()} ({statusLabel}) from {snapLabel}; filename matched cheat database entry '{fileNameCheat.Name}', but bounded 4 MB string probe did not match a high-specificity content indicator.";
            }
            else
            {
                summary = $"Recovered {ext.ToUpperInvariant()} ({statusLabel}) from {snapLabel} (PE={probe.HasPeHeader}, {fileSize:N0} B). No known cheat indicators matched in bounded 4 MB probe.";
            }
        }

        recovered.Add(new RecoveredDeletedArtifactRecord
        {
            Source = "VSS",
            OriginalPath = originalLivePath,
            FileName = fileName,
            FileSizeBytes = fileSize,
            BytesRecovered = true,
            VolumeTrimEnabled = false,
            Sha256 = sha256,
            Sha512 = sha512,
            DeletedOrModifiedUtc = observedUtc,
            VerificationSummary = summary,
            MatchedCheatOrBehavior = matchedLabel,
            IsVerifiedOnModCatalog = false
        });

        if (isCheatMatch)
        {
            findings.Add(new FindingRecord
            {
                RuleId = "RECOVERED-VSS-CHEAT",
                DetectionName = $"VSS Recovered Cheat Artifact: {fileName}",
                FindingTitle = $"Recovered Cheat Artifact from Shadow Copy: {fileName}",
                Category = FindingCategory.CheatArtifact,
                EvidenceCategory = EvidenceCategory.FileDeletion,
                Classification = FindingClassification.ConfirmedCheatArtifact,
                Severity = isHighSeverity ? Severity.Critical : Severity.High,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.Certain,
                DetectionMethod = detectionMethod,
                EvidenceTier = EvidenceTier.VerifiedProof,
                EvidenceTierExplicitlySet = true,
                RecencyBucket = ComputeRecencyBucket(observedUtc),
                EvidenceBasis = "Read-only Volume Shadow Copy content recovery with SHA-256/SHA-512 hash and static inspection",
                EvidenceSource = "VSS:ShadowCopy",
                FilePath = originalLivePath,
                FileSizeBytes = fileSize,
                FileSha256 = sha256,
                ObservedTimestamp = observedUtc,
                Interpretation = summary,
                TechnicalExplanation = "Actual surviving file bytes were read directly from an existing Windows Volume Shadow Copy (read-only) and inspected without execution or disk writes.",
                AlternativeLegitimateExplanations = "If recovered solely due to a dual-use library or security test tool, verify the exact matched indicator and hash against known legitimate builds.",
                WhatIsProven = $"File '{fileName}' (SHA-256: {sha256}) existed at '{originalLivePath}' in {snapLabel} and matched: {matchedLabel}.",
                WhatIsNotProven = "Snapshot recovery establishes historical disk presence and binary content; correlate with logs/Prefetch/Amcache to confirm session execution.",
                RecommendedReview = "Preserve SHA-256/SHA-512 hashes and cross-check against session logs, Amcache, Prefetch, and USN deletion timestamps."
            });
        }
        else if (!isVerifiedCleanJar && nonCheatFindingsEmitted < MaxNonCheatFindings)
        {
            nonCheatFindingsEmitted++;
            findings.Add(new FindingRecord
            {
                RuleId = "RECOVERED-VSS-DELETED-FILE",
                DetectionName = $"VSS Recovered Deleted/Modified File: {fileName}",
                FindingTitle = $"Recovered {statusLabel} File from Shadow Copy: {fileName}",
                Category = FindingCategory.FileDeletion,
                EvidenceCategory = EvidenceCategory.FileDeletion,
                Classification = FindingClassification.NeedsReview,
                Severity = Severity.Medium,
                EvidenceStrength = fileNameCheat != null ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.HashMatch,
                EvidenceTier = EvidenceTier.ContextualReview,
                EvidenceTierExplicitlySet = true,
                RecencyBucket = ComputeRecencyBucket(observedUtc),
                EvidenceBasis = "Read-only Volume Shadow Copy file recovery (content hash recorded; no confirmed cheat payload)",
                EvidenceSource = "VSS:ShadowCopy",
                FilePath = originalLivePath,
                FileSizeBytes = fileSize,
                FileSha256 = sha256,
                ObservedTimestamp = observedUtc,
                Interpretation = summary,
                AlternativeLegitimateExplanations = "Normal mod updates, uninstallation, temporary installer cleanup, or benign user file removal.",
                WhatIsProven = $"A copy of '{fileName}' (SHA-256: {sha256}) existed at '{originalLivePath}' in {snapLabel} and is now {statusLabel}.",
                WhatIsNotProven = "Presence of a deleted or updated file alone does not prove prohibited cheat usage.",
                RecommendedReview = "Check SHA-256 against trusted mod catalogs (Modrinth/CurseForge) or review matched indicator context."
            });
        }
    }

    private static ModMetadata? InspectJarFromSnapshot(string snapFilePath)
    {
        try
        {
            var inspector = new SafeArchiveInspector();
            ModMetadata meta = inspector.InspectModJarAsync(snapFilePath).GetAwaiter().GetResult();
            if (meta.ParseSuccess)
                return meta;
        }
        catch { }

        // Fallback: read directly from GLOBALROOT stream into bounded memory and analyze with StaticBytecodeAnalyzer.
        try
        {
            using var fs = new FileStream(snapFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length <= 0 || fs.Length > MaxJarMemoryFallbackBytes)
                return null;

            using var ms = new MemoryStream((int)Math.Min(fs.Length, 4 * 1024 * 1024));
            fs.CopyTo(ms);
            ms.Position = 0;

            using var zip = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: false);
            var fallback = new ModMetadata { ParseSuccess = true };
            BytecodeAnalysisResult bc = StaticBytecodeAnalyzer.AnalyzeArchive(zip);
            fallback.BytecodeAnalysis = bc;

            foreach (string s in bc.MatchedCheatStrings)
            {
                fallback.HasSuspiciousEntrypoints = true;
                if (!fallback.MatchedCheatSignatures.Contains(s))
                    fallback.MatchedCheatSignatures.Add(s);
            }
            foreach (string flag in bc.SecurityFlags)
            {
                if (!fallback.SecurityBehaviorFlags.Contains(flag))
                    fallback.SecurityBehaviorFlags.Add(flag);
            }
            foreach (ZipArchiveEntry entry in zip.Entries.Take(10000))
            {
                if (entry.FullName.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                    entry.FullName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                    entry.FullName.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase) ||
                    entry.FullName.EndsWith(".bat", StringComparison.OrdinalIgnoreCase))
                {
                    if (!fallback.EmbeddedExecutables.Contains(entry.FullName))
                        fallback.EmbeddedExecutables.Add(entry.FullName);
                }
                else if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                {
                    CheatSignature? sig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
                    if (sig != null)
                    {
                        fallback.HasSuspiciousEntrypoints = true;
                        string label = $"{sig.Name} (Class: {entry.FullName})";
                        if (!fallback.MatchedCheatSignatures.Contains(label))
                            fallback.MatchedCheatSignatures.Add(label);
                    }
                }
            }
            return fallback;
        }
        catch (Exception ex)
        {
            return new ModMetadata { ParseSuccess = false, ParseError = ex.Message };
        }
    }

    private static BinaryProbeOutcome ProbeBinaryStrings(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            int toRead = (int)Math.Min(fs.Length, MaxBinaryProbeBytes);
            if (toRead <= 0)
                return new BinaryProbeOutcome(false, false, null);

            byte[] buffer = new byte[toRead];
            int total = 0;
            while (total < toRead)
            {
                int r = fs.Read(buffer, total, toRead - total);
                if (r <= 0) break;
                total += r;
            }

            return ProbeBinaryBuffer(buffer.AsSpan(0, total));
        }
        catch
        {
            return new BinaryProbeOutcome(false, false, null);
        }
    }

    private static BinaryProbeOutcome ProbeBinaryBuffer(ReadOnlySpan<byte> data)
    {
        bool hasPe = data.Length >= 2 && data[0] == 0x4D && data[1] == 0x5A;
        bool hasZip = data.Length >= 4 && data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04;

        // Build lowercase printable ASCII projection (non-printable mapped to '\n' to prevent cross-boundary false matches).
        char[] asciiChars = new char[data.Length];
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i];
            if (b >= 0x41 && b <= 0x5A) asciiChars[i] = (char)(b + 32);
            else if (b >= 0x20 && b <= 0x7E) asciiChars[i] = (char)b;
            else asciiChars[i] = '\n';
        }
        string ascii = new(asciiChars);
        string? hit = FindHighSpecificityIndicator(ascii);
        if (hit != null)
            return new BinaryProbeOutcome(hasPe, hasZip, hit);

        // Check UTF-16LE projection.
        int u16Len = data.Length / 2;
        if (u16Len >= 6)
        {
            char[] u16Chars = new char[u16Len];
            for (int i = 0; i < u16Len; i++)
            {
                byte lo = data[i * 2];
                byte hi = data[i * 2 + 1];
                if (hi == 0 && lo >= 0x41 && lo <= 0x5A) u16Chars[i] = (char)(lo + 32);
                else if (hi == 0 && lo >= 0x20 && lo <= 0x7E) u16Chars[i] = (char)lo;
                else u16Chars[i] = '\n';
            }
            hit = FindHighSpecificityIndicator(new string(u16Chars));
        }

        return new BinaryProbeOutcome(hasPe, hasZip, hit);
    }

    private static string? FindHighSpecificityIndicator(string lowerPrintable)
    {
        foreach (string indicator in CheatDetectionDatabase.HighSpecificityMemoryIndicators)
        {
            if (lowerPrintable.Contains(indicator, StringComparison.Ordinal))
                return indicator;
        }
        return null;
    }

    private static (string? Sha256, string? Sha512) ComputeStreamHashes(string path, long maxBytes)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536);
            if (fs.Length > maxBytes)
                return (null, null);

            using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            using var sha512 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            byte[] buf = new byte[65536];
            long total = 0;
            int read;
            while ((read = fs.Read(buf, 0, buf.Length)) > 0)
            {
                total += read;
                if (total > maxBytes)
                    return (null, null);
                sha256.AppendData(buf, 0, read);
                sha512.AppendData(buf, 0, read);
            }

            return (
                Convert.ToHexString(sha256.GetHashAndReset()).ToLowerInvariant(),
                Convert.ToHexString(sha512.GetHashAndReset()).ToLowerInvariant());
        }
        catch
        {
            return (null, null);
        }
    }

    private static (long Size, string Sha256)? GetOrComputeLiveHash(
        string livePath,
        Dictionary<string, (long Size, string Sha256)> cache)
    {
        if (cache.TryGetValue(livePath, out var cached))
            return cached;

        try
        {
            var fi = new FileInfo(livePath);
            if (!fi.Exists || fi.Length <= 0 || fi.Length > MaxHashFileBytes)
                return null;

            var (sha256, _) = ComputeStreamHashes(livePath, MaxHashFileBytes);
            if (sha256 == null)
                return null;

            var entry = (fi.Length, sha256);
            cache[livePath] = entry;
            return entry;
        }
        catch
        {
            return null;
        }
    }

    private static (long Length, DateTimeOffset? LastWriteUtc)? TryGetFileMetadata(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long len = fs.Length;
            DateTimeOffset? mtime = null;
            try { mtime = File.GetLastWriteTimeUtc(path); } catch { }
            return (len, mtime);
        }
        catch (UnauthorizedAccessException)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static bool SafeFileExists(string path)
    {
        try { return File.Exists(path); }
        catch { return false; }
    }

    private static string? ResolveDriveForVolume(string volumeName, Dictionary<string, string> map)
    {
        if (string.IsNullOrWhiteSpace(volumeName))
            return null;
        return map.TryGetValue(NormalizeVolumeKey(volumeName), out string? drive) ? drive : null;
    }

    private static string NormalizeVolumeKey(string volumeName) =>
        volumeName.Trim().TrimEnd('\\').ToLowerInvariant();

    private static string? TryGetDrivePrefix(string path)
    {
        if (path.Length >= 2 && char.IsAsciiLetter(path[0]) && path[1] == ':')
            return path[..2].ToUpperInvariant();
        return null;
    }

    private static string ExtractLeafName(string path)
    {
        int idx = path.LastIndexOfAny(new[] { '\\', '/' });
        return idx >= 0 ? path[(idx + 1)..] : path;
    }

    [SupportedOSPlatform("windows")]
    private static DateTimeOffset? TryParseDmtfUtc(string? dmtf)
    {
        if (string.IsNullOrWhiteSpace(dmtf))
            return null;
        try
        {
            DateTime dt = ManagementDateTimeConverter.ToDateTime(dmtf);
            return new DateTimeOffset(dt.ToUniversalTime(), TimeSpan.Zero);
        }
        catch
        {
            return null;
        }
    }

    private static int ParseTrailingDigits(string text)
    {
        int end = text.Length - 1;
        while (end >= 0 && !char.IsDigit(text[end]))
            end--;
        if (end < 0) return 0;

        int start = end;
        while (start > 0 && char.IsDigit(text[start - 1]))
            start--;

        return int.TryParse(text.AsSpan(start, end - start + 1), out int val) ? val : 0;
    }

    private static RecencyBucket ComputeRecencyBucket(DateTimeOffset? timestampUtc)
    {
        if (!timestampUtc.HasValue)
            return RecencyBucket.Unknown;

        double hours = (DateTimeOffset.UtcNow - timestampUtc.Value).TotalHours;
        if (hours <= 24.0) return RecencyBucket.Under24Hours;
        if (hours <= 24.0 * 7.0) return RecencyBucket.Under7Days;
        if (hours <= 24.0 * 30.0) return RecencyBucket.Under30Days;
        return RecencyBucket.Over30Days;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeNameForVolumeMountPointW(
        string lpszVolumeMountPoint,
        StringBuilder lpszVolumeName,
        uint cchBufferLength);
}
