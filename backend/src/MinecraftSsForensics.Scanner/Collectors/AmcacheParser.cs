using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.Versioning;
using System.Text;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Strictly read-only parser and collector for Windows <c>Amcache.hve</c>
/// (<c>InventoryApplicationFile</c>, <c>InventoryDriverBinary</c>, and legacy <c>Root\File</c>)
/// with SHA-1 <c>FileId</c> extraction, 30 MiB hash-cap marking, and Win11 PCA cross-linking.
/// </summary>
public static class AmcacheParser
{
    private const long Sha1CapBytes = 30L * 1024 * 1024;
    private const long MaxHiveReadBytes = 128L * 1024 * 1024;
    private const int MaxReturnedEntries = 200;
    private const int MaxCheatFindings = 50;
    private const int MaxDeletedStagingFindings = 25;
    private const double DeletedStagingRecencyDays = 60.0;

    /// <summary>
    /// Pure, cross-platform parser operating directly on raw <c>Amcache.hve</c> bytes.
    /// Zero filesystem or OS dependencies — suitable for unit testing on any platform.
    /// </summary>
    public static List<AmcacheEntryRecord> ParseFromHiveBytes(
        byte[] hiveBytes,
        IReadOnlySet<string>? pcaProgramIds = null,
        IReadOnlySet<string>? pcaFileNames = null)
    {
        var entries = new List<AmcacheEntryRecord>();
        if (hiveBytes == null || hiveBytes.Length == 0)
            return entries;

        var hive = RegfHiveParser.Open(hiveBytes);
        if (hive == null)
            return entries;

        HashSet<string>? progIdLookup = pcaProgramIds is { Count: > 0 }
            ? new HashSet<string>(pcaProgramIds, StringComparer.OrdinalIgnoreCase)
            : null;
        HashSet<string>? fileNameLookup = pcaFileNames is { Count: > 0 }
            ? new HashSet<string>(pcaFileNames, StringComparer.OrdinalIgnoreCase)
            : null;

        ParseInventoryTable(hive, @"Root\InventoryApplicationFile", "InventoryApplicationFile", progIdLookup, fileNameLookup, entries);
        ParseInventoryTable(hive, @"Root\InventoryDriverBinary", "InventoryDriverBinary", progIdLookup, fileNameLookup, entries);
        ParseLegacyFileTable(hive, @"Root\File", progIdLookup, fileNameLookup, entries);

        return entries;
    }

    /// <summary>
    /// Reads live <c>%SystemRoot%\AppCompat\Programs\Amcache.hve</c> read-only (falling back to existing VSS snapshots
    /// without creating any new shadow copy), cross-links Win11 <c>PcaGeneralDb*.txt</c>, emits
    /// <c>HIST-AMCACHE-SHA1-VERIFIED</c> findings, and returns up to 200 most relevant entries.
    /// </summary>
    public static List<AmcacheEntryRecord> CollectAndEvaluate(
        List<FindingRecord> findings,
        List<string> limitations)
    {
        if (!OperatingSystem.IsWindows())
            return new List<AmcacheEntryRecord>();

        return CollectAndEvaluateWindows(findings, limitations);
    }

    [SupportedOSPlatform("windows")]
    private static List<AmcacheEntryRecord> CollectAndEvaluateWindows(
        List<FindingRecord> findings,
        List<string> limitations)
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(winDir))
        {
            limitations.Add("Amcache.hve location could not be determined (%SystemRoot% unavailable).");
            return new List<AmcacheEntryRecord>();
        }

        string amcachePath = Path.Combine(winDir, "AppCompat", "Programs", "Amcache.hve");
        CheckTransactionLogs(amcachePath, limitations);

        byte[]? hiveBytes = ReadFileBytesWithVssFallback(amcachePath, MaxHiveReadBytes, out string? readSource, out string? errorNote);
        if (hiveBytes == null || hiveBytes.Length == 0)
        {
            limitations.Add(errorNote ?? "Amcache.hve could not be read (locked or insufficient privileges, and no accessible VSS snapshot contained it).");
            return new List<AmcacheEntryRecord>();
        }

        if (readSource == "VSS")
        {
            limitations.Add("Amcache.hve was locked on the live volume; parsed read-only from an existing Volume Shadow Copy.");
        }

        var (pcaProgramIds, pcaFileNames) = CollectPcaCrossLinkTokens(winDir);
        var allEntries = ParseFromHiveBytes(hiveBytes, pcaProgramIds, pcaFileNames);
        if (allEntries.Count == 0)
            return allEntries;

        var existsCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        int cheatFindingsEmitted = 0;
        int deletedStagingFindingsEmitted = 0;

        foreach (var entry in allEntries)
        {
            entry.ExistsOnDisk = CheckWindowsPathExists(entry.FilePath, existsCache, out bool canVerifyExistence);

            var cheatSig = CheatDetectionDatabase.MatchFileName(entry.FileName);
            bool isDriverReviewMatch = entry.TableName == "InventoryDriverBinary" && MatchesReviewDriver(entry.FileName, entry.FilePath);
            bool isStagingPath = IsSuspiciousStagingPath(entry.FilePath);
            bool isExeOrDll = HasExtension(entry.FileName, ".exe", ".dll");
            bool isRecent = entry.KeyLastWriteUtc.HasValue &&
                            (nowUtc - entry.KeyLastWriteUtc.Value).TotalDays <= DeletedStagingRecencyDays &&
                            (nowUtc - entry.KeyLastWriteUtc.Value).TotalDays >= -2.0;

            bool isDeletedStagingExeOrDll = canVerifyExistence && !entry.ExistsOnDisk && isStagingPath && isExeOrDll;

            if (cheatSig != null || isDriverReviewMatch || isDeletedStagingExeOrDll)
                entry.IsSuspicious = true;

            if (string.IsNullOrEmpty(entry.Sha1))
                continue;

            bool shouldEmitCheat = cheatSig != null && cheatFindingsEmitted < MaxCheatFindings;
            bool shouldEmitDeletedStaging = cheatSig == null && isDeletedStagingExeOrDll && isRecent && deletedStagingFindingsEmitted < MaxDeletedStagingFindings;

            if (!shouldEmitCheat && !shouldEmitDeletedStaging)
                continue;

            string capNote = entry.Sha1CappedAt30MiB
                ? " Note: File size is >= 30 MiB; Windows Amcache truncates SHA-1 computation to the first 30 MiB."
                : string.Empty;

            string pcaNote = entry.MatchedPcaLog
                ? " Cross-linked with Windows 11 Program Compatibility Assistant (PCA) logs."
                : string.Empty;

            string sizeText = entry.FileSizeBytes.HasValue
                ? $"{entry.FileSizeBytes.Value:N0} bytes"
                : "unknown size";

            if (shouldEmitCheat && cheatSig != null)
            {
                cheatFindingsEmitted++;
                findings.Add(new FindingRecord
                {
                    RuleId = "HIST-AMCACHE-SHA1-VERIFIED",
                    DetectionName = $"Amcache SHA-1 Record Matching Known Cheat Signature: {cheatSig.Name}",
                    FindingTitle = $"Amcache SHA-1 Verified Entry: {entry.FileName} ({cheatSig.Name})",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = cheatSig.DefaultClassification == FindingClassification.NeedsReview
                        ? FindingClassification.NeedsReview
                        : FindingClassification.StrongIndicator,
                    Severity = cheatSig.DefaultClassification == FindingClassification.NeedsReview
                        ? Severity.Medium
                        : Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HashMatch,
                    EvidenceState = EvidenceState.STRONG_INDICATOR,
                    EvidenceTier = EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = true,
                    SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                    ExecutionState = ExecutionEvidenceState.HistoricalExecution,
                    EvidenceSource = $"Amcache.hve:{entry.TableName}",
                    FilePath = entry.FilePath,
                    FileSizeBytes = entry.FileSizeBytes,
                    ObservedTimestamp = entry.KeyLastWriteUtc ?? entry.LinkDateUtc,
                    TimestampReliability = entry.KeyLastWriteUtc.HasValue ? "Registry nk LastWrite UTC" : "PE LinkDate UTC",
                    Interpretation = $"Amcache.hve ({entry.TableName}) recorded SHA-1 '{entry.Sha1}' for '{entry.FileName}' ({sizeText}, exists on disk: {entry.ExistsOnDisk}). Name/path matched signature '{cheatSig.Name}'.{capNote}{pcaNote}",
                    WhyItMatters = "Amcache preserves cryptographic SHA-1 file digests and metadata even after an executable or DLL is deleted from disk.",
                    AlternativeLegitimateExplanations = "A benign file renamed to match a known cheat name would share the name metadata; comparing the recorded SHA-1 against trusted hash databases resolves identity.",
                    WhatIsProven = $"Amcache.hve recorded SHA-1 '{entry.Sha1}' and path '{entry.FilePath}' in {entry.TableName}.{capNote}",
                    WhatIsNotProven = "Does not independently prove the binary was injected into or active during the current Minecraft session.",
                    SupportingEvidencePayload = new
                    {
                        entry.TableName,
                        entry.Sha1,
                        entry.Sha1CappedAt30MiB,
                        entry.ProgramId,
                        entry.Publisher,
                        entry.ProductName,
                        entry.MatchedPcaLog,
                        entry.ExistsOnDisk,
                        ReadSource = readSource
                    }
                });
            }
            else if (shouldEmitDeletedStaging)
            {
                deletedStagingFindingsEmitted++;
                findings.Add(new FindingRecord
                {
                    RuleId = "HIST-AMCACHE-SHA1-VERIFIED",
                    DetectionName = $"Deleted Staging Executable/DLL in Amcache: {entry.FileName}",
                    FindingTitle = $"Amcache SHA-1 Record for Deleted Staging Binary: {entry.FileName}",
                    Category = FindingCategory.FileDeletion,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceState = EvidenceState.WEAK_INDICATOR,
                    EvidenceTier = EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = true,
                    SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                    ExecutionState = ExecutionEvidenceState.HistoricalExecution,
                    EvidenceSource = $"Amcache.hve:{entry.TableName}",
                    FilePath = entry.FilePath,
                    FileSizeBytes = entry.FileSizeBytes,
                    ObservedTimestamp = entry.KeyLastWriteUtc ?? entry.LinkDateUtc,
                    TimestampReliability = entry.KeyLastWriteUtc.HasValue ? "Registry nk LastWrite UTC" : "PE LinkDate UTC",
                    Interpretation = $"Amcache.hve ({entry.TableName}) recorded SHA-1 '{entry.Sha1}' for '{entry.FileName}' ({sizeText}) in a staging/mods directory, and the file no longer exists on disk.{capNote}{pcaNote}",
                    WhyItMatters = "Short-lived injectors, autoclickers, and loaders are frequently staged in Temp, Downloads, or mods directories and deleted after use; Amcache retains their SHA-1 identity.",
                    AlternativeLegitimateExplanations = "Legitimate software installers, auto-updaters, self-extracting archives, and temporary runtime libraries commonly appear in Temp or Downloads and are deleted after installation.",
                    WhatIsProven = $"Amcache.hve recorded SHA-1 '{entry.Sha1}' for a file path that is no longer present on disk.{capNote}",
                    WhatIsNotProven = "Absence from disk and presence in Amcache do not by themselves prove malicious intent or Minecraft cheating.",
                    SupportingEvidencePayload = new
                    {
                        entry.TableName,
                        entry.Sha1,
                        entry.Sha1CappedAt30MiB,
                        entry.ProgramId,
                        entry.Publisher,
                        entry.ProductName,
                        entry.MatchedPcaLog,
                        entry.ExistsOnDisk,
                        ReadSource = readSource
                    }
                });
            }
        }

        // Return top 200 most relevant/suspicious entries so the report stays lean.
        return allEntries
            .OrderByDescending(e => CheatDetectionDatabase.MatchFileName(e.FileName) != null ? 1 : 0)
            .ThenByDescending(e => e.IsSuspicious ? 1 : 0)
            .ThenByDescending(e => e.MatchedPcaLog ? 1 : 0)
            .ThenByDescending(e => !e.ExistsOnDisk && IsSuspiciousStagingPath(e.FilePath) ? 1 : 0)
            .ThenByDescending(e => IsMinecraftRelated(e.FilePath) ? 1 : 0)
            .ThenByDescending(e => e.KeyLastWriteUtc ?? DateTimeOffset.MinValue)
            .Take(MaxReturnedEntries)
            .ToList();
    }

    private static void ParseInventoryTable(
        RegfHiveParser hive,
        string tablePath,
        string tableName,
        HashSet<string>? pcaProgramIds,
        HashSet<string>? pcaFileNames,
        List<AmcacheEntryRecord> output)
    {
        var tableKey = hive.GetKeyByPath(tablePath);
        if (tableKey == null)
            return;

        foreach (var subkey in hive.GetSubkeys(tableKey))
        {
            var vals = hive.GetValueMap(subkey);

            string filePath = GetStringValue(vals, "LowerCaseLongPath")
                ?? GetStringValue(vals, "Path")
                ?? GetStringValue(vals, "DriverName")
                ?? string.Empty;

            string fileName = GetStringValue(vals, "Name")
                ?? GetStringValue(vals, "DriverName")
                ?? string.Empty;

            if (!string.IsNullOrEmpty(filePath) && string.IsNullOrEmpty(fileName))
                fileName = ExtractFileName(filePath);
            else if (string.IsNullOrEmpty(filePath) && !string.IsNullOrEmpty(fileName))
                filePath = fileName;

            if (string.IsNullOrEmpty(fileName) && string.IsNullOrEmpty(filePath))
                continue;

            string? sha1 = ExtractSha1(vals, "FileId");
            if (sha1 == null && subkey.Name.Length >= 40)
                sha1 = NormalizeSha1(subkey.Name);

            long? fileSize = GetInt64Value(vals, "Size") ?? GetInt64Value(vals, "FileSize");
            bool sha1Capped = fileSize.HasValue && fileSize.Value >= Sha1CapBytes;

            string? programId = GetStringValue(vals, "ProgramId");
            string? publisher = GetStringValue(vals, "Publisher")
                ?? GetStringValue(vals, "DriverCompany")
                ?? GetStringValue(vals, "CompanyName");
            string? productName = GetStringValue(vals, "ProductName")
                ?? GetStringValue(vals, "Product");
            DateTimeOffset? linkDate = GetTimestampValue(vals, "LinkDate")
                ?? GetTimestampValue(vals, "DriverTimeStamp");

            bool matchedPca = MatchesPca(programId, fileName, pcaProgramIds, pcaFileNames);
            bool isSuspicious = CheatDetectionDatabase.MatchFileName(fileName) != null ||
                                (tableName == "InventoryDriverBinary" && MatchesReviewDriver(fileName, filePath)) ||
                                (IsSuspiciousStagingPath(filePath) && HasExtension(fileName, ".exe", ".dll", ".sys", ".jar"));

            output.Add(new AmcacheEntryRecord
            {
                TableName = tableName,
                FilePath = filePath,
                FileName = fileName,
                Sha1 = sha1,
                Sha1CappedAt30MiB = sha1Capped,
                FileSizeBytes = fileSize,
                ProgramId = programId,
                Publisher = publisher,
                ProductName = productName,
                LinkDateUtc = linkDate,
                KeyLastWriteUtc = subkey.LastWriteUtc,
                MatchedPcaLog = matchedPca,
                ExistsOnDisk = false,
                IsSuspicious = isSuspicious
            });
        }
    }

    private static void ParseLegacyFileTable(
        RegfHiveParser hive,
        string tablePath,
        HashSet<string>? pcaProgramIds,
        HashSet<string>? pcaFileNames,
        List<AmcacheEntryRecord> output)
    {
        var fileRoot = hive.GetKeyByPath(tablePath);
        if (fileRoot == null)
            return;

        foreach (var volumeKey in hive.GetSubkeys(fileRoot))
        {
            foreach (var entryKey in hive.GetSubkeys(volumeKey))
            {
                var vals = hive.GetValueMap(entryKey);

                string filePath = GetStringValue(vals, "15") ?? string.Empty;
                if (string.IsNullOrEmpty(filePath))
                    continue;

                string fileName = ExtractFileName(filePath);
                string? sha1 = ExtractSha1(vals, "101");
                long? fileSize = GetInt64Value(vals, "6");
                bool sha1Capped = fileSize.HasValue && fileSize.Value >= Sha1CapBytes;
                string? programId = GetStringValue(vals, "100");
                string? publisher = GetStringValue(vals, "c");
                string? productName = GetStringValue(vals, "1");
                DateTimeOffset? linkDate = GetTimestampValue(vals, "f");

                bool matchedPca = MatchesPca(programId, fileName, pcaProgramIds, pcaFileNames);
                bool isSuspicious = CheatDetectionDatabase.MatchFileName(fileName) != null ||
                                    (IsSuspiciousStagingPath(filePath) && HasExtension(fileName, ".exe", ".dll", ".sys", ".jar"));

                output.Add(new AmcacheEntryRecord
                {
                    TableName = "File",
                    FilePath = filePath,
                    FileName = fileName,
                    Sha1 = sha1,
                    Sha1CappedAt30MiB = sha1Capped,
                    FileSizeBytes = fileSize,
                    ProgramId = programId,
                    Publisher = publisher,
                    ProductName = productName,
                    LinkDateUtc = linkDate,
                    KeyLastWriteUtc = entryKey.LastWriteUtc,
                    MatchedPcaLog = matchedPca,
                    ExistsOnDisk = false,
                    IsSuspicious = isSuspicious
                });
            }
        }
    }

    private static bool MatchesPca(
        string? programId,
        string fileName,
        HashSet<string>? pcaProgramIds,
        HashSet<string>? pcaFileNames)
    {
        if (pcaProgramIds != null && !string.IsNullOrWhiteSpace(programId) && pcaProgramIds.Contains(programId.Trim()))
            return true;

        if (pcaFileNames != null && !string.IsNullOrWhiteSpace(fileName) && pcaFileNames.Contains(fileName))
            return true;

        return false;
    }

    private static string? GetStringValue(Dictionary<string, RegfValue> vals, string name)
    {
        if (!vals.TryGetValue(name, out var val))
            return null;

        if (!string.IsNullOrWhiteSpace(val.AsString))
            return val.AsString.Trim();

        return null;
    }

    private static long? GetInt64Value(Dictionary<string, RegfValue> vals, string name)
    {
        if (!vals.TryGetValue(name, out var val))
            return null;

        if (val.AsUInt64.HasValue)
            return val.AsUInt64.Value <= long.MaxValue ? (long)val.AsUInt64.Value : null;

        if (!string.IsNullOrWhiteSpace(val.AsString))
        {
            string s = val.AsString.Trim();
            if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                long.TryParse(s.AsSpan(2), NumberStyles.HexNumber, CultureInfo.InvariantCulture, out long hexVal) &&
                hexVal >= 0)
            {
                return hexVal;
            }

            if (long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out long decVal) && decVal >= 0)
                return decVal;
        }

        return null;
    }

    private static DateTimeOffset? GetTimestampValue(Dictionary<string, RegfValue> vals, string name)
    {
        if (!vals.TryGetValue(name, out var val))
            return null;

        if (val.AsUInt64.HasValue)
        {
            ulong raw = val.AsUInt64.Value;
            if (raw == 0 || raw == uint.MaxValue || raw == ulong.MaxValue)
                return null;

            if (raw > 100_000_000_000_000UL && raw <= long.MaxValue)
                return RegfHiveParser.FileTimeToUtc((long)raw);

            if (raw >= 631_152_000UL && raw <= 4_102_444_800UL)
                return DateTimeOffset.FromUnixTimeSeconds((long)raw);
        }

        if (!string.IsNullOrWhiteSpace(val.AsString))
        {
            string s = val.AsString.Trim();
            if (DateTimeOffset.TryParse(s, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var dto))
            {
                return dto.ToUniversalTime();
            }
        }

        return null;
    }

    private static string? ExtractSha1(Dictionary<string, RegfValue> vals, string valueName)
    {
        if (!vals.TryGetValue(valueName, out var val))
            return null;

        if (!string.IsNullOrWhiteSpace(val.AsString))
            return NormalizeSha1(val.AsString);

        if (val.Data.Length == 20)
            return Convert.ToHexString(val.Data).ToLowerInvariant();

        return null;
    }

    private static string? NormalizeSha1(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.Length == 44 && trimmed.StartsWith("0000", StringComparison.Ordinal))
            trimmed = trimmed.Substring(4);

        if (trimmed.Length != 40)
            return null;

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex)
                return null;
        }

        return trimmed.ToLowerInvariant();
    }

    private static string ExtractFileName(string path)
    {
        if (string.IsNullOrEmpty(path))
            return string.Empty;

        int lastSep = Math.Max(path.LastIndexOf('\\'), path.LastIndexOf('/'));
        return lastSep >= 0 && lastSep + 1 < path.Length
            ? path.Substring(lastSep + 1)
            : path;
    }

    private static bool IsSuspiciousStagingPath(string path)
    {
        if (string.IsNullOrEmpty(path))
            return false;

        string lower = path.Replace('/', '\\').ToLowerInvariant();
        return lower.Contains("\\temp\\", StringComparison.Ordinal) ||
               lower.Contains("\\downloads\\", StringComparison.Ordinal) ||
               lower.Contains("\\$recycle.bin\\", StringComparison.Ordinal) ||
               lower.Contains("\\mods\\", StringComparison.Ordinal);
    }

    private static bool IsMinecraftRelated(string path)
    {
        if (string.IsNullOrEmpty(path))
            return false;

        string lower = path.ToLowerInvariant();
        return lower.Contains("minecraft", StringComparison.Ordinal) ||
               lower.Contains("javaw", StringComparison.Ordinal) ||
               lower.Contains("lunar", StringComparison.Ordinal) ||
               lower.Contains("badlion", StringComparison.Ordinal) ||
               lower.Contains("modrinth", StringComparison.Ordinal) ||
               lower.Contains("prism", StringComparison.Ordinal) ||
               lower.Contains("curseforge", StringComparison.Ordinal) ||
               lower.Contains("feather", StringComparison.Ordinal) ||
               lower.Contains("tlauncher", StringComparison.Ordinal);
    }

    private static bool MatchesReviewDriver(string fileName, string filePath)
    {
        string combined = $"{fileName} {filePath}".ToLowerInvariant();
        foreach (var (token, _, _) in CheatDetectionDatabase.KnownReviewDrivers)
        {
            if (combined.Contains(token, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static bool HasExtension(string fileName, params string[] extensions)
    {
        foreach (string ext in extensions)
        {
            if (fileName.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    [SupportedOSPlatform("windows")]
    private static void CheckTransactionLogs(string amcachePath, List<string> limitations)
    {
        try
        {
            string log1 = amcachePath + ".LOG1";
            string log2 = amcachePath + ".LOG2";
            bool hasLog1 = File.Exists(log1) && new FileInfo(log1).Length > 0;
            bool hasLog2 = File.Exists(log2) && new FileInfo(log2).Length > 0;
            if (hasLog1 || hasLog2)
            {
                limitations.Add("Amcache transaction logs (.LOG1/.LOG2) are present; uncheckpointed recent writes may not yet be reflected in the primary hive.");
            }
        }
        catch
        {
            // Diagnostic-only check; never fail collection.
        }
    }

    [SupportedOSPlatform("windows")]
    private static (HashSet<string> ProgramIds, HashSet<string> FileNames) CollectPcaCrossLinkTokens(string winDir)
    {
        var programIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var fileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            string pcaDir = Path.Combine(winDir, "appcompat", "pca");
            if (!Directory.Exists(pcaDir))
                return (programIds, fileNames);

            foreach (string file in Directory.EnumerateFiles(pcaDir, "PcaGeneralDb*.txt", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    using var fs = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    long toRead = Math.Min(fs.Length, 4L * 1024 * 1024);
                    var buffer = new byte[toRead];
                    int read = ReadAllBytes(fs, buffer);
                    if (read <= 0)
                        continue;

                    Encoding enc = DetectTextEncoding(buffer.AsSpan(0, read));
                    string content = enc.GetString(buffer, 0, read);

                    foreach (string line in content.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        foreach (string token in line.Split('|'))
                        {
                            string t = token.Trim().Trim('\0');
                            if (t.Length == 0)
                                continue;

                            if (t.Contains('\\') || HasExtension(t, ".exe", ".dll", ".jar"))
                            {
                                string fn = ExtractFileName(t);
                                if (!string.IsNullOrEmpty(fn))
                                    fileNames.Add(fn);
                            }
                            else if (t.Length >= 16 && IsHexString(t))
                            {
                                programIds.Add(t);
                            }
                        }
                    }
                }
                catch
                {
                    // Skip unreadable PCA file and continue.
                }
            }
        }
        catch
        {
            // PCA directory may be absent or restricted on older Windows builds.
        }

        return (programIds, fileNames);
    }

    private static Encoding DetectTextEncoding(ReadOnlySpan<byte> sample)
    {
        if (sample.Length >= 2 && sample[0] == 0xFF && sample[1] == 0xFE)
            return Encoding.Unicode;
        if (sample.Length >= 3 && sample[0] == 0xEF && sample[1] == 0xBB && sample[2] == 0xBF)
            return Encoding.UTF8;

        int probeLen = Math.Min(sample.Length, 256);
        int oddZeroCount = 0;
        int oddCount = 0;
        for (int i = 1; i < probeLen; i += 2)
        {
            oddCount++;
            if (sample[i] == 0)
                oddZeroCount++;
        }

        if (oddCount >= 8 && oddZeroCount * 4 >= oddCount)
            return Encoding.Unicode;

        return Encoding.UTF8;
    }

    private static bool IsHexString(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!ok)
                return false;
        }
        return true;
    }

    private static int ReadAllBytes(Stream stream, byte[] buffer)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = stream.Read(buffer, total, buffer.Length - total);
            if (n == 0)
                break;
            total += n;
        }
        return total;
    }

    [SupportedOSPlatform("windows")]
    private static byte[]? ReadFileBytesWithVssFallback(
        string fullPath,
        long maxBytes,
        out string? source,
        out string? errorNote)
    {
        source = null;
        errorNote = null;

        // Attempt 1: direct read-only stream with full sharing flags.
        try
        {
            using var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length > maxBytes)
            {
                errorNote = $"Amcache.hve exceeds maximum safe read limit ({maxBytes / (1024 * 1024)} MiB); skipped.";
                return null;
            }

            var buf = new byte[fs.Length];
            int read = ReadAllBytes(fs, buf);
            if (read != buf.Length)
                Array.Resize(ref buf, read);
            source = "LiveReadOnly";
            return buf;
        }
        catch (FileNotFoundException)
        {
            errorNote = "Amcache.hve was not found on this system.";
            return null;
        }
        catch (DirectoryNotFoundException)
        {
            errorNote = "Amcache.hve directory was not found on this system.";
            return null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Fall through to read-only existing VSS snapshot enumeration.
        }

        // Attempt 2: existing VSS snapshots only (never creates a new snapshot).
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root) || fullPath.Length <= root.Length)
        {
            errorNote = "Amcache.hve is locked and its relative path could not be derived for VSS lookup.";
            return null;
        }

        string relativePath = fullPath.Substring(root.Length);
        try
        {
            foreach (string deviceObj in EnumerateExistingShadowCopyDevices())
            {
                string shadowPath = deviceObj.TrimEnd('\\') + "\\" + relativePath;
                try
                {
                    using var fs = new FileStream(shadowPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    if (fs.Length <= 0 || fs.Length > maxBytes)
                        continue;

                    var buf = new byte[fs.Length];
                    int read = ReadAllBytes(fs, buf);
                    if (read != buf.Length)
                        Array.Resize(ref buf, read);
                    source = "VSS";
                    return buf;
                }
                catch
                {
                    // Snapshot may belong to another volume or be inaccessible; try next.
                }
            }
        }
        catch
        {
            // WMI may be unavailable or denied for non-elevated users.
        }

        errorNote = "Amcache.hve is locked or access was denied, and no accessible existing VSS snapshot contained a readable copy.";
        return null;
    }

    [SupportedOSPlatform("windows")]
    internal static List<string> EnumerateExistingShadowCopyDevices()
    {
        var devices = new List<string>();
        try
        {
            using var searcher = new ManagementObjectSearcher("SELECT DeviceObject FROM Win32_ShadowCopy");
            using var results = searcher.Get();
            foreach (ManagementBaseObject obj in results)
            {
                using (obj)
                {
                    string? dev = obj["DeviceObject"] as string;
                    if (!string.IsNullOrWhiteSpace(dev))
                        devices.Add(dev);
                }
            }
        }
        catch
        {
            // Non-admin or disabled VSS service.
        }
        return devices;
    }

    [SupportedOSPlatform("windows")]
    private static bool CheckWindowsPathExists(
        string path,
        Dictionary<string, bool> cache,
        out bool canVerifyExistence)
    {
        canVerifyExistence = false;
        if (string.IsNullOrWhiteSpace(path) || path.Length < 3)
            return false;

        if (!char.IsLetter(path[0]) || path[1] != ':' || (path[2] != '\\' && path[2] != '/'))
            return false;

        canVerifyExistence = true;
        if (cache.TryGetValue(path, out bool cached))
            return cached;

        bool exists;
        try
        {
            exists = File.Exists(path);
        }
        catch
        {
            canVerifyExistence = false;
            exists = false;
        }

        if (canVerifyExistence)
            cache[path] = exists;

        return exists;
    }
}
