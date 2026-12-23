using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.LogsAndHistory;

/// <summary>
/// Cross-platform parser and correlator for compressed Minecraft session logs (YYYY-MM-DD-N.log.gz)
/// and live latest.log files. Extracts loaded mod IDs/versions, Mixin entries, session start/end duration,
/// multiplayer server joins, missing-sequence log gaps, and cross-checks deleted JAR timestamps.
/// </summary>
public static class SessionLogCorrelator
{
    private const int MaxLogsPerInstance = 40;
    private const long MaxUncompressedLogBytes = 8 * 1024 * 1024;

    private static readonly Regex RotatedLogNameRegex = new(
        @"^(\d{4}-\d{2}-\d{2})-(\d+)\.log\.gz$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TimestampPrefixRegex = new(
        @"^\[(\d{2}:\d{2}:\d{2})\]",
        RegexOptions.Compiled);

    private static readonly Regex FabricLoaderHeaderRegex = new(
        @"Loading Minecraft ([\d\.a-zA-Z\-]+) with (Fabric|Quilt) Loader ([\d\.]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ForgeHeaderRegex = new(
        @"(?:MinecraftForge|Forge) v?([\d\.]+)|NeoForge ([\d\.]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex FabricModLineRegex = new(
        @"^\s*-\s*([a-z0-9_\-]{2,64})\s+([^\s@]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MixinLogRegex = new(
        @"(?:SpongePowered MIXIN|Mixin subsystem|Successfully loaded Mixin|Applied mixin|mixins\.[^\s]+\.json)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ServerJoinRegex = new(
        @"Connecting to\s+([^\s,]+(?:,\s*\d+)?)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ChatLineRegex = new(
        @"\[\s*CHAT\s*\]|\[System\]\s*\[CHAT\]|<[A-Za-z0-9_]{3,16}>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static List<SessionLogSummaryRecord> ScanInstances(
        IEnumerable<MinecraftInstallationInfo> installations,
        List<FindingRecord> findings)
    {
        var allSummaries = new List<SessionLogSummaryRecord>();
        var seenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var inst in installations)
        {
            string logsDir = !string.IsNullOrWhiteSpace(inst.LogsPath)
                ? inst.LogsPath
                : (!string.IsNullOrWhiteSpace(inst.RootPath) ? Path.Combine(inst.RootPath, "logs") : string.Empty);

            if (string.IsNullOrWhiteSpace(logsDir) || !Directory.Exists(logsDir))
                continue;
            string fullDir;
            try { fullDir = Path.GetFullPath(logsDir); } catch { continue; }
            if (!seenDirs.Add(fullDir)) continue;

            var instSummaries = ScanLogsDirectory(fullDir, inst.InstanceId, inst.Name, findings);
            allSummaries.AddRange(instSummaries);
        }

        return allSummaries;
    }

    public static List<SessionLogSummaryRecord> ScanLogsDirectory(
        string logsDir,
        string instanceId,
        string instanceName,
        List<FindingRecord> findings)
    {
        var summaries = new List<SessionLogSummaryRecord>();
        if (string.IsNullOrWhiteSpace(logsDir) || !Directory.Exists(logsDir))
            return summaries;

        var files = new List<FileInfo>();
        try
        {
            string latest = Path.Combine(logsDir, "latest.log");
            if (File.Exists(latest)) files.Add(new FileInfo(latest));

            foreach (string gz in Directory.EnumerateFiles(logsDir, "*.log.gz", SearchOption.TopDirectoryOnly))
            {
                try { files.Add(new FileInfo(gz)); } catch { }
            }
        }
        catch { return summaries; }

        var selected = files
            .OrderByDescending(f => f.LastWriteTimeUtc)
            .Take(MaxLogsPerInstance)
            .ToList();

        // Group rotated logs by date to detect suspicious numbering gaps (e.g. 2026-12-20-1.log.gz & -3.log.gz, missing -2.log.gz)
        var dateIndices = new Dictionary<string, SortedSet<int>>(StringComparer.Ordinal);
        foreach (var f in files)
        {
            var m = RotatedLogNameRegex.Match(f.Name);
            if (!m.Success) continue;
            string d = m.Groups[1].Value;
            if (!int.TryParse(m.Groups[2].Value, out int n)) continue;
            if (!dateIndices.TryGetValue(d, out var set))
                dateIndices[d] = set = new SortedSet<int>();
            set.Add(n);
        }

        var recentCutoff = DateTime.UtcNow.AddDays(-14);
        foreach (var kvp in dateIndices)
        {
            if (!DateTime.TryParseExact(kvp.Key, "yyyy-MM-dd", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var date))
                continue;
            if (date < recentCutoff) continue;

            var nums = kvp.Value;
            int max = nums.Max;
            var missing = new List<int>();
            for (int i = 1; i < max; i++)
            {
                if (!nums.Contains(i)) missing.Add(i);
            }

            if (missing.Count > 0)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "HIST-LOGGZ-GAP",
                    DetectionName = $"Missing Rotated Minecraft Log(s) on {kvp.Key}: #{string.Join(", #", missing)}",
                    FindingTitle = $"Missing Session Log Sequence ({kvp.Key})",
                    Category = FindingCategory.FileDeletion,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceTier = EvidenceTier.AntiForensicAnomaly,
                    EvidenceTierExplicitlySet = true,
                    EvidenceBasis = "Anti-Forensic Anomaly — gap in sequential YYYY-MM-DD-N.log.gz numbering.",
                    EvidenceSource = "SessionLogCorrelator",
                    FilePath = logsDir,
                    MinecraftInstanceId = instanceId,
                    MinecraftInstanceName = instanceName,
                    ObservedTimestamp = new DateTimeOffset(date, TimeSpan.Zero),
                    Interpretation = $"Instance '{instanceName}' logs directory has rotated log gap on {kvp.Key}: missing sequence number(s) {string.Join(", ", missing)} (present: {string.Join(", ", nums)}).",
                    WhyItMatters = "Deleting an individual .log.gz file removes a session's loaded mod list and Mixin traces while leaving surrounding sessions intact.",
                    AlternativeLegitimateExplanations = "Crash during log rotation, launcher cleanup, or manual log pruning to save disk space.",
                    WhatIsProven = $"Sequence numbers {string.Join(", ", missing)} are absent between 1 and {max} for {kvp.Key}.",
                    WhatIsNotProven = "Does not identify which mods or clients ran during the missing session."
                });
            }
        }

        foreach (var fi in selected)
        {
            var summary = ParseSingleLogFile(fi.FullName, instanceId, instanceName);
            if (summary != null)
            {
                summaries.Add(summary);
                EmitSuspiciousSessionLogFindings(summary, findings);
            }
        }

        return summaries;
    }

    public static SessionLogSummaryRecord? ParseSingleLogFile(string logPath, string instanceId = "", string instanceName = "")
    {
        if (string.IsNullOrWhiteSpace(logPath) || !File.Exists(logPath))
            return null;

        bool isGz = logPath.EndsWith(".gz", StringComparison.OrdinalIgnoreCase);
        try
        {
            using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using Stream stream = isGz ? new GZipStream(fs, CompressionMode.Decompress) : fs;
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

            return ParseLogStream(reader, logPath, Path.GetFileName(logPath), instanceId, instanceName,
                new DateTimeOffset(File.GetLastWriteTimeUtc(logPath), TimeSpan.Zero));
        }
        catch
        {
            return new SessionLogSummaryRecord
            {
                InstanceId = instanceId,
                InstanceName = instanceName,
                LogFileName = Path.GetFileName(logPath),
                LogPath = logPath,
                SessionDateUtc = SafeLastWriteUtc(logPath),
                IsCorruptOrTruncated = true
            };
        }
    }

    public static SessionLogSummaryRecord ParseLogStream(
        TextReader reader,
        string logPath,
        string logFileName,
        string instanceId,
        string instanceName,
        DateTimeOffset? fileWriteUtc)
    {
        var summary = new SessionLogSummaryRecord
        {
            InstanceId = instanceId,
            InstanceName = instanceName,
            LogFileName = logFileName,
            LogPath = logPath,
            SessionDateUtc = fileWriteUtc
        };

        var dateMatch = RotatedLogNameRegex.Match(logFileName);
        DateTime? logDateOnly = null;
        if (dateMatch.Success && DateTime.TryParseExact(dateMatch.Groups[1].Value, "yyyy-MM-dd", CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsedDate))
        {
            logDateOnly = parsedDate.Date;
        }
        else if (fileWriteUtc.HasValue)
        {
            logDateOnly = fileWriteUtc.Value.UtcDateTime.Date;
        }

        var modIdSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var mixinSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var joinSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        bool inFabricModList = false;
        TimeSpan? firstTs = null;
        TimeSpan? lastTs = null;
        int dayWrapOffset = 0;
        long bytesRead = 0;
        string? line;

        while ((line = reader.ReadLine()) != null)
        {
            bytesRead += line.Length + 2;
            if (bytesRead > MaxUncompressedLogBytes) break;

            var tsMatch = TimestampPrefixRegex.Match(line);
            if (tsMatch.Success && TimeSpan.TryParseExact(tsMatch.Groups[1].Value, @"hh\:mm\:ss", CultureInfo.InvariantCulture, out var ts))
            {
                if (!firstTs.HasValue)
                {
                    firstTs = ts;
                    summary.StartTimeText = tsMatch.Groups[1].Value;
                }
                else if (lastTs.HasValue && ts < lastTs.Value && (lastTs.Value - ts).TotalHours > 6)
                {
                    dayWrapOffset += 24;
                }
                lastTs = ts;
                summary.EndTimeText = tsMatch.Groups[1].Value;
            }

            if (summary.Loader == null)
            {
                var fm = FabricLoaderHeaderRegex.Match(line);
                if (fm.Success)
                {
                    summary.MinecraftVersion = fm.Groups[1].Value;
                    summary.Loader = $"{fm.Groups[2].Value} {fm.Groups[3].Value}";
                }
                else
                {
                    var fgm = ForgeHeaderRegex.Match(line);
                    if (fgm.Success)
                    {
                        summary.Loader = !string.IsNullOrEmpty(fgm.Groups[2].Value)
                            ? $"NeoForge {fgm.Groups[2].Value}"
                            : $"Forge {fgm.Groups[1].Value}";
                    }
                }
            }

            if (line.Contains("Loading ", StringComparison.OrdinalIgnoreCase) && line.Contains("mods:", StringComparison.OrdinalIgnoreCase))
            {
                inFabricModList = true;
                continue;
            }

            if (inFabricModList)
            {
                var modMatch = FabricModLineRegex.Match(line);
                if (modMatch.Success)
                {
                    string modId = modMatch.Groups[1].Value;
                    string ver = modMatch.Groups[2].Value;
                    if (modIdSet.Add(modId) && summary.LoadedModIds.Count < 350)
                    {
                        summary.LoadedModIds.Add(modId);
                        summary.LoadedModVersions.Add($"{modId}@{ver}");
                    }
                    continue;
                }
                if (line.Length > 0 && line[0] != '\t' && line[0] != ' ')
                    inFabricModList = false;
            }

            if (mixinSet.Count < 30 && MixinLogRegex.IsMatch(line))
            {
                string trimmed = line.Trim();
                if (trimmed.Length > 180) trimmed = trimmed[..180] + "...";
                if (mixinSet.Add(trimmed)) summary.MixinEntries.Add(trimmed);
            }

            var joinMatch = ServerJoinRegex.Match(line);
            if (joinMatch.Success && !ChatLineRegex.IsMatch(line))
            {
                summary.JoinedMultiplayer = true;
                string server = joinMatch.Groups[1].Value.Trim();
                string entry = !string.IsNullOrEmpty(summary.EndTimeText) ? $"{summary.EndTimeText} -> {server}" : server;
                if (joinSet.Add(entry) && summary.ServerJoinEvents.Count < 25)
                    summary.ServerJoinEvents.Add(entry);
            }

            // Detect non-chat cheat tokens in Mixin/loader/runtime lines
            if (!ChatLineRegex.IsMatch(line) && summary.SuspiciousTraceLines.Count < 10)
            {
                string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(line);
                if (hit != null)
                {
                    string snippet = line.Trim();
                    if (snippet.Length > 200) snippet = snippet[..200] + "...";
                    summary.SuspiciousTraceLines.Add($"{hit} :: {snippet}");
                }
            }
        }

        if (firstTs.HasValue && lastTs.HasValue)
        {
            double mins = (lastTs.Value + TimeSpan.FromHours(dayWrapOffset) - firstTs.Value).TotalMinutes;
            if (mins >= 0 && mins <= 72 * 60)
                summary.EstimatedDurationMinutes = Math.Round(mins, 1);
            if (logDateOnly.HasValue && !dateMatch.Success)
                summary.SessionDateUtc ??= new DateTimeOffset(logDateOnly.Value.Add(firstTs.Value), TimeSpan.Zero);
        }

        return summary;
    }

    /// <summary>
    /// Cross-checks a deleted mod JAR name/timestamp against parsed session logs to distinguish
    /// benign renamed/updated mods (e.g. 'appleskin') from unlogged or multiplayer-active cheat sessions.
    /// </summary>
    public static string CorrelateDeletedJarToSessions(
        string deletedJarPath,
        DateTimeOffset? deletedOrLastSeenUtc,
        IReadOnlyList<SessionLogSummaryRecord> sessions)
    {
        if (sessions == null || sessions.Count == 0)
            return "No Minecraft session logs available for cross-check.";

        string jarStem = Path.GetFileNameWithoutExtension(deletedJarPath ?? string.Empty);
        string prefix = Regex.Replace(jarStem, @"[-_+v]?\d.*$", "", RegexOptions.IgnoreCase).Trim().ToLowerInvariant();

        var nearSessions = deletedOrLastSeenUtc.HasValue
            ? sessions.Where(s => s.SessionDateUtc.HasValue &&
                Math.Abs((s.SessionDateUtc.Value - deletedOrLastSeenUtc.Value).TotalHours) <= 36).ToList()
            : sessions.Take(3).ToList();

        if (nearSessions.Count == 0 && deletedOrLastSeenUtc.HasValue)
        {
            return $"No .log.gz session log found within ±36h of {deletedOrLastSeenUtc.Value:u} (log may have been rotated out or deleted).";
        }

        foreach (var s in nearSessions)
        {
            if (prefix.Length >= 3)
            {
                string? matchedMod = s.LoadedModIds.FirstOrDefault(m =>
                    m.Equals(prefix, StringComparison.OrdinalIgnoreCase) ||
                    m.Contains(prefix, StringComparison.OrdinalIgnoreCase) ||
                    prefix.Contains(m, StringComparison.OrdinalIgnoreCase));
                if (matchedMod != null)
                {
                    string mpNote = s.JoinedMultiplayer ? $"joined MP ({string.Join(", ", s.ServerJoinEvents.Take(2))})" : "singleplayer/menu only";
                    return $"Session log '{s.LogFileName}' loaded mod ID '{matchedMod}' ({mpNote}, duration {(s.EstimatedDurationMinutes?.ToString("F0") ?? "?")}m).";
                }
            }
        }

        var latestNear = nearSessions.OrderByDescending(s => s.SessionDateUtc).First();
        string mpState = latestNear.JoinedMultiplayer
            ? $"multiplayer joined ({string.Join(", ", latestNear.ServerJoinEvents.Take(2))})"
            : "no multiplayer join logged";
        return $"Absent from loaded mod list in nearby log '{latestNear.LogFileName}' ({latestNear.LoadedModIds.Count} mods loaded, {mpState}).";
    }

    private static void EmitSuspiciousSessionLogFindings(SessionLogSummaryRecord summary, List<FindingRecord> findings)
    {
        if (summary.SuspiciousTraceLines.Count == 0) return;
        foreach (string trace in summary.SuspiciousTraceLines.Take(3))
        {
            int sep = trace.IndexOf(" :: ", StringComparison.Ordinal);
            string token = sep > 0 ? trace[..sep] : trace;
            string line = sep > 0 ? trace[(sep + 4)..] : trace;
            bool isLatest = summary.LogFileName.Equals("latest.log", StringComparison.OrdinalIgnoreCase);

            findings.Add(new FindingRecord
            {
                RuleId = isLatest ? "CHEAT-LOG-LATEST-MATCH" : "CHEAT-LOGGZ-HISTORY",
                DetectionName = $"Session Log Cheat Reference ({summary.LogFileName}): {token}",
                FindingTitle = $"Session Log Match ({summary.LogFileName}): {token}",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.ConfirmedCheatArtifact,
                Severity = isLatest ? Severity.Critical : Severity.High,
                EvidenceStrength = EvidenceStrength.Strong,
                Confidence = ConfidenceLevel.High,
                DetectionMethod = DetectionMethod.ExactSignature,
                EvidenceTier = EvidenceTier.VerifiedProof,
                EvidenceTierExplicitlySet = true,
                EvidenceBasis = "Verified Proof — non-chat runtime/Mixin line recorded inside Minecraft session log archive.",
                EvidenceSource = $"SessionLog:{summary.LogFileName}",
                FilePath = summary.LogPath,
                MinecraftInstanceId = summary.InstanceId,
                MinecraftInstanceName = summary.InstanceName,
                ObservedTimestamp = summary.SessionDateUtc,
                Interpretation = $"Non-chat line in '{summary.LogFileName}'" +
                    (summary.JoinedMultiplayer ? " (multiplayer joined)" : " (no MP join)") +
                    $" matched '{token}': {line}",
                WhyItMatters = "Minecraft session logs record Mixin/loader/runtime errors even if the cheat JAR is later deleted.",
                AlternativeLegitimateExplanations = "Testing a mod offline in singleplayer or analyzing a crash report shared by another player.",
                WhatIsProven = $"Log '{summary.LogFileName}' contains non-chat reference to '{token}'.",
                WhatIsNotProven = "Verify whether the player joined a competitive multiplayer server during that session."
            });
        }
    }

    private static DateTimeOffset? SafeLastWriteUtc(string path)
    {
        try { return new DateTimeOffset(File.GetLastWriteTimeUtc(path), TimeSpan.Zero); }
        catch { return null; }
    }
}
