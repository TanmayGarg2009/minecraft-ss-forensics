using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Runtime.Versioning;
using System.Security;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Read-only collector for surviving Windows historical artifacts that commonly outlive
/// self-destructing or deleted cheats:
/// 1. Windows Activity Timeline (<c>ActivitiesCache.db</c>)
/// 2. Windows Error Reporting (<c>Report.wer</c>) fault-module records
/// 3. Strictly bounded Windows Search Index (<c>Windows.db</c> / <c>Windows.edb</c>) tail scan
/// </summary>
public static class SurvivingArtifactsScanner
{
    private const int ActivityRowLimit = 400;
    private const long MaxActivityDbCopyBytes = 128L * 1024 * 1024;
    private const int MaxActivityFindings = 40;

    private const int MaxWerCandidatesToEnumerate = 600;
    private const int MaxWerFilesToParse = 120;
    private const int MaxWerLinesPerFile = 200;
    private const int MaxWerBytesPerFile = 256 * 1024;
    private const int MaxWerFindings = 40;

    private const long MaxSearchIndexBytes = 6L * 1024 * 1024;
    private const int SearchIndexChunkBytes = 256 * 1024;
    private const int MaxSearchIndexFindings = 25;
    private static readonly TimeSpan SearchIndexTimeBudget = TimeSpan.FromMilliseconds(2500);

    private static readonly long MinPlausibleFileTime = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero).ToFileTime();
    private static readonly long MaxPlausibleFileTime = new DateTimeOffset(2100, 1, 1, 0, 0, 0, TimeSpan.Zero).ToFileTime();
    private static readonly long MinPlausibleUnixSeconds = new DateTimeOffset(2010, 1, 1, 0, 0, 0, TimeSpan.Zero).ToUnixTimeSeconds();

    private static readonly Regex FileTokenRegex = new(
        @"(?<path>(?:[A-Za-z]:\\|\\\\)[^""<>|\r\n\t\0]{1,240}?\.(?:exe|jar|dll)(?![A-Za-z0-9]))|(?<file>[A-Za-z0-9._\-+()]{2,80}\.(?:exe|jar|dll)(?![A-Za-z0-9]))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WerSigNameRegex = new(
        @"^(?:Dynamic)?Sig\[(\d+)\]\.Name$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WerSigValueRegex = new(
        @"^(?:Dynamic)?Sig\[(\d+)\]\.Value$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly string[] TimelineCheatKeywords =
    {
        "ghostclient", "hackedclient", "cheatclient", "autoclick", "killaura", "crystalaura",
        "anchormacro", "aimassist", "triggerbot", "hitboxes", "selfdestruct", "self-destruct",
        "injector", "spoofer", "baritone", "doomsday", "prestigeclient", "vapelite", "vape_v4",
        "driplite", "slinky", "meteorclient", "wurstclient", "liquidbounce", "rusherhack",
        "futureclient", "aristois", "novoware", "dqrkis", "walksy", "jnativehook"
    };

    private static readonly string[] BenignInstallerTokens =
    {
        "setup", "installer", "unins", "uninstall", "updater", "update", "vc_redist", "vcredist",
        "dotnet", "directx", "dxsetup", "chromesetup", "firefox", "msedge", "discord", "steam",
        "epicgames", "spotify", "obs-studio", "obs64", "nvidia", "geforce", "amdsoftware",
        "intel", "winrar", "7z", "adoptium", "temurin", "openjdk", "jdk-", "jre-", "java-installer",
        "minecraftinstaller", "modrinth", "curseforge", "prismlauncher", "multimc", "atlauncher",
        "fabric-installer", "forge-", "neoforge-", "optifine", "badlion", "lunarclient"
    };

    private static readonly HashSet<string> BenignJavaFaultModules = new(StringComparer.OrdinalIgnoreCase)
    {
        "jvm.dll", "ntdll.dll", "kernelbase.dll", "kernel32.dll",
        "opengl32.dll", "nvoglv64.dll", "nvoglv32.dll", "nvwgf2umx.dll",
        "atio6axx.dll", "atioglxx.dll", "amdocl64.dll", "amdxc64.dll",
        "ucrtbase.dll", "msvcrt.dll", "msvcp140.dll", "vcruntime140.dll", "vcruntime140_1.dll",
        "java.dll", "awt.dll", "nio.dll", "net.dll", "zip.dll", "verify.dll",
        "glfw.dll", "glfw3.dll", "openal.dll", "openal64.dll", "jemalloc.dll", "jemalloc64.dll"
    };

    private static readonly string[] SearchSelfToolMarkers =
    {
        "minecraftssforensics",
        "highspecificitymemoryindicators",
        "cheatdetectiondatabase",
        "hist-searchindex-hit",
        "survivingartifactsscanner"
    };

    private static readonly Lazy<CompiledSearchPattern[]> CompiledSearchPatterns = new(BuildSearchPatterns);
    private static readonly Lazy<byte[][]> CompiledSelfMarkerBytes = new(BuildSelfMarkerBytes);

    /// <summary>
    /// Runs all surviving historical artifact collectors (Activity Timeline, WER reports,
    /// and bounded Windows Search Index keyword scan) in strictly read-only mode.
    /// </summary>
    public static void CollectAll(List<FindingRecord> findings, List<string> limitations)
    {
        if (findings == null) throw new ArgumentNullException(nameof(findings));
        if (limitations == null) throw new ArgumentNullException(nameof(limitations));

        if (!OperatingSystem.IsWindows())
        {
            limitations.Add("SurvivingArtifactsScanner requires Microsoft Windows (ActivitiesCache.db, WER, Windows Search Index).");
            return;
        }

        ScanActivityTimelines(findings, limitations);
        ScanWerReports(findings, limitations);
        ScanWindowsSearchIndex(findings, limitations);
    }

    /// <summary>
    /// Pure cross-platform parser for Windows Error Reporting (<c>Report.wer</c>) text content.
    /// Extracts <c>AppPath</c>, <c>FaultModuleName</c> (direct keys or <c>Sig[i]</c>/<c>DynamicSig[i]</c> entries),
    /// and <c>EventTime</c> (Windows FILETIME converted to UTC), falling back to <paramref name="fallbackTimeUtc"/>.
    /// </summary>
    public static (string? AppPath, string? FaultModuleName, DateTimeOffset? EventTimeUtc) ParseReportWerText(
        string content,
        DateTimeOffset? fallbackTimeUtc)
    {
        DateTimeOffset? fallbackNormalized = fallbackTimeUtc?.ToUniversalTime();
        if (string.IsNullOrWhiteSpace(content))
            return (null, null, fallbackNormalized);

        string? appPath = null;
        string? sigAppName = null;
        string? faultModuleName = null;
        string? sigFaultModule = null;
        DateTimeOffset? eventTimeUtc = null;

        var sigNames = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var sigValues = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        string[] lines = content.Split(new[] { "\r\n", "\n", "\r" }, StringSplitOptions.None);
        for (int i = 0; i < lines.Length; i++)
        {
            string line = lines[i];
            if (i == 0 && line.Length > 0 && line[0] == '\uFEFF')
                line = line[1..];

            int eq = line.IndexOf('=');
            if (eq <= 0) continue;

            string key = line[..eq].Trim();
            string value = line[(eq + 1)..].Trim();
            if (value.Length == 0) continue;

            if (key.Equals("AppPath", StringComparison.OrdinalIgnoreCase))
            {
                appPath = value;
                continue;
            }

            if (key.Equals("FaultModuleName", StringComparison.OrdinalIgnoreCase) ||
                key.Equals("FaultingModuleName", StringComparison.OrdinalIgnoreCase))
            {
                faultModuleName = value;
                continue;
            }

            if (key.Equals("EventTime", StringComparison.OrdinalIgnoreCase))
            {
                if (TryParseWerFileTime(value, out DateTimeOffset parsedUtc))
                    eventTimeUtc = parsedUtc;
                continue;
            }

            Match nameMatch = WerSigNameRegex.Match(key);
            if (nameMatch.Success)
            {
                string mapKey = (key.StartsWith("Dynamic", StringComparison.OrdinalIgnoreCase) ? "D:" : "S:") + nameMatch.Groups[1].Value;
                sigNames[mapKey] = value;
                continue;
            }

            Match valueMatch = WerSigValueRegex.Match(key);
            if (valueMatch.Success)
            {
                string mapKey = (key.StartsWith("Dynamic", StringComparison.OrdinalIgnoreCase) ? "D:" : "S:") + valueMatch.Groups[1].Value;
                sigValues[mapKey] = value;
            }
        }

        foreach (var kvp in sigNames)
        {
            if (!sigValues.TryGetValue(kvp.Key, out string? sigVal) || string.IsNullOrWhiteSpace(sigVal))
                continue;

            if (sigFaultModule == null &&
                (kvp.Value.Equals("Fault Module Name", StringComparison.OrdinalIgnoreCase) ||
                 kvp.Value.Equals("Faulting Module Name", StringComparison.OrdinalIgnoreCase)))
            {
                sigFaultModule = sigVal;
            }
            else if (sigAppName == null &&
                     kvp.Value.Equals("Application Name", StringComparison.OrdinalIgnoreCase))
            {
                sigAppName = sigVal;
            }
        }

        return (
            appPath ?? sigAppName,
            faultModuleName ?? sigFaultModule,
            eventTimeUtc ?? fallbackNormalized);
    }

    // -------------------------------------------------------------------------
    // 1. Windows Activity Timeline (ActivitiesCache.db)
    // -------------------------------------------------------------------------

    [SupportedOSPlatform("windows")]
    private static void ScanActivityTimelines(List<FindingRecord> findings, List<string> limitations)
    {
        var dbPaths = EnumerateActivityCachePaths();
        if (dbPaths.Count == 0)
        {
            limitations.Add("No Windows Activity Timeline databases (ActivitiesCache.db) were accessible.");
            return;
        }

        var aggregated = new Dictionary<string, ActivityHit>(StringComparer.OrdinalIgnoreCase);

        foreach (string dbPath in dbPaths)
        {
            try
            {
                var info = new FileInfo(dbPath);
                if (!info.Exists) continue;
                if (info.Length > MaxActivityDbCopyBytes)
                {
                    limitations.Add($"Skipped oversized ActivitiesCache.db ({info.Length / (1024 * 1024)} MB > {MaxActivityDbCopyBytes / (1024 * 1024)} MB limit).");
                    continue;
                }

                ScanSingleActivityDb(dbPath, aggregated, limitations);
            }
            catch (UnauthorizedAccessException)
            {
                limitations.Add("Access denied to a Windows Activity Timeline database (ActivitiesCache.db).");
            }
            catch (SecurityException)
            {
                limitations.Add("Security policy denied access to a Windows Activity Timeline database.");
            }
            catch (Exception ex)
            {
                limitations.Add($"Activity Timeline scan skipped a database ({ex.GetType().Name}).");
            }
        }

        foreach (var hit in aggregated.Values
            .OrderByDescending(h => h.Severity)
            .ThenByDescending(h => h.TimestampUtc ?? DateTimeOffset.MinValue)
            .Take(MaxActivityFindings))
        {
            string tsText = hit.TimestampUtc.HasValue
                ? ForensicTimeFormatter.FormatIstDateTime(hit.TimestampUtc.Value)
                : "Unavailable";

            string countSuffix = hit.Count > 1 ? $" ({hit.Count} timeline entries)" : string.Empty;
            string title = hit.IsCheatMatch
                ? $"Activity Timeline Cheat Indicator: {hit.DisplayLabel}"
                : $"Activity Timeline Deleted Staging Binary: {hit.DisplayLabel}";

            string clusterKey = SanitizeClusterToken(hit.DisplayLabel);

            findings.Add(new FindingRecord
            {
                RuleId = "HIST-ACTIVITY-TIMELINE",
                DetectionName = title,
                FindingTitle = title,
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = hit.IsCheatMatch ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                Severity = hit.Severity,
                EvidenceStrength = hit.IsCheatMatch ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                Confidence = hit.IsCheatMatch ? ConfidenceLevel.Medium : ConfidenceLevel.Low,
                DetectionMethod = DetectionMethod.HistoricalArtifact,
                EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                EvidenceTierExplicitlySet = true,
                EvidenceBasis = "Windows Activity Timeline metadata (ActivitiesCache.db); no surviving binary bytes or hash.",
                SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                ExecutionState = ExecutionEvidenceState.HistoricalExecution,
                SoftwareStateDescription = "Recorded as opened or in-focus in Windows Activity Timeline.",
                EvidenceSource = "WindowsActivityTimeline:ActivitiesCache.db",
                FilePath = hit.TargetPath ?? hit.DbPath,
                ObservedTimestamp = hit.TimestampUtc,
                TimestampReliability = hit.TimestampUtc.HasValue
                    ? "Activity Timeline StartTime/EndTime UTC (subject to clock skew or OS retention pruning)."
                    : "No valid Activity Timeline timestamp recorded.",
                IsInScanWindow = false,
                EvidenceClusterId = "CLUSTER-HIST-TIMELINE-" + clusterKey,
                Interpretation = $"Read-only inspection of ActivitiesCache.db recorded ActivityType={hit.ActivityType} matching '{hit.MatchReason}'{countSuffix}. Timestamp: {tsText}." +
                    (hit.IsMissingOnDisk ? " Referenced file path is no longer present on disk." : string.Empty),
                WhyItMatters = "Windows Activity Timeline (ConnectedDevicesPlatform) can retain records of opened or focused executables even after Prefetch entries or the original binary are deleted.",
                AlternativeLegitimateExplanations = hit.IsCheatMatch
                    ? "A benign utility, renamed file, or discussion document could contain a matching string or filename without cheating."
                    : "A legitimate portable tool, updater, or temporary archive launcher was previously executed from a staging folder and later removed.",
                WhatIsProven = $"ActivitiesCache.db contained an activity row referencing '{hit.DisplayLabel}' matching '{hit.MatchReason}'.",
                WhatIsNotProven = "Metadata only: does not verify file bytes, cryptographic hash, injection into Minecraft, or cheating during the inspected match.",
                Limitations = "Windows Activity Timeline retains bounded historical rows and is a metadata-only lead (no surviving file content or hash).",
                RecommendedReview = "Correlate the timestamp against Minecraft session logs, Prefetch/BAM, USN Journal, and Recycle Bin artifacts.",
                SupportingEvidencePayload = new
                {
                    SourceDb = hit.DbPath,
                    hit.ActivityType,
                    hit.MatchReason,
                    hit.TargetPath,
                    hit.IsMissingOnDisk,
                    Occurrences = hit.Count,
                    EventTimeUtc = hit.TimestampUtc
                }
            });
        }
    }

    [SupportedOSPlatform("windows")]
    private static List<string> EnumerateActivityCachePaths()
    {
        var results = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void ProbeLocalAppData(string? localAppData)
        {
            if (string.IsNullOrWhiteSpace(localAppData)) return;
            string cdpRoot = Path.Combine(localAppData, "ConnectedDevicesPlatform");
            if (!Directory.Exists(cdpRoot)) return;

            try
            {
                foreach (string subDir in Directory.EnumerateDirectories(cdpRoot).Take(32))
                {
                    string candidate = Path.Combine(subDir, "ActivitiesCache.db");
                    if (File.Exists(candidate))
                        results.Add(candidate);
                }
            }
            catch { }
        }

        ProbeLocalAppData(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData));

        string userProfile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string? usersRoot = !string.IsNullOrWhiteSpace(userProfile)
            ? Directory.GetParent(userProfile)?.FullName
            : null;

        if (!string.IsNullOrWhiteSpace(usersRoot) && Directory.Exists(usersRoot))
        {
            try
            {
                foreach (string profileDir in Directory.EnumerateDirectories(usersRoot).Take(32))
                {
                    string name = Path.GetFileName(profileDir);
                    if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Default User", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("All Users", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    ProbeLocalAppData(Path.Combine(profileDir, "AppData", "Local"));
                }
            }
            catch { }
        }

        return results.ToList();
    }

    [SupportedOSPlatform("windows")]
    private static void ScanSingleActivityDb(
        string dbPath,
        Dictionary<string, ActivityHit> aggregated,
        List<string> limitations)
    {
        string tempDir = Path.Combine(Path.GetTempPath(), $"ss_act_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string tempDb = Path.Combine(tempDir, "ActivitiesCache.db");

            if (!CopyFileReadOnlyShared(dbPath, tempDb, MaxActivityDbCopyBytes))
            {
                limitations.Add("Could not snapshot a locked ActivitiesCache.db read-only.");
                return;
            }

            // Copy WAL/SHM companions if present for consistent read-only snapshot.
            CopyFileReadOnlyShared(dbPath + "-wal", tempDb + "-wal", MaxActivityDbCopyBytes);
            CopyFileReadOnlyShared(dbPath + "-shm", tempDb + "-shm", MaxActivityDbCopyBytes);

            string connString = new SqliteConnectionStringBuilder
            {
                DataSource = tempDb,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false
            }.ToString();

            using var conn = new SqliteConnection(connString);
            conn.Open();

            using var cmd = conn.CreateCommand();
            cmd.CommandText =
                $"SELECT AppId, Payload, StartTime, EndTime, ActivityType FROM Activity ORDER BY StartTime DESC LIMIT {ActivityRowLimit}";

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string appId = ReadSqliteText(reader, 0);
                string payload = ReadSqliteText(reader, 1);
                long startUnix = ReadSqliteInt64(reader, 2);
                long endUnix = ReadSqliteInt64(reader, 3);
                int activityType = (int)ReadSqliteInt64(reader, 4);

                bool isExecuteOrFocus =
                    activityType == 5 ||
                    activityType == 6 ||
                    payload.Contains("ExecuteOpen", StringComparison.OrdinalIgnoreCase) ||
                    payload.Contains("InFocus", StringComparison.OrdinalIgnoreCase);

                if (!isExecuteOrFocus)
                    continue;

                DateTimeOffset? timestampUtc = ParseUnixSecondsSafe(startUnix) ?? ParseUnixSecondsSafe(endUnix);
                EvaluateActivityRow(dbPath, appId, payload, activityType, timestampUtc, aggregated);
            }
        }
        catch (SqliteException ex)
        {
            limitations.Add($"ActivitiesCache.db schema or read error ({ex.SqliteErrorCode}).");
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add("Access denied while snapshotting ActivitiesCache.db.");
        }
        catch (IOException)
        {
            limitations.Add("I/O failure while snapshotting locked ActivitiesCache.db.");
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                    Directory.Delete(tempDir, recursive: true);
            }
            catch { }
        }
    }

    private static void EvaluateActivityRow(
        string dbPath,
        string appIdRaw,
        string payloadRaw,
        int activityType,
        DateTimeOffset? timestampUtc,
        Dictionary<string, ActivityHit> aggregated)
    {
        var extracted = new StringBuilder(512);
        string? primaryPath = null;

        AppendJsonStrings(appIdRaw, extracted, ref primaryPath);
        AppendJsonStrings(payloadRaw, extracted, ref primaryPath);

        string combined = extracted.ToString();
        if (string.IsNullOrWhiteSpace(combined))
            return;

        string normalized = CheatDetectionDatabase.NormalizeUnicodeEvasion(combined);
        string lower = normalized.ToLowerInvariant();

        // Collect executable / archive tokens from combined text.
        var fileTokens = new List<string>();
        foreach (Match m in FileTokenRegex.Matches(normalized))
        {
            string token = (m.Groups["path"].Success ? m.Groups["path"].Value : m.Groups["file"].Value).Trim();
            if (token.Length > 0)
                fileTokens.Add(token);
        }

        if (primaryPath != null && IsExecutableOrArchive(primaryPath) &&
            !fileTokens.Contains(primaryPath, StringComparer.OrdinalIgnoreCase))
        {
            fileTokens.Insert(0, primaryPath);
        }

        // 1) Check high-specificity cheat signatures, filenames, keywords, or domains.
        string? cheatReason = null;
        string? matchedPath = null;

        foreach (string token in fileTokens)
        {
            string baseName = SafeGetFileName(token);
            var sig = CheatDetectionDatabase.MatchFileName(baseName);
            if (sig != null)
            {
                cheatReason = $"Known cheat filename ({sig.Name}: {baseName})";
                matchedPath = token;
                break;
            }
        }

        if (cheatReason == null)
        {
            string? memHit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(normalized);
            if (memHit != null)
                cheatReason = $"High-specificity cheat indicator ({memHit})";
        }

        if (cheatReason == null)
        {
            bool mentionsJarOrExe = fileTokens.Count > 0 ||
                lower.Contains(".jar", StringComparison.Ordinal) ||
                lower.Contains(".exe", StringComparison.Ordinal);

            if (mentionsJarOrExe)
            {
                foreach (string kw in TimelineCheatKeywords)
                {
                    if (lower.Contains(kw, StringComparison.Ordinal))
                    {
                        cheatReason = $"Cheat keyword in executable/archive entry ({kw})";
                        break;
                    }
                }
            }
        }

        if (cheatReason != null)
        {
            string target = matchedPath ?? fileTokens.FirstOrDefault() ?? primaryPath ?? string.Empty;
            string label = SafeGetFileName(target);
            if (string.IsNullOrWhiteSpace(label)) label = cheatReason;

            bool missing = IsLocalDrivePath(target) && !SafeFileExists(target);
            RecordActivityHit(aggregated, new ActivityHit
            {
                Key = $"CHEAT|{label}|{cheatReason}",
                DbPath = dbPath,
                DisplayLabel = label,
                TargetPath = string.IsNullOrWhiteSpace(target) ? null : target,
                MatchReason = cheatReason,
                ActivityType = activityType,
                TimestampUtc = timestampUtc,
                Severity = Severity.High,
                IsCheatMatch = true,
                IsMissingOnDisk = missing,
                Count = 1
            });
            return;
        }

        // 2) Otherwise inspect staging paths (Temp / Downloads) for deleted suspicious binaries,
        //    strictly suppressing benign javaw.exe / java.exe / standard installer noise.
        foreach (string token in fileTokens)
        {
            if (!IsLocalDrivePath(token))
                continue;

            string baseName = SafeGetFileName(token);
            if (string.IsNullOrWhiteSpace(baseName))
                continue;

            string lowerName = baseName.ToLowerInvariant();
            if (!lowerName.EndsWith(".exe", StringComparison.Ordinal) &&
                !lowerName.EndsWith(".jar", StringComparison.Ordinal))
            {
                continue;
            }

            bool inTemp = IsTempStagingPath(token);
            bool inDownloads = IsDownloadsStagingPath(token);
            if (!inTemp && !inDownloads)
                continue;

            // Suppress benign javaw.exe / java.exe entries unless matching a cheat indicator (handled above).
            if (lowerName.Equals("javaw.exe", StringComparison.Ordinal) ||
                lowerName.Equals("java.exe", StringComparison.Ordinal))
            {
                continue;
            }

            if (IsBenignInstallerName(lowerName))
                continue;

            bool missing = !SafeFileExists(token);
            if (!missing)
                continue;

            Severity severity = inTemp ? Severity.Medium : Severity.Low;
            string reason = inTemp
                ? "Deleted executable/archive referenced in Temp staging path"
                : "Deleted executable/archive referenced in Downloads staging path";

            RecordActivityHit(aggregated, new ActivityHit
            {
                Key = $"STAGING|{token}",
                DbPath = dbPath,
                DisplayLabel = baseName,
                TargetPath = token,
                MatchReason = reason,
                ActivityType = activityType,
                TimestampUtc = timestampUtc,
                Severity = severity,
                IsCheatMatch = false,
                IsMissingOnDisk = true,
                Count = 1
            });
            break;
        }
    }

    private static void RecordActivityHit(Dictionary<string, ActivityHit> aggregated, ActivityHit hit)
    {
        if (aggregated.TryGetValue(hit.Key, out ActivityHit? existing))
        {
            existing.Count++;
            if (hit.Severity > existing.Severity)
                existing.Severity = hit.Severity;
            if (hit.TimestampUtc.HasValue &&
                (!existing.TimestampUtc.HasValue || hit.TimestampUtc.Value > existing.TimestampUtc.Value))
            {
                existing.TimestampUtc = hit.TimestampUtc;
            }
        }
        else
        {
            aggregated[hit.Key] = hit;
        }
    }

    private static void AppendJsonStrings(string raw, StringBuilder sb, ref string? primaryPath)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        string trimmed = raw.Trim();
        if (trimmed[0] == '{' || trimmed[0] == '[')
        {
            try
            {
                using JsonDocument doc = JsonDocument.Parse(trimmed);
                CollectJsonElementStrings(doc.RootElement, sb, ref primaryPath);
                return;
            }
            catch (JsonException) { }
        }

        sb.Append(trimmed).Append('\n');
    }

    private static void CollectJsonElementStrings(JsonElement element, StringBuilder sb, ref string? primaryPath)
    {
        switch (element.ValueKind)
        {
            case JsonValueKind.String:
                string? s = element.GetString();
                if (!string.IsNullOrWhiteSpace(s))
                {
                    sb.Append(s).Append('\n');
                    if (primaryPath == null && IsLocalDrivePath(s) && IsExecutableOrArchive(s))
                        primaryPath = s;
                }
                break;
            case JsonValueKind.Object:
                foreach (JsonProperty prop in element.EnumerateObject())
                {
                    if (prop.Value.ValueKind == JsonValueKind.String)
                    {
                        string? val = prop.Value.GetString();
                        if (!string.IsNullOrWhiteSpace(val))
                        {
                            sb.Append(val).Append('\n');
                            if (primaryPath == null &&
                                (prop.Name.Equals("application", StringComparison.OrdinalIgnoreCase) ||
                                 prop.Name.Equals("packageId", StringComparison.OrdinalIgnoreCase) ||
                                 prop.Name.Equals("contentUri", StringComparison.OrdinalIgnoreCase)) &&
                                IsLocalDrivePath(val))
                            {
                                primaryPath = val;
                            }
                        }
                    }
                    else if (prop.Value.ValueKind == JsonValueKind.Object ||
                             prop.Value.ValueKind == JsonValueKind.Array)
                    {
                        CollectJsonElementStrings(prop.Value, sb, ref primaryPath);
                    }
                }
                break;
            case JsonValueKind.Array:
                foreach (JsonElement item in element.EnumerateArray())
                    CollectJsonElementStrings(item, sb, ref primaryPath);
                break;
        }
    }

    // -------------------------------------------------------------------------
    // 2. Windows Error Reporting (Report.wer)
    // -------------------------------------------------------------------------

    [SupportedOSPlatform("windows")]
    private static void ScanWerReports(List<FindingRecord> findings, List<string> limitations)
    {
        var roots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        if (!string.IsNullOrWhiteSpace(programData))
        {
            roots.Add(Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportArchive"));
            roots.Add(Path.Combine(programData, "Microsoft", "Windows", "WER", "ReportQueue"));
        }

        if (!string.IsNullOrWhiteSpace(localAppData))
        {
            roots.Add(Path.Combine(localAppData, "Microsoft", "Windows", "WER", "ReportArchive"));
            roots.Add(Path.Combine(localAppData, "Microsoft", "Windows", "WER", "ReportQueue"));
        }

        var candidates = new List<(string Path, DateTimeOffset LastWriteUtc)>();
        var enumOptions = new EnumerationOptions
        {
            IgnoreInaccessible = true,
            RecurseSubdirectories = true,
            MaxRecursionDepth = 2,
            AttributesToSkip = FileAttributes.ReparsePoint
        };

        bool anyRootExists = false;
        foreach (string root in roots)
        {
            if (!Directory.Exists(root)) continue;
            anyRootExists = true;
            try
            {
                foreach (string filePath in Directory.EnumerateFiles(root, "Report.wer", enumOptions))
                {
                    if (candidates.Count >= MaxWerCandidatesToEnumerate)
                        break;

                    try
                    {
                        DateTime writeUtc = File.GetLastWriteTimeUtc(filePath);
                        candidates.Add((filePath, new DateTimeOffset(writeUtc, TimeSpan.Zero)));
                    }
                    catch { }
                }
            }
            catch (UnauthorizedAccessException)
            {
                limitations.Add("Access denied to a Windows Error Reporting directory.");
            }
            catch { }

            if (candidates.Count >= MaxWerCandidatesToEnumerate)
                break;
        }

        if (!anyRootExists || candidates.Count == 0)
            return;

        var aggregated = new Dictionary<string, WerHit>(StringComparer.OrdinalIgnoreCase);

        foreach (var (werPath, lastWriteUtc) in candidates
            .OrderByDescending(c => c.LastWriteUtc)
            .Take(MaxWerFilesToParse))
        {
            string? topLines = ReadTopLinesShared(werPath, MaxWerLinesPerFile, MaxWerBytesPerFile);
            if (string.IsNullOrWhiteSpace(topLines))
                continue;

            var (appPath, faultModuleName, eventTimeUtc) = ParseReportWerText(topLines, lastWriteUtc);
            EvaluateWerEntry(werPath, appPath, faultModuleName, eventTimeUtc, aggregated);
        }

        foreach (var hit in aggregated.Values
            .OrderByDescending(h => h.Severity)
            .ThenByDescending(h => h.EventTimeUtc ?? DateTimeOffset.MinValue)
            .Take(MaxWerFindings))
        {
            string tsText = hit.EventTimeUtc.HasValue
                ? ForensicTimeFormatter.FormatIstDateTime(hit.EventTimeUtc.Value)
                : "Unavailable";

            string appLabel = SafeGetFileName(hit.AppPath) is { Length: > 0 } a ? a : "UnknownApp";
            string modLabel = SafeGetFileName(hit.FaultModuleName) is { Length: > 0 } m ? m : "UnknownModule";
            string countSuffix = hit.Count > 1 ? $" ({hit.Count} crash reports)" : string.Empty;

            string title = hit.Severity == Severity.High
                ? $"WER Crash Fault Module Alert: {modLabel} in {appLabel}"
                : $"WER Non-System Fault Module in Java: {modLabel} ({appLabel})";

            findings.Add(new FindingRecord
            {
                RuleId = "HIST-WER-FAULT-MODULE",
                DetectionName = title,
                FindingTitle = title,
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = hit.Severity == Severity.High ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                Severity = hit.Severity,
                EvidenceStrength = hit.Severity == Severity.High ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                Confidence = hit.Severity == Severity.High ? ConfidenceLevel.High : ConfidenceLevel.Medium,
                DetectionMethod = DetectionMethod.HistoricalArtifact,
                EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                EvidenceTierExplicitlySet = true,
                EvidenceBasis = "Windows Error Reporting metadata (Report.wer); no surviving module bytes or hash.",
                SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                ExecutionState = ExecutionEvidenceState.HistoricalExecution,
                SoftwareStateDescription = "Recorded as faulting module or crashing executable in a Windows Error Reporting crash log.",
                EvidenceSource = "WindowsErrorReporting:Report.wer",
                FilePath = hit.FaultModuleName ?? hit.AppPath ?? hit.WerPath,
                ObservedTimestamp = hit.EventTimeUtc,
                TimestampReliability = "Report.wer EventTime FILETIME (fallback: Report.wer LastWriteTimeUtc).",
                IsInScanWindow = false,
                EvidenceClusterId = "CLUSTER-HIST-WER-" + SanitizeClusterToken(modLabel),
                Interpretation = $"Windows Error Reporting recorded a crash involving AppPath='{hit.AppPath ?? "N/A"}' and FaultModuleName='{hit.FaultModuleName ?? "N/A"}' ({hit.MatchReason}){countSuffix}. Event time: {tsText}.",
                WhyItMatters = "Injected DLLs that crash inside javaw.exe leave persistent FaultModuleName entries in Report.wer archives even after the cheat binary self-destructs or is wiped from disk.",
                AlternativeLegitimateExplanations = hit.Severity == Severity.High
                    ? "A renamed legitimate plugin/library or crash inside a test utility placed in a temporary folder."
                    : "A legitimate third-party overlay (screen recorder, GPU utility, voice overlay), antivirus hook, or native mod dependency crashed inside javaw.exe.",
                WhatIsProven = $"Windows Error Reporting stored a crash report referencing '{appLabel}' and fault module '{modLabel}'.",
                WhatIsNotProven = "Does not verify module contents, cryptographic hash, malicious functionality, or activity during the inspected match.",
                Limitations = "Report.wer captures module name/path metadata at crash time only; the original module may no longer exist for byte verification.",
                RecommendedReview = "Check whether the module belongs to a verified overlay/driver and cross-reference crash timestamp with Minecraft logs and Prefetch/Amcache.",
                SupportingEvidencePayload = new
                {
                    WerReportPath = hit.WerPath,
                    hit.AppPath,
                    hit.FaultModuleName,
                    hit.MatchReason,
                    CrashCount = hit.Count,
                    EventTimeUtc = hit.EventTimeUtc
                }
            });
        }
    }

    private static void EvaluateWerEntry(
        string werPath,
        string? appPath,
        string? faultModuleName,
        DateTimeOffset? eventTimeUtc,
        Dictionary<string, WerHit> aggregated)
    {
        string appBase = SafeGetFileName(appPath);
        string modBase = SafeGetFileName(faultModuleName);

        bool isJavaApp =
            appBase.Equals("javaw.exe", StringComparison.OrdinalIgnoreCase) ||
            appBase.Equals("java.exe", StringComparison.OrdinalIgnoreCase);

        // Check cheat signature / high-specificity indicator first (even before benign DLL exclusions).
        CheatSignature? modSig = !string.IsNullOrEmpty(modBase) ? CheatDetectionDatabase.MatchFileName(modBase) : null;
        CheatSignature? appSig = !string.IsNullOrEmpty(appBase) ? CheatDetectionDatabase.MatchFileName(appBase) : null;

        string? modIndicator = !string.IsNullOrEmpty(faultModuleName)
            ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(faultModuleName)
            : null;
        string? appIndicator = !string.IsNullOrEmpty(appPath)
            ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(appPath)
            : null;

        bool modInStaging = !string.IsNullOrEmpty(faultModuleName) &&
            (IsTempStagingPath(faultModuleName) || IsDownloadsStagingPath(faultModuleName));
        bool appInStaging = !string.IsNullOrEmpty(appPath) &&
            (IsTempStagingPath(appPath) || IsDownloadsStagingPath(appPath));

        Severity? severity = null;
        string? reason = null;

        if (modSig != null)
        {
            severity = Severity.High;
            reason = $"Fault module matches known cheat signature ({modSig.Name})";
        }
        else if (appSig != null)
        {
            severity = Severity.High;
            reason = $"Crashing application matches known cheat signature ({appSig.Name})";
        }
        else if (modIndicator != null)
        {
            severity = Severity.High;
            reason = $"Fault module matches high-specificity cheat indicator ({modIndicator})";
        }
        else if (appIndicator != null)
        {
            severity = Severity.High;
            reason = $"Crashing application matches high-specificity cheat indicator ({appIndicator})";
        }
        else if (isJavaApp && modInStaging)
        {
            severity = Severity.High;
            reason = "Fault module inside javaw.exe/java.exe loaded from Temp or Downloads staging path";
        }
        else if (appInStaging && !isJavaApp && !IsBenignInstallerName(appBase.ToLowerInvariant()))
        {
            // Skip ordinary non-Java staging crashes unless cheat-matched to avoid false positives.
            return;
        }
        else if (isJavaApp && !string.IsNullOrEmpty(modBase))
        {
            if (modBase.Equals("unknown", StringComparison.OrdinalIgnoreCase) ||
                modBase.StartsWith("StackHash_", StringComparison.OrdinalIgnoreCase) ||
                IsBenignJavaFaultModule(modBase))
            {
                return;
            }

            if (!modBase.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                return;

            severity = Severity.Medium;
            reason = "Unknown non-system DLL fault module recorded inside javaw.exe/java.exe crash";
        }

        if (!severity.HasValue || reason == null)
            return;

        string key = $"{appBase}|{modBase}|{severity.Value}";
        if (aggregated.TryGetValue(key, out WerHit? existing))
        {
            existing.Count++;
            if (eventTimeUtc.HasValue &&
                (!existing.EventTimeUtc.HasValue || eventTimeUtc.Value > existing.EventTimeUtc.Value))
            {
                existing.EventTimeUtc = eventTimeUtc;
            }
        }
        else
        {
            aggregated[key] = new WerHit
            {
                WerPath = werPath,
                AppPath = appPath,
                FaultModuleName = faultModuleName,
                EventTimeUtc = eventTimeUtc,
                Severity = severity.Value,
                MatchReason = reason,
                Count = 1
            };
        }
    }

    private static bool IsBenignJavaFaultModule(string moduleFileName)
    {
        if (BenignJavaFaultModules.Contains(moduleFileName))
            return true;

        string lower = moduleFileName.ToLowerInvariant();
        if (lower.StartsWith("ig", StringComparison.Ordinal) && lower.EndsWith("64.dll", StringComparison.Ordinal))
            return true;

        if (lower.StartsWith("lwjgl", StringComparison.Ordinal) && lower.EndsWith(".dll", StringComparison.Ordinal))
            return true;

        return false;
    }

    private static bool TryParseWerFileTime(string raw, out DateTimeOffset utcTime)
    {
        utcTime = default;
        if (!long.TryParse(raw, NumberStyles.Integer, CultureInfo.InvariantCulture, out long ft))
            return false;

        if (ft < MinPlausibleFileTime || ft > MaxPlausibleFileTime)
            return false;

        try
        {
            utcTime = DateTimeOffset.FromFileTime(ft).ToUniversalTime();
            return true;
        }
        catch
        {
            return false;
        }
    }

    // -------------------------------------------------------------------------
    // 3. Bounded Windows Search Index (Windows.db / Windows.edb)
    // -------------------------------------------------------------------------

    [SupportedOSPlatform("windows")]
    private static void ScanWindowsSearchIndex(List<FindingRecord> findings, List<string> limitations)
    {
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        if (string.IsNullOrWhiteSpace(programData))
            return;

        string searchDir = Path.Combine(programData, "Microsoft", "Search", "Data", "Applications", "Windows");
        var candidates = new (string Path, string IndexType)[]
        {
            (Path.Combine(searchDir, "Windows.db"), "Win11 SQLite (Windows.db)"),
            (Path.Combine(searchDir, "Windows.edb"), "Win10 ESE (Windows.edb)")
        };

        bool foundAny = false;
        foreach (var (indexPath, indexType) in candidates)
        {
            bool exists;
            try { exists = File.Exists(indexPath); }
            catch { continue; }
            if (!exists) continue;

            foundAny = true;
            ScanSingleSearchIndexFile(indexPath, indexType, findings, limitations);
        }

        if (!foundAny)
        {
            limitations.Add("Windows Search Index database (Windows.db / Windows.edb) was not found or inaccessible.");
        }
    }

    [SupportedOSPlatform("windows")]
    private static void ScanSingleSearchIndexFile(
        string indexPath,
        string indexType,
        List<FindingRecord> findings,
        List<string> limitations)
    {
        var sw = Stopwatch.StartNew();
        var seenIndicators = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long bytesScanned = 0;

        try
        {
            using var fs = new FileStream(indexPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (!fs.CanSeek)
            {
                limitations.Add($"Skipped non-seekable Windows Search Index ({indexType}).");
                return;
            }

            long fileLength = fs.Length;
            if (fileLength <= 0)
                return;

            long startOffset = Math.Max(0, fileLength - MaxSearchIndexBytes);
            long remaining = fileLength - startOffset;
            fs.Seek(startOffset, SeekOrigin.Begin);

            CompiledSearchPattern[] patterns = CompiledSearchPatterns.Value;
            byte[][] selfMarkers = CompiledSelfMarkerBytes.Value;

            int maxPatternBytes = patterns.Length > 0
                ? patterns.Max(p => p.Utf16LeLower.Length)
                : 128;
            int carryCapacity = Math.Clamp(maxPatternBytes, 128, 256);

            byte[] rawBuf = new byte[carryCapacity + SearchIndexChunkBytes];
            byte[] lowerBuf = new byte[rawBuf.Length];
            int carryLen = 0;
            long chunkBaseOffset = startOffset;

            while (remaining > 0 && seenIndicators.Count < MaxSearchIndexFindings)
            {
                if (sw.Elapsed >= SearchIndexTimeBudget)
                {
                    limitations.Add($"Windows Search Index scan hit {SearchIndexTimeBudget.TotalSeconds:0.0}s budget after {bytesScanned / 1024} KB ({indexType}).");
                    break;
                }

                int toRead = (int)Math.Min(SearchIndexChunkBytes, remaining);
                int read = fs.Read(rawBuf, carryLen, toRead);
                if (read <= 0)
                    break;

                int totalLen = carryLen + read;
                remaining -= read;
                bytesScanned += read;

                FoldAsciiLowercase(rawBuf, lowerBuf, totalLen);
                ReadOnlySpan<byte> lowerSpan = lowerBuf.AsSpan(0, totalLen);

                for (int p = 0; p < patterns.Length && seenIndicators.Count < MaxSearchIndexFindings; p++)
                {
                    if (sw.Elapsed >= SearchIndexTimeBudget)
                        break;

                    CompiledSearchPattern pat = patterns[p];
                    if (seenIndicators.Contains(pat.Indicator))
                        continue;

                    int hitIdx = FindNonSelfHit(lowerSpan, pat.AsciiLower, selfMarkers);
                    string encodingLabel = "ASCII";

                    if (hitIdx < 0)
                    {
                        hitIdx = FindNonSelfHit(lowerSpan, pat.Utf16LeLower, selfMarkers);
                        encodingLabel = "UTF-16LE";
                    }

                    if (hitIdx < 0)
                        continue;

                    seenIndicators.Add(pat.Indicator);
                    long fileOffset = chunkBaseOffset + hitIdx;
                    Severity severity = ClassifySearchIndexSeverity(pat.Indicator);

                    findings.Add(new FindingRecord
                    {
                        RuleId = "HIST-SEARCHINDEX-HIT",
                        DetectionName = $"Windows Search Index Hit: {pat.Indicator}",
                        FindingTitle = $"Windows Search Index Hit: {pat.Indicator}",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = severity == Severity.High ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                        Severity = severity,
                        EvidenceStrength = severity == Severity.High ? EvidenceStrength.Moderate : EvidenceStrength.Weak,
                        Confidence = ConfidenceLevel.Low,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceTier = EvidenceTier.UnverifiedHistoricalLead,
                        EvidenceTierExplicitlySet = true,
                        EvidenceBasis = $"Bounded read-only keyword match in {indexType} ({bytesScanned / 1024} KB tail scan); no file bytes or hash.",
                        SoftwareState = SoftwareEvidenceState.SoftwarePresent,
                        ExecutionState = ExecutionEvidenceState.FilePresent,
                        SoftwareStateDescription = "String token survived inside the Windows Search Index database tail.",
                        EvidenceSource = $"WindowsSearchIndex:{Path.GetFileName(indexPath)}",
                        FilePath = indexPath,
                        ObservedTimestamp = null,
                        TimestampReliability = "Search Index tail byte scan does not preserve per-token event timestamps.",
                        IsInScanWindow = false,
                        EvidenceClusterId = "CLUSTER-HIST-SEARCHIDX-" + SanitizeClusterToken(pat.Indicator),
                        Interpretation = $"Bounded read-only scan of {indexType} matched high-specificity indicator '{pat.Indicator}' ({encodingLabel}) at byte offset 0x{fileOffset:X} (scanned {bytesScanned / 1024} KB of {fileLength / 1024} KB within {sw.Elapsed.TotalMilliseconds:0} ms). Surrounding raw index text is intentionally omitted for privacy.",
                        WhyItMatters = "Windows Search Index can retain previously indexed filenames, URLs, or text fragments even after a cheat file is deleted or moved.",
                        AlternativeLegitimateExplanations = "Token may originate from a deleted Discord/browser cache, documentation, modpack discussion, or unrelated indexed text file containing the keyword.",
                        WhatIsProven = $"The literal {encodingLabel} byte sequence for '{pat.Indicator}' exists inside the scanned tail of {Path.GetFileName(indexPath)}.",
                        WhatIsNotProven = "Does not prove that cheat software was downloaded, executed, injected into Minecraft, or used during the inspected match.",
                        Limitations = $"Only the last {MaxSearchIndexBytes / (1024 * 1024)} MB of {indexType} was scanned under a {SearchIndexTimeBudget.TotalSeconds:0.0}s budget; no per-hit timestamp or file hash is available.",
                        RecommendedReview = "Correlate with USN Journal, Prefetch, Amcache, Recycle Bin, and browser download history (if consented).",
                        SupportingEvidencePayload = new
                        {
                            IndexType = indexType,
                            Indicator = pat.Indicator,
                            Encoding = encodingLabel,
                            ByteOffset = fileOffset,
                            BytesScanned = bytesScanned,
                            IndexSizeBytes = fileLength,
                            ElapsedMs = Math.Round(sw.Elapsed.TotalMilliseconds, 1)
                        }
                    });
                }

                // Preserve overlap tail in memory without re-reading disk bytes.
                int nextCarry = Math.Min(carryCapacity, totalLen);
                int srcStart = totalLen - nextCarry;
                Buffer.BlockCopy(rawBuf, srcStart, rawBuf, 0, nextCarry);
                chunkBaseOffset += srcStart;
                carryLen = nextCarry;
            }
        }
        catch (UnauthorizedAccessException)
        {
            limitations.Add($"Access denied to Windows Search Index ({indexType}); requires elevated privileges or read ACL.");
        }
        catch (SecurityException)
        {
            limitations.Add($"Security policy denied access to Windows Search Index ({indexType}).");
        }
        catch (IOException)
        {
            limitations.Add($"Windows Search Index ({indexType}) is locked exclusively by SearchIndexer and was skipped read-only.");
        }
        catch (Exception ex)
        {
            limitations.Add($"Windows Search Index ({indexType}) scan skipped ({ex.GetType().Name}).");
        }
    }

    private static Severity ClassifySearchIndexSeverity(string indicator)
    {
        if (CheatDetectionDatabase.MatchFileName(indicator) != null ||
            CheatDetectionDatabase.MatchClassOrPackage(indicator) != null ||
            CheatDetectionDatabase.IsKnownCheatDomain(indicator, out _))
        {
            return Severity.High;
        }

        string compact = indicator.Replace(" ", string.Empty).Replace("_", string.Empty).Replace("-", string.Empty);
        foreach (var sig in CheatDetectionDatabase.Signatures)
        {
            foreach (string alias in sig.Aliases)
            {
                string aliasCompact = alias.Replace(" ", string.Empty).Replace("_", string.Empty).Replace("-", string.Empty);
                if (aliasCompact.Length >= 6 &&
                    compact.Contains(aliasCompact, StringComparison.OrdinalIgnoreCase))
                {
                    return Severity.High;
                }
            }
        }

        if (indicator.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
            indicator.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
            indicator.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
        {
            return Severity.High;
        }

        return Severity.Medium;
    }

    private static CompiledSearchPattern[] BuildSearchPatterns()
    {
        var list = new List<CompiledSearchPattern>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string raw in CheatDetectionDatabase.HighSpecificityMemoryIndicators)
        {
            if (string.IsNullOrWhiteSpace(raw) || raw.Length < 6)
                continue;

            string lower = raw.ToLowerInvariant();
            if (!seen.Add(lower))
                continue;

            list.Add(new CompiledSearchPattern(
                raw,
                Encoding.ASCII.GetBytes(lower),
                Encoding.Unicode.GetBytes(lower)));
        }

        return list.ToArray();
    }

    private static byte[][] BuildSelfMarkerBytes()
    {
        var list = new List<byte[]>(SearchSelfToolMarkers.Length * 2);
        foreach (string marker in SearchSelfToolMarkers)
        {
            list.Add(Encoding.ASCII.GetBytes(marker));
            list.Add(Encoding.Unicode.GetBytes(marker));
        }
        return list.ToArray();
    }

    private static void FoldAsciiLowercase(byte[] source, byte[] destination, int length)
    {
        for (int i = 0; i < length; i++)
        {
            byte b = source[i];
            destination[i] = (b >= (byte)'A' && b <= (byte)'Z') ? (byte)(b + 32) : b;
        }
    }

    private static int FindNonSelfHit(ReadOnlySpan<byte> lowerBuffer, byte[] pattern, byte[][] markers)
    {
        const int maxChecks = 8;
        int offset = 0;

        for (int attempt = 0; attempt < maxChecks && offset <= lowerBuffer.Length - pattern.Length; attempt++)
        {
            int rel = lowerBuffer.Slice(offset).IndexOf(pattern);
            if (rel < 0)
                return -1;

            int abs = offset + rel;
            if (!IsSelfToolContext(lowerBuffer, abs, pattern.Length, markers))
                return abs;

            offset = abs + pattern.Length;
        }

        return -1;
    }

    private static bool IsSelfToolContext(ReadOnlySpan<byte> lowerBuffer, int hitIndex, int matchLength, byte[][] markers)
    {
        int start = Math.Max(0, hitIndex - 128);
        int end = Math.Min(lowerBuffer.Length, hitIndex + matchLength + 128);
        ReadOnlySpan<byte> window = lowerBuffer.Slice(start, end - start);

        for (int i = 0; i < markers.Length; i++)
        {
            if (window.IndexOf(markers[i]) >= 0)
                return true;
        }

        return false;
    }

    // -------------------------------------------------------------------------
    // Shared Helpers
    // -------------------------------------------------------------------------

    private static bool CopyFileReadOnlyShared(string srcPath, string dstPath, long maxBytes)
    {
        if (!File.Exists(srcPath))
            return false;

        try
        {
            using var src = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (src.Length > maxBytes)
                return false;

            using var dst = new FileStream(dstPath, FileMode.Create, FileAccess.Write, FileShare.None);
            src.CopyTo(dst);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string? ReadTopLinesShared(string path, int maxLines, int maxBytes)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

            var sb = new StringBuilder(4096);
            for (int i = 0; i < maxLines && sb.Length < maxBytes; i++)
            {
                string? line = reader.ReadLine();
                if (line == null) break;

                int remaining = maxBytes - sb.Length;
                if (line.Length > remaining)
                    line = line[..remaining];

                sb.AppendLine(line);
            }

            return sb.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static string ReadSqliteText(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
            return string.Empty;

        object value = reader.GetValue(ordinal);
        return value switch
        {
            string s => s,
            byte[] bytes => Encoding.UTF8.GetString(bytes),
            _ => Convert.ToString(value, CultureInfo.InvariantCulture) ?? string.Empty
        };
    }

    private static long ReadSqliteInt64(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal))
            return 0;

        try
        {
            object value = reader.GetValue(ordinal);
            return value switch
            {
                long l => l,
                int i => i,
                double d => (long)d,
                string s when long.TryParse(s, NumberStyles.Integer, CultureInfo.InvariantCulture, out long parsed) => parsed,
                _ => 0
            };
        }
        catch
        {
            return 0;
        }
    }

    private static DateTimeOffset? ParseUnixSecondsSafe(long unixSeconds)
    {
        long maxUnix = DateTimeOffset.UtcNow.AddDays(2).ToUnixTimeSeconds();
        if (unixSeconds < MinPlausibleUnixSeconds || unixSeconds > maxUnix)
            return null;

        try
        {
            return DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
        }
        catch
        {
            return null;
        }
    }

    private static bool IsLocalDrivePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || path.Length < 3)
            return false;

        char drive = path[0];
        return ((drive >= 'A' && drive <= 'Z') || (drive >= 'a' && drive <= 'z')) &&
               path[1] == ':' &&
               (path[2] == '\\' || path[2] == '/');
    }

    private static bool SafeFileExists(string path)
    {
        try
        {
            return File.Exists(path);
        }
        catch
        {
            return false;
        }
    }

    private static string SafeGetFileName(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
            return string.Empty;

        string trimmed = path.Trim().Trim('"', '\'');
        int lastSep = trimmed.LastIndexOfAny(new[] { '\\', '/' });
        return lastSep >= 0 && lastSep < trimmed.Length - 1
            ? trimmed[(lastSep + 1)..]
            : trimmed;
    }

    private static bool IsExecutableOrArchive(string path)
    {
        return path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
               path.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
               path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsTempStagingPath(string path)
    {
        string normalized = path.Replace('/', '\\').ToLowerInvariant();
        return normalized.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) ||
               normalized.Contains(@"\windows\temp\", StringComparison.Ordinal) ||
               normalized.Contains(@"\temp\", StringComparison.Ordinal);
    }

    private static bool IsDownloadsStagingPath(string path)
    {
        string normalized = path.Replace('/', '\\').ToLowerInvariant();
        return normalized.Contains(@"\downloads\", StringComparison.Ordinal);
    }

    private static bool IsBenignInstallerName(string lowerFileName)
    {
        for (int i = 0; i < BenignInstallerTokens.Length; i++)
        {
            if (lowerFileName.Contains(BenignInstallerTokens[i], StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private static string SanitizeClusterToken(string input)
    {
        if (string.IsNullOrWhiteSpace(input)) return "UNKNOWN";
        var sb = new StringBuilder(Math.Min(input.Length, 32));
        for (int i = 0; i < input.Length && sb.Length < 32; i++)
        {
            char c = input[i];
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_')
                sb.Append(char.ToUpperInvariant(c));
        }
        return sb.Length > 0 ? sb.ToString() : "UNKNOWN";
    }

    private sealed class ActivityHit
    {
        public string Key { get; set; } = string.Empty;
        public string DbPath { get; set; } = string.Empty;
        public string DisplayLabel { get; set; } = string.Empty;
        public string? TargetPath { get; set; }
        public string MatchReason { get; set; } = string.Empty;
        public int ActivityType { get; set; }
        public DateTimeOffset? TimestampUtc { get; set; }
        public Severity Severity { get; set; }
        public bool IsCheatMatch { get; set; }
        public bool IsMissingOnDisk { get; set; }
        public int Count { get; set; }
    }

    private sealed class WerHit
    {
        public string WerPath { get; set; } = string.Empty;
        public string? AppPath { get; set; }
        public string? FaultModuleName { get; set; }
        public DateTimeOffset? EventTimeUtc { get; set; }
        public Severity Severity { get; set; }
        public string MatchReason { get; set; } = string.Empty;
        public int Count { get; set; }
    }

    private sealed class CompiledSearchPattern
    {
        public string Indicator { get; }
        public byte[] AsciiLower { get; }
        public byte[] Utf16LeLower { get; }

        public CompiledSearchPattern(string indicator, byte[] asciiLower, byte[] utf16LeLower)
        {
            Indicator = indicator;
            AsciiLower = asciiLower;
            Utf16LeLower = utf16LeLower;
        }
    }
}
