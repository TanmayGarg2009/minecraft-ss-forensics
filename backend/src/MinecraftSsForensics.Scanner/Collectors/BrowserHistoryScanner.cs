using System;
using System.Collections.Generic;
using System.IO;
using Microsoft.Data.Sqlite;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Strictly scoped, privacy-compliant Chromium browser history auditor.
/// Operates ONLY when explicit consent for sensitive browser auditing is granted.
/// Uses a read-only SQLite parser to query specific known Minecraft cheat distribution domains.
/// NEVER fabricates visit timestamps; parses authentic Chromium WebKit timestamps.
/// Safely copies SQLite databases and WAL files to prevent locking conflicts.
/// </summary>
public class BrowserHistoryScanner
{
    // Epoch for Chromium WebKit timestamps: January 1, 1601 UTC (Windows FILETIME epoch)
    private static readonly DateTimeOffset WebKitEpoch = new(1601, 1, 1, 0, 0, 0, TimeSpan.Zero);

    public List<BrowserHistoryItem> ScanBrowserArtifacts(bool isExplicitlyConsented, out List<FindingRecord> findings, out DiagnosticCheckItem diagnostic)
    {
        var items = new List<BrowserHistoryItem>();
        findings = new List<FindingRecord>();

        if (!isExplicitlyConsented)
        {
            diagnostic = new DiagnosticCheckItem
            {
                CheckId = "CHK-BROWSER-HISTORY",
                CheckName = "Browser History Audit (Cheat Domains)",
                Source = "BrowserHistoryView",
                Status = CheckStatus.SKIPPED,
                Reason = "Browser history auditing was not selected in the player's consent scope (Sensitive category)."
            };
            return items;
        }

        diagnostic = new DiagnosticCheckItem
        {
            CheckId = "CHK-BROWSER-HISTORY",
            CheckName = "Browser History Audit (Cheat Domains)",
            Source = "BrowserHistoryView",
            Status = CheckStatus.PASSED,
            Reason = "Audited local browser history using read-only SQLite parser for known Minecraft cheat distribution domains."
        };

        var targets = new List<(string BrowserName, string HistoryPath, bool IsFirefox)>();
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);

        AddChromiumProfiles(targets, "Google Chrome", Path.Combine(localAppData, @"Google\Chrome\User Data"));
        AddChromiumProfiles(targets, "Microsoft Edge", Path.Combine(localAppData, @"Microsoft\Edge\User Data"));
        AddChromiumProfiles(targets, "Brave Browser", Path.Combine(localAppData, @"BraveSoftware\Brave-Browser\User Data"));
        AddChromiumProfiles(targets, "Vivaldi", Path.Combine(localAppData, @"Vivaldi\User Data"));
        targets.Add(("Opera", Path.Combine(appData, @"Opera Software\Opera Stable\History"), false));
        targets.Add(("Opera GX", Path.Combine(appData, @"Opera Software\Opera GX Stable\History"), false));

        string firefoxProfiles = Path.Combine(appData, @"Mozilla\Firefox\Profiles");
        if (Directory.Exists(firefoxProfiles))
        {
            try
            {
                foreach (var profDir in Directory.EnumerateDirectories(firefoxProfiles).Take(10))
                {
                    string places = Path.Combine(profDir, "places.sqlite");
                    if (File.Exists(places))
                        targets.Add(($"Mozilla Firefox ({Path.GetFileName(profDir)})", places, true));
                }
            }
            catch { }
        }

        int auditedCount = 0;
        int failedCount = 0;

        foreach (var (browser, path, isFirefox) in targets.DistinctBy(t => t.HistoryPath, StringComparer.OrdinalIgnoreCase))
        {
            if (File.Exists(path))
            {
                auditedCount++;
                bool success = isFirefox
                    ? QueryFirefoxSqlite(browser, path, items, findings, out _)
                    : QueryChromiumSqlite(browser, path, items, findings, out _);
                if (!success)
                {
                    failedCount++;
                }
            }
        }

        if (auditedCount == 0)
        {
            diagnostic.Status = CheckStatus.SKIPPED;
            diagnostic.Reason = "No standard Chromium or Firefox browser history databases were discovered on this user profile.";
        }
        else if (failedCount == auditedCount)
        {
            diagnostic.Status = CheckStatus.ERROR;
            diagnostic.Reason = "All discovered browser history databases could not be read or opened via SQLite.";
        }

        return items;
    }

    private static void AddChromiumProfiles(
        List<(string BrowserName, string HistoryPath, bool IsFirefox)> targets,
        string browserName,
        string userDataRoot)
    {
        if (string.IsNullOrWhiteSpace(userDataRoot) || !Directory.Exists(userDataRoot))
            return;

        try
        {
            foreach (var subDir in Directory.EnumerateDirectories(userDataRoot).Take(20))
            {
                string dirName = Path.GetFileName(subDir);
                if (!dirName.Equals("Default", StringComparison.OrdinalIgnoreCase) &&
                    !dirName.StartsWith("Profile ", StringComparison.OrdinalIgnoreCase) &&
                    !dirName.Equals("Guest Profile", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                string histPath = Path.Combine(subDir, "History");
                if (File.Exists(histPath))
                {
                    string label = dirName.Equals("Default", StringComparison.OrdinalIgnoreCase)
                        ? browserName
                        : $"{browserName} ({dirName})";
                    targets.Add((label, histPath, false));
                }
            }
        }
        catch { }
    }

    /// <summary>
    /// Safely copies Firefox places.sqlite (plus -wal/-shm) and queries moz_places for known cheat domains.
    /// </summary>
    public bool QueryFirefoxSqlite(string browserName, string placesFilePath, List<BrowserHistoryItem> items, List<FindingRecord> findings, out string errorNote)
    {
        errorNote = string.Empty;
        if (!File.Exists(placesFilePath)) return true;

        string tempDir = Path.Combine(Path.GetTempPath(), $"ss_ffhist_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string tempDb = Path.Combine(tempDir, "places.sqlite");
            CopyFileShared(placesFilePath, tempDb);
            CopyFileShared(placesFilePath + "-wal", tempDb + "-wal");
            CopyFileShared(placesFilePath + "-shm", tempDb + "-shm");

            string connString = new SqliteConnectionStringBuilder
            {
                DataSource = tempDb,
                Mode = SqliteOpenMode.ReadOnly
            }.ToString();

            using var conn = new SqliteConnection(connString);
            conn.Open();

            var domainList = new List<string>(CheatDetectionDatabase.KnownCheatDomains);
            if (domainList.Count == 0) return true;

            var whereClauses = new List<string>();
            using var cmd = conn.CreateCommand();
            for (int i = 0; i < domainList.Count; i++)
            {
                string paramName = $"@d{i}";
                whereClauses.Add($"url LIKE {paramName}");
                cmd.Parameters.AddWithValue(paramName, $"%{domainList[i]}%");
            }

            cmd.CommandText = $"SELECT url, title, visit_count, last_visit_date FROM moz_places WHERE {string.Join(" OR ", whereClauses)}";

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string rawUrl = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
                int visitCount = reader.IsDBNull(2) ? 1 : reader.GetInt32(2);
                long prTimeUs = reader.IsDBNull(3) ? 0 : reader.GetInt64(3);
                DateTimeOffset? visitTime = prTimeUs > 0
                    ? DateTimeOffset.FromUnixTimeMilliseconds(prTimeUs / 1000)
                    : null;

                string matchedDomain = domainList.FirstOrDefault(d => rawUrl.Contains(d, StringComparison.OrdinalIgnoreCase)) ?? string.Empty;
                if (string.IsNullOrEmpty(matchedDomain)) continue;

                items.Add(new BrowserHistoryItem
                {
                    BrowserName = browserName,
                    Domain = matchedDomain,
                    MatchedCheatCategory = "Known Cheat Distribution / Resource Portal",
                    VisitTime = visitTime ?? DateTimeOffset.MinValue,
                    VisitCount = visitCount
                });

                findings.Add(new FindingRecord
                {
                    RuleId = "BROWSER-CHEAT-SITE-VISIT",
                    DetectionName = $"Browser History Match: {matchedDomain}",
                    FindingTitle = $"Browser History Match: {matchedDomain}",
                    Category = FindingCategory.BrowserHistory,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = visitTime.HasValue ? ConfidenceLevel.High : ConfidenceLevel.Medium,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = $"Browser History ({browserName})",
                    ObservedTimestamp = visitTime,
                    IsInScanWindow = false,
                    EvidenceClusterId = "CLUSTER-WEB-" + matchedDomain.ToLowerInvariant(),
                    Interpretation = $"Discovered visit to known cheat domain '{matchedDomain}' in {browserName} history." + (visitTime.HasValue ? $" Recorded visit time: {ForensicTimeFormatter.FormatIstDateTime(visitTime.Value)}." : ""),
                    WhatIsProven = $"A URL containing '{matchedDomain}' was visited in {browserName} on this user profile.",
                    WhatIsNotProven = "Does not prove that cheat software was downloaded, executed, or active during a Minecraft session.",
                    AlternativeLegitimateExplanations = "Player followed a link from a video, guide, or forum discussion without downloading software.",
                    Limitations = "Web navigation record. Does not prove software download or execution.",
                    RecommendedReview = "Check Downloads folder and execution history for software obtained around this timestamp."
                });
            }

            return true;
        }
        catch (Exception ex)
        {
            errorNote = ex.Message;
            return false;
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private static void CopyFileShared(string srcPath, string dstPath)
    {
        if (!File.Exists(srcPath)) return;
        try
        {
            using var src = new FileStream(srcPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var dst = new FileStream(dstPath, FileMode.Create, FileAccess.Write);
            src.CopyTo(dst);
        }
        catch { /* Best-effort SQLite/WAL snapshot */ }
    }

    /// <summary>
    /// Safely copies the SQLite database and WAL files, then queries the urls table using parameterized SQL.
    /// </summary>
    public bool QueryChromiumSqlite(string browserName, string historyFilePath, List<BrowserHistoryItem> items, List<FindingRecord> findings, out string errorNote)
    {
        errorNote = string.Empty;
        if (!File.Exists(historyFilePath)) return true;

        string tempDir = Path.Combine(Path.GetTempPath(), $"ss_hist_{Guid.NewGuid():N}");

        try
        {
            Directory.CreateDirectory(tempDir);
            string tempDb = Path.Combine(tempDir, "History");
            string tempWal = Path.Combine(tempDir, "History-wal");
            string tempShm = Path.Combine(tempDir, "History-shm");

            string srcWal = historyFilePath + "-wal";
            string srcShm = historyFilePath + "-shm";

            // Safe copy of main database with shared read/write
            using (var src = new FileStream(historyFilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            using (var dst = new FileStream(tempDb, FileMode.Create, FileAccess.Write))
            {
                src.CopyTo(dst);
            }

            // Copy WAL file if it exists to preserve recent transactions
            if (File.Exists(srcWal))
            {
                try
                {
                    using var src = new FileStream(srcWal, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var dst = new FileStream(tempWal, FileMode.Create, FileAccess.Write);
                    src.CopyTo(dst);
                }
                catch { /* Non-fatal WAL copy failure */ }
            }

            if (File.Exists(srcShm))
            {
                try
                {
                    using var src = new FileStream(srcShm, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                    using var dst = new FileStream(tempShm, FileMode.Create, FileAccess.Write);
                    src.CopyTo(dst);
                }
                catch { /* Non-fatal */ }
            }

            // Open read-only SQLite connection
            string connString = new SqliteConnectionStringBuilder
            {
                DataSource = tempDb,
                Mode = SqliteOpenMode.ReadOnly
            }.ToString();

            using var conn = new SqliteConnection(connString);
            conn.Open();

            // Construct parameterized query for known cheat domains
            var domainList = new List<string>(CheatDetectionDatabase.KnownCheatDomains);
            if (domainList.Count == 0) return true;

            var whereClauses = new List<string>();
            using var cmd = conn.CreateCommand();

            for (int i = 0; i < domainList.Count; i++)
            {
                string paramName = $"@d{i}";
                whereClauses.Add($"url LIKE {paramName}");
                cmd.Parameters.AddWithValue(paramName, $"%{domainList[i]}%");
            }

            cmd.CommandText = $"SELECT url, title, visit_count, last_visit_time FROM urls WHERE {string.Join(" OR ", whereClauses)}";

            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string rawUrl = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
                string title = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                int visitCount = reader.IsDBNull(2) ? 1 : reader.GetInt32(2);
                long rawTimeMicroseconds = reader.IsDBNull(3) ? 0 : reader.GetInt64(3);

                DateTimeOffset? authenticVisitTime = ParseWebKitTimestamp(rawTimeMicroseconds);

                // Identify matched cheat domain
                string matchedDomain = string.Empty;
                foreach (var d in domainList)
                {
                    if (rawUrl.Contains(d, StringComparison.OrdinalIgnoreCase))
                    {
                        matchedDomain = d;
                        break;
                    }
                }

                if (string.IsNullOrEmpty(matchedDomain)) continue;

                // Sanitize URL to protect privacy: remove personal query parameters
                string sanitizedUrl = SanitizeUrl(rawUrl);

                var item = new BrowserHistoryItem
                {
                    BrowserName = browserName,
                    Domain = matchedDomain,
                    MatchedCheatCategory = "Known Cheat Distribution / Resource Portal",
                    VisitTime = authenticVisitTime ?? DateTimeOffset.MinValue,
                    VisitCount = visitCount
                };
                items.Add(item);

                findings.Add(new FindingRecord
                {
                    RuleId = "BROWSER-CHEAT-SITE-VISIT",
                    DetectionName = $"Browser History Match: {matchedDomain}",
                    FindingTitle = $"Browser History Match: {matchedDomain}",
                    Category = FindingCategory.BrowserHistory,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.Suspicious,
                    Severity = Severity.Low,
                    EvidenceStrength = EvidenceStrength.Moderate,
                    Confidence = authenticVisitTime.HasValue ? ConfidenceLevel.High : ConfidenceLevel.Medium,
                    DetectionMethod = DetectionMethod.HistoricalArtifact,
                    EvidenceSource = $"Browser History ({browserName})",
                    ObservedTimestamp = authenticVisitTime,
                    IsInScanWindow = false,
                    EvidenceClusterId = "CLUSTER-WEB-" + matchedDomain.ToLowerInvariant(),
                    Interpretation = $"Discovered visit to known cheat domain '{matchedDomain}' in {browserName} history database." + (authenticVisitTime.HasValue ? $" Recorded visit time: {ForensicTimeFormatter.FormatIstDateTime(authenticVisitTime.Value)}." : ""),
                    TechnicalExplanation = $"Discovered visit to known cheat domain '{matchedDomain}' in {browserName} history database. " +
                        (authenticVisitTime.HasValue ? $"Authentic recorded visit time: {ForensicTimeFormatter.FormatIstDateTime(authenticVisitTime.Value)}." : "Timestamp unrecorded."),
                    WhyItMatters = "Indicates that the player navigated to or researched known cheat client websites.",
                    AlternativeLegitimateExplanations = "Player may have followed a link from a news article, YouTube video, or forum discussion without downloading cheat software.",
                    WhatIsProven = $"A URL containing '{matchedDomain}' was visited in {browserName} on this user profile.",
                    WhatIsNotProven = "Does not prove that cheat software was downloaded, executed, or active during a Minecraft session.",
                    Limitations = "Web navigation record. Does not prove software download or execution.",
                    RecommendedReview = "Check Downloads folder and execution history for software downloaded around this timestamp.",
                    EvidenceStrengtheningFinding = "Discovered cheat executable in Downloads/Desktop or Prefetch/BAM execution record.",
                    EvidenceWeakeningFinding = "No executable, JAR, or memory artifacts matching the cheat were found on the machine."
                });
            }

            // Also inspect Chromium downloads table (survives when browsing urls history is partially cleared)
            try
            {
                using var dlCmd = conn.CreateCommand();
                dlCmd.CommandText = "SELECT target_path, current_path, tab_url, start_time FROM downloads ORDER BY start_time DESC LIMIT 300";
                using var dlReader = dlCmd.ExecuteReader();
                while (dlReader.Read())
                {
                    string targetPath = dlReader.IsDBNull(0) ? string.Empty : dlReader.GetString(0);
                    string currentPath = dlReader.IsDBNull(1) ? string.Empty : dlReader.GetString(1);
                    string tabUrl = dlReader.IsDBNull(2) ? string.Empty : dlReader.GetString(2);
                    long startTimeUs = dlReader.IsDBNull(3) ? 0 : dlReader.GetInt64(3);

                    DateTimeOffset? dlTime = ParseWebKitTimestamp(startTimeUs);
                    string fileCandidate = !string.IsNullOrWhiteSpace(targetPath) ? Path.GetFileName(targetPath) : Path.GetFileName(currentPath);
                    var fileSig = CheatDetectionDatabase.MatchFileName(fileCandidate);
                    string? matchedDom = domainList.FirstOrDefault(d => tabUrl.Contains(d, StringComparison.OrdinalIgnoreCase));

                    if (fileSig == null && matchedDom == null) continue;

                    string displayLabel = fileSig?.Name ?? matchedDom!;
                    bool highRisk = fileSig != null && fileSig.DefaultClassification == FindingClassification.ConfirmedCheatArtifact &&
                        fileSig.Category is "GhostClient" or "Injection" or "HackedClient" or "Autoclicker";

                    items.Add(new BrowserHistoryItem
                    {
                        BrowserName = browserName,
                        Domain = matchedDom ?? fileCandidate,
                        MatchedCheatCategory = "Browser Download Record",
                        VisitTime = dlTime ?? DateTimeOffset.MinValue,
                        VisitCount = 1
                    });

                    findings.Add(new FindingRecord
                    {
                        RuleId = "BROWSER-CHEAT-DOWNLOAD",
                        DetectionName = $"Browser Download History Match: {displayLabel} ({fileCandidate})",
                        FindingTitle = $"Browser Download History Match: {displayLabel}",
                        Category = FindingCategory.BrowserHistory,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = highRisk ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.StrongIndicator,
                        Severity = highRisk ? Severity.Critical : Severity.Medium,
                        EvidenceStrength = fileSig != null ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                        Confidence = ConfidenceLevel.High,
                        DetectionMethod = DetectionMethod.HistoricalArtifact,
                        EvidenceSource = $"Browser Downloads ({browserName})",
                        FilePath = string.IsNullOrWhiteSpace(targetPath) ? currentPath : targetPath,
                        ObservedTimestamp = dlTime,
                        IsInScanWindow = false,
                        EvidenceClusterId = "CLUSTER-WEBDL-" + displayLabel.ToLowerInvariant().Replace(" ", "-"),
                        Interpretation = $"Browser download history in {browserName} records download of '{fileCandidate}'" +
                            (!string.IsNullOrWhiteSpace(matchedDom) ? $" from '{matchedDom}'" : string.Empty) +
                            (dlTime.HasValue ? $" on {ForensicTimeFormatter.FormatIstDateTime(dlTime.Value)}." : "."),
                        AlternativeLegitimateExplanations = "File was downloaded earlier and later removed without executing in Minecraft.",
                        WhatIsProven = $"Browser download database recorded file '{fileCandidate}' at the listed timestamp.",
                        WhatIsNotProven = "Browser download records do not prove execution or injection into Minecraft.",
                        RecommendedReview = "Check Downloads, $Recycle.Bin, Prefetch, and USN deletion traces."
                    });
                }
            }
            catch { /* Table schema may differ or be absent */ }

            return true;
        }
        catch (Exception ex)
        {
            errorNote = ex.Message;
            return false;
        }
        finally
        {
            try
            {
                if (Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, recursive: true);
                }
            }
            catch { /* Best effort temporary file cleanup */ }
        }
    }

    /// <summary>
    /// Parses a Chromium WebKit timestamp (microseconds since January 1, 1601 UTC).
    /// Returns null if the timestamp is 0 or invalid.
    /// </summary>
    public static DateTimeOffset? ParseWebKitTimestamp(long microseconds)
    {
        if (microseconds <= 0) return null;

        try
        {
            // Windows FILETIME is in 100-nanosecond intervals (1 microsecond = 10 intervals)
            long fileTimeTicks = checked(microseconds * 10);
            return DateTimeOffset.FromFileTime(fileTimeTicks);
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Sanitizes URL to strip tracking tokens and sensitive query parameters.
    /// </summary>
    private static string SanitizeUrl(string url)
    {
        if (string.IsNullOrWhiteSpace(url)) return string.Empty;
        int queryIndex = url.IndexOf('?');
        if (queryIndex > 0)
        {
            return url[..queryIndex] + " [QUERY-REDACTED]";
        }
        return url;
    }
}
