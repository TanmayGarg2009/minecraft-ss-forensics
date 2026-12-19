using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Microsoft.Data.Sqlite;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Platform.MacOs;

/// <summary>
/// Read-only macOS forensic collector (osx-arm64 / osx-x64).
/// Covers DYLD_INSERT_LIBRARIES, vmmap/lsof unusual dylibs, shell histories, ~/.Trash,
/// LaunchAgents/LaunchDaemons, com.apple.quarantine xattr + LSQuarantineEventsV2 SQLite (host-only),
/// SIP/Gatekeeper state, Unified Logging (log show), library tampering, and macro apps.
/// </summary>
public sealed class MacOsForensicCollector : IPlatformCollector, IOsProcessInspector, IOsPersistenceInspector
{
    public string PlatformName => "macOS";
    public bool IsSupported => OperatingSystem.IsMacOS();

    public void Collect(List<FindingRecord> findings, List<string> limitations, IReadOnlyList<string> minecraftRoots)
    {
        if (!IsSupported) return;
        InspectActiveJavaProcesses(new List<ProcessTelemetryItem>(), findings, limitations);
        InspectPersistenceAndHistory(findings, limitations);
        InspectSecurityPostureAndLogs(findings, limitations);
        InspectQuarantineDatabase(findings, limitations);
        InspectLibraryTampering(minecraftRoots, findings);
        InspectMacMacroApps(findings);
    }

    public void InspectActiveJavaProcesses(List<ProcessTelemetryItem> processes, List<FindingRecord> findings, List<string> limitations)
    {
        if (!IsSupported) return;
        string psOut = RunCommandReadOnly("ps", "-eww -o pid=,command=", 4000, out bool ok);
        if (!ok || string.IsNullOrWhiteSpace(psOut))
        {
            limitations.Add("macOS process inspection (ps) returned no output.");
            return;
        }

        foreach (string line in psOut.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (!line.Contains("java", StringComparison.OrdinalIgnoreCase)) continue;
            var m = Regex.Match(line.Trim(), @"^(\d+)\s+(.*)$");
            if (!m.Success) continue;
            int pid = int.Parse(m.Groups[1].Value);
            string cmd = m.Groups[2].Value;

            if (cmd.Contains("DYLD_INSERT_LIBRARIES=", StringComparison.Ordinal))
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "MAC-DYLD-INSERT",
                    DetectionName = $"macOS DYLD_INSERT_LIBRARIES Set on Java Process (PID {pid})",
                    FindingTitle = $"DYLD_INSERT_LIBRARIES Detected (PID {pid})",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Injected,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = Severity.High,
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    EvidenceSource = "macOS:ps",
                    ProcessId = pid,
                    IsInScanWindow = true,
                    Interpretation = $"Java PID {pid} environment includes DYLD_INSERT_LIBRARIES, macOS's dylib injection vector."
                });
            }

            if (cmd.Contains("minecraft", StringComparison.OrdinalIgnoreCase) || cmd.Contains("fabric", StringComparison.OrdinalIgnoreCase) || cmd.Contains("forge", StringComparison.OrdinalIgnoreCase))
            {
                string vmmapOut = RunCommandReadOnly("vmmap", pid.ToString(), 5000, out bool vmOk);
                if (vmOk && !string.IsNullOrWhiteSpace(vmmapOut))
                {
                    foreach (var dylib in ParseSuspiciousMacDylibs(vmmapOut))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "MAC-SUSP-DYLIB",
                            DetectionName = $"Unusual Dylib Loaded in Java PID {pid}: {Path.GetFileName(dylib)}",
                            FindingTitle = $"Unusual Loaded Dylib: {Path.GetFileName(dylib)}",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.LoadedModule,
                            Classification = FindingClassification.NeedsReview,
                            Severity = dylib.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ? Severity.High : Severity.Medium,
                            EvidenceStrength = EvidenceStrength.Moderate,
                            Confidence = ConfidenceLevel.High,
                            DetectionMethod = DetectionMethod.RuntimeObservation,
                            EvidenceSource = "macOS:vmmap",
                            ProcessId = pid,
                            FilePath = dylib,
                            IsInScanWindow = true,
                            Interpretation = $"Loaded .dylib '{dylib}' resides outside /System, /usr/lib, JDK, and official Minecraft directories."
                        });
                    }
                }
            }
        }
    }

    public static List<string> ParseSuspiciousMacDylibs(string vmmapOutput)
    {
        var hits = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (Match m in Regex.Matches(vmmapOutput, @"(/[^\s""']+\.dylib)\b", RegexOptions.IgnoreCase))
        {
            string p = m.Groups[1].Value;
            string low = p.ToLowerInvariant();
            if (low.StartsWith("/usr/lib/") || low.StartsWith("/system/") || low.Contains(".jdk") ||
                low.Contains("jre") || low.Contains("lwjgl") || low.Contains("libopus") || low.Contains("jna"))
                continue;
            if (low.Contains("/tmp/") || low.Contains("/downloads/") || low.Contains("/desktop/") ||
                (low.StartsWith("/users/") && !low.Contains("/library/application support/minecraft/libraries/")))
            {
                if (seen.Add(p) && hits.Count < 15) hits.Add(p);
            }
        }
        return hits;
    }

    public static List<string> ScanShellHistoryText(string content)
    {
        var hits = new List<string>();
        if (string.IsNullOrWhiteSpace(content)) return hits;
        var rx = new Regex(@"(DYLD_INSERT_LIBRARIES|-javaagent\s*:|history\s+-c|rm\s+[^\n]*history|curl\s+[^\n]*(?:/tmp|\.jar|\.dylib)|wget\s+[^\n]*(?:/tmp|\.jar|\.dylib))", RegexOptions.IgnoreCase);
        foreach (string line in content.Split('\n', StringSplitOptions.RemoveEmptyEntries).TakeLast(300))
        {
            if (rx.IsMatch(line) && hits.Count < 15)
                hits.Add(line.Trim().Length > 180 ? line.Trim()[..180] : line.Trim());
        }
        return hits;
    }

    public void InspectPersistenceAndHistory(List<FindingRecord> findings, List<string> limitations)
    {
        if (!IsSupported) return;
        string home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        // 1. Shell histories
        bool anyHistoryFound = false;
        foreach (string rel in new[] { ".zsh_history", ".bash_history" })
        {
            string path = Path.Combine(home, rel);
            if (!File.Exists(path)) continue;
            anyHistoryFound = true;
            try
            {
                string content = File.ReadAllText(path);
                foreach (string hit in ScanShellHistoryText(content))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "MAC-SHELL-HISTORY-HIT",
                        DetectionName = $"macOS Shell History Match ({rel})",
                        FindingTitle = $"Shell History Indicator ({rel})",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = hit.Contains("DYLD_INSERT_LIBRARIES", StringComparison.OrdinalIgnoreCase) || hit.Contains("history", StringComparison.OrdinalIgnoreCase) ? Severity.High : Severity.Medium,
                        EvidenceSource = $"FileSystem:{rel}",
                        FilePath = path,
                        Interpretation = $"Command matched in ~/{rel}: {hit}"
                    });
                }
            }
            catch { }
        }
        if (!anyHistoryFound)
        {
            findings.Add(new FindingRecord
            {
                RuleId = "MAC-SHELL-HISTORY-EMPTY",
                DetectionName = "macOS Shell History Files Absent",
                FindingTitle = "No .zsh_history / .bash_history Present",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.Informational,
                Severity = Severity.Low,
                EvidenceSource = "FileSystem:ShellHistory",
                Interpretation = "Neither ~/.zsh_history nor ~/.bash_history exists. Normal if Terminal is unused, or possible history clearing."
            });
        }

        // 2. ~/.Trash & /tmp cheat/dylib/jar check
        foreach (string dir in new[] { Path.Combine(home, ".Trash"), "/tmp" })
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                foreach (string f in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly).Take(100))
                {
                    string name = Path.GetFileName(f);
                    var sig = CheatDetectionDatabase.MatchFileName(name);
                    if (sig != null || name.EndsWith(".dylib", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = dir.EndsWith(".Trash", StringComparison.Ordinal) ? "MAC-TRASH-ARTIFACT" : "MAC-TMP-ARTIFACT",
                            DetectionName = $"{(sig != null ? $"Cheat Match ({sig.Name})" : "Artifact")} in {dir}: {name}",
                            FindingTitle = $"{name} in {Path.GetFileName(dir)}",
                            Category = FindingCategory.CheatArtifact,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = sig != null ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                            Severity = sig != null ? Severity.High : Severity.Low,
                            EvidenceSource = $"FileSystem:{dir}",
                            FilePath = f,
                            Interpretation = $"Found '{name}' in '{dir}'."
                        });
                    }
                }
            }
            catch { }
        }

        // 3. LaunchAgents persistence
        foreach (string laDir in new[] { Path.Combine(home, "Library", "LaunchAgents"), "/Library/LaunchAgents" })
        {
            if (!Directory.Exists(laDir)) continue;
            try
            {
                foreach (string plist in Directory.EnumerateFiles(laDir, "*.plist", SearchOption.TopDirectoryOnly).Take(60))
                {
                    string content = File.ReadAllText(plist);
                    if (content.Contains("/tmp/", StringComparison.OrdinalIgnoreCase) ||
                        content.Contains("DYLD_INSERT_LIBRARIES", StringComparison.OrdinalIgnoreCase) ||
                        content.Contains("-javaagent", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "MAC-LAUNCH-AGENT-SUSP",
                            DetectionName = $"Suspicious macOS LaunchAgent: {Path.GetFileName(plist)}",
                            FindingTitle = $"Suspicious LaunchAgent: {Path.GetFileName(plist)}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceSource = $"macOS:LaunchAgents",
                            FilePath = plist,
                            Interpretation = $"LaunchAgent plist references /tmp, DYLD_INSERT_LIBRARIES, or -javaagent."
                        });
                    }
                }
            }
            catch { }
        }
    }

    private static void InspectSecurityPostureAndLogs(List<FindingRecord> findings, List<string> limitations)
    {
        string sip = RunCommandReadOnly("csrutil", "status", 3000, out bool sipOk);
        if (sipOk && sip.Contains("disabled", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new FindingRecord
            {
                RuleId = "MAC-SIP-DISABLED",
                DetectionName = "macOS System Integrity Protection (SIP) Disabled",
                FindingTitle = "macOS SIP Disabled",
                Category = FindingCategory.ProcessInjection,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.NeedsReview,
                Severity = Severity.Medium,
                EvidenceSource = "macOS:csrutil",
                Interpretation = "csrutil reports System Integrity Protection is disabled, permitting broader dylib injection and system modifications."
            });
        }

        string spctl = RunCommandReadOnly("spctl", "--status", 3000, out bool spOk);
        if (spOk && spctl.Contains("disabled", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new FindingRecord
            {
                RuleId = "MAC-GATEKEEPER-DISABLED",
                DetectionName = "macOS Gatekeeper Assessments Disabled",
                FindingTitle = "Gatekeeper Disabled",
                Category = FindingCategory.ProcessInjection,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.NeedsReview,
                Severity = Severity.Low,
                EvidenceSource = "macOS:spctl",
                Interpretation = "spctl --status reports Gatekeeper assessments disabled, allowing unsigned binaries/dylibs to execute without prompts."
            });
        }

        string logOut = RunCommandReadOnly("log", "show --last 1h --predicate \"process == 'java'\" --style compact", 5000, out bool logOk);
        if (logOk && logOut.Contains("DYLD_INSERT_LIBRARIES", StringComparison.OrdinalIgnoreCase))
        {
            findings.Add(new FindingRecord
            {
                RuleId = "MAC-DYLD-INSERT",
                DetectionName = "macOS Unified Log References DYLD_INSERT_LIBRARIES in java",
                FindingTitle = "Unified Log DYLD Trace",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.StrongIndicator,
                Severity = Severity.High,
                EvidenceSource = "macOS:UnifiedLog",
                Interpretation = "Recent Unified Log (last 1h) recorded DYLD_INSERT_LIBRARIES activity associated with java."
            });
        }
        else if (!logOk)
        {
            limitations.Add("macOS Unified Log (`log show`) unavailable or timed out.");
        }
    }

    private static void InspectQuarantineDatabase(List<FindingRecord> findings, List<string> limitations)
    {
        string qPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Library", "Preferences", "com.apple.LaunchServices.QuarantineEventsV2");
        if (!File.Exists(qPath)) return;

        string tempDir = Path.Combine(Path.GetTempPath(), $"ss_macq_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string tempDb = Path.Combine(tempDir, "q.db");
            File.Copy(qPath, tempDb, true);
            using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = tempDb, Mode = SqliteOpenMode.ReadOnly, Pooling = false }.ToString());
            conn.Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT LSQuarantineDataURLString, LSQuarantineTimeStamp FROM LSQuarantineEvent ORDER BY LSQuarantineTimeStamp DESC LIMIT 150";
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                string rawUrl = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
                if (string.IsNullOrWhiteSpace(rawUrl)) continue;
                var sig = CheatDetectionDatabase.MatchFileName(rawUrl);
                string? dom = CheatDetectionDatabase.KnownCheatDomains.FirstOrDefault(d => rawUrl.Contains(d, StringComparison.OrdinalIgnoreCase));
                if (sig == null && dom == null) continue;

                double cfEpochSecs = reader.IsDBNull(1) ? 0 : reader.GetDouble(1);
                DateTimeOffset ts = new DateTimeOffset(2001, 1, 1, 0, 0, 0, TimeSpan.Zero).AddSeconds(cfEpochSecs);
                string host = Uri.TryCreate(rawUrl, UriKind.Absolute, out var uri) ? uri.Host : "unknown";
                findings.Add(new FindingRecord
                {
                    RuleId = "MAC-QUARANTINE-DOWNLOAD",
                    DetectionName = $"macOS Quarantine Match: {sig?.Name ?? dom} ({host})",
                    FindingTitle = $"Quarantine Download Match: {sig?.Name ?? dom}",
                    Category = FindingCategory.BrowserHistory,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.StrongIndicator,
                    Severity = sig != null ? Severity.High : Severity.Medium,
                    EvidenceSource = "macOS:LSQuarantineEventsV2",
                    ObservedTimestamp = ts,
                    Interpretation = $"macOS LaunchServices quarantine history matched '{sig?.Name ?? dom}' (host: {host})."
                });
            }
        }
        catch (Exception ex)
        {
            limitations.Add($"macOS QuarantineEventsV2 read skipped: {ex.Message}");
        }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    private static void InspectLibraryTampering(IReadOnlyList<string> minecraftRoots, List<FindingRecord> findings)
    {
        foreach (string root in minecraftRoots)
        {
            string profiles = Path.Combine(root, "launcher_profiles.json");
            string libs = Path.Combine(root, "libraries");
            if (!File.Exists(profiles) || !Directory.Exists(libs)) continue;
            DateTime baselineUtc = File.GetLastWriteTimeUtc(profiles);
            try
            {
                foreach (string jar in Directory.EnumerateFiles(libs, "*.jar", SearchOption.AllDirectories).Take(400))
                {
                    if (File.GetLastWriteTimeUtc(jar) > baselineUtc.AddHours(24))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "MAC-LIBRARY-TAMPER",
                            DetectionName = $"Minecraft Library Modified After Profile Setup: {Path.GetFileName(jar)}",
                            FindingTitle = $"Library Timestamp Anomaly: {Path.GetFileName(jar)}",
                            Category = FindingCategory.ModIntegrity,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Low,
                            EvidenceSource = "FileSystem:libraries",
                            FilePath = jar,
                            ObservedTimestamp = File.GetLastWriteTimeUtc(jar),
                            Interpretation = $"Library JAR '{Path.GetFileName(jar)}' is newer than launcher_profiles.json; verify integrity (may reflect a normal launcher/version update)."
                        });
                    }
                }
            }
            catch { }
        }
    }

    private static void InspectMacMacroApps(List<FindingRecord> findings)
    {
        const string apps = "/Applications";
        if (!Directory.Exists(apps)) return;
        string[] tokens = { "logitech", "lghub", "razer", "corsair", "glorious", "keyboard maestro", "macro" };
        try
        {
            foreach (string entry in Directory.EnumerateDirectories(apps))
            {
                string name = Path.GetFileName(entry);
                if (tokens.Any(t => name.Contains(t, StringComparison.OrdinalIgnoreCase)))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "MAC-MACRO-APP",
                        DetectionName = $"Macro / Peripheral App Installed: {name}",
                        FindingTitle = $"Peripheral/Macro App: {name}",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.Disk,
                        Classification = FindingClassification.Informational,
                        Severity = Severity.Low,
                        EvidenceSource = "macOS:/Applications",
                        FilePath = entry,
                        Interpretation = $"Detected '{name}' in /Applications. Review active profiles bound to Minecraft."
                    });
                }
            }
        }
        catch { }
    }

    private static string RunCommandReadOnly(string file, string args, int timeoutMs, out bool ok)
    {
        ok = false;
        try
        {
            using var proc = new System.Diagnostics.Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = file,
                    Arguments = args,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            if (!proc.Start()) return string.Empty;
            string output = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(timeoutMs)) { try { proc.Kill(); } catch { } return output; }
            ok = true;
            return output;
        }
        catch { return string.Empty; }
    }
}
