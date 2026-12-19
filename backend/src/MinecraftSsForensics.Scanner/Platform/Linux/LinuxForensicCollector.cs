using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Platform.Linux;

/// <summary>
/// Read-only Linux forensic collector (linux-x64).
/// Covers /proc/&lt;pid&gt;/maps (/memfd:, (deleted), unusual .so), /proc/&lt;pid&gt;/environ (LD_PRELOAD),
/// /proc/&lt;pid&gt;/exe (deleted running binary), bash/zsh/fish histories, shell RC exports,
/// ~/.local/share/Trash, crontab, systemd user units, journalctl, and X11/Wayland macro tools
/// (xdotool, ydotool/ydotoold, dotool, evemu, AutoKey).
/// </summary>
public sealed class LinuxForensicCollector : IPlatformCollector, IOsProcessInspector, IOsPersistenceInspector
{
    private static readonly string[] BenignMemfdTokens = { "pulseaudio", "pipewire", "wayland", "gdk-", "mozilla", "chromium", "dbus", "mesa", "font" };
    private static readonly string[] InputMacroTools = { "xdotool", "ydotoold", "ydotool", "dotool", "evemu", "autokey", "xmacro" };

    public string PlatformName => "Linux";
    public bool IsSupported => OperatingSystem.IsLinux();

    public void Collect(List<FindingRecord> findings, List<string> limitations, IReadOnlyList<string> minecraftRoots)
    {
        if (!IsSupported) return;
        InspectActiveJavaProcesses(new List<ProcessTelemetryItem>(), findings, limitations);
        InspectPersistenceAndHistory(findings, limitations);
        InspectMacroTools(findings);
        InspectJournalCtl(findings, limitations);
        InspectLibraryTampering(minecraftRoots, findings);
    }

    public void InspectActiveJavaProcesses(List<ProcessTelemetryItem> processes, List<FindingRecord> findings, List<string> limitations)
    {
        if (!IsSupported || !Directory.Exists("/proc")) return;

        foreach (string procDir in Directory.EnumerateDirectories("/proc"))
        {
            string pidStr = Path.GetFileName(procDir);
            if (!int.TryParse(pidStr, out int pid)) continue;

            try
            {
                string cmdPath = Path.Combine(procDir, "cmdline");
                if (!File.Exists(cmdPath)) continue;
                string cmdline = File.ReadAllText(cmdPath).Replace('\0', ' ').Trim();
                bool isJava = cmdline.Contains("java", StringComparison.OrdinalIgnoreCase) &&
                              (cmdline.Contains("minecraft", StringComparison.OrdinalIgnoreCase) ||
                               cmdline.Contains("fabric", StringComparison.OrdinalIgnoreCase) ||
                               cmdline.Contains("forge", StringComparison.OrdinalIgnoreCase) ||
                               cmdline.Contains("quilt", StringComparison.OrdinalIgnoreCase));
                if (!isJava) continue;

                // 1. /proc/<pid>/exe deleted binary check
                string exeLink = Path.Combine(procDir, "exe");
                try
                {
                    var target = File.ResolveLinkTarget(exeLink, false)?.FullName ?? string.Empty;
                    if (target.EndsWith(" (deleted)", StringComparison.OrdinalIgnoreCase))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "LINUX-DELETED-RUNNING-BINARY",
                            DetectionName = $"Running Minecraft Java Binary Deleted From Disk (PID {pid})",
                            FindingTitle = $"Deleted Running Binary (PID {pid})",
                            Category = FindingCategory.ProcessInjection,
                            EvidenceCategory = EvidenceCategory.RunningProcess,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceSource = $"Linux:/proc/{pid}/exe",
                            ProcessId = pid,
                            FilePath = target,
                            IsInScanWindow = true,
                            Interpretation = $"/proc/{pid}/exe resolves to '{target}', indicating the running executable was unlinked from disk."
                        });
                    }
                }
                catch { }

                // 2. /proc/<pid>/environ LD_PRELOAD check
                string envPath = Path.Combine(procDir, "environ");
                if (File.Exists(envPath))
                {
                    try
                    {
                        string envRaw = File.ReadAllText(envPath);
                        foreach (var hit in ParseSuspiciousLinuxEnviron(envRaw))
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "LINUX-LD-PRELOAD",
                                DetectionName = $"Suspicious LD_PRELOAD on Java PID {pid}: {hit}",
                                FindingTitle = $"LD_PRELOAD Detected (PID {pid})",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Injected,
                                Classification = FindingClassification.StrongIndicator,
                                Severity = Severity.High,
                                EvidenceSource = $"Linux:/proc/{pid}/environ",
                                ProcessId = pid,
                                IsInScanWindow = true,
                                Interpretation = $"Process environment for Java PID {pid} sets '{hit}'. Benign tools like GameMode/MangoHud also use LD_PRELOAD; verify the referenced .so."
                            });
                        }
                    }
                    catch (UnauthorizedAccessException)
                    {
                        limitations.Add($"Reading /proc/{pid}/environ requires elevated privileges.");
                    }
                }

                // 3. /proc/<pid>/maps check (/memfd:, (deleted), unusual .so)
                string mapsPath = Path.Combine(procDir, "maps");
                if (File.Exists(mapsPath))
                {
                    try
                    {
                        string mapsRaw = File.ReadAllText(mapsPath);
                        foreach (var (ruleId, desc, path) in ParseSuspiciousProcMaps(mapsRaw))
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = ruleId,
                                DetectionName = $"{desc} (PID {pid})",
                                FindingTitle = desc,
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.LoadedModule,
                                Classification = ruleId == "LINUX-MEMFD-MAPPING" ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                                Severity = ruleId == "LINUX-MEMFD-MAPPING" ? Severity.High : Severity.Medium,
                                EvidenceSource = $"Linux:/proc/{pid}/maps",
                                ProcessId = pid,
                                FilePath = path,
                                IsInScanWindow = true,
                                Interpretation = $"Mapped memory anomaly in Java PID {pid}: {path}."
                            });
                        }
                    }
                    catch (UnauthorizedAccessException)
                    {
                        limitations.Add($"Reading /proc/{pid}/maps requires elevated privileges.");
                    }
                }
            }
            catch { }
        }
    }

    public static List<string> ParseSuspiciousLinuxEnviron(string rawNullSeparatedEnviron)
    {
        var hits = new List<string>();
        if (string.IsNullOrEmpty(rawNullSeparatedEnviron)) return hits;
        foreach (string kv in rawNullSeparatedEnviron.Split('\0', StringSplitOptions.RemoveEmptyEntries))
        {
            if (kv.StartsWith("LD_PRELOAD=", StringComparison.Ordinal) ||
                kv.StartsWith("JAVA_TOOL_OPTIONS=", StringComparison.Ordinal) ||
                kv.StartsWith("_JAVA_OPTIONS=", StringComparison.Ordinal))
            {
                string val = kv[(kv.IndexOf('=') + 1)..];
                if (string.IsNullOrWhiteSpace(val)) continue;
                string low = val.ToLowerInvariant();
                if (low.Contains("libgamemodeauto") || low.Contains("mangohud") || low.Contains("obs_vkcapture"))
                    continue;
                hits.Add(kv);
            }
        }
        return hits;
    }

    public static List<(string RuleId, string Title, string Path)> ParseSuspiciousProcMaps(string mapsContent)
    {
        var hits = new List<(string, string, string)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(mapsContent)) return hits;

        foreach (string line in mapsContent.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (hits.Count >= 15) break;
            if (!line.Contains(" r-xp ", StringComparison.Ordinal) && !line.Contains(" rwxp ", StringComparison.Ordinal))
                continue;

            int slashIdx = line.IndexOf('/');
            if (slashIdx < 0) continue;
            string path = line[slashIdx..].Trim();
            string low = path.ToLowerInvariant();

            if (low.StartsWith("/memfd:", StringComparison.Ordinal))
            {
                if (BenignMemfdTokens.Any(b => low.Contains(b, StringComparison.Ordinal))) continue;
                if (seen.Add(path))
                    hits.Add(("LINUX-MEMFD-MAPPING", $"Executable Anonymous memfd Mapping: {path}", path));
            }
            else if (low.EndsWith(".so (deleted)", StringComparison.Ordinal) ||
                     (low.Contains("/tmp/", StringComparison.Ordinal) && low.EndsWith(".so", StringComparison.Ordinal)) ||
                     (low.StartsWith("/home/", StringComparison.Ordinal) && low.EndsWith(".so", StringComparison.Ordinal) &&
                      !low.Contains("lwjgl") && !low.Contains("libopus") && !low.Contains("jna") && !low.Contains("minecraft/libraries") &&
                      !low.Contains("jdk") && !low.Contains("jre") && !low.Contains("steam")))
            {
                if (seen.Add(path))
                    hits.Add(("LINUX-SUSP-SO-MAPPING", $"Unusual Shared Object in Java: {Path.GetFileName(path)}", path));
            }
        }
        return hits;
    }

    public static List<string> ScanShellHistoryText(string content)
    {
        var hits = new List<string>();
        if (string.IsNullOrWhiteSpace(content)) return hits;
        var rx = new Regex(@"(LD_PRELOAD=|-javaagent\s*:|memfd_create|history\s+-c|rm\s+[^\n]*history|(?:curl|wget)\s+[^\n]*(?:/tmp|\.jar|\.so)|base64\s+-d)", RegexOptions.IgnoreCase);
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

        // 1. Shell histories (bash, zsh, fish)
        bool foundHistory = false;
        foreach (string rel in new[] { ".bash_history", ".zsh_history", ".local/share/fish/fish_history" })
        {
            string p = Path.Combine(home, rel);
            if (!File.Exists(p)) continue;
            foundHistory = true;
            try
            {
                foreach (string hit in ScanShellHistoryText(File.ReadAllText(p)))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "LINUX-SHELL-HISTORY-HIT",
                        DetectionName = $"Linux Shell History Match ({rel})",
                        FindingTitle = $"Shell History Indicator ({rel})",
                        Category = FindingCategory.ExecutionArtifacts,
                        EvidenceCategory = EvidenceCategory.Historical,
                        Classification = FindingClassification.NeedsReview,
                        Severity = hit.Contains("LD_PRELOAD", StringComparison.OrdinalIgnoreCase) || hit.Contains("history", StringComparison.OrdinalIgnoreCase) ? Severity.High : Severity.Medium,
                        EvidenceSource = $"FileSystem:~/{rel}",
                        FilePath = p,
                        Interpretation = $"Matched shell history line: {hit}"
                    });
                }
            }
            catch { }
        }
        if (!foundHistory)
        {
            findings.Add(new FindingRecord
            {
                RuleId = "LINUX-SHELL-HISTORY-EMPTY",
                DetectionName = "Linux Shell History Files Absent",
                FindingTitle = "No bash/zsh/fish History Found",
                Category = FindingCategory.ExecutionArtifacts,
                EvidenceCategory = EvidenceCategory.Historical,
                Classification = FindingClassification.Informational,
                Severity = Severity.Low,
                EvidenceSource = "FileSystem:ShellHistory",
                Interpretation = "No shell history files present; normal if shell is rarely used, or possible history clearing."
            });
        }

        // 2. Shell RC LD_PRELOAD persistence
        foreach (string rc in new[] { ".bashrc", ".zshrc", ".profile" })
        {
            string p = Path.Combine(home, rc);
            if (!File.Exists(p)) continue;
            try
            {
                foreach (string line in File.ReadLines(p))
                {
                    string trimmed = line.Trim();
                    if (trimmed.StartsWith('#')) continue;
                    if (trimmed.Contains("LD_PRELOAD=", StringComparison.Ordinal) || trimmed.Contains("-javaagent", StringComparison.Ordinal))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "LINUX-SHELL-RC-PRELOAD",
                            DetectionName = $"Persistent LD_PRELOAD / Agent Export in ~/{rc}",
                            FindingTitle = $"Shell RC Injection Export: ~/{rc}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceSource = $"FileSystem:~/{rc}",
                            FilePath = p,
                            Interpretation = $"Startup script ~/{rc} contains: {trimmed}"
                        });
                    }
                }
            }
            catch { }
        }

        // 3. Trash & /tmp
        string trashInfo = Path.Combine(home, ".local", "share", "Trash", "info");
        if (Directory.Exists(trashInfo))
        {
            try
            {
                foreach (string f in Directory.EnumerateFiles(trashInfo, "*.trashinfo").Take(80))
                {
                    string text = File.ReadAllText(f);
                    var sig = CheatDetectionDatabase.MatchFileName(text);
                    if (sig != null)
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "LINUX-TRASH-ARTIFACT",
                            DetectionName = $"Linux Trash Metadata Matches {sig.Name}",
                            FindingTitle = $"Trash Cheat Trace: {sig.Name}",
                            Category = FindingCategory.FileDeletion,
                            EvidenceCategory = EvidenceCategory.FileDeletion,
                            Classification = FindingClassification.StrongIndicator,
                            Severity = Severity.High,
                            EvidenceSource = "Linux:Trash",
                            FilePath = f,
                            Interpretation = $"Freedesktop Trash record matched known cheat '{sig.Name}'."
                        });
                    }
                }
            }
            catch { }
        }

        // 4. systemd user units
        string unitDir = Path.Combine(home, ".config", "systemd", "user");
        if (Directory.Exists(unitDir))
        {
            try
            {
                foreach (string svc in Directory.EnumerateFiles(unitDir, "*.service", SearchOption.TopDirectoryOnly).Take(50))
                {
                    string text = File.ReadAllText(svc);
                    if (text.Contains("LD_PRELOAD", StringComparison.Ordinal) || text.Contains("/tmp/", StringComparison.Ordinal) || text.Contains("-javaagent", StringComparison.Ordinal))
                    {
                        findings.Add(new FindingRecord
                        {
                            RuleId = "LINUX-PERSISTENCE-SUSP",
                            DetectionName = $"Suspicious systemd User Service: {Path.GetFileName(svc)}",
                            FindingTitle = $"Suspicious User Unit: {Path.GetFileName(svc)}",
                            Category = FindingCategory.RegistryArtifact,
                            EvidenceCategory = EvidenceCategory.Historical,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Medium,
                            EvidenceSource = "Linux:systemd-user",
                            FilePath = svc,
                            Interpretation = $"User systemd unit references LD_PRELOAD, /tmp, or -javaagent."
                        });
                    }
                }
            }
            catch { }
        }
    }

    private static void InspectMacroTools(List<FindingRecord> findings)
    {
        if (!Directory.Exists("/proc")) return;
        foreach (string procDir in Directory.EnumerateDirectories("/proc"))
        {
            if (!int.TryParse(Path.GetFileName(procDir), out int pid)) continue;
            try
            {
                string comm = Path.Combine(procDir, "comm");
                if (!File.Exists(comm)) continue;
                string name = File.ReadAllText(comm).Trim().ToLowerInvariant();
                if (InputMacroTools.Any(t => name.Contains(t, StringComparison.Ordinal)))
                {
                    findings.Add(new FindingRecord
                    {
                        RuleId = "LINUX-INPUT-MACRO-TOOL",
                        DetectionName = $"Active Linux Input Automation Tool: {name} (PID {pid})",
                        FindingTitle = $"Input Automation Running: {name}",
                        Category = FindingCategory.CheatArtifact,
                        EvidenceCategory = EvidenceCategory.RunningProcess,
                        Classification = FindingClassification.NeedsReview,
                        Severity = Severity.Medium,
                        EvidenceSource = "Linux:/proc",
                        ProcessId = pid,
                        IsInScanWindow = true,
                        Interpretation = $"Synthetic input daemon/tool '{name}' (PID {pid}) is running alongside the session. Verify whether it is used for desktop automation or Minecraft autoclicking."
                    });
                }
            }
            catch { }
        }
    }

    private static void InspectJournalCtl(List<FindingRecord> findings, List<string> limitations)
    {
        try
        {
            using var proc = new System.Diagnostics.Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "journalctl",
                    Arguments = "--since \"2 hours ago\" --no-pager -n 150",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };
            if (!proc.Start()) return;
            string output = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(4000)) { try { proc.Kill(); } catch { } return; }
            if (output.Contains("ptrace", StringComparison.OrdinalIgnoreCase) && output.Contains("java", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "LINUX-JOURNAL-HIT",
                    DetectionName = "journalctl References ptrace + java Within Last 2 Hours",
                    FindingTitle = "journalctl ptrace/java Trace",
                    Category = FindingCategory.ExecutionArtifacts,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceSource = "Linux:journalctl",
                    Interpretation = "Recent systemd journal records reference both ptrace and java; verify against debugging tools."
                });
            }
        }
        catch
        {
            limitations.Add("Linux journalctl unavailable or restricted.");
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
                            RuleId = "LINUX-LIBRARY-TAMPER",
                            DetectionName = $"Minecraft Library Modified After Profile Setup: {Path.GetFileName(jar)}",
                            FindingTitle = $"Library Timestamp Anomaly: {Path.GetFileName(jar)}",
                            Category = FindingCategory.ModIntegrity,
                            EvidenceCategory = EvidenceCategory.Disk,
                            Classification = FindingClassification.NeedsReview,
                            Severity = Severity.Low,
                            EvidenceSource = "FileSystem:libraries",
                            FilePath = jar,
                            ObservedTimestamp = File.GetLastWriteTimeUtc(jar),
                            Interpretation = $"Library JAR '{Path.GetFileName(jar)}' is newer than launcher_profiles.json; verify integrity."
                        });
                    }
                }
            }
            catch { }
        }
    }
}
