using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Process;

public sealed record ServiceMemoryTraceHit(
    string ServiceLabel,
    int ProcessId,
    string MatchedToken,
    string MatchedClient,
    string RawSnippet,
    bool IsWiperTool);

/// <summary>
/// Read-only live service memory artifact extractor inspired by Echo/Ocean/Carve workflows.
/// Safely inspects DPS (.exe! / !!), PcaSvc (TRACE,), Explorer (pcaclient/paths), and best-effort CSRSS
/// strictly for known cheat signatures and anti-forensic wipers without modifying or injecting processes.
/// </summary>
public static class ServiceMemoryForensics
{
    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const int PROCESS_VM_READ = 0x0010;
    private const uint MEM_COMMIT = 0x1000;
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;
    private const long MaxBytesPerProcess = 96L * 1024 * 1024;
    private const int ChunkSize = 512 * 1024;

    private static readonly string[] WiperExeTokens =
    {
        "fsutil.exe", "vssadmin.exe", "wevtutil.exe", "sdelete.exe", "sdelete64.exe",
        "bleachbit.exe", "autohotkey.exe", "autohotkey64.exe", "imdisk.exe", "osfmount.exe",
        "veracrypt.exe", "subst.exe", "kdmapper.exe"
    };

    private static readonly Regex DrivePathRegex = new(
        @"[A-Za-z]:\\[^\x00-\x1F""<>|*?]{3,220}\.(?:exe|dll|jar|ahk|lua|hta|ps1|bat)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExeTokenRegex = new(
        @"([A-Za-z0-9_\-\.\s]{3,80}\.(?:exe|dll|jar|ahk|lua|hta|ps1|bat))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static List<FindingRecord> ScanLiveServices(List<string> limitations)
    {
        var findings = new List<FindingRecord>();
        if (!OperatingSystem.IsWindows())
            return findings;

        var totalTimer = Stopwatch.StartNew();
        var targets = new List<(string Label, int Pid)>();

        // 1. Resolve exact svchost PIDs hosting DPS, PcaSvc, and DcomLaunch
        try
        {
            using var searcher = new ManagementObjectSearcher(
                "SELECT Name, ProcessId FROM Win32_Service WHERE Name = 'DPS' OR Name = 'PcaSvc' OR Name = 'DcomLaunch'");
            using var results = searcher.Get();
            foreach (ManagementObject obj in results)
            {
                string? svcName = obj["Name"]?.ToString();
                if (string.IsNullOrWhiteSpace(svcName)) continue;
                if (obj["ProcessId"] != null && uint.TryParse(obj["ProcessId"].ToString(), out uint pid) && pid > 0)
                {
                    targets.Add((svcName, (int)pid));
                }
            }
        }
        catch (Exception ex)
        {
            limitations.Add($"Unable to resolve DPS/PcaSvc/DcomLaunch service host PIDs: {ex.Message}");
        }

        // 2. Add explorer.exe and dwm.exe
        foreach (var p in System.Diagnostics.Process.GetProcessesByName("explorer"))
        {
            targets.Add(("Explorer", p.Id));
            break;
        }
        foreach (var p in System.Diagnostics.Process.GetProcessesByName("dwm"))
        {
            targets.Add(("DWM", p.Id));
            break;
        }

        // 3. Add highest private-bytes csrss.exe (best effort; often PPL-protected)
        try
        {
            var csrss = System.Diagnostics.Process.GetProcessesByName("csrss")
                .OrderByDescending(p => { try { return p.PrivateMemorySize64; } catch { return 0L; } })
                .FirstOrDefault();
            if (csrss != null)
                targets.Add(("CSRSS", csrss.Id));
        }
        catch { }

        var globalDedup = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var (label, pid) in targets)
        {
            if (totalTimer.ElapsedMilliseconds > 4500)
            {
                limitations.Add("Service memory forensics reached 4.5s safety time budget.");
                break;
            }

            var hits = ScanSingleProcessMemory(label, pid, limitations, totalTimer);
            foreach (var hit in hits)
            {
                string key = $"{hit.ServiceLabel}:{hit.MatchedClient}";
                if (!globalDedup.Add(key)) continue;

                string ruleId = hit.ServiceLabel.ToUpperInvariant() switch
                {
                    "DPS" => hit.MatchedClient.StartsWith("Localhost MUP:", StringComparison.OrdinalIgnoreCase) ? "MEM-DPS-LOCALHOST-TRACE" : "MEM-DPS-CHEAT-TRACE",
                    "PCASVC" => "MEM-PCASVC-CHEAT-TRACE",
                    "EXPLORER" => "MEM-EXPLORER-CHEAT-TRACE",
                    "CSRSS" => "MEM-CSRSS-CHEAT-TRACE",
                    "DCOMLAUNCH" => "MEM-DCOMLAUNCH-JAR-TRACE",
                    "DWM" => hit.MatchedClient.StartsWith("Memory Clear:", StringComparison.OrdinalIgnoreCase) ? "MEM-DWM-CLEAR-TRACE" : "MEM-DWM-MACRO-TRACE",
                    _ => "MEM-SERVICE-CHEAT-TRACE"
                };

                bool isReviewOnly = hit.IsWiperTool || ruleId is "MEM-DWM-CLEAR-TRACE" or "MEM-DWM-MACRO-TRACE" or "MEM-DCOMLAUNCH-JAR-TRACE" or "MEM-DPS-LOCALHOST-TRACE";
                bool isHighRisk = !isReviewOnly;
                findings.Add(new FindingRecord
                {
                    RuleId = ruleId,
                    DetectionName = $"Live {hit.ServiceLabel} Memory Retains {(isReviewOnly ? "Forensic Trace" : "Cheat Client")}: {hit.MatchedClient}",
                    FindingTitle = $"{hit.ServiceLabel} Memory Trace: {hit.MatchedClient}",
                    Category = isReviewOnly ? FindingCategory.ExecutionArtifacts : FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = isHighRisk ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.NeedsReview,
                    Severity = isHighRisk ? Severity.Critical : (ruleId is "MEM-DWM-CLEAR-TRACE" ? Severity.High : Severity.Medium),
                    EvidenceStrength = EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    SoftwareState = SoftwareEvidenceState.SoftwareExecuted,
                    EvidenceSource = $"LiveServiceMemory:{hit.ServiceLabel} (PID {hit.ProcessId})",
                    ProcessId = hit.ProcessId,
                    ProcessName = hit.ServiceLabel,
                    ObservedTimestamp = DateTimeOffset.UtcNow,
                    IsInScanWindow = false,
                    EvidenceClusterId = $"CLUSTER-SVC-{hit.MatchedClient.ToLowerInvariant().Replace(" ", "-")}",
                    Interpretation = $"Read-only memory inspection of {hit.ServiceLabel} (PID {hit.ProcessId}) found execution trace matching '{hit.MatchedClient}': {PrivacyBoundary.RedactString(hit.RawSnippet)}. These service caches frequently survive Prefetch, Recycle Bin, and binary deletion.",
                    AlternativeLegitimateExplanations = hit.IsWiperTool
                        ? "Administrative disk/maintenance tool executed outside Minecraft."
                        : "Historical execution during the current OS boot session prior to scan.",
                    WhatIsProven = $"{hit.ServiceLabel} RAM contains the matched string referencing '{hit.MatchedClient}'.",
                    WhatIsNotProven = "Service memory trace proves prior execution/reference since OS boot, not active in-game injection right now.",
                    RecommendedReview = "Correlate with Prefetch, PCA logs, BAM, and USN Journal deletions."
                });
            }
        }

        return findings;
    }

    private static List<ServiceMemoryTraceHit> ScanSingleProcessMemory(
        string label,
        int pid,
        List<string> limitations,
        Stopwatch totalTimer)
    {
        var hits = new List<ServiceMemoryTraceHit>();
        IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, pid);
        if (hProc == IntPtr.Zero)
        {
            int err = Marshal.GetLastWin32Error();
            if (err == 5)
                limitations.Add($"Live {label} memory scan (PID {pid}) requires Administrator or PPL access (Access Denied).");
            return hits;
        }

        try
        {
            IntPtr addr = IntPtr.Zero;
            long totalRead = 0;
            byte[] buf = new byte[ChunkSize];
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            while (totalRead < MaxBytesPerProcess && totalTimer.ElapsedMilliseconds <= 4500)
            {
                if (VirtualQueryEx(hProc, addr, out MEMORY_BASIC_INFORMATION mbi, (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == 0)
                    break;

                bool readable = mbi.State == MEM_COMMIT &&
                                (mbi.Protect & PAGE_GUARD) == 0 &&
                                (mbi.Protect & PAGE_NOACCESS) == 0 &&
                                (mbi.Protect & 0xFE) != 0;

                long regionSize = (long)mbi.RegionSize;
                if (readable && regionSize > 0 && regionSize <= 32 * 1024 * 1024)
                {
                    long offset = 0;
                    while (offset < regionSize && totalRead < MaxBytesPerProcess && totalTimer.ElapsedMilliseconds <= 4500)
                    {
                        int toRead = (int)Math.Min(ChunkSize, regionSize - offset);
                        IntPtr chunkPtr = new((long)mbi.BaseAddress + offset);
                        if (ReadProcessMemory(hProc, chunkPtr, buf, toRead, out IntPtr readCount) && (long)readCount > 32)
                        {
                            int n = (int)(long)readCount;
                            totalRead += n;
                            foreach (var hit in ScanBufferForServiceTraces(buf.AsSpan(0, n), label, pid))
                            {
                                if (seen.Add(hit.MatchedClient) && hits.Count < 10)
                                    hits.Add(hit);
                            }
                        }
                        offset += toRead;
                    }
                }

                ulong next = (ulong)mbi.BaseAddress + (ulong)mbi.RegionSize;
                if (next <= (ulong)mbi.BaseAddress) break;
                addr = new IntPtr(unchecked((long)next));
            }
        }
        catch { }
        finally
        {
            CloseHandle(hProc);
        }

        return hits;
    }

    /// <summary>
    /// Scans an arbitrary raw byte chunk for both ASCII and unaligned UTF-16LE execution trace strings
    /// matching known Minecraft cheats or anti-forensic wipers. Pure and unit-testable.
    /// </summary>
    public static List<ServiceMemoryTraceHit> ScanBufferForServiceTraces(ReadOnlySpan<byte> bytes, string serviceLabel, int pid)
    {
        var results = new List<ServiceMemoryTraceHit>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // Scan ASCII strings + UTF-16LE at both even (0) and odd (1) byte alignments (Carve-style!)
        InspectTextStream(ExtractPrintableAscii(bytes), serviceLabel, pid, seen, results);
        InspectTextStream(ExtractPrintableUtf16(bytes, startOffset: 0), serviceLabel, pid, seen, results);
        InspectTextStream(ExtractPrintableUtf16(bytes, startOffset: 1), serviceLabel, pid, seen, results);

        return results;
    }

    private static void InspectTextStream(
        IEnumerable<string> tokens,
        string serviceLabel,
        int pid,
        HashSet<string> seen,
        List<ServiceMemoryTraceHit> results)
    {
        bool isDps = serviceLabel.Equals("DPS", StringComparison.OrdinalIgnoreCase);
        bool isPca = serviceLabel.Equals("PcaSvc", StringComparison.OrdinalIgnoreCase);
        bool isExplorer = serviceLabel.Equals("Explorer", StringComparison.OrdinalIgnoreCase);
        bool isDcom = serviceLabel.Equals("DcomLaunch", StringComparison.OrdinalIgnoreCase);
        bool isDwm = serviceLabel.Equals("DWM", StringComparison.OrdinalIgnoreCase);

        string[] benignDwmMacroTokens =
        {
            "configmacro", "crmacros", "altmacro", "endmacro", "noaltmacro",
            "macrodefinition", "macroblock", "macrodef", "hlsl"
        };

        foreach (string s in tokens)
        {
            if (s.Length < 8 || results.Count >= 10) continue;

            // DcomLaunch external "-jar <path>.jar" execution trace
            if (isDcom && s.Contains("-jar", StringComparison.OrdinalIgnoreCase))
            {
                var jm = Regex.Match(s, @"-jar\s+""?([A-Za-z]:\\[^""\r\n]{3,180}\.jar)""?", RegexOptions.IgnoreCase);
                if (jm.Success)
                {
                    string jarPath = jm.Groups[1].Value.Trim();
                    string key = $"DCOM:{jarPath}";
                    if (seen.Add(key))
                        results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, jarPath, $"External JAR: {Path.GetFileName(jarPath)}", Clip(s), IsWiperTool: false));
                }
                continue;
            }

            // DWM memory-clearing residual ") (0x..." and unusual Macro software titles
            if (isDwm)
            {
                var clearMatch = Regex.Match(s, @"([A-Za-z0-9_\-\.]+\.exe)\s*\(\d{2,7}\)\s*\(0x[0-9a-fA-F]{6,}\s*-\s*0x[0-9a-fA-F]{6,}\)");
                if (clearMatch.Success)
                {
                    string key = $"Memory Clear: {clearMatch.Groups[1].Value}";
                    if (seen.Add(key))
                        results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, clearMatch.Value, key, Clip(s), IsWiperTool: false));
                    continue;
                }

                if (s.Contains("macro", StringComparison.OrdinalIgnoreCase) && s.Length <= 80 &&
                    !benignDwmMacroTokens.Any(b => s.Contains(b, StringComparison.OrdinalIgnoreCase)))
                {
                    var macroMatch = Regex.Match(s, @"\b([A-Za-z0-9_]{2,24}\s*Macros?|Macros?\s*[A-Za-z0-9_]{2,24})\b", RegexOptions.IgnoreCase);
                    if (macroMatch.Success)
                    {
                        string lbl = $"DWM Macro: {macroMatch.Value.Trim()}";
                        if (seen.Add(lbl))
                            results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, macroMatch.Value.Trim(), lbl, Clip(s), IsWiperTool: false));
                    }
                }
                continue;
            }

            // DPS localhost/MUP execution trace
            if (isDps && s.Contains(@"\device\mup\localhost\", StringComparison.OrdinalIgnoreCase))
            {
                string key = "Localhost MUP: " + Path.GetFileName(s.TrimEnd('!'));
                if (seen.Add(key))
                    results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, s, key, Clip(s), IsWiperTool: false));
                continue;
            }

            // Skip unrelated web/UI noise unless line resembles an execution trace or drive path
            bool looksLikeTrace =
                (isDps && (s.Contains("!!", StringComparison.Ordinal) || s.Contains(".exe!", StringComparison.OrdinalIgnoreCase))) ||
                (isPca && (s.Contains("TRACE,", StringComparison.OrdinalIgnoreCase) || s.Contains(".exe", StringComparison.OrdinalIgnoreCase))) ||
                (isExplorer && (s.Contains("pcaclient", StringComparison.OrdinalIgnoreCase) || DrivePathRegex.IsMatch(s))) ||
                (!isDps && !isPca && !isExplorer && DrivePathRegex.IsMatch(s));

            if (!looksLikeTrace) continue;

            // Match wipers first only when path/token ends with executable name
            string lower = s.ToLowerInvariant();
            string? wiper = WiperExeTokens.FirstOrDefault(w => lower.Contains(w, StringComparison.Ordinal));
            if (wiper != null && seen.Add(wiper))
            {
                results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, wiper, wiper, Clip(s), IsWiperTool: true));
                continue;
            }

            // Match known cheat filenames / paths (ignore benign dev/repo strings)
            if (lower.Contains("minecraft-ss-forensics", StringComparison.Ordinal) ||
                lower.Contains("minecraftssforensics", StringComparison.Ordinal) ||
                lower.Contains("linux-", StringComparison.Ordinal) ||
                lower.Contains("macos", StringComparison.Ordinal) ||
                lower.Contains("darwin", StringComparison.Ordinal))
            {
                continue;
            }

            var pathMatch = DrivePathRegex.Match(s);
            string candidate = pathMatch.Success
                ? Path.GetFileName(pathMatch.Value)
                : ExeTokenRegex.Match(s) is { Success: true } tokenMatch
                    ? tokenMatch.Groups[1].Value.Trim()
                    : s;
            var cheatSig = CheatDetectionDatabase.MatchFileName(candidate);
            string? memInd = cheatSig == null ? CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(s) : null;

            if (cheatSig != null && seen.Add(cheatSig.Name))
            {
                results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, candidate, cheatSig.Name, Clip(s), IsWiperTool: false));
            }
            else if (memInd != null && seen.Add(memInd))
            {
                results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, memInd, memInd, Clip(s), IsWiperTool: false));
            }
        }
    }

    private static List<string> ExtractPrintableAscii(ReadOnlySpan<byte> bytes)
    {
        var list = new List<string>();
        var sb = new StringBuilder(128);
        for (int i = 0; i < bytes.Length; i++)
        {
            byte b = bytes[i];
            if (b >= 0x20 && b <= 0x7E)
            {
                if (sb.Length < 320) sb.Append((char)b);
            }
            else
            {
                if (sb.Length >= 8) list.Add(sb.ToString());
                sb.Clear();
            }
        }
        if (sb.Length >= 8) list.Add(sb.ToString());
        return list;
    }

    private static List<string> ExtractPrintableUtf16(ReadOnlySpan<byte> bytes, int startOffset)
    {
        var list = new List<string>();
        var sb = new StringBuilder(128);
        for (int i = startOffset; i + 1 < bytes.Length; i += 2)
        {
            char c = (char)(bytes[i] | (bytes[i + 1] << 8));
            if (c >= 0x20 && c <= 0x7E)
            {
                if (sb.Length < 320) sb.Append(c);
            }
            else
            {
                if (sb.Length >= 8) list.Add(sb.ToString());
                sb.Clear();
            }
        }
        if (sb.Length >= 8) list.Add(sb.ToString());
        return list;
    }

    private static string Clip(string s) => s.Length > 200 ? s[..200] + "..." : s;

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);
}
