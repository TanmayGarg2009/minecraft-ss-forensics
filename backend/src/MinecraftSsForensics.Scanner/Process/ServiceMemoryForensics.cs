using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Text;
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
    private const uint MEM_IMAGE = 0x1000000;
    private const uint PAGE_NOACCESS = 0x01;
    private const uint PAGE_GUARD = 0x100;
    private const long MaxBytesPerProcess = 96L * 1024 * 1024;

    private static readonly string[] IgnoredDwmModules =
    {
        "igc", "igd", "igdumdim", "nvwgf2um", "nvldumdx", "amdxc", "aticfx", "d3d11", "d3d12", "dxgi"
    };

    private static readonly string[] GpuShaderMacroNoiseTokens =
    {
        "dpasmacro", "leavemacro", "interleavemacro", "spirv", "llvm", "shadermacro", "intrinsicmacro"
    };

    private static readonly (string DisplayLabel, string[] Substrings)[] KnownMacroAppSignatures =
    {
        ("AutoHotkey", new[] { "autohotkey", ".ahk" }),
        ("Razer Synapse", new[] { "razer synapse" }),
        ("LGHUB", new[] { "lghub" }),
        ("Bloody", new[] { "bloody6", "bloody7", "bloody8", "bloody mouse" }),
        ("Glorious Core", new[] { "glorious core" }),
        ("TinyTask", new[] { "tinytask" }),
        ("OP Auto Clicker", new[] { "op auto clicker", "opautoclicker" }),
        ("GS Auto Clicker", new[] { "gs auto clicker", "gsautoclicker" }),
        ("SpeedAutoClicker", new[] { "speedautoclicker", "speed auto clicker" }),
        ("MurGee", new[] { "murgee" }),
        ("Macro Recorder", new[] { "macro recorder" }),
        ("Pulover Macro Creator", new[] { "pulover" })
    };

    private static readonly string[] MonitoredBinaryExtensions =
    {
        ".exe", ".dll", ".jar", ".ahk", ".lua", ".hta", ".ps1", ".bat"
    };

    public static bool ShouldSkipDwmRegion(uint memType, string? mappedModuleName)
    {
        if (memType != MEM_IMAGE) return false;
        if (string.IsNullOrEmpty(mappedModuleName)) return false;

        foreach (var prefix in IgnoredDwmModules)
        {
            if (mappedModuleName.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    public static bool IsGpuShaderCompilerString(string matchedString)
    {
        if (string.IsNullOrEmpty(matchedString)) return false;
        foreach (string tok in GpuShaderMacroNoiseTokens)
        {
            if (matchedString.Contains(tok, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool TryMatchKnownMacroApp(string s, out string displayName)
    {
        displayName = string.Empty;
        string lower = s.ToLowerInvariant();
        foreach (var (label, needles) in KnownMacroAppSignatures)
        {
            foreach (string needle in needles)
            {
                if (needle.StartsWith('.'))
                {
                    if (lower.EndsWith(needle, StringComparison.Ordinal) || lower.Contains(needle + " ", StringComparison.Ordinal))
                    {
                        displayName = label;
                        return true;
                    }
                }
                else if (lower.Contains(needle, StringComparison.Ordinal))
                {
                    displayName = label;
                    return true;
                }
            }
        }
        return false;
    }

    private static bool TryExtractDriveBinaryPath(string s, out string extractedPath)
    {
        extractedPath = string.Empty;
        for (int i = 0; i + 7 < s.Length; i++)
        {
            if (char.IsAsciiLetter(s[i]) && s[i + 1] == ':' && s[i + 2] == '\\')
            {
                int end = i + 3;
                while (end < s.Length && end - i < 224)
                {
                    char c = s[end];
                    if (c < 0x20 || c is '"' or '<' or '>' or '|' or '*' or '?')
                        break;
                    end++;
                }
                string span = s[i..end].TrimEnd('!', ' ', '\t');
                foreach (string ext in MonitoredBinaryExtensions)
                {
                    int extIdx = span.LastIndexOf(ext, StringComparison.OrdinalIgnoreCase);
                    if (extIdx > 3)
                    {
                        extractedPath = span[..(extIdx + ext.Length)];
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static bool TryExtractBinaryFileNameToken(string s, out string fileName)
    {
        fileName = string.Empty;
        foreach (string ext in MonitoredBinaryExtensions)
        {
            int idx = s.IndexOf(ext, StringComparison.OrdinalIgnoreCase);
            if (idx <= 0) continue;
            int start = idx;
            while (start > 0 && idx - start < 80)
            {
                char c = s[start - 1];
                if (char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.')
                    start--;
                else
                    break;
            }
            if (idx - start >= 2)
            {
                fileName = s[start..(idx + ext.Length)].Trim();
                return true;
            }
        }
        return false;
    }

    private static bool TryExtractDcomJarArg(string s, out string jarPath)
    {
        jarPath = string.Empty;
        int flagIdx = s.IndexOf("-jar", StringComparison.OrdinalIgnoreCase);
        if (flagIdx < 0) return false;
        int p = flagIdx + 4;
        while (p < s.Length && char.IsWhiteSpace(s[p])) p++;
        if (p < s.Length && s[p] == '"') p++;
        if (p + 7 >= s.Length || !char.IsAsciiLetter(s[p]) || s[p + 1] != ':' || s[p + 2] != '\\') return false;
        int end = p + 3;
        while (end < s.Length && end - p < 185 && s[end] is not ('"' or '\r' or '\n')) end++;
        string cand = s[p..end].Trim();
        if (cand.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
        {
            jarPath = cand;
            return true;
        }
        return false;
    }

    private static bool TryExtractDwmMemoryClearResidual(string s, out string exeName, out string snippet)
    {
        exeName = string.Empty;
        snippet = string.Empty;
        int exeIdx = s.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        int hexIdx = s.IndexOf("(0x", StringComparison.OrdinalIgnoreCase);
        if (exeIdx <= 0 || hexIdx <= exeIdx || !s.Contains(" - 0x", StringComparison.OrdinalIgnoreCase))
            return false;
        int start = exeIdx;
        while (start > 0 && exeIdx - start < 64)
        {
            char c = s[start - 1];
            if (char.IsAsciiLetterOrDigit(c) || c is '_' or '-' or '.') start--;
            else break;
        }
        exeName = s[start..(exeIdx + 4)];
        snippet = s[start..Math.Min(s.Length, hexIdx + 28)];
        return exeName.Length >= 5;
    }

    private const int ChunkSize = 512 * 1024;

    private static readonly string[] WiperExeTokens =
    {
        "fsutil.exe", "vssadmin.exe", "wevtutil.exe", "sdelete.exe", "sdelete64.exe",
        "bleachbit.exe", "autohotkey.exe", "autohotkey64.exe", "imdisk.exe", "osfmount.exe",
        "veracrypt.exe", "subst.exe", "kdmapper.exe"
    };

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
                string cleanSnippet = StripLeadingGarbageBeforeDrivePath(PrivacyBoundary.RedactString(hit.RawSnippet));
                bool isWindowsOld = cleanSnippet.Contains(@"\windows.old\", StringComparison.OrdinalIgnoreCase);
                bool isHighRisk = !isReviewOnly && !isWindowsOld;
                findings.Add(new FindingRecord
                {
                    RuleId = ruleId,
                    DetectionName = isWindowsOld
                        ? $"Previous OS Install (Windows.old) {hit.ServiceLabel} Trace: {hit.MatchedClient}"
                        : $"Live {hit.ServiceLabel} Memory Retains {(isReviewOnly ? "Forensic Trace" : "Cheat Client")}: {hit.MatchedClient}",
                    FindingTitle = isWindowsOld
                        ? $"[Windows.old] {hit.ServiceLabel} Memory Trace: {hit.MatchedClient}"
                        : $"{hit.ServiceLabel} Memory Trace: {hit.MatchedClient}",
                    Category = isReviewOnly || isWindowsOld ? FindingCategory.ExecutionArtifacts : FindingCategory.CheatArtifact,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = isHighRisk ? FindingClassification.ConfirmedCheatArtifact : FindingClassification.NeedsReview,
                    Severity = isWindowsOld ? Severity.Medium : (isHighRisk ? Severity.Critical : (ruleId is "MEM-DWM-CLEAR-TRACE" ? Severity.High : Severity.Medium)),
                    EvidenceStrength = isWindowsOld ? EvidenceStrength.Weak : EvidenceStrength.Strong,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    EvidenceTier = isWindowsOld ? EvidenceTier.UnverifiedHistoricalLead : (isHighRisk ? EvidenceTier.UnverifiedHistoricalLead : EvidenceTier.ContextualReview),
                    EvidenceTierExplicitlySet = isWindowsOld,
                    EvidenceBasis = isWindowsOld
                        ? "Previous OS Install (Windows.old) — leftover string from prior Windows installation; not active in current Minecraft instance."
                        : string.Empty,
                    SoftwareState = isWindowsOld ? SoftwareEvidenceState.SoftwarePresent : SoftwareEvidenceState.SoftwareExecuted,
                    EvidenceSource = $"LiveServiceMemory:{hit.ServiceLabel} (PID {hit.ProcessId})",
                    ProcessId = hit.ProcessId,
                    ProcessName = hit.ServiceLabel,
                    ObservedTimestamp = isWindowsOld ? null : DateTimeOffset.UtcNow,
                    IsInScanWindow = false,
                    EvidenceClusterId = $"CLUSTER-SVC-{hit.MatchedClient.ToLowerInvariant().Replace(" ", "-")}",
                    Interpretation = isWindowsOld
                        ? $"Read-only memory inspection of {hit.ServiceLabel} (PID {hit.ProcessId}) found a leftover reference inside C:\\Windows.old (previous Windows install) matching '{hit.MatchedClient}': {cleanSnippet}. This is NOT evidence that it loaded in the current Minecraft session."
                        : $"Read-only memory inspection of {hit.ServiceLabel} (PID {hit.ProcessId}) found execution trace matching '{hit.MatchedClient}': {cleanSnippet}. These service caches frequently survive Prefetch, Recycle Bin, and binary deletion.",
                    AlternativeLegitimateExplanations = isWindowsOld
                        ? "File remained inside C:\\Windows.old from a prior Windows OS installation or upgrade."
                        : hit.IsWiperTool
                            ? "Administrative disk/maintenance tool executed outside Minecraft."
                            : "Historical execution during the current OS boot session prior to scan.",
                    WhatIsProven = $"{hit.ServiceLabel} RAM contains the matched string referencing '{hit.MatchedClient}'.",
                    WhatIsNotProven = isWindowsOld
                        ? "Does NOT prove execution or loading inside the current Windows installation or active Minecraft instance."
                        : "Service memory trace proves prior execution/reference since OS boot, not active in-game injection right now.",
                    RecommendedReview = "Correlate with Prefetch, PCA logs, BAM, and USN Journal deletions."
                });
            }
        }

        return findings;
    }

    /// <summary>
    /// Trims stray UTF-16/adjacent prefix byte before a Windows drive path (e.g., "Bc:\windows.old\..." -> "c:\windows.old\...").
    /// </summary>
    public static string StripLeadingGarbageBeforeDrivePath(string? snippet)
    {
        if (string.IsNullOrEmpty(snippet) || snippet.Length < 4)
            return snippet ?? string.Empty;

        for (int i = 0; i < Math.Min(4, snippet.Length - 2); i++)
        {
            if (char.IsAsciiLetter(snippet[i]) && snippet[i + 1] == ':' && (snippet[i + 2] == '\\' || snippet[i + 2] == '/'))
            {
                if (i > 0 && char.IsAsciiLetterOrDigit(snippet[i - 1]) &&
                    (i == 1 || !char.IsAsciiLetterOrDigit(snippet[i - 2])))
                {
                    return snippet[i..];
                }
                return snippet;
            }
        }
        return snippet;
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

            bool isDwmTarget = label.Equals("DWM", StringComparison.OrdinalIgnoreCase);
            var mappedNameSb = isDwmTarget ? new StringBuilder(512) : null;
            var skippedImageBases = isDwmTarget ? new HashSet<ulong>() : null;

            while (totalRead < MaxBytesPerProcess && totalTimer.ElapsedMilliseconds <= 4500)
            {
                if (VirtualQueryEx(hProc, addr, out MEMORY_BASIC_INFORMATION mbi, (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>()) == 0)
                    break;

                bool readable = mbi.State == MEM_COMMIT &&
                                (mbi.Protect & PAGE_GUARD) == 0 &&
                                (mbi.Protect & PAGE_NOACCESS) == 0 &&
                                (mbi.Protect & 0xFE) != 0;

                if (readable && isDwmTarget && mbi.Type == MEM_IMAGE)
                {
                    ulong allocBase = (ulong)mbi.AllocationBase;
                    if (skippedImageBases!.Contains(allocBase))
                    {
                        readable = false;
                    }
                    else
                    {
                        mappedNameSb!.Clear();
                        if (GetMappedFileNameW(hProc, mbi.AllocationBase, mappedNameSb, (uint)mappedNameSb.Capacity) > 0)
                        {
                            string rawMapped = mappedNameSb.ToString();
                            int sep = rawMapped.LastIndexOfAny(new[] { '\\', '/' });
                            string modLeaf = sep >= 0 ? rawMapped[(sep + 1)..] : rawMapped;
                            if (ShouldSkipDwmRegion(mbi.Type, modLeaf))
                            {
                                skippedImageBases.Add(allocBase);
                                readable = false;
                            }
                        }
                    }
                }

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
            if (isDcom && TryExtractDcomJarArg(s, out string jarPath))
            {
                string key = $"DCOM:{jarPath}";
                if (seen.Add(key))
                    results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, jarPath, $"External JAR: {Path.GetFileName(jarPath)}", Clip(s), IsWiperTool: false));
                continue;
            }

            // DWM memory-clearing residual ") (0x..." and concrete macro/autoclicker software traces
            if (isDwm)
            {
                if (TryExtractDwmMemoryClearResidual(s, out string clearExe, out string clearSnippet))
                {
                    string key = $"Memory Clear: {clearExe}";
                    if (seen.Add(key))
                        results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, clearSnippet, key, Clip(s), IsWiperTool: false));
                    continue;
                }

                if (s.Length <= 160 &&
                    !IsGpuShaderCompilerString(s) &&
                    !benignDwmMacroTokens.Any(b => s.Contains(b, StringComparison.OrdinalIgnoreCase)) &&
                    TryMatchKnownMacroApp(s, out string macroApp))
                {
                    string lbl = $"DWM Macro: {macroApp}";
                    if (seen.Add(lbl))
                        results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, macroApp, lbl, Clip(s), IsWiperTool: false));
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

            bool hasDriveBinary = TryExtractDriveBinaryPath(s, out string driveBinaryPath);

            // Skip unrelated web/UI noise unless line resembles an execution trace or drive path
            bool looksLikeTrace =
                (isDps && (s.Contains("!!", StringComparison.Ordinal) || s.Contains(".exe!", StringComparison.OrdinalIgnoreCase))) ||
                (isPca && (s.Contains("TRACE,", StringComparison.OrdinalIgnoreCase) || s.Contains(".exe", StringComparison.OrdinalIgnoreCase))) ||
                (isExplorer && (s.Contains("pcaclient", StringComparison.OrdinalIgnoreCase) || hasDriveBinary)) ||
                (!isDps && !isPca && !isExplorer && hasDriveBinary);

            if (!looksLikeTrace) continue;

            // Match wipers first only when path/token ends with executable name
            string lower = s.ToLowerInvariant();
            string? wiper = WiperExeTokens.FirstOrDefault(w => lower.Contains(w, StringComparison.Ordinal));
            if (wiper != null && seen.Add(wiper))
            {
                results.Add(new ServiceMemoryTraceHit(serviceLabel, pid, wiper, wiper, Clip(s), IsWiperTool: true));
                continue;
            }

            // Match known cheat filenames / paths (ignore benign dev/repo/audit-tool strings)
            if (lower.Contains("minecraft-ss-forensics", StringComparison.Ordinal) ||
                lower.Contains("minecraftssforensics", StringComparison.Ordinal) ||
                CheatDetectionDatabase.IsKnownAuditOrSsTool(s) ||
                lower.Contains("linux-", StringComparison.Ordinal) ||
                lower.Contains("macos", StringComparison.Ordinal) ||
                lower.Contains("darwin", StringComparison.Ordinal))
            {
                continue;
            }

            string candidate = hasDriveBinary
                ? driveBinaryPath
                : TryExtractBinaryFileNameToken(s, out string tokName)
                    ? tokName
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

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetMappedFileNameW(IntPtr hProcess, IntPtr lpv, StringBuilder lpFilename, uint nSize);
}
