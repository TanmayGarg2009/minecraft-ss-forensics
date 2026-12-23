using System;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Correlation;

/// <summary>
/// Canonical 4-bucket forensic finding taxonomy used consistently across CMD summaries,
/// HTML reports, and session-anchored timelines without altering the sealed JSON schema.
/// </summary>
public static class FindingCategoryMapper
{
    public const string ActiveInjection = "Active Injection / Payload";
    public const string ConfirmedCheat = "Confirmed Cheat Artifact";
    public const string AntiForensicTampering = "Anti-Forensic Tampering";
    public const string SuspiciousNeedsReview = "Suspicious / Needs Review";

    public static string Classify(FindingRecord finding)
    {
        if (finding == null) return SuspiciousNeedsReview;
        string rule = finding.RuleId ?? string.Empty;

        // 1. Active Injection / Payload (live runtime hooks, manual-mapped PE, Metaspace orphan classes, CoW .text scars, correlated unverified JAR -> unsigned temp DLL)
        if (rule is "PROC-ACTIVE-EMBEDDED-DLL-INJECTION" or "PROC-MANUAL-MAPPED-PE" or
                "PROC-ZEROED-PE-HEADER" or "PROC-PEB-UNLINKED-DLL" or "PROC-UNBACKED-THREAD" or
                "PROC-INJECTED-JNI-DLL" or "PROC-OPENGL-RENDER-HOOK" or "PROC-JVM-ATTACH-ACTIVE" or
                "PROC-METASPACE-ORPHAN-CLASS" or "PROC-COW-TEXT-PATCH" or "PROC-HANDLE-STRIPPING" or
                "PROC-CHEAT-PROCESS-RUNNING" or "PROC-SPOOFED-SYSTEM-HANDLE" or
                "MAC-DYLD-INJECT" or "LINUX-MEMFD-EXEC" or "LINUX-LD-PRELOAD" or
                "LINUX-DELETED-SO-MAPPED" or "LINUX-DELETED-EXE-RUNNING" or
                "SYSMON-REMOTE-THREAD" or "SYSMON-DRIVER-LOAD" ||
            (rule == "PROC-EXTERNAL-PROCESS-HANDLE" && finding.Severity >= Severity.High) ||
            (finding.EvidenceCategory == EvidenceCategory.Injected && finding.Severity >= Severity.High))
        {
            return ActiveInjection;
        }

        // 2. Anti-Forensic Tampering (keep DiagTrack/DusmSvc Low/Info and uncorroborated deleted Prefetch JARs in Needs Review unless High)
        if (rule == "EXEC-PREFETCH-DELETED-TARGET")
            return finding.Severity >= Severity.High ? AntiForensicTampering : SuspiciousNeedsReview;

        if (rule.StartsWith("ANTIFORENSIC-", StringComparison.OrdinalIgnoreCase) ||
            rule.StartsWith("KERNEL-", StringComparison.OrdinalIgnoreCase) ||
            rule is "EXEC-POWERSHELL-TAMPER" or "EXEC-PS-SCRIPTBLOCK-EVASION" or
                "EXEC-ANTIFORENSIC-TOOL-RUN" or "EXEC-SESSION-SELF-DESTRUCT" or
                "HIST-USN-SCOPED-DELETION" or "HIST-USN-SECURE-WIPE" or "HIST-USN-JOURNAL-RESET" or
                "HIST-SHIMCACHE-TAMPER" or "HIST-LOGGZ-GAP" or "HIST-CMDLINE-WIPE" or
                "FILE-NTFS-MFT-TIMESTOMP" or
                "FILE-UNICODE-SPOOFING" or "MAC-SIP-DISABLED" or "MAC-GATEKEEPER-DISABLED")
        {
            if (rule is "ANTIFORENSIC-SECONDARY-SERVICE-RESTARTED" or "ANTIFORENSIC-TEMP-CLEARED" ||
                (rule == "FILE-NTFS-MFT-TIMESTOMP" && finding.Severity < Severity.High))
                return SuspiciousNeedsReview;
            return AntiForensicTampering;
        }

        // 3. Confirmed Cheat Artifact (strictly Verified Proof content/hash/recovered/bytecode — never filename-only Historical Leads unless explicitly classified)
        if (rule is "CHEAT-BYTECODE-CLASS" or "CHEAT-LOGGZ-HISTORY" or "CHEAT-LOG-LATEST-MATCH" or
                "MOD-PROHIBITED-POLICY" or "MOD-SINGLE-FEATURE-REACH" or "MOD-SINGLE-FEATURE-TIMER-SPEED" or
                "MOD-SINGLE-FEATURE-ESP" or "MOD-SINGLE-FEATURE-AUTOCLICKER" or
                "RECOVERED-VSS-CHEAT" or "RECOVERED-MFT-CHEAT" or
                "HIST-AMCACHE-SHA1-VERIFIED" or "HIST-CI-HASH-MATCH" or "HIST-SRUM-DELETED-EXE" or
                "RECYCLE-BIN-CHEAT-DELETED-VERIFIED" or "FILE-STAGED-CHEAT-JAR" or
                "FILE-PE-CHEAT-STRINGS" or "HIST-CRASHDUMP-CHEAT" or
                "MOD-ACTIVE-XRAY-RESOURCEPACK" ||
            (finding.EvidenceTier == EvidenceTier.VerifiedProof && finding.Classification == FindingClassification.ConfirmedCheatArtifact))
        {
            return ConfirmedCheat;
        }

        // 4. Everything else (Unverified filename-only Historical Leads, low-confidence heuristics, metadata warnings, FAT32/exFAT, cloud sync, info notes)
        return SuspiciousNeedsReview;
    }

    public static string FormatSessionRelativeOffset(DateTimeOffset eventTimeUtc, DateTimeOffset? javawStartUtc, DateTimeOffset scanStartUtc)
    {
        if (javawStartUtc.HasValue)
        {
            TimeSpan delta = eventTimeUtc - javawStartUtc.Value;
            string sign = delta.TotalSeconds >= 0 ? "+" : "-";
            TimeSpan abs = delta.Duration();
            if (abs.TotalMinutes < 120)
                return $"{sign}{(int)abs.TotalMinutes}m {abs.Seconds:D2}s vs javaw";
            if (abs.TotalHours < 72)
                return $"{sign}{abs.TotalHours:F1}h vs javaw";
            return $"{sign}{abs.TotalDays:F0}d vs javaw";
        }

        TimeSpan scanDelta = scanStartUtc - eventTimeUtc;
        if (scanDelta.TotalSeconds < 0) return "during scan";
        if (scanDelta.TotalMinutes < 120) return $"-{(int)scanDelta.TotalMinutes}m before scan";
        if (scanDelta.TotalHours < 72) return $"-{scanDelta.TotalHours:F1}h before scan";
        return $"-{scanDelta.TotalDays:F0}d before scan";
    }
}
