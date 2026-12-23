using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Correlation;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.App;

/// <summary>
/// Renders forensic scan results strictly in command-line console output.
/// Strips terminal control and directional override characters from untrusted file paths and strings.
/// </summary>
public static class ConsoleReportRenderer
{
    public static string SanitizeForConsole(string? text)
    {
        if (string.IsNullOrEmpty(text)) return string.Empty;

        var sb = new StringBuilder(text.Length);
        foreach (char ch in text)
        {
            int c = ch;
            // Strip ASCII C0/DEL, C1 control characters, zero-width, and bidi directional overrides
            if (c < 0x20 || c == 0x7F || (c >= 0x80 && c <= 0x9F) ||
                (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) ||
                (c >= 0x2066 && c <= 0x2069) || c == 0xFEFF)
            {
                sb.Append($"<U+{c:X4}>");
            }
            else
            {
                sb.Append(ch);
            }
        }
        return sb.ToString();
    }

    public static void RenderSummary(TextWriter output, StandaloneReport report, bool useColors = false)
    {
        report = PrivacyBoundary.CreateSanitizedCopy(report);
        bool color = useColors && !Console.IsOutputRedirected;

        WriteLineColored(output, new string('=', 68), ConsoleColor.DarkCyan, color);
        WriteLineColored(output, " MINECRAFT SS FORENSICS - SCAN SUMMARY", ConsoleColor.Cyan, color);
        WriteLineColored(output, new string('=', 68), ConsoleColor.DarkCyan, color);
        output.WriteLine($" Report ID   : {report.ReportId} ({report.ScanDurationMs / 1000.0:F1}s)");
        output.WriteLine($" Scanned     : {ForensicTimeFormatter.FormatIstDateTime(report.ScanStartedAt)}");

        var likelihoodColor = report.Verdict.LikelihoodScorePercent switch
        {
            >= 80 => ConsoleColor.Red,
            >= 60 => ConsoleColor.DarkRed,
            >= 35 => ConsoleColor.Yellow,
            >= 15 => ConsoleColor.Cyan,
            _ => ConsoleColor.Green
        };
        output.Write(" Cheat Risk  : ");
        WriteLineColored(output, $"{report.Verdict.LikelihoodScorePercent}% ({report.Verdict.LikelihoodBand})  [Active Instance: {report.Verdict.ActiveSessionRiskPercent}% | External/History: {report.Verdict.HistoricalExternalRiskPercent}%]", likelihoodColor, color);

        var verdictColor = report.Verdict.OverallAssessment switch
        {
            InvestigationVerdict.StrongEvidenceMinecraft => ConsoleColor.Red,
            InvestigationVerdict.SuspiciousRuntimeReview => ConsoleColor.Yellow,
            InvestigationVerdict.ProhibitedArtifactNotActive => ConsoleColor.DarkYellow,
            InvestigationVerdict.InconclusiveTelemetry => ConsoleColor.Magenta,
            _ => ConsoleColor.Green
        };
        output.Write(" Verdict     : ");
        WriteLineColored(output, report.Verdict.OverallAssessment, verdictColor, color);
        if (!string.IsNullOrWhiteSpace(report.Verdict.LikelihoodSummary))
            output.WriteLine($" Basis       : {SanitizeForConsole(report.Verdict.LikelihoodSummary)}");

        WriteLineColored(output, new string('-', 68), ConsoleColor.DarkGray, color);
        output.WriteLine($" Profiles: {report.MinecraftInstallations.Count} | Mods: {report.ModInventory.Count} ({report.SummaryCounts.VerifiedMods} verified, {report.SummaryCounts.ProhibitedMods} prohibited) | Accounts: {report.AltAccounts.Count}");
        output.WriteLine($" Active Processes: {report.RunningProcesses.Count} | Findings: {report.SummaryCounts.TotalFindings} | Limited Checks: {report.SummaryCounts.IncompleteOrFailedChecks}");
        int activeInj = report.Findings.Count(f => FindingCategoryMapper.Classify(f) == FindingCategoryMapper.ActiveInjection);
        int confCheat = report.Findings.Count(f => FindingCategoryMapper.Classify(f) == FindingCategoryMapper.ConfirmedCheat);
        int tamperCnt = report.Findings.Count(f => FindingCategoryMapper.Classify(f) == FindingCategoryMapper.AntiForensicTampering);
        int reviewCnt = report.Findings.Count(f => FindingCategoryMapper.Classify(f) == FindingCategoryMapper.SuspiciousNeedsReview);
        output.WriteLine($" Categories: Injection={activeInj} | Confirmed={confCheat} | Tampering={tamperCnt} | Review={reviewCnt}");
        output.WriteLine($" Evidence  : VerifiedProof={report.SummaryCounts.VerifiedProofFindings} | HistoricalLead(FilenameOnly)={report.SummaryCounts.HistoricalLeadFindings} | AntiForensic={report.SummaryCounts.AntiForensicAnomalyFindings} | RecoveredVSS/MFT={report.SummaryCounts.RecoveredDeletedCount} | MetaspaceOrphans={report.SummaryCounts.MetaspaceOrphanClassCount}");
        WriteLineColored(output, new string('-', 68), ConsoleColor.DarkGray, color);

        if (report.MinecraftInstallations.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, "INSTANCE VERDICTS — HACK LOADED IN INSTANCE?", ConsoleColor.Cyan, color);
            foreach (var inst in report.MinecraftInstallations)
            {
                var instColor = inst.HackLoadedStatus.StartsWith("YES", StringComparison.OrdinalIgnoreCase) ? ConsoleColor.Red
                    : inst.HackLoadedStatus.StartsWith("POSSIBLE", StringComparison.OrdinalIgnoreCase) ? ConsoleColor.Yellow
                    : inst.HackLoadedStatus.StartsWith("UNVERIFIED", StringComparison.OrdinalIgnoreCase) ? ConsoleColor.Gray
                    : ConsoleColor.Green;
                string activeTag = inst.IsActiveProcessInstance ? $" [ACTIVE PID {inst.ActiveProcessId}]" : string.Empty;
                output.Write($"  - {SanitizeForConsole(inst.Name)} ({SanitizeForConsole(inst.LauncherType)}){activeTag} | {inst.ModsInspected} mods -> ");
                WriteLineColored(output, inst.HackLoadedStatus, instColor, color);
                output.WriteLine($"    {SanitizeForConsole(inst.HackLoadedReason)}");
            }
        }

        if (report.RunningProcesses.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, "RUNNING MINECRAFT / TARGET PROCESSES", ConsoleColor.Cyan, color);
            foreach (var p in report.RunningProcesses)
            {
                output.WriteLine($"  - PID {p.ProcessId,-6} {SanitizeForConsole(p.ProcessName)} ({p.ModuleStatus})");
                if (!string.IsNullOrWhiteSpace(p.ExecutablePath))
                    output.WriteLine($"    Path: {SanitizeForConsole(p.ExecutablePath)}");
            }
        }

        var actionable = report.Findings
            .Where(f => f.Classification != FindingClassification.Informational && f.Severity >= Severity.Medium)
            .OrderByDescending(f => f.Severity)
            .ThenByDescending(f => f.Classification)
            .ToList();
        int hiddenCount = report.Findings.Count - actionable.Count;

        if (actionable.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, $"KEY FINDINGS ({actionable.Count})", ConsoleColor.Yellow, color);
            DateTimeOffset? javawStartUtc = report.RunningProcesses
                .Where(p => p.ProcessName.StartsWith("java", StringComparison.OrdinalIgnoreCase) && p.StartTime.HasValue)
                .Select(p => (DateTimeOffset?)p.StartTime!.Value.ToUniversalTime())
                .OrderByDescending(t => t)
                .FirstOrDefault();

            int idx = 1;
            foreach (var f in actionable.Take(12))
            {
                var sevColor = f.Severity switch
                {
                    Severity.Critical => ConsoleColor.Red,
                    Severity.High => ConsoleColor.DarkRed,
                    Severity.Medium => ConsoleColor.Yellow,
                    _ => ConsoleColor.Cyan
                };

                string bucket = FindingCategoryMapper.Classify(f);
                string tierTag = f.EvidenceTier switch
                {
                    EvidenceTier.VerifiedProof => "VERIFIED",
                    EvidenceTier.UnverifiedHistoricalLead => "FILENAME-LEAD",
                    EvidenceTier.AntiForensicAnomaly => "TAMPER",
                    _ => "REVIEW"
                };
                string ageTag = EvidenceTierClassifier.FormatBucketLabel(f.RecencyBucket);
                output.Write($"  {idx++,2}. ");
                WriteColored(output, $"[{f.Severity.ToString().ToUpperInvariant()}]", sevColor, color);
                output.WriteLine($" [{tierTag} | {ageTag} | {bucket}] {SanitizeForConsole(f.FindingTitle)}");
                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    output.WriteLine($"      File: {SanitizeForConsole(f.GetRedactedPath())}");
                if (f.ObservedTimestamp.HasValue)
                {
                    string rel = FindingCategoryMapper.FormatSessionRelativeOffset(f.ObservedTimestamp.Value, javawStartUtc, report.ScanStartedAt);
                    output.WriteLine($"      Time: {ForensicTimeFormatter.FormatIstDateTime(f.ObservedTimestamp.Value)} ({rel})");
                }
                if (!string.IsNullOrWhiteSpace(f.Interpretation))
                {
                    string shortFact = f.Interpretation.Length > 150 ? f.Interpretation[..150] + "..." : f.Interpretation;
                    output.WriteLine($"      Note: {SanitizeForConsole(shortFact)}");
                }
                if (!string.IsNullOrWhiteSpace(f.WhyItMatters))
                {
                    string shortWhy = f.WhyItMatters.Length > 140 ? f.WhyItMatters[..140] + "..." : f.WhyItMatters;
                    output.WriteLine($"      Why : {SanitizeForConsole(shortWhy)}");
                }
            }
            if (actionable.Count > 12)
                output.WriteLine($"  ... +{actionable.Count - 12} more (press [G] for Browser GUI or [F] for full list).");
        }
        else
        {
            output.WriteLine();
            WriteLineColored(output, "[OK] No high-risk or suspicious findings detected in inspected scope.", ConsoleColor.Green, color);
        }

        if (hiddenCount > 0)
        {
            output.WriteLine($"  (+{hiddenCount} low/informational note(s) hidden for clarity — press [F] or [G] to view all)");
        }
    }

    public static void RenderCategoryDetails(TextWriter output, StandaloneReport report, string mode)
    {
        report = PrivacyBoundary.CreateSanitizedCopy(report);
        output.WriteLine();
        switch (mode)
        {
            case "mods":
                output.WriteLine($"=== MOD INVENTORY ({report.ModInventory.Count}) ===");
                foreach (var m in report.ModInventory)
                {
                    output.WriteLine($"  [{m.VerificationState,-20}] {SanitizeForConsole(m.FileName)} | ModId={SanitizeForConsole(m.ModId)} | Loader={m.Loader} | Policy={m.GameplayPolicy}");
                    if (!string.IsNullOrWhiteSpace(m.ConflictDetails))
                        output.WriteLine($"      Note: {SanitizeForConsole(m.ConflictDetails)}");
                }
                break;
            case "findings":
                output.WriteLine($"=== DETAILED FINDINGS ({report.Findings.Count}) ===");
                foreach (var f in report.Findings.OrderByDescending(x => x.Severity))
                {
                    output.WriteLine($"[{f.Severity}] {SanitizeForConsole(f.FindingTitle)} ({f.RuleId})");
                    output.WriteLine($"  Path     : {SanitizeForConsole(f.FilePath)}");
                    output.WriteLine($"  SHA-256  : {f.FileSha256}");
                    output.WriteLine($"  Proven   : {SanitizeForConsole(f.WhatIsProven)}");
                    output.WriteLine($"  NotProven: {SanitizeForConsole(f.WhatIsNotProven)}");
                    output.WriteLine($"  Technical: {SanitizeForConsole(f.TechnicalExplanation)}");
                    output.WriteLine();
                }
                break;
            case "checks":
                output.WriteLine($"=== DIAGNOSTIC CHECKS & COLLECTOR OUTCOMES ({report.CollectionOutcomes.Count}) ===");
                foreach (var c in report.CollectionOutcomes)
                    output.WriteLine($"  - {c.CollectorName,-26} {c.Status,-16} Items={c.ItemsCollected,-5} {SanitizeForConsole(c.Reason)}");
                break;
        }
    }

    private static void WriteColored(TextWriter output, string text, ConsoleColor color, bool useColors)
    {
        if (!useColors)
        {
            output.Write(text);
            return;
        }
        var prev = Console.ForegroundColor;
        Console.ForegroundColor = color;
        output.Write(text);
        Console.ForegroundColor = prev;
    }

    private static void WriteLineColored(TextWriter output, string text, ConsoleColor color, bool useColors)
    {
        WriteColored(output, text + Environment.NewLine, color, useColors);
    }
}
