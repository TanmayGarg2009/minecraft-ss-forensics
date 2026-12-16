using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;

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
        bool color = useColors && !Console.IsOutputRedirected;

        WriteLineColored(output, new string('=', 74), ConsoleColor.DarkCyan, color);
        WriteLineColored(output, " MINECRAFT SS FORENSICS - CMD INVESTIGATION SUMMARY", ConsoleColor.Cyan, color);
        WriteLineColored(output, new string('=', 74), ConsoleColor.DarkCyan, color);
        output.WriteLine($" Scan ID       : {report.ReportId}");
        output.WriteLine($" Timestamp     : {report.ScanStartedAt:yyyy-MM-dd HH:mm:ss} UTC ({report.ScanDurationMs} ms)");
        output.WriteLine($" Mode / Policy : {report.ScanMode} / {report.PolicyEvaluation.AppliedGamemode}");
        output.WriteLine($" Online Hash   : {(report.Consent.PerformOnlineVerification ? "Enabled (Opt-In)" : "Disabled (Offline Only)")}");
        output.WriteLine($" Browser Audit : {(report.Consent.InspectBrowserHistory ? "Enabled (Opt-In)" : "Skipped (Opt-Out)")}");
        output.WriteLine();

        var verdictColor = report.Verdict.OverallAssessment switch
        {
            InvestigationVerdict.StrongEvidenceMinecraft => ConsoleColor.Red,
            InvestigationVerdict.SuspiciousRuntimeReview => ConsoleColor.Yellow,
            InvestigationVerdict.ProhibitedArtifactNotActive => ConsoleColor.DarkYellow,
            InvestigationVerdict.InconclusiveTelemetry => ConsoleColor.Magenta,
            _ => ConsoleColor.Green
        };

        output.Write(" VERDICT       : ");
        WriteLineColored(output, report.Verdict.OverallAssessment, verdictColor, color);

        var likelihoodColor = report.Verdict.LikelihoodScorePercent switch
        {
            >= 80 => ConsoleColor.Red,
            >= 60 => ConsoleColor.DarkRed,
            >= 35 => ConsoleColor.Yellow,
            >= 15 => ConsoleColor.Cyan,
            _ => ConsoleColor.Green
        };
        output.Write(" CHEAT RISK    : ");
        WriteLineColored(output, $"{report.Verdict.LikelihoodScorePercent}% ({report.Verdict.LikelihoodBand})", likelihoodColor, color);
        if (!string.IsNullOrWhiteSpace(report.Verdict.LikelihoodSummary))
            output.WriteLine($" Likelihood    : {SanitizeForConsole(report.Verdict.LikelihoodSummary)}");

        output.WriteLine($" Summary       : {SanitizeForConsole(report.Verdict.Recommendation)}");
        foreach (var t in report.Verdict.KeyTakeaways)
            output.WriteLine($"   * {SanitizeForConsole(t)}");
        output.WriteLine();

        WriteLineColored(output, new string('-', 74), ConsoleColor.DarkGray, color);
        output.WriteLine($" Installations : {report.MinecraftInstallations.Count}   |  Mods Audited  : {report.ModInventory.Count} (Verified: {report.SummaryCounts.VerifiedMods}, Unknown: {report.SummaryCounts.UnverifiedMods}, Prohibited: {report.SummaryCounts.ProhibitedMods})");
        output.WriteLine($" Processes     : {report.RunningProcesses.Count}   |  Modules Loaded: {report.LoadedModules.Count}");
        output.WriteLine($" Findings      : {report.SummaryCounts.TotalFindings}  (Critical: {report.SummaryCounts.Critical}, High: {report.SummaryCounts.High}, Medium: {report.SummaryCounts.Medium}, Low: {report.SummaryCounts.Low}, Info: {report.SummaryCounts.Informational})");
        output.WriteLine($" Incomplete    : {report.SummaryCounts.IncompleteOrFailedChecks} check(s) limited/unavailable");
        output.WriteLine($" Integrity     : {report.ReportIntegrityHash}");
        WriteLineColored(output, new string('-', 74), ConsoleColor.DarkGray, color);

        if (report.RunningProcesses.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, "[*] ACTIVE PROCESSES INSPECTED", ConsoleColor.Cyan, color);
            foreach (var p in report.RunningProcesses)
            {
                output.WriteLine($"  - PID {p.ProcessId,-6} {SanitizeForConsole(p.ProcessName),-18} Modules={p.ModuleStatus} Start={p.StartTime?.ToUniversalTime().ToString("HH:mm:ss 'UTC'") ?? "?"}");
                if (!string.IsNullOrWhiteSpace(p.ExecutablePath))
                    output.WriteLine($"      Path : {SanitizeForConsole(p.ExecutablePath)}");
                if (!string.IsNullOrWhiteSpace(p.AmbiguityReason))
                    output.WriteLine($"      Note : {SanitizeForConsole(p.AmbiguityReason)}");
            }
        }

        if (report.Findings.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, $"[!] FORENSIC FINDINGS ({report.Findings.Count})", ConsoleColor.Yellow, color);
            int idx = 1;
            foreach (var f in report.Findings.OrderByDescending(x => x.Severity))
            {
                var sevColor = f.Severity switch
                {
                    Severity.Critical => ConsoleColor.Red,
                    Severity.High => ConsoleColor.DarkRed,
                    Severity.Medium => ConsoleColor.Yellow,
                    Severity.Low => ConsoleColor.Cyan,
                    _ => ConsoleColor.Gray
                };

                output.Write($"  [{idx++,2}] ");
                WriteColored(output, $"[{f.Severity.ToString().ToUpperInvariant(),-8}]", sevColor, color);
                output.WriteLine($" {SanitizeForConsole(f.FindingTitle)}");
                output.WriteLine($"       Rule: {f.RuleId} | State: {f.SoftwareState} | Source: {SanitizeForConsole(f.EvidenceSource)} | Conf: {f.Confidence}");
                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    output.WriteLine($"       Path: {SanitizeForConsole(f.FilePath)}");
                if (!string.IsNullOrWhiteSpace(f.Interpretation))
                    output.WriteLine($"       Fact: {SanitizeForConsole(f.Interpretation)}");
                if (!string.IsNullOrWhiteSpace(f.Limitations))
                    output.WriteLine($"       Limit: {SanitizeForConsole(f.Limitations)}");
            }
        }
        else
        {
            output.WriteLine();
            WriteLineColored(output, "[OK] No suspicious findings or policy violations recorded in inspected scope.", ConsoleColor.Green, color);
        }

        var limitedOutcomes = report.CollectionOutcomes
            .Where(o => o.Status != CollectionStatus.Success)
            .ToList();
        if (limitedOutcomes.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, "[i] COLLECTION SCOPE & LIMITATIONS", ConsoleColor.DarkYellow, color);
            foreach (var o in limitedOutcomes)
            {
                output.WriteLine($"  - {o.CollectorName}: {o.Status} — {SanitizeForConsole(o.Reason)}");
            }
        }

        if (report.TimelineEvents.Count > 0)
        {
            output.WriteLine();
            WriteLineColored(output, "[*] RECENT FORENSIC TIMELINE (LATEST 12 UTC EVENTS)", ConsoleColor.Cyan, color);
            foreach (var ev in report.TimelineEvents.Take(12))
            {
                output.WriteLine($"  - {ev.Timestamp:yyyy-MM-dd HH:mm:ss} UTC | {ev.Source,-24} | {SanitizeForConsole(ev.Description)}");
            }
        }
    }

    public static void RenderCategoryDetails(TextWriter output, StandaloneReport report, string mode)
    {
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
