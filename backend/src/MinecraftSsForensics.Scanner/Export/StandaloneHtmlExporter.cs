using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using MinecraftSsForensics.Scanner.Models;
using MinecraftSsForensics.Scanner.Observations;
using MinecraftSsForensics.Scanner.Process;

namespace MinecraftSsForensics.Scanner.Export;

/// <summary>
/// Generates a clean, self-contained offline HTML report with interactive tabs and filtering.
/// All untrusted paths and findings pass through PrivacyBoundary and WebUtility.HtmlEncode.
/// </summary>
public static class StandaloneHtmlExporter
{
    public static string ExportToHtml(StandaloneReport report)
    {
        report = PrivacyBoundary.CreateSanitizedCopy(report);
        report.RecomputeSummaryCounts();

        bool incompleteCoverage = report.SummaryCounts.IncompleteOrFailedChecks > 0 ||
                                  report.CollectionOutcomes.Any(o => o.Status is not (CollectionStatus.Success or CollectionStatus.PartialSuccess));

        var actionableFindings = report.Findings
            .Where(f => f.Classification != FindingClassification.Informational && f.Severity >= Severity.Medium)
            .OrderByDescending(f => f.Severity)
            .ToList();

        var sb = new StringBuilder(65_536);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("  <meta charset=\"UTF-8\">");
        sb.AppendLine("  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1.0\">");
        sb.AppendLine($"  <title>Minecraft SS Forensics — {E(report.ReportId)}</title>");
        sb.AppendLine("  <style>");
        sb.AppendLine(GetEmbeddedCss());
        sb.AppendLine("  </style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");

        AppendHeader(sb, report, actionableFindings.Count);

        sb.AppendLine("  <main class=\"page\">");
        AppendOverviewTab(sb, report, actionableFindings, incompleteCoverage);
        AppendInstancesAndModsTab(sb, report);
        AppendFindingsTab(sb, report, actionableFindings.Count);
        AppendSystemTab(sb, report, incompleteCoverage);
        sb.AppendLine("  </main>");

        sb.AppendLine("  <footer class=\"footer\">");
        sb.AppendLine($"    <span>Report {E(report.ReportId)} &middot; v{E(report.ScannerVersion)} &middot; {E(report.ScanStartedAt.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))} UTC</span>");
        sb.AppendLine($"    <span class=\"mono\">SHA-256: {E(Truncate(report.ReportIntegrityHash, 24))}</span>");
        sb.AppendLine("  </footer>");

        sb.AppendLine("  <script>");
        sb.AppendLine(GetEmbeddedJs());
        sb.AppendLine("  </script>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");

        return sb.ToString();
    }

    public static void SaveToFile(StandaloneReport report, string filePath)
    {
        File.WriteAllText(filePath, ExportToHtml(report), Encoding.UTF8);
    }

    private static void AppendHeader(StringBuilder sb, StandaloneReport report, int actionableCount)
    {
        string riskClass = GetRiskToneClass(report.Verdict.LikelihoodScorePercent);
        sb.AppendLine("  <header class=\"header\">");
        sb.AppendLine("    <div class=\"header-inner\">");
        sb.AppendLine("      <div class=\"brand\">");
        sb.AppendLine("        <div class=\"brand-badge\" aria-hidden=\"true\">");
        sb.AppendLine("          <svg width=\"18\" height=\"18\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\"><path d=\"M12 2L4 5v6c0 5.55 3.84 10.74 8 12 4.16-1.26 8-6.45 8-12V5l-8-3z\"/><path d=\"M9 12l2 2 4-4\"/></svg>");
        sb.AppendLine("        </div>");
        sb.AppendLine("        <div>");
        sb.AppendLine("          <div class=\"brand-title\">Minecraft SS Forensics</div>");
        sb.AppendLine($"          <div class=\"brand-sub\">{E(report.ScanStartedAt.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture))} UTC &middot; {report.ScanDurationMs / 1000.0:F1}s</div>");
        sb.AppendLine("        </div>");
        sb.AppendLine("      </div>");

        sb.AppendLine("      <nav class=\"tabs no-print\" aria-label=\"Sections\">");
        sb.AppendLine("        <button type=\"button\" class=\"tab active\" onclick=\"switchTab('tab-home', this)\">Overview</button>");
        sb.AppendLine($"        <button type=\"button\" class=\"tab\" onclick=\"switchTab('tab-mods', this)\">Instances &amp; Mods ({report.ModInventory.Count})</button>");
        sb.AppendLine($"        <button type=\"button\" class=\"tab\" onclick=\"switchTab('tab-findings', this)\">Findings ({actionableCount})</button>");
        sb.AppendLine("        <button type=\"button\" class=\"tab\" onclick=\"switchTab('tab-system', this)\">System &amp; Coverage</button>");
        sb.AppendLine("      </nav>");

        sb.AppendLine("      <div class=\"header-actions no-print\">");
        sb.AppendLine($"        <span class=\"pill {riskClass} mono\">{report.Verdict.LikelihoodScorePercent}% {E(report.Verdict.LikelihoodBand)}</span>");
        sb.AppendLine("        <button type=\"button\" class=\"btn\" onclick=\"window.print()\">Print / PDF</button>");
        sb.AppendLine("      </div>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </header>");
    }

    private static void AppendOverviewTab(
        StringBuilder sb,
        StandaloneReport report,
        List<FindingRecord> actionableFindings,
        bool incompleteCoverage)
    {
        int score = Math.Clamp(report.Verdict.LikelihoodScorePercent, 0, 100);
        string riskClass = GetRiskToneClass(score);
        string friendlyVerdict = GetFriendlyVerdictTitle(report);
        const double circum = 263.89; // r=42
        double dashOffset = circum - (circum * score / 100.0);

        sb.AppendLine("    <section id=\"tab-home\" class=\"pane active\">");

        // Hero card
        sb.AppendLine($"      <div class=\"card hero-card {riskClass}\">");
        sb.AppendLine("        <div class=\"gauge-box\">");
        sb.AppendLine("          <svg class=\"gauge\" viewBox=\"0 0 100 100\" role=\"img\" aria-label=\"Cheating Likelihood\">");
        sb.AppendLine("            <circle class=\"gauge-bg\" cx=\"50\" cy=\"50\" r=\"42\" />");
        sb.AppendLine($"            <circle class=\"gauge-arc\" cx=\"50\" cy=\"50\" r=\"42\" stroke-dasharray=\"{circum:F2}\" stroke-dashoffset=\"{dashOffset:F2}\" />");
        sb.AppendLine("          </svg>");
        sb.AppendLine("          <div class=\"gauge-label\">");
        sb.AppendLine($"            <div class=\"gauge-num mono\">{score}%</div>");
        sb.AppendLine($"            <div class=\"gauge-sub\">{E(report.Verdict.LikelihoodBand)}</div>");
        sb.AppendLine("          </div>");
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"hero-text\">");
        sb.AppendLine("          <div class=\"eyebrow\">Cheating Likelihood Estimate</div>");
        sb.AppendLine($"          <h1 class=\"hero-title\">{E(friendlyVerdict)}</h1>");
        sb.AppendLine($"          <p class=\"hero-desc\">{E(!string.IsNullOrWhiteSpace(report.Verdict.LikelihoodSummary) ? report.Verdict.LikelihoodSummary : report.Verdict.Recommendation)}</p>");
        if (report.Verdict.LikelihoodFactors.Count > 0)
        {
            sb.AppendLine("          <ul class=\"clean-list\">");
            foreach (var f in report.Verdict.LikelihoodFactors.Take(4))
                sb.AppendLine($"            <li>{E(f)}</li>");
            sb.AppendLine("          </ul>");
        }
        sb.AppendLine("        </div>");
        sb.AppendLine("      </div>");

        // 4 simple numbers
        sb.AppendLine("      <div class=\"stats-row\">");
        AppendStatTile(sb, "Minecraft Profiles", report.MinecraftInstallations.Count.ToString(CultureInfo.InvariantCulture), "");
        AppendStatTile(sb, "Mods Verified", $"{report.SummaryCounts.VerifiedMods} / {report.ModInventory.Count}", report.SummaryCounts.ProhibitedMods > 0 ? "text-red" : "text-ok");
        AppendStatTile(sb, "Issues Flagged", actionableFindings.Count.ToString(CultureInfo.InvariantCulture), actionableFindings.Count > 0 ? "text-warn" : "text-ok");
        AppendStatTile(sb, "Running Processes", report.RunningProcesses.Count.ToString(CultureInfo.InvariantCulture), "");
        sb.AppendLine("      </div>");

        // Top Key Findings (no clutter)
        sb.AppendLine("      <div class=\"card\">");
        sb.AppendLine("        <div class=\"card-head\">");
        sb.AppendLine($"          <h2>Key Issues Found ({actionableFindings.Count})</h2>");
        if (report.Findings.Count > 0)
            sb.AppendLine("          <button type=\"button\" class=\"link-btn no-print\" onclick=\"jumpTab('tab-findings')\">View all findings &rarr;</button>");
        sb.AppendLine("        </div>");

        if (actionableFindings.Count == 0)
        {
            sb.AppendLine("        <div class=\"empty-clean\">No high-risk cheat clients, injectors, or macro files were flagged.</div>");
        }
        else
        {
            sb.AppendLine("        <div class=\"issue-list\">");
            foreach (var f in actionableFindings.Take(6))
            {
                string sevPill = f.Severity is Severity.Critical or Severity.High ? "pill-danger" : "pill-warn";
                sb.AppendLine("          <div class=\"issue-row\">");
                sb.AppendLine($"            <span class=\"pill {sevPill}\">{f.Severity}</span>");
                sb.AppendLine("            <div class=\"issue-main\">");
                sb.AppendLine($"              <div class=\"issue-title\">{E(f.FindingTitle)}</div>");
                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    sb.AppendLine($"              <div class=\"issue-path mono\">{E(f.GetRedactedPath())}</div>");
                sb.AppendLine($"              <div class=\"issue-note\">{E(Truncate(!string.IsNullOrWhiteSpace(f.Interpretation) ? f.Interpretation : f.TechnicalExplanation, 190))}</div>");
                sb.AppendLine("            </div>");
                sb.AppendLine("          </div>");
            }
            sb.AppendLine("        </div>");
        }
        sb.AppendLine("      </div>");

        // Running processes + instance paths side-by-side
        sb.AppendLine("      <div class=\"grid-2\">");

        sb.AppendLine("        <div class=\"card\">");
        sb.AppendLine("          <div class=\"card-head\"><h2>Active Processes</h2><button type=\"button\" class=\"link-btn no-print\" onclick=\"jumpTab('tab-system')\">Details &rarr;</button></div>");
        if (report.RunningProcesses.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-clean\">No Minecraft or launcher processes were open during scan.</div>");
        }
        else
        {
            sb.AppendLine("          <ul class=\"simple-items\">");
            foreach (var p in report.RunningProcesses)
            {
                sb.AppendLine("            <li>");
                sb.AppendLine($"              <div class=\"row-between\"><strong>{E(p.ProcessName)}</strong><span class=\"mono muted\">PID {p.ProcessId}</span></div>");
                if (!string.IsNullOrWhiteSpace(p.ExecutablePath))
                    sb.AppendLine($"              <div class=\"mono path-small\">{E(p.ExecutablePath)}</div>");
                sb.AppendLine("            </li>");
            }
            sb.AppendLine("          </ul>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("        <div class=\"card\">");
        sb.AppendLine("          <div class=\"card-head\"><h2>Minecraft Profiles</h2><button type=\"button\" class=\"link-btn no-print\" onclick=\"jumpTab('tab-mods')\">Browse mods &rarr;</button></div>");
        if (report.MinecraftInstallations.Count == 0)
        {
            sb.AppendLine("          <div class=\"empty-clean\">No Minecraft folders detected.</div>");
        }
        else
        {
            sb.AppendLine("          <ul class=\"simple-items\">");
            foreach (var inst in report.MinecraftInstallations.Take(8))
            {
                int modCount = report.ModInventory.Count(m => string.Equals(m.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase));
                sb.AppendLine("            <li>");
                sb.AppendLine($"              <div class=\"row-between\"><strong>{E(inst.Name)}</strong><span class=\"pill pill-muted\">{E(inst.LauncherType)} &middot; {modCount} mods</span></div>");
                sb.AppendLine($"              <div class=\"mono path-small\">{E(inst.RootPath)}</div>");
                sb.AppendLine("            </li>");
            }
            sb.AppendLine("          </ul>");
        }
        sb.AppendLine("        </div>");

        sb.AppendLine("      </div>");

        if (incompleteCoverage)
        {
            sb.AppendLine("      <div class=\"notice\">Some Windows history logs (Prefetch, Event Logs, or USN Journal) could not be read under Standard User permissions. Run as Administrator for complete history access.</div>");
        }

        sb.AppendLine("    </section>");
    }

    private static void AppendInstancesAndModsTab(StringBuilder sb, StandaloneReport report)
    {
        int flaggedCount = report.ModInventory.Count(m => m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || m.FlagsSummary.Count > 0 || m.HasConflictingSignals);

        sb.AppendLine("    <section id=\"tab-mods\" class=\"pane\">");
        sb.AppendLine("      <div class=\"toolbar no-print\">");
        sb.AppendLine("        <div class=\"filter-row\">");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn active\" onclick=\"filterMods('all', this)\">All ({report.ModInventory.Count})</button>");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn\" onclick=\"filterMods('flagged', this)\">Flagged ({flaggedCount})</button>");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn\" onclick=\"filterMods('verified', this)\">Verified ({report.SummaryCounts.VerifiedMods})</button>");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn\" onclick=\"filterMods('unverified', this)\">Unverified ({report.SummaryCounts.UnverifiedMods})</button>");
        sb.AppendLine("        </div>");
        sb.AppendLine("        <input type=\"text\" id=\"modSearch\" class=\"search\" placeholder=\"Search mod name, file, or folder...\" oninput=\"searchMods()\" />");
        sb.AppendLine("      </div>");

        var matched = new HashSet<DiscoveredModItem>();
        foreach (var inst in report.MinecraftInstallations)
        {
            var mods = report.ModInventory
                .Where(m => string.Equals(m.MinecraftInstanceId, inst.InstanceId, StringComparison.OrdinalIgnoreCase))
                .ToList();
            foreach (var m in mods) matched.Add(m);

            AppendInstanceCard(sb, inst.Name, inst.LauncherType, inst.RootPath, inst.ModsPath, inst.GameVersion, inst.Loader, mods);
        }

        var extraMods = report.ModInventory.Where(m => !matched.Contains(m)).ToList();
        if (extraMods.Count > 0)
            AppendInstanceCard(sb, "Other Mods", "External", "", "", null, null, extraMods);

        sb.AppendLine("    </section>");
    }

    private static void AppendInstanceCard(
        StringBuilder sb,
        string name,
        string launcher,
        string rootPath,
        string modsPath,
        string? gameVersion,
        string? loader,
        List<DiscoveredModItem> mods)
    {
        int flagged = mods.Count(m => m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || m.FlagsSummary.Count > 0);
        int verified = mods.Count(m => m.Verified);
        string openAttr = mods.Count > 0 ? " open" : string.Empty;

        sb.AppendLine($"      <details class=\"card inst-card\"{openAttr}>");
        sb.AppendLine("        <summary class=\"inst-sum\">");
        sb.AppendLine("          <div class=\"inst-left\">");
        sb.AppendLine($"            <span class=\"pill pill-muted\">{E(launcher)}</span>");
        sb.AppendLine($"            <strong>{E(name)}</strong>");
        if (!string.IsNullOrWhiteSpace(gameVersion) || !string.IsNullOrWhiteSpace(loader))
            sb.AppendLine($"            <span class=\"muted\">{E($"{loader ?? ""} {gameVersion ?? ""}".Trim())}</span>");
        sb.AppendLine("          </div>");
        sb.AppendLine("          <div class=\"inst-right\">");
        sb.AppendLine($"            <span class=\"pill pill-muted\">{mods.Count} mods</span>");
        if (verified > 0)
            sb.AppendLine($"            <span class=\"pill pill-ok\">{verified} verified</span>");
        if (flagged > 0)
            sb.AppendLine($"            <span class=\"pill pill-danger\">{flagged} flagged</span>");
        sb.AppendLine("          </div>");
        sb.AppendLine("        </summary>");

        sb.AppendLine("        <div class=\"inst-meta\">");
        if (!string.IsNullOrWhiteSpace(rootPath))
            sb.AppendLine($"          <div><span class=\"muted\">Folder:</span> <code class=\"mono\">{E(rootPath)}</code></div>");
        if (!string.IsNullOrWhiteSpace(modsPath) && !string.Equals(modsPath, rootPath, StringComparison.OrdinalIgnoreCase))
            sb.AppendLine($"          <div><span class=\"muted\">Mods:</span> <code class=\"mono\">{E(modsPath)}</code></div>");
        sb.AppendLine("        </div>");

        if (mods.Count == 0)
        {
            sb.AppendLine("        <div class=\"empty-clean\">No .jar mods in this profile.</div>");
        }
        else
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\">");
            sb.AppendLine("          <thead><tr><th>Mod</th><th>File</th><th>Authenticity</th><th>Flags &amp; Policy</th></tr></thead>");
            sb.AppendLine("          <tbody>");
            foreach (var m in mods.OrderByDescending(x => x.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || x.FlagsSummary.Count > 0).ThenBy(x => x.FileName, StringComparer.OrdinalIgnoreCase))
            {
                bool isFlagged = m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) || m.FlagsSummary.Count > 0 || m.HasConflictingSignals;
                string tags = $"{(m.Verified ? "verified" : "unverified")} {(isFlagged ? "flagged" : "")}".Trim();
                string verLabel = m.Verified ? "Verified" : "Unlisted";
                string verPill = m.Verified ? "pill-ok" : "pill-warn";
                string dlText = m.DownloadCount.HasValue ? $" ({m.DownloadCount.Value.ToString("N0", CultureInfo.InvariantCulture)} downloads)" : string.Empty;
                string polLabel = m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) ? "Prohibited" :
                                  m.GameplayPolicy == "ALLOWED" ? "Allowed" : "Review";
                string polPill = m.GameplayPolicy.StartsWith("PROHIBITED", StringComparison.OrdinalIgnoreCase) ? "pill-danger" :
                                 m.GameplayPolicy == "ALLOWED" ? "pill-ok" : "pill-muted";
                string extraNotes = m.FlagsSummary.Count > 0 ? string.Join(", ", m.FlagsSummary) : (m.ConflictDetails ?? string.Empty);

                sb.AppendLine($"            <tr class=\"mod-row\" data-mod-tags=\"{tags}\">");
                sb.AppendLine($"              <td><strong>{E(m.Name)}</strong><div class=\"muted\">{E(m.Loader)} {E(m.Version)}</div></td>");
                sb.AppendLine($"              <td class=\"mono\">{E(m.FileName)}</td>");
                sb.AppendLine($"              <td><span class=\"pill {verPill}\">{verLabel}</span><div class=\"muted\">{E(m.VerificationProvider)}{E(dlText)}</div></td>");
                sb.AppendLine($"              <td><span class=\"pill {polPill}\">{polLabel}</span>{(string.IsNullOrWhiteSpace(extraNotes) ? "" : $"<div class=\"muted\">{E(Truncate(extraNotes, 120))}</div>")}</td>");
                sb.AppendLine("            </tr>");
            }
            sb.AppendLine("          </tbody></table></div>");
        }
        sb.AppendLine("      </details>");
    }

    private static void AppendFindingsTab(StringBuilder sb, StandaloneReport report, int actionableCount)
    {
        sb.AppendLine("    <section id=\"tab-findings\" class=\"pane\">");
        sb.AppendLine("      <div class=\"toolbar no-print\">");
        sb.AppendLine("        <div class=\"filter-row\">");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn active\" onclick=\"filterFindings('important', this)\">Important ({actionableCount})</button>");
        sb.AppendLine($"          <button type=\"button\" class=\"fbtn\" onclick=\"filterFindings('all', this)\">All ({report.Findings.Count})</button>");
        sb.AppendLine("          <button type=\"button\" class=\"fbtn\" onclick=\"filterFindings('high', this)\">Critical &amp; High</button>");
        sb.AppendLine("          <button type=\"button\" class=\"fbtn\" onclick=\"filterFindings('low', this)\">Low &amp; Info</button>");
        sb.AppendLine("        </div>");
        sb.AppendLine("        <input type=\"text\" id=\"findingSearch\" class=\"search\" placeholder=\"Search findings, files, or paths...\" oninput=\"searchFindings()\" />");
        sb.AppendLine("      </div>");

        if (report.Findings.Count == 0)
        {
            sb.AppendLine("      <div class=\"card\"><div class=\"empty-clean\">No findings recorded.</div></div>");
        }
        else
        {
            foreach (var f in report.Findings.OrderByDescending(x => x.Severity))
            {
                bool isImportant = f.Classification != FindingClassification.Informational && f.Severity >= Severity.Medium;
                bool isHigh = f.Severity is Severity.Critical or Severity.High;
                bool isLow = f.Severity <= Severity.Low || f.Classification == FindingClassification.Informational;
                string filterTags = $"{(isImportant ? "important " : "")}{(isHigh ? "high " : "")}{(isLow ? "low" : "")}".Trim();
                string pillClass = isHigh ? "pill-danger" : (f.Severity == Severity.Medium ? "pill-warn" : "pill-muted");
                string defaultDisplay = isImportant || actionableCount == 0 ? "block" : "none";

                sb.AppendLine($"      <article class=\"card fcard\" data-ftags=\"{filterTags}\" style=\"display:{defaultDisplay}\">");
                sb.AppendLine("        <div class=\"fhead\">");
                sb.AppendLine($"          <span class=\"pill {pillClass}\">{f.Severity}</span>");
                sb.AppendLine($"          <h3 class=\"ftitle\">{E(f.FindingTitle)}</h3>");
                sb.AppendLine("        </div>");
                if (!string.IsNullOrWhiteSpace(f.FilePath))
                    sb.AppendLine($"        <div class=\"fpath mono\">{E(f.GetRedactedPath())}</div>");
                sb.AppendLine($"        <p class=\"fsummary\">{E(!string.IsNullOrWhiteSpace(f.Interpretation) ? f.Interpretation : f.TechnicalExplanation)}</p>");

                sb.AppendLine("        <details class=\"fdetails\">");
                sb.AppendLine("          <summary>Technical &amp; Forensic Details</summary>");
                sb.AppendLine("          <div class=\"fdetail-body\">");
                sb.AppendLine($"            <div><strong>What this proves:</strong> {E(!string.IsNullOrWhiteSpace(f.WhatIsProven) ? f.WhatIsProven : f.Interpretation)}</div>");
                sb.AppendLine($"            <div><strong>Not proven / Limits:</strong> {E(!string.IsNullOrWhiteSpace(f.WhatIsNotProven) ? f.WhatIsNotProven : f.Limitations)}</div>");
                if (!string.IsNullOrWhiteSpace(f.AlternativeLegitimateExplanations))
                    sb.AppendLine($"            <div><strong>Other possible reasons:</strong> {E(f.AlternativeLegitimateExplanations)}</div>");
                if (!string.IsNullOrWhiteSpace(f.RecommendedReview))
                    sb.AppendLine($"            <div><strong>Next step:</strong> {E(f.RecommendedReview)}</div>");
                if (!string.IsNullOrWhiteSpace(f.FileSha256))
                    sb.AppendLine($"            <div class=\"mono\"><strong>SHA-256:</strong> {E(f.FileSha256)}</div>");
                sb.AppendLine($"            <div class=\"mono muted\">Rule: {E(f.RuleId)} &middot; Source: {E(f.EvidenceSource)} &middot; Confidence: {f.Confidence}</div>");
                sb.AppendLine("          </div>");
                sb.AppendLine("        </details>");
                sb.AppendLine("      </article>");
            }
        }
        sb.AppendLine("    </section>");
    }

    private static void AppendSystemTab(StringBuilder sb, StandaloneReport report, bool incompleteCoverage)
    {
        sb.AppendLine("    <section id=\"tab-system\" class=\"pane\">");

        // Processes & DLLs
        sb.AppendLine($"      <details class=\"card\"{(report.RunningProcesses.Count > 0 ? " open" : "")}>");
        sb.AppendLine($"        <summary class=\"sec-sum\">Running Processes &amp; Loaded DLLs ({report.RunningProcesses.Count} / {report.LoadedModules.Count})</summary>");
        if (report.RunningProcesses.Count == 0)
        {
            sb.AppendLine("        <div class=\"empty-clean\">No active Minecraft or launcher processes recorded.</div>");
        }
        else
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>PID</th><th>Process</th><th>Start (UTC)</th><th>Path &amp; Arguments</th></tr></thead><tbody>");
            foreach (var p in report.RunningProcesses)
                sb.AppendLine($"          <tr><td class=\"mono\">{p.ProcessId}</td><td><strong>{E(p.ProcessName)}</strong></td><td class=\"mono\">{p.StartTime?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) ?? "?"}</td><td><code class=\"mono\">{E(p.ExecutablePath)}</code><div class=\"muted mono\">{E(Truncate(p.SanitizedCommandLine, 140))}</div></td></tr>");
            sb.AppendLine("        </tbody></table></div>");
        }
        if (report.LoadedModules.Count > 0)
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>DLL Module</th><th>Signature</th><th>Path</th></tr></thead><tbody>");
            foreach (var m in report.LoadedModules.OrderByDescending(x => x.IsInTempDirectory || !x.IsTrustedSignature).Take(120))
                sb.AppendLine($"          <tr><td class=\"mono\">{E(m.ModuleName)}</td><td><span class=\"pill {(m.IsTrustedSignature ? "pill-ok" : "pill-warn")}\">{(m.IsTrustedSignature ? "Signed" : "Unverified")}</span></td><td class=\"mono\">{E(m.FilePath)}</td></tr>");
            sb.AppendLine("        </tbody></table></div>");
        }
        sb.AppendLine("      </details>");

        // History & Staged Files
        sb.AppendLine($"      <details class=\"card\"{(report.FileDiscoveries.Count > 0 || report.BrowserEvidence.Count > 0 ? " open" : "")}>");
        sb.AppendLine($"        <summary class=\"sec-sum\">History, Files &amp; Browser Hits ({report.ExecutionHistory.Count + report.FileDiscoveries.Count + report.BrowserEvidence.Count})</summary>");
        if (report.FileDiscoveries.Count > 0)
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>Flagged File</th><th>Location</th><th>Modified (UTC)</th><th>Reason</th></tr></thead><tbody>");
            foreach (var f in report.FileDiscoveries)
                sb.AppendLine($"          <tr><td><strong>{E(f.FileName)}</strong></td><td class=\"mono\">{E(f.FilePath)}</td><td class=\"mono\">{f.LastModified.ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)}</td><td>{E(f.SuspicionReason)}</td></tr>");
            sb.AppendLine("        </tbody></table></div>");
        }
        if (report.BrowserEvidence.Count > 0)
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>Browser</th><th>Domain</th><th>Visits</th><th>Last Visit (UTC)</th></tr></thead><tbody>");
            foreach (var b in report.BrowserEvidence)
                sb.AppendLine($"          <tr><td>{E(b.BrowserName)}</td><td class=\"mono\">{E(b.Domain)}</td><td class=\"mono\">{b.VisitCount}</td><td class=\"mono\">{(b.VisitTime.HasValue && b.VisitTime.Value > DateTimeOffset.MinValue ? b.VisitTime.Value.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) : "Unknown")}</td></tr>");
            sb.AppendLine("        </tbody></table></div>");
        }
        if (report.ExecutionHistory.Count > 0)
        {
            sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>Source</th><th>Program</th><th>Time (UTC)</th><th>Details</th></tr></thead><tbody>");
            foreach (var h in report.ExecutionHistory.Take(80))
                sb.AppendLine($"          <tr><td><span class=\"pill pill-muted\">{E(h.Source)}</span></td><td class=\"mono\">{E(h.ApplicationName)}</td><td class=\"mono\">{h.LastExecutionTime?.ToUniversalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture) ?? "?"}</td><td>{E(Truncate(h.Details, 120))}</td></tr>");
            sb.AppendLine("        </tbody></table></div>");
        }
        if (report.FileDiscoveries.Count == 0 && report.BrowserEvidence.Count == 0 && report.ExecutionHistory.Count == 0)
        {
            sb.AppendLine("        <div class=\"empty-clean\">No notable staging files, browser hits, or history items found.</div>");
        }
        sb.AppendLine("      </details>");

        // Scan Coverage & Integrity
        sb.AppendLine($"      <details class=\"card\"{(incompleteCoverage ? " open" : "")}>");
        sb.AppendLine($"        <summary class=\"sec-sum\">Collector Coverage &amp; Integrity ({report.CollectionOutcomes.Count} checks)</summary>");
        sb.AppendLine("        <div class=\"table-wrap\"><table class=\"tbl\"><thead><tr><th>Check</th><th>Status</th><th>Items</th><th>Notes</th></tr></thead><tbody>");
        foreach (var o in report.CollectionOutcomes)
        {
            string label = o.Status == CollectionStatus.Success ? "Complete" :
                           o.Status == CollectionStatus.PartialSuccess ? "Partial" :
                           o.Status == CollectionStatus.PermissionDenied ? "Needs Admin" : o.Status.ToString();
            string cls = o.Status == CollectionStatus.Success ? "pill-ok" : "pill-warn";
            sb.AppendLine($"          <tr><td>{E(o.CollectorName)}</td><td><span class=\"pill {cls}\">{E(label)}</span></td><td class=\"mono\">{o.ItemsCollected}</td><td>{E(o.Reason)}</td></tr>");
        }
        sb.AppendLine("        </tbody></table></div>");
        if (report.TechnicalLimitations.Count > 0)
        {
            sb.AppendLine("        <ul class=\"clean-list\" style=\"margin-top:12px\">");
            foreach (var lim in report.TechnicalLimitations.Distinct().Take(12))
                sb.AppendLine($"          <li>{E(lim)}</li>");
            sb.AppendLine("        </ul>");
        }
        sb.AppendLine("      </details>");

        sb.AppendLine("    </section>");
    }

    private static void AppendStatTile(StringBuilder sb, string label, string value, string toneClass)
    {
        sb.AppendLine("        <div class=\"stat\">");
        sb.AppendLine($"          <div class=\"stat-val mono {toneClass}\">{E(value)}</div>");
        sb.AppendLine($"          <div class=\"stat-lbl\">{E(label)}</div>");
        sb.AppendLine("        </div>");
    }

    private static string GetFriendlyVerdictTitle(StandaloneReport report)
    {
        if (report.Verdict.OverallAssessment == InvestigationVerdict.StrongEvidenceMinecraft)
            return "Active Cheat / Injection Associated With Minecraft";
        if (report.Verdict.OverallAssessment == InvestigationVerdict.SuspiciousRuntimeReview)
            return "Suspicious Running Module or Process Needs Review";
        if (report.Verdict.OverallAssessment == InvestigationVerdict.ProhibitedArtifactNotActive)
            return "Prohibited File Found on Disk (Not Running)";
        if (report.Verdict.OverallAssessment == InvestigationVerdict.InconclusiveTelemetry)
            return report.SummaryCounts.Critical + report.SummaryCounts.High > 0
                ? "Issues Found (Some System Logs Restricted)"
                : "Inconclusive (Some System Logs Restricted)";
        return "Clean Within Inspected Scope";
    }

    private static string GetRiskToneClass(int pct) => pct switch
    {
        >= 80 => "tone-danger",
        >= 60 => "tone-high",
        >= 35 => "tone-warn",
        >= 15 => "tone-low",
        _ => "tone-ok"
    };

    private static string Truncate(string? value, int maxLen)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        return value.Length <= maxLen ? value : value[..maxLen] + "...";
    }

    private static string E(string? input) =>
        string.IsNullOrEmpty(input) ? string.Empty : WebUtility.HtmlEncode(input);

    private static string GetEmbeddedCss()
    {
        return @"
:root {
  --bg: #0d1016;
  --card: #151a23;
  --card-2: #1b222e;
  --border: #263042;
  --text: #e6edf3;
  --muted: #93a1b5;
  --accent: #38bdf8;
  --ok: #10b981;
  --warn: #f59e0b;
  --danger: #ef4444;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body { font-family: 'Inter', 'Segoe UI', system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.5; font-size: 14px; }
.mono { font-family: 'JetBrains Mono', 'Cascadia Mono', Consolas, monospace; font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); font-size: 12px; }
.text-ok { color: #34d399; } .text-warn { color: #fbbf24; } .text-red { color: #f87171; }

.header { position: sticky; top: 0; z-index: 20; background: #10141c; border-bottom: 1px solid var(--border); }
.header-inner { max-width: 1120px; margin: 0 auto; padding: 12px 20px; display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap; }
.brand { display: flex; align-items: center; gap: 10px; }
.brand-badge { width: 32px; height: 32px; border-radius: 8px; background: #182738; border: 1px solid #2a4361; color: var(--accent); display: grid; place-items: center; }
.brand-title { font-size: 15px; font-weight: 700; }
.brand-sub { font-size: 11px; color: var(--muted); }

.tabs { display: flex; gap: 6px; flex-wrap: wrap; }
.tab { background: transparent; border: 1px solid transparent; color: var(--muted); padding: 7px 12px; border-radius: 7px; font-size: 13px; font-weight: 600; cursor: pointer; }
.tab:hover { background: var(--card); color: var(--text); }
.tab.active { background: var(--card-2); border-color: #32415a; color: var(--text); }

.header-actions { display: flex; align-items: center; gap: 8px; }
.btn { background: var(--card-2); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer; }
.btn:hover { background: #232c3c; }
.link-btn { background: none; border: none; color: var(--accent); font-size: 12px; font-weight: 600; cursor: pointer; }

.page { max-width: 1120px; margin: 22px auto; padding: 0 20px; }
.pane { display: none; }
.pane.active { display: block; }

.card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; }
.card-head { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-bottom: 12px; }
.card-head h2 { font-size: 15px; font-weight: 700; }

.hero-card { display: flex; align-items: center; gap: 24px; border-left: 4px solid var(--ok); flex-wrap: wrap; }
.tone-danger { border-left-color: #ef4444; } .tone-danger .gauge-arc { stroke: #ef4444; }
.tone-high { border-left-color: #f97316; } .tone-high .gauge-arc { stroke: #f97316; }
.tone-warn { border-left-color: #f59e0b; } .tone-warn .gauge-arc { stroke: #f59e0b; }
.tone-low { border-left-color: #38bdf8; } .tone-low .gauge-arc { stroke: #38bdf8; }
.tone-ok .gauge-arc { stroke: #10b981; }

.gauge-box { position: relative; width: 108px; height: 108px; flex-shrink: 0; }
.gauge { width: 108px; height: 108px; transform: rotate(-90deg); }
.gauge-bg { fill: none; stroke: #232c3d; stroke-width: 9; }
.gauge-arc { fill: none; stroke: var(--ok); stroke-width: 9; stroke-linecap: round; }
.gauge-label { position: absolute; inset: 0; display: flex; flex-direction: column; align-items: center; justify-content: center; }
.gauge-num { font-size: 22px; font-weight: 800; line-height: 1.1; }
.gauge-sub { font-size: 11px; color: var(--muted); font-weight: 600; }

.hero-text { flex: 1; min-width: 260px; }
.eyebrow { font-size: 11px; font-weight: 700; color: var(--muted); margin-bottom: 2px; }
.hero-title { font-size: 19px; font-weight: 700; margin-bottom: 4px; }
.hero-desc { font-size: 13px; color: #c7d2e2; }
.clean-list { margin-top: 8px; padding-left: 18px; font-size: 12px; color: var(--muted); }

.stats-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin-bottom: 16px; }
.stat { background: var(--card); border: 1px solid var(--border); border-radius: 9px; padding: 14px 16px; }
.stat-val { font-size: 21px; font-weight: 700; }
.stat-lbl { font-size: 12px; color: var(--muted); margin-top: 2px; }

.issue-list { display: flex; flex-direction: column; gap: 10px; }
.issue-row { display: flex; align-items: flex-start; gap: 12px; padding: 12px; background: var(--card-2); border-radius: 8px; border: 1px solid #242e3f; }
.issue-main { min-width: 0; flex: 1; }
.issue-title { font-weight: 600; font-size: 13px; }
.issue-path { font-size: 11px; color: var(--accent); word-break: break-all; margin-top: 2px; }
.issue-note { font-size: 12px; color: var(--muted); margin-top: 4px; }

.grid-2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 16px; }
.simple-items { list-style: none; display: flex; flex-direction: column; gap: 10px; }
.simple-items li { padding-bottom: 8px; border-bottom: 1px solid #202838; }
.row-between { display: flex; justify-content: space-between; align-items: center; gap: 8px; }
.path-small { font-size: 11px; color: var(--muted); word-break: break-all; margin-top: 3px; }

.notice { padding: 10px 14px; border-radius: 8px; background: rgba(245,158,11,0.08); border: 1px solid rgba(245,158,11,0.3); color: #fcd34d; font-size: 12px; margin-bottom: 16px; }
.empty-clean { padding: 18px; text-align: center; color: var(--muted); font-size: 13px; }

.toolbar { display: flex; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 14px; flex-wrap: wrap; }
.filter-row { display: flex; gap: 6px; flex-wrap: wrap; }
.fbtn { background: var(--card); border: 1px solid var(--border); color: var(--muted); padding: 6px 11px; border-radius: 6px; font-size: 12px; font-weight: 600; cursor: pointer; }
.fbtn.active { background: #1d3249; border-color: var(--accent); color: var(--text); }
.search { background: #0e131b; border: 1px solid var(--border); color: var(--text); padding: 7px 12px; border-radius: 6px; font-size: 12px; min-width: 240px; }

.inst-sum, .sec-sum { list-style: none; cursor: pointer; font-weight: 700; display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
.inst-sum::-webkit-details-marker, .sec-sum::-webkit-details-marker { display: none; }
.inst-left, .inst-right { display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.inst-meta { margin: 10px 0; padding: 8px 12px; background: var(--card-2); border-radius: 6px; font-size: 12px; display: flex; flex-direction: column; gap: 3px; word-break: break-all; }

.fhead { display: flex; align-items: center; gap: 10px; margin-bottom: 6px; flex-wrap: wrap; }
.ftitle { font-size: 15px; font-weight: 700; }
.fpath { font-size: 12px; color: var(--accent); word-break: break-all; margin-bottom: 6px; }
.fsummary { font-size: 13px; color: #d5dfec; }
.fdetails { margin-top: 10px; border-top: 1px solid #222a3a; padding-top: 8px; font-size: 12px; color: var(--muted); }
.fdetails summary { cursor: pointer; color: var(--accent); font-weight: 600; }
.fdetail-body { margin-top: 8px; display: flex; flex-direction: column; gap: 5px; }

.table-wrap { overflow-x: auto; margin-top: 10px; }
.tbl { width: 100%; border-collapse: collapse; font-size: 12px; text-align: left; }
.tbl th { padding: 8px 10px; color: var(--muted); border-bottom: 1px solid var(--border); font-weight: 600; }
.tbl td { padding: 8px 10px; border-bottom: 1px solid #1e2534; vertical-align: top; }

.pill { display: inline-block; padding: 2px 8px; border-radius: 5px; font-size: 11px; font-weight: 600; }
.pill-muted { background: #1d2534; color: #a9b7cc; }
.pill-ok { background: rgba(16,185,129,0.14); color: #34d399; }
.pill-warn { background: rgba(245,158,11,0.14); color: #fbbf24; }
.pill-danger { background: rgba(239,68,68,0.16); color: #f87171; }

.footer { max-width: 1120px; margin: 12px auto 32px; padding: 0 20px; display: flex; justify-content: space-between; font-size: 11px; color: var(--muted); flex-wrap: wrap; gap: 8px; }
@media print { .no-print { display: none !important; } .pane { display: block !important; } body { background: #fff; color: #111; } .card { border-color: #ccc; background: #fff; } }
";
    }

    private static string GetEmbeddedJs()
    {
        return @"
function switchTab(tabId, btnEl) {
  document.querySelectorAll('.tab').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.pane').forEach(p => p.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const pane = document.getElementById(tabId);
  if (pane) pane.classList.add('active');
}

function jumpTab(tabId) {
  const buttons = document.querySelectorAll('.tab');
  for (const btn of buttons) {
    if (btn.getAttribute('onclick')?.includes(""'"" + tabId + ""'"")) {
      switchTab(tabId, btn);
      window.scrollTo({ top: 0, behavior: 'auto' });
      return;
    }
  }
}

function filterFindings(tag, btnEl) {
  const row = btnEl ? btnEl.closest('.filter-row') : null;
  if (row) row.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const q = (document.getElementById('findingSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.fcard').forEach(c => {
    const tags = (c.getAttribute('data-ftags') || '').split(' ');
    const matchTag = tag === 'all' || tags.includes(tag);
    const matchText = !q || c.innerText.toLowerCase().includes(q);
    c.style.display = (matchTag && matchText) ? 'block' : 'none';
  });
}

function searchFindings() {
  const active = document.querySelector('#tab-findings .fbtn.active');
  const m = active?.getAttribute('onclick')?.match(/filterFindings\('([^']+)'/);
  filterFindings(m ? m[1] : 'important', active);
}

function filterMods(tag, btnEl) {
  const row = btnEl ? btnEl.closest('.filter-row') : null;
  if (row) row.querySelectorAll('.fbtn').forEach(b => b.classList.remove('active'));
  if (btnEl) btnEl.classList.add('active');
  const q = (document.getElementById('modSearch')?.value || '').toLowerCase();
  document.querySelectorAll('.mod-row').forEach(r => {
    const tags = (r.getAttribute('data-mod-tags') || '').split(' ');
    const matchTag = tag === 'all' || tags.includes(tag);
    const matchText = !q || r.innerText.toLowerCase().includes(q);
    r.style.display = (matchTag && matchText) ? '' : 'none';
  });
}

function searchMods() {
  const active = document.querySelector('#tab-mods .fbtn.active');
  const m = active?.getAttribute('onclick')?.match(/filterMods\('([^']+)'/);
  filterMods(m ? m[1] : 'all', active);
}
";
    }
}
