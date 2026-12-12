using System;
using System.Collections.Generic;
using System.Management;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Reads the local offline Windows DNS client resolver cache via MSFT_DNSClientCache (WMI)
/// and matches cached domains purely in-memory against known cheat distribution sites.
/// Makes zero external network requests.
/// </summary>
public class DnsCacheScanner
{
    public List<FindingRecord> ScanLocalDnsCache(out DiagnosticCheckItem diagnostic)
    {
        var findings = new List<FindingRecord>();

        if (!OperatingSystem.IsWindows())
        {
            diagnostic = new DiagnosticCheckItem
            {
                CheckId = "CHK-DNS-CACHE",
                CheckName = "Local Windows DNS Cache Audit",
                Source = "DnsCacheScanner",
                Status = CheckStatus.SKIPPED,
                Reason = "Local DNS cache inspection requires Microsoft Windows."
            };
            return findings;
        }

        try
        {
            int inspectedEntries = 0;
            var matchedEntries = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            var scope = new ManagementScope(@"\\.\root\StandardCimv2");
            var options = new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(3), ReturnImmediately = true };
            using var searcher = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT Entry, Name FROM MSFT_DNSClientCache"), options);
            using var results = searcher.Get();

            foreach (ManagementObject obj in results)
            {
                inspectedEntries++;
                string? domain = (obj["Entry"] ?? obj["Name"])?.ToString();
                if (string.IsNullOrWhiteSpace(domain)) continue;

                if (CheatDetectionDatabase.IsKnownCheatDomain(domain, out string matchedCheat))
                {
                    matchedEntries.TryAdd(domain.Trim(), matchedCheat);
                }
            }

            foreach (var (domain, cheat) in matchedEntries)
            {
                findings.Add(new FindingRecord
                {
                    RuleId = "NET-DNS-CACHE-CHEAT-DOMAIN",
                    DetectionName = $"Known Cheat Domain in Local DNS Resolver Cache: {domain}",
                    FindingTitle = $"Known Cheat Domain in Local DNS Resolver Cache: {domain}",
                    Category = FindingCategory.NetworkAnomaly,
                    EvidenceCategory = EvidenceCategory.Historical,
                    Classification = FindingClassification.NeedsReview,
                    Severity = Severity.Medium,
                    EvidenceStrength = EvidenceStrength.Weak,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.MetadataRule,
                    EvidenceSource = "Windows:MSFT_DNSClientCache",
                    FilePath = domain,
                    Interpretation = $"Local Windows DNS client cache contains resolution entry '{domain}' (matched category: {cheat}).",
                    TechnicalExplanation = "Offline query of Windows DNS Client Cache (ROOT\\StandardCimv2\\MSFT_DNSClientCache) observed a cached lookup for this domain.",
                    WhyItMatters = "Indicates recent network hostname resolution prior to DNS TTL expiration or Dnscache flush.",
                    AlternativeLegitimateExplanations = "Link preview prefetching (Discord/browser), accidental click, search snippet preload, or anti-cheat verification research.",
                    WhatIsProven = $"Windows resolved '{domain}' on this machine within the record's active DNS TTL window.",
                    WhatIsNotProven = "DNS resolution does NOT prove software was downloaded, installed, or run.",
                    Limitations = "DNS cache entries expire based on TTL or service restart (ipconfig /flushdns); no exact resolution timestamp is stored.",
                    RecommendedReview = "Correlate with Downloads, Zone.Identifier provenance, and opted-in browser history."
                });
            }

            diagnostic = new DiagnosticCheckItem
            {
                CheckId = "CHK-DNS-CACHE",
                CheckName = "Local Windows DNS Cache Audit",
                Source = "DnsCacheScanner",
                Status = CheckStatus.PASSED,
                Reason = $"Inspected {inspectedEntries} local Windows DNS cache entries; matched {matchedEntries.Count} notable domain(s)."
            };
        }
        catch (Exception ex)
        {
            diagnostic = new DiagnosticCheckItem
            {
                CheckId = "CHK-DNS-CACHE",
                CheckName = "Local Windows DNS Cache Audit",
                Source = "DnsCacheScanner",
                Status = CheckStatus.UNAVAILABLE,
                Reason = $"Local DNS cache query unavailable: {ex.Message}"
            };
        }

        return findings;
    }
}
