using System;

namespace MinecraftSsForensics.Scanner.Models;

/// <summary>
/// Configures user consent and explicitly chosen audit categories for the forensic scan.
/// </summary>
public class ConsentScopeConfig
{
    public bool ConsentGiven { get; set; } = false;
    public string CollectionScopeVersion { get; set; } = "3.0";
    public DateTimeOffset ConsentTimestamp { get; set; } = DateTimeOffset.UtcNow;

    // Standard audit categories (Enabled by default under standard consent)
    public bool InspectMinecraftMods { get; set; } = true;
    public bool InspectProcessesAndModules { get; set; } = true;
    public bool InspectProcessMemoryStrings { get; set; } = true; // Bounded read-only scan for known cheat indicators
    public bool InspectExecutionArtifacts { get; set; } = true; // Prefetch, BAM, PCA, PowerShell history
    public bool InspectRegistryArtifacts { get; set; } = true;  // UserAssist, Run, Shell Recent
    public bool InspectUsbHistory { get; set; } = true;        // USBSTOR for cheat flash drives
    public bool InspectFileDiscovery { get; set; } = true;      // User Downloads/Desktop/Temp & Recycle Bin
    public bool InspectServicesAndDrivers { get; set; } = true; // Non-standard services, drivers, Event 7045
    public bool InspectAntiForensics { get; set; } = true;      // Prefetch tampering, Event 104/1102/4616/3079, IFEO, GPO/Hosts blocks
    public bool InspectDnsCache { get; set; } = true;           // Local Windows DNS resolver cache (offline)
    public bool PerformOnlineVerification { get; set; } = false; // Modrinth / CurseForge hash lookup (strictly opt-in)

    // SENSITIVE AUDIT CATEGORIES - Explicitly optional (default FALSE)
    /// <summary>
    /// Explicitly optional audit of browser history specifically matching known cheat domains (e.g. vape.gg, doomsdayclient.com).
    /// Strictly NEVER accesses passwords, cookies, tokens, or unrelated search queries.
    /// </summary>
    public bool InspectBrowserHistory { get; set; } = false;

    /// <summary>
    /// Verifies that required consent conditions are met before running any scan.
    /// </summary>
    public bool IsValidConsent(out string errorMessage)
    {
        if (!ConsentGiven)
        {
            errorMessage = "Explicit player consent is required before forensic collection can begin.";
            return false;
        }

        errorMessage = string.Empty;
        return true;
    }
}
