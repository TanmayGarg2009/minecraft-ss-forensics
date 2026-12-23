namespace MinecraftSsForensics.Scanner.Archive;

public class ModMetadata
{
    public string? ModId { get; set; }
    public string? ModName { get; set; }
    public string? Version { get; set; }
    public string? Description { get; set; }
    public List<string> Authors { get; set; } = new();
    public string Loader { get; set; } = "Unknown";
    public string? MinecraftVersionRequirement { get; set; }
    public List<string> Dependencies { get; set; } = new();
    public List<string> MixinConfigs { get; set; } = new();
    public List<string> Entrypoints { get; set; } = new();
    public Dictionary<string, string> ManifestAttributes { get; set; } = new();
    public bool HasSuspiciousEntrypoints { get; set; }
    public List<string> SuspiciousNotes { get; set; } = new();
    public List<string> MatchedCheatSignatures { get; set; } = new();
    public BytecodeAnalysisResult BytecodeAnalysis { get; set; } = new();
    public bool IsHiddenFile { get; set; }
    public bool IsSystemFile { get; set; }
    public string? DownloadSourceDomain { get; set; }
    public string? DownloadSourceUrl { get; set; }
    public string? DownloadSourceCategory { get; set; }
    public string? LauncherSourceUrl { get; set; }
    public string? LauncherSourceMethod { get; set; }
    public List<string> NestedArchivePaths { get; set; } = new();
    public List<string> UndeclaredNestedJars { get; set; } = new();
    public List<string> DisguisedMagicEntries { get; set; } = new();
    public List<string> EmbeddedExecutables { get; set; } = new();
    public List<string> SecurityBehaviorFlags { get; set; } = new();
    public List<string> ObfuscationFlags { get; set; } = new();
    public List<string> HighEntropyUnreferencedAssets { get; set; } = new();
    public bool HasDualModAndMainEntrypoint { get; set; }
    public HashSet<string> InternalClassNames { get; set; } = new(StringComparer.Ordinal);
    public List<string> NestedJarHashesSha512 { get; set; } = new();
    public int HiddenZipHeaderDelta { get; set; }
    public int DuplicateZipEntryCount { get; set; }
    public int UnreadableEntryCount { get; set; }
    public bool HasHollowShellPattern { get; set; }
    public bool IsFakePopularModIdentity { get; set; }
    public bool ParseSuccess { get; set; }
    public string? ParseError { get; set; }
}
