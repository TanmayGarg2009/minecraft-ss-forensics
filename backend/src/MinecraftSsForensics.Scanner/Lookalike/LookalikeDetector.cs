using MinecraftSsForensics.Scanner.Verification;

namespace MinecraftSsForensics.Scanner.Lookalike;

public class LookalikeFinding
{
    public string RuleId { get; set; } = string.Empty;
    public string Title { get; set; } = string.Empty;
    public string Severity { get; set; } = "Medium";
    public string Confidence { get; set; } = "High";
    public string Explanation { get; set; } = string.Empty;
    public string ObservedValue { get; set; } = string.Empty;
    public string ExpectedValue { get; set; } = string.Empty;
    public string EvidenceSource { get; set; } = "ModFolder";
    public string FilePath { get; set; } = string.Empty;
    public string? FileSha256 { get; set; }
    public string Limitations { get; set; } = string.Empty;
}

public class LookalikeDetector
{
    private static readonly Dictionary<string, string> PopularModNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ["sodium"] = "Sodium",
        ["lithium"] = "Lithium",
        ["phosphor"] = "Phosphor",
        ["optifine"] = "OptiFine",
        ["iris"] = "Iris Shaders",
        ["replaymod"] = "ReplayMod",
        ["essential"] = "Essential",
        ["appleskin"] = "AppleSkin",
        ["cloth-config"] = "Cloth Config",
        ["modmenu"] = "Mod Menu"
    };

    public List<LookalikeFinding> AnalyzeMods(IReadOnlyList<(DiscoveredMod Mod, ModVerificationResult Verification)> modsWithVerification)
    {
        var findings = new List<LookalikeFinding>();

        // 1. Check duplicate Mod IDs within the SAME mods folder (different instances sharing identical mods is normal)
        var modsByIdPerFolder = new Dictionary<(string Folder, string ModId), List<(DiscoveredMod Mod, ModVerificationResult Verification)>>();

        foreach (var item in modsWithVerification)
        {
            var mod = item.Mod;
            var ver = item.Verification;

            string? modId = mod.Metadata.ModId;
            if (!string.IsNullOrEmpty(modId))
            {
                string folderKey = (Path.GetDirectoryName(mod.FilePath) ?? mod.InstallationDirectory ?? string.Empty).ToLowerInvariant();
                var key = (folderKey, modId.ToLowerInvariant());
                if (!modsByIdPerFolder.TryGetValue(key, out var list))
                {
                    list = new List<(DiscoveredMod, ModVerificationResult)>();
                    modsByIdPerFolder[key] = list;
                }
                list.Add(item);
            }

            // 2. Check for Lookalike / Disguised Popular Mod Names (stem-bounded so addon/compat mods never false-flag)
            string filenameLower = Path.GetFileNameWithoutExtension(mod.FileName).ToLowerInvariant();
            foreach (var (popularKey, popularName) in PopularModNames)
            {
                if (ClaimsPopularModName(filenameLower, popularKey))
                {
                    // Filename claims popular mod name
                    if (!string.IsNullOrEmpty(modId) &&
                        !modId.Contains(popularKey, StringComparison.OrdinalIgnoreCase) &&
                        ver.State != ModVerificationState.VERIFIED_EXACT_RELEASE)
                    {
                        findings.Add(new LookalikeFinding
                        {
                            RuleId = "MOD-LOOKALIKE-DISGUISE",
                            Title = $"Potential Disguised Lookalike: Claims '{popularName}' in Filename",
                            Severity = "High",
                            Confidence = "High",
                            Explanation = $"The file '{mod.FileName}' suggests it is '{popularName}' by filename, but internal metadata declares mod ID '{modId}'. It does not match the official {popularName} hash.",
                            ObservedValue = $"Filename='{mod.FileName}', Declared ModId='{modId}', Hash={mod.Hashes.Sha256}",
                            ExpectedValue = $"Official {popularName} mod ID and verified release digest.",
                            FilePath = mod.FilePath,
                            FileSha256 = mod.Hashes.Sha256,
                            Limitations = "User may have renamed a different mod or bundled an unofficial fork. Does not prove malicious cheat functionality on its own."
                        });
                    }
                    else if (ver.State == ModVerificationState.KNOWN_ARTIFACT_HASH_MISMATCH)
                    {
                        findings.Add(new LookalikeFinding
                        {
                            RuleId = "MOD-HASH-MISMATCH",
                            Title = $"Hash Mismatch on Claimed '{popularName}' Release",
                            Severity = "Medium",
                            Confidence = "Certain",
                            Explanation = $"File '{mod.FileName}' matches the release version of '{popularName}', but the cryptographic digest differs from the official publisher artifact.",
                            ObservedValue = $"Local SHA-256: {mod.Hashes.Sha256}",
                            ExpectedValue = $"Official {popularName} published digest: {ver.ExpectedHash ?? "Catalog Hash"}",
                            FilePath = mod.FilePath,
                            FileSha256 = mod.Hashes.Sha256,
                            Limitations = "May indicate a custom local compile, repackaged dependencies, or modified bytecode. Requires decompilation to determine intent."
                        });
                    }
                }
            }

            // 3. Renamed verified mod (Good indicator to note transparently)
            if (ver.State == ModVerificationState.VERIFIED_EXACT_RELEASE &&
                !string.IsNullOrEmpty(ver.MatchedFileName) &&
                !string.Equals(mod.FileName, ver.MatchedFileName, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new LookalikeFinding
                {
                    RuleId = "MOD-RENAMED-GENUINE",
                    Title = $"Genuine Verified Mod Renamed: '{mod.FileName}'",
                    Severity = "Informational",
                    Confidence = "Certain",
                    Explanation = $"Cryptographic hash matches official verified release for {ver.ProjectName ?? ver.ProjectId}, but the file was renamed from official '{ver.MatchedFileName}' to '{mod.FileName}'.",
                    ObservedValue = $"Local Name: '{mod.FileName}'",
                    ExpectedValue = $"Published Name: '{ver.MatchedFileName}'",
                    FilePath = mod.FilePath,
                    FileSha256 = mod.Hashes.Sha256,
                    Limitations = "Renaming a mod is common practice among players and modpack creators and does not indicate foul play."
                });
            }

            // 4. Check for suspicious Java Agent entrypoints in mod folder
            if (mod.Metadata.HasSuspiciousEntrypoints)
            {
                bool hasCheatSig = mod.Metadata.MatchedCheatSignatures.Count > 0;
                bool isVerifiedRelease = ver.State == ModVerificationState.VERIFIED_EXACT_RELEASE && !hasCheatSig;
                findings.Add(new LookalikeFinding
                {
                    RuleId = "MOD-JAVA-AGENT-ENTRYPOINT",
                    Title = isVerifiedRelease
                        ? $"Java Agent Manifest in Verified Mod: '{mod.FileName}'"
                        : $"Java Agent Instrumentation Defined in Mod Archive: '{mod.FileName}'",
                    Severity = hasCheatSig ? "Critical" : (isVerifiedRelease ? "Informational" : "Medium"),
                    Confidence = "Certain",
                    Explanation = isVerifiedRelease
                        ? $"Hash-verified official Modrinth/CurseForge release specifies 'Premain-Class' or 'Agent-Class' (common in profilers and early-riser optimization mods)."
                        : $"JAR manifest specifies 'Premain-Class' or 'Agent-Class'. Java Agents can manipulate class bytecode dynamically at runtime.",
                    ObservedValue = string.Join("; ", mod.Metadata.SuspiciousNotes),
                    ExpectedValue = "Standard mod entrypoints (e.g. ModInitializer, @Mod).",
                    FilePath = mod.FilePath,
                    FileSha256 = mod.Hashes.Sha256,
                    Limitations = "Some developer tools, profilers, and special optimization tools utilize Java Agents legitimately."
                });
            }
        }

        // Check duplicate mod IDs within the same profile directory
        foreach (var (key, list) in modsByIdPerFolder)
        {
            string modId = list[0].Mod.Metadata.ModId ?? key.ModId;
            if (list.Count > 1)
            {
                var names = list.Select(x => x.Mod.FileName).ToList();
                var first = list[0].Mod;

                findings.Add(new LookalikeFinding
                {
                    RuleId = "MOD-DUPLICATE-ID",
                    Title = $"Duplicate Mod ID Conflict: '{modId}' across multiple JARs",
                    Severity = "Informational",
                    Confidence = "High",
                    Explanation = $"Multiple files share the same declared mod ID '{modId}': {string.Join(", ", names)}. This can cause loader crashes or intentional class shadowing.",
                    ObservedValue = $"Files: {string.Join(", ", names)}",
                    ExpectedValue = "Unique mod IDs per installed archive.",
                    FilePath = first.FilePath,
                    FileSha256 = first.Hashes.Sha256,
                    Limitations = "Player may have forgotten an older version in the directory when updating."
                });
            }
        }

        return findings;
    }

    private static readonly string[] AddonSuffixTokens =
    {
        "extra", "extras", "compat", "addon", "addons", "fix", "fixes", "patch", "patches",
        "api", "integration", "bridge", "plus", "reborn", "unofficial", "lite", "extended",
        "commands", "essentials", "tweaks", "options", "dynamic", "lights", "shadowy", "parity"
    };

    /// <summary>
    /// Returns true only when the mod filename stem actually claims to BE the popular mod
    /// (e.g. "Sodium-1.20.4-fabric", "sodium_mc1.21", "iris-1.7.0"), rather than merely containing
    /// its name as a substring or being an addon/compat mod (e.g. "sodium-extra", "essential-commands").
    /// </summary>
    public static bool ClaimsPopularModName(string fileNameWithoutExt, string popularKey)
    {
        if (string.IsNullOrWhiteSpace(fileNameWithoutExt) || string.IsNullOrWhiteSpace(popularKey))
            return false;

        string stem = fileNameWithoutExt.ToLowerInvariant();
        string key = popularKey.ToLowerInvariant();
        if (stem.Equals(key, StringComparison.Ordinal))
            return true;

        if (!stem.StartsWith(key, StringComparison.Ordinal))
            return false;

        if (stem.Length <= key.Length)
            return true;

        char next = stem[key.Length];
        if (next is not ('-' or '_' or '+' or '.' or ' ') && !char.IsAsciiDigit(next))
            return false;

        // Exclude obvious addon/compatibility sub-mods (e.g., sodium-extra-0.5.4, iris-compat-1.2)
        if (next is '-' or '_' or '+' or '.' or ' ')
        {
            string rest = stem[(key.Length + 1)..];
            int sep = rest.IndexOfAny(new[] { '-', '_', '+', '.', ' ' });
            string nextToken = sep >= 0 ? rest[..sep] : rest;
            if (AddonSuffixTokens.Contains(nextToken, StringComparer.OrdinalIgnoreCase))
                return false;
        }

        return true;
    }
}
