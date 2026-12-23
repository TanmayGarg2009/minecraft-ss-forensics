using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;

namespace MinecraftSsForensics.Scanner.Archive;

public interface ISafeArchiveInspector
{
    Task<ModMetadata> InspectModJarAsync(string filePath, CancellationToken cancellationToken = default);
}

public class SafeArchiveInspector : ISafeArchiveInspector
{
    private const int MaxEntries = 10_000;
    private const int MaxNestedDepth = 4;
    private const long MaxTotalUncompressedBytes = 250 * 1024 * 1024; // 250 MB
    private const long MaxNestedArchiveBytes = 64 * 1024 * 1024;
    private const double MaxCompressionRatio = 100.0;
    private const int MaxMetadataReadBytes = 2 * 1024 * 1024;

    private static readonly Regex EmbeddedExeRegex = new(
        @"\.(exe|dll|bat|cmd|ps1|vbs|vbe|scr|msi|hta|lnk|com|pif|jse|wsf)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex TextResourceRegex = new(
        @"(refmap\.json|mixins\.json|\.json|\.toml|\.cfg|\.properties|MANIFEST\.MF)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly HashSet<string> PopularSafeModIds = new(StringComparer.OrdinalIgnoreCase)
    {
        "vmp-fabric", "vmp", "lithium", "sodium", "iris", "fabric-api",
        "modmenu", "ferrite-core", "lazydfu", "starlight", "entityculling",
        "memoryleakfix", "c2me-fabric", "immediatelyfast", "noisium", "appleskin"
    };

    public async Task<ModMetadata> InspectModJarAsync(string filePath, CancellationToken cancellationToken = default)
    {
        var metadata = new ModMetadata();

        if (!File.Exists(filePath))
        {
            metadata.ParseSuccess = false;
            metadata.ParseError = "Archive file not found.";
            return metadata;
        }

        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
        {
            try
            {
                var attrs = File.GetAttributes(filePath);
                if ((attrs & FileAttributes.Hidden) != 0)
                {
                    metadata.IsHiddenFile = true;
                    metadata.SuspiciousNotes.Add("File has Hidden attribute set, concealing it from standard user file views.");
                }
                if ((attrs & FileAttributes.System) != 0)
                {
                    metadata.IsSystemFile = true;
                    metadata.SuspiciousNotes.Add("File has System attribute set, concealing it from standard user file searches.");
                }
            }
            catch { }

            try { InspectZoneIdentifier(filePath, metadata); } catch { }
            try { InspectLauncherIndexProvenance(filePath, metadata); } catch { }
        }

        try
        {
            int localHeaderCount = CountLocalZipHeaders(filePath);

            using var fileStream = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var archive = new ZipArchive(fileStream, ZipArchiveMode.Read, leaveOpen: false);

            if (archive.Entries.Count > MaxEntries)
            {
                metadata.ParseSuccess = false;
                metadata.ParseError = $"Archive exceeds safe entry limit: {archive.Entries.Count} > {MaxEntries}";
                return metadata;
            }

            var seenEntryPaths = new HashSet<string>(StringComparer.Ordinal);
            foreach (var e in archive.Entries)
            {
                if (!seenEntryPaths.Add(e.FullName))
                    metadata.DuplicateZipEntryCount++;
            }
            if (metadata.DuplicateZipEntryCount > 0)
            {
                metadata.SuspiciousNotes.Add($"Duplicate ZIP entry paths detected ({metadata.DuplicateZipEntryCount}); scanner and JVM could observe different payloads.");
            }

            long totalUncompressed = 0;
            long totalCompressed = 0;
            int storedNestedEntriesCount = 0;
            var declaredNestedJars = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

            var nestedArchives = new List<(string ArchivePath, MemoryStream Data, int Depth)>();
            var bytecodeResult = new BytecodeAnalysisResult();

            InspectArchiveLevel(
                archive,
                depth: 0,
                prefix: string.Empty,
                metadata,
                declaredNestedJars,
                nestedArchives,
                bytecodeResult,
                ref totalUncompressed,
                ref totalCompressed,
                ref storedNestedEntriesCount,
                out string? budgetFailure,
                cancellationToken);

            if (budgetFailure != null)
            {
                metadata.ParseSuccess = false;
                metadata.ParseError = budgetFailure;
                return metadata;
            }

            int delta = localHeaderCount - (archive.Entries.Count + storedNestedEntriesCount);
            if ((archive.Entries.Count < 50 && delta >= 2) || delta >= 15)
            {
                metadata.HiddenZipHeaderDelta = delta;
                metadata.SuspiciousNotes.Add($"Zip polyglot / concealed entry warning: {delta} extra local PK headers not listed in central directory.");
            }

            // Read standard mod metadata from root archive
            var fabricEntry = archive.GetEntry("fabric.mod.json");
            var quiltEntry = archive.GetEntry("quilt.mod.json");
            var neoForgeEntry = archive.GetEntry("META-INF/neoforge.mods.toml");
            var forgeEntry = archive.GetEntry("META-INF/mods.toml");
            var legacyForgeEntry = archive.GetEntry("mcmod.info");
            var manifestEntry = archive.GetEntry("META-INF/MANIFEST.MF");
            var jarJarEntry = archive.GetEntry("META-INF/jarjar/metadata.json");

            if (manifestEntry != null && manifestEntry.Length <= MaxMetadataReadBytes)
                ParseManifest(await ReadEntryTextAsync(manifestEntry, cancellationToken), metadata);

            if (fabricEntry != null && fabricEntry.Length <= MaxMetadataReadBytes)
            {
                string jsonText = await ReadEntryTextAsync(fabricEntry, cancellationToken);
                ParseFabricModJson(jsonText, metadata);
                CollectDeclaredNestedJarPaths(jsonText, declaredNestedJars);
            }
            else if (quiltEntry != null && quiltEntry.Length <= MaxMetadataReadBytes)
            {
                string jsonText = await ReadEntryTextAsync(quiltEntry, cancellationToken);
                ParseQuiltModJson(jsonText, metadata);
                CollectDeclaredNestedJarPaths(jsonText, declaredNestedJars);
            }
            else if (neoForgeEntry != null && neoForgeEntry.Length <= MaxMetadataReadBytes)
            {
                string tomlText = await ReadEntryTextAsync(neoForgeEntry, cancellationToken);
                ParseModsToml(tomlText, metadata, "NeoForge");
                CollectDeclaredNestedJarPaths(tomlText, declaredNestedJars);
            }
            else if (forgeEntry != null && forgeEntry.Length <= MaxMetadataReadBytes)
            {
                string tomlText = await ReadEntryTextAsync(forgeEntry, cancellationToken);
                ParseModsToml(tomlText, metadata, "Forge");
                CollectDeclaredNestedJarPaths(tomlText, declaredNestedJars);
            }
            else if (legacyForgeEntry != null && legacyForgeEntry.Length <= MaxMetadataReadBytes)
            {
                ParseLegacyForgeJson(await ReadEntryTextAsync(legacyForgeEntry, cancellationToken), metadata);
            }
            else if (archive.GetEntry("plugin.yml") != null || archive.GetEntry("paper-plugin.yml") != null)
            {
                metadata.Loader = "Bukkit / Paper Server Plugin";
            }
            else
            {
                metadata.Loader = "Vanilla / Plain JAR";
            }

            if (fabricEntry != null && (archive.GetEntry("plugin.yml") != null || archive.GetEntry("paper-plugin.yml") != null))
            {
                AddUnique(metadata.SuspiciousNotes, "JAR contains both fabric.mod.json and server plugin manifest (plugin.yml/paper-plugin.yml) — dual-loader disguise or hybrid archive.");
            }
            if (fabricEntry != null && (forgeEntry != null || neoForgeEntry != null))
            {
                try
                {
                    var fm = new ModMetadata();
                    ParseFabricModJson(await ReadEntryTextAsync(fabricEntry, cancellationToken), fm);
                    var other = new ModMetadata();
                    var otherEntry = neoForgeEntry ?? forgeEntry!;
                    ParseModsToml(await ReadEntryTextAsync(otherEntry, cancellationToken), other, "Forge");
                    string normF = (fm.ModId ?? string.Empty).Replace("-", "").Replace("_", "");
                    string normO = (other.ModId ?? string.Empty).Replace("-", "").Replace("_", "");
                    if (!string.IsNullOrEmpty(normF) && !string.IsNullOrEmpty(normO) &&
                        !string.Equals(normF, normO, StringComparison.OrdinalIgnoreCase))
                    {
                        AddUnique(metadata.SuspiciousNotes, $"Metadata mismatch: fabric.mod.json declares modId '{fm.ModId}' while {otherEntry.FullName} declares '{other.ModId}'.");
                    }
                }
                catch { }
            }

            if (jarJarEntry != null && jarJarEntry.Length <= MaxMetadataReadBytes)
            {
                CollectDeclaredNestedJarPaths(await ReadEntryTextAsync(jarJarEntry, cancellationToken), declaredNestedJars);
            }

            // Inspect bytecode of root archive, then every nested JAR safely inside memory budget
            StaticBytecodeAnalyzer.AnalyzeArchiveInto(archive, depth: 0, entryPrefix: string.Empty, bytecodeResult);

            var topNestedWithClasses = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var (nestedPath, stream, depth) in nestedArchives)
            {
                using (stream)
                {
                    try
                    {
                        // Compute SHA-512 of each nested JiJ JAR so callers can cross-check Modrinth allowlist
                        try
                        {
                            stream.Position = 0;
                            byte[] hashBytes = System.Security.Cryptography.SHA512.HashData(stream);
                            AddUnique(metadata.NestedJarHashesSha512, Convert.ToHexString(hashBytes).ToLowerInvariant());
                            stream.Position = 0;
                        }
                        catch { stream.Position = 0; }

                        using var nestedZip = new ZipArchive(stream, ZipArchiveMode.Read, leaveOpen: false);
                        if (nestedZip.Entries.Any(ne => ne.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase)) && depth == 1)
                        {
                            topNestedWithClasses.Add(nestedPath);
                        }
                        StaticBytecodeAnalyzer.AnalyzeArchiveInto(nestedZip, depth, nestedPath, bytecodeResult);
                        ScanTextAndNameIndicators(nestedZip, nestedPath, metadata);
                    }
                    catch
                    {
                        metadata.UnreadableEntryCount++;
                        metadata.SuspiciousNotes.Add($"Unreadable nested archive '{nestedPath}': failed ZIP inspection.");
                    }
                }
            }

            ScanTextAndNameIndicators(archive, string.Empty, metadata);
            InspectHighEntropyUnreferencedAssets(archive, bytecodeResult, metadata);
            CheckDualModAndMainEntrypoint(metadata);
            StaticBytecodeAnalyzer.FinalizeObfuscationAndSecuritySummary(bytecodeResult);
            metadata.BytecodeAnalysis = bytecodeResult;
            foreach (string cls in bytecodeResult.InternalClassNames)
                metadata.InternalClassNames.Add(cls);

            foreach (var cs in bytecodeResult.MatchedCheatStrings)
            {
                metadata.HasSuspiciousEntrypoints = true;
                AddUnique(metadata.MatchedCheatSignatures, cs);
                AddUnique(metadata.SuspiciousNotes, $"Constant-pool match: {cs}");
            }

            foreach (var sf in bytecodeResult.SecurityFlags)
                AddUnique(metadata.SecurityBehaviorFlags, sf);

            // Detect undeclared nested JARs and hollow shell mod wrappers
            foreach (var nestedJar in topNestedWithClasses)
            {
                string normNested = nestedJar.Replace('\\', '/').TrimStart('/');
                string leafName = Path.GetFileName(normNested);
                bool isDeclared = declaredNestedJars.Any(d =>
                    d.Equals(normNested, StringComparison.OrdinalIgnoreCase) ||
                    Path.GetFileName(d).Equals(leafName, StringComparison.OrdinalIgnoreCase));

                if (!isDeclared && normNested.EndsWith(".jar", StringComparison.OrdinalIgnoreCase))
                {
                    AddUnique(metadata.UndeclaredNestedJars, normNested);
                    AddUnique(metadata.SecurityBehaviorFlags, $"Undeclared nested JAR containing compiled classes: '{normNested}'.");
                }
            }

            if (topNestedWithClasses.Count == 1 && bytecodeResult.OuterClassesCount < 3)
            {
                metadata.HasHollowShellPattern = true;
                AddUnique(metadata.SecurityBehaviorFlags, $"Hollow shell structure: {bytecodeResult.OuterClassesCount} outer class(es) wrapping nested JAR '{topNestedWithClasses.First()}'.");
            }

            // Check obfuscation statistics (informational / NeedsReview heuristic)
            PopulateObfuscationFlags(bytecodeResult, metadata);

            // Check fake popular mod identity (strictly tiny/anomalous archives posing as huge ecosystem mods)
            long diskFileSize = 0;
            try { diskFileSize = new FileInfo(filePath).Length; } catch { }
            if (!string.IsNullOrWhiteSpace(metadata.ModId) &&
                PopularSafeModIds.Contains(metadata.ModId.Trim()) &&
                diskFileSize > 0 && diskFileSize < 80_000 &&
                bytecodeResult.TotalClassesAnalyzed < 30 &&
                (metadata.SecurityBehaviorFlags.Count > 0 || metadata.EmbeddedExecutables.Count > 0 || metadata.MatchedCheatSignatures.Count > 0))
            {
                metadata.IsFakePopularModIdentity = true;
                AddUnique(metadata.SecurityBehaviorFlags, $"Fake mod identity indicator: tiny archive ({diskFileSize:N0} B, {bytecodeResult.TotalClassesAnalyzed} classes) claims well-known mod ID '{metadata.ModId}'.");
            }

            foreach (var cap in bytecodeResult.DetectedCapabilities)
                AddUnique(metadata.SuspiciousNotes, $"Bytecode capability: {cap.CapabilityType} in {cap.ClassName} ({cap.ObservedSymbolOrMethod})");

            metadata.ParseSuccess = true;
            return metadata;
        }
        catch (InvalidDataException ex)
        {
            metadata.ParseSuccess = false;
            metadata.ParseError = $"Corrupt or invalid zip archive: {ex.Message}";
            return metadata;
        }
        catch (Exception ex)
        {
            metadata.ParseSuccess = false;
            metadata.ParseError = $"Archive inspection failed: {ex.Message}";
            return metadata;
        }
    }

    private static void InspectArchiveLevel(
        ZipArchive archive,
        int depth,
        string prefix,
        ModMetadata metadata,
        HashSet<string> declaredNestedJars,
        List<(string ArchivePath, MemoryStream Data, int Depth)> nestedArchives,
        BytecodeAnalysisResult bytecodeResult,
        ref long totalUncompressed,
        ref long totalCompressed,
        ref int storedNestedEntriesCount,
        out string? budgetFailure,
        CancellationToken ct)
    {
        budgetFailure = null;

        foreach (var entry in archive.Entries)
        {
            ct.ThrowIfCancellationRequested();
            string fullPath = string.IsNullOrEmpty(prefix) ? entry.FullName : $"{prefix}!/{entry.FullName}";

            if (entry.FullName.Contains("..") || entry.FullName.StartsWith('/') || entry.FullName.StartsWith('\\'))
            {
                AddUnique(metadata.SuspiciousNotes, $"Archive entry contains directory traversal path: {fullPath}");
            }

            if (!entry.FullName.EndsWith("/") && !entry.FullName.EndsWith("\\") && EmbeddedExeRegex.IsMatch(entry.FullName))
            {
                bool isStandardNativesDll =
                    entry.FullName.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                    (entry.FullName.StartsWith("natives/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.StartsWith("native/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.Contains("/natives/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.Contains("/native/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.StartsWith("META-INF/natives/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.StartsWith("META-INF/native/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.StartsWith("com/sun/jna/", StringComparison.OrdinalIgnoreCase) ||
                     entry.FullName.StartsWith("org/sqlite/native/", StringComparison.OrdinalIgnoreCase)) &&
                    CheatDetectionDatabase.MatchFileName(Path.GetFileName(entry.FullName)) == null;

                if (!isStandardNativesDll)
                {
                    AddUnique(metadata.EmbeddedExecutables, fullPath);
                }
            }

            if (entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
            {
                var cheatSig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
                if (cheatSig != null)
                {
                    metadata.HasSuspiciousEntrypoints = true;
                    AddUnique(metadata.MatchedCheatSignatures, $"{cheatSig.Name} (Class: {fullPath})");
                    AddUnique(metadata.SuspiciousNotes, $"Archive contains known cheat class: {fullPath} ({cheatSig.Name})");
                }
                else
                {
                    var keyword = CheatDetectionDatabase.MatchCombatBytecodeKeyword(entry.FullName);
                    if (keyword != null)
                        AddUnique(metadata.SuspiciousNotes, $"Archive contains suspicious combat capability class: {fullPath}");
                }
            }

            try
            {
                totalUncompressed = checked(totalUncompressed + Math.Max(0, entry.Length));
                totalCompressed = checked(totalCompressed + Math.Max(0, entry.CompressedLength));
            }
            catch (OverflowException)
            {
                budgetFailure = "Archive exceeds total uncompressed size limit (numeric overflow detected in entry lengths).";
                return;
            }

            if (totalUncompressed > MaxTotalUncompressedBytes)
            {
                budgetFailure = $"Archive exceeds total uncompressed size limit: {totalUncompressed / (1024 * 1024)}MB > {MaxTotalUncompressedBytes / (1024 * 1024)}MB";
                return;
            }

            // Detect magic bytes disguised behind arbitrary extension or inspect nested JAR/ZIP
            bool isClassExt = entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase);
            bool isArchiveExt = entry.FullName.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) || entry.FullName.EndsWith(".zip", StringComparison.OrdinalIgnoreCase);
            bool isDisguisedArchive = false;

            if (!isClassExt && !entry.FullName.EndsWith("/") && entry.Length >= 4 && entry.Length <= MaxNestedArchiveBytes)
            {
                try
                {
                    using var stream = entry.Open();
                    byte[] header = new byte[4];
                    int read = 0;
                    while (read < 4)
                    {
                        int r = stream.Read(header, read, 4 - read);
                        if (r <= 0) break;
                        read += r;
                    }
                    if (read == 4)
                    {
                        if (header[0] == 0xCA && header[1] == 0xFE && header[2] == 0xBA && header[3] == 0xBE)
                        {
                            AddUnique(metadata.DisguisedMagicEntries, $"Disguised Java class (CAFEBABE magic) under non-.class filename: {fullPath}");
                        }
                        else if (!isArchiveExt && header[0] == 0x50 && header[1] == 0x4B && header[2] == 0x03 && header[3] == 0x04)
                        {
                            isDisguisedArchive = true;
                            AddUnique(metadata.DisguisedMagicEntries, $"Disguised ZIP/JAR archive (PK magic) under non-archive filename: {fullPath}");
                        }
                    }
                }
                catch
                {
                    metadata.UnreadableEntryCount++;
                }
            }

            if ((isArchiveExt || isDisguisedArchive) && depth < MaxNestedDepth && entry.Length > 0 && entry.Length <= MaxNestedArchiveBytes)
            {
                AddUnique(metadata.NestedArchivePaths, fullPath);
                try
                {
                    var ms = new MemoryStream((int)Math.Min(entry.Length, 4 * 1024 * 1024));
                    using (var s = entry.Open())
                    {
                        s.CopyTo(ms);
                    }
                    ms.Position = 0;

                    if (entry.CompressedLength == entry.Length)
                    {
                        try
                        {
                            using var peek = new ZipArchive(ms, ZipArchiveMode.Read, leaveOpen: true);
                            storedNestedEntriesCount += peek.Entries.Count;
                        }
                        catch { }
                        ms.Position = 0;
                    }

                    nestedArchives.Add((fullPath, ms, depth + 1));
                }
                catch
                {
                    metadata.UnreadableEntryCount++;
                    AddUnique(metadata.SuspiciousNotes, $"Could not extract nested archive entry: {fullPath}");
                }
            }
        }

        if (totalCompressed > 0)
        {
            double ratio = (double)totalUncompressed / totalCompressed;
            if (ratio > MaxCompressionRatio)
            {
                budgetFailure = $"Archive exceeds safe compression ratio: {ratio:F1}:1 > {MaxCompressionRatio}:1 (Potential zip bomb)";
            }
        }
    }

    private static void ScanTextAndNameIndicators(ZipArchive archive, string prefix, ModMetadata metadata)
    {
        int scannedTextFiles = 0;
        foreach (var entry in archive.Entries)
        {
            if (scannedTextFiles >= 80) break;
            if (!TextResourceRegex.IsMatch(entry.FullName)) continue;
            if (entry.Length <= 0 || entry.Length > 512 * 1024) continue;

            scannedTextFiles++;
            string fullPath = string.IsNullOrEmpty(prefix) ? entry.FullName : $"{prefix}!/{entry.FullName}";

            var nameSig = CheatDetectionDatabase.MatchClassOrPackage(entry.FullName);
            if (nameSig != null)
            {
                metadata.HasSuspiciousEntrypoints = true;
                AddUnique(metadata.MatchedCheatSignatures, $"{nameSig.Name} (Resource: {fullPath})");
            }

            try
            {
                using var s = entry.Open();
                using var sr = new StreamReader(s, Encoding.UTF8);
                string content = sr.ReadToEnd();
                if (content.Length == 0) continue;

                foreach (string line in content.Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).Take(250))
                {
                    var lineSig = CheatDetectionDatabase.MatchClassOrPackage(line);
                    if (lineSig != null)
                    {
                        metadata.HasSuspiciousEntrypoints = true;
                        AddUnique(metadata.MatchedCheatSignatures, $"{lineSig.Name} (In {fullPath})");
                    }
                    else
                    {
                        var kw = CheatDetectionDatabase.MatchCombatBytecodeKeyword(line);
                        if (kw != null)
                            AddUnique(metadata.SuspiciousNotes, $"Resource '{fullPath}' references combat keyword '{kw}'.");
                    }
                }
            }
            catch { }
        }
    }

    private static void PopulateObfuscationFlags(BytecodeAnalysisResult bc, ModMetadata metadata)
    {
        int total = bc.TotalClassesAnalyzed;
        if (total < 5) return;

        int numPct = (int)Math.Round(bc.NumericClassCount * 100.0 / total);
        int uniPct = (int)Math.Round(bc.NonAsciiClassCount * 100.0 / total);
        int singlePct = (int)Math.Round(bc.SingleLetterClassCount * 100.0 / total);
        int twoPct = (int)Math.Round(bc.TwoLetterClassCount * 100.0 / total);
        int confPct = (int)Math.Round(bc.ConfusionCharClassCount * 100.0 / total);
        int deepPct = total >= 10 ? (int)Math.Round(bc.DeepObfuscatedPathClassCount * 100.0 / total) : 0;

        if (deepPct >= 25) AddUnique(metadata.ObfuscationFlags, $"Deep single-letter package paths ({deepPct}% of analyzed classes, a/b/c style).");
        if (numPct >= 20) AddUnique(metadata.ObfuscationFlags, $"Numeric class names ({numPct}% of classes use digits only).");
        if (uniPct >= 10) AddUnique(metadata.ObfuscationFlags, $"Non-ASCII Unicode class names ({uniPct}% of classes).");
        if (bc.FullwidthClassCount > 0) AddUnique(metadata.ObfuscationFlags, $"Fullwidth Unicode characters in class names ({bc.FullwidthClassCount} classes).");
        if (bc.JapaneseClassCount > 0) AddUnique(metadata.ObfuscationFlags, $"Kana Unicode obfuscation in class names ({bc.JapaneseClassCount} classes).");
        if (singlePct >= 15) AddUnique(metadata.ObfuscationFlags, $"Single-letter class names ({singlePct}%, {bc.SingleLetterClassCount} classes).");
        if (twoPct >= 25) AddUnique(metadata.ObfuscationFlags, $"Two-letter class names ({twoPct}%, {bc.TwoLetterClassCount} classes).");
        if (confPct >= 5) AddUnique(metadata.ObfuscationFlags, $"Confusion-character class names Il1O0 ({confPct}%, {bc.ConfusionCharClassCount} classes).");
        if (bc.FullwidthStringOccurrences > 0)
            AddUnique(metadata.ObfuscationFlags, $"Fullwidth obfuscated strings in constant pools ({bc.FullwidthStringOccurrences} hit(s): {string.Join(", ", bc.FullwidthStringExamples)}).");
        if (bc.MalformedClassesCount > 0)
            AddUnique(metadata.ObfuscationFlags, $"Malformed class constant pool(s) ({bc.MalformedClassesCount} classes).");

        foreach (var obf in bc.MatchedObfuscators)
            AddUnique(metadata.ObfuscationFlags, $"Known Java obfuscator marker detected: {obf}.");
    }

    private static int CountLocalZipHeaders(string path)
    {
        int count = 0;
        byte[] buf = new byte[1024 * 1024];
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        int carry = 0;
        int read;
        while ((read = fs.Read(buf, carry, buf.Length - carry)) > 0)
        {
            int end = carry + read;
            for (int i = 0; i + 3 < end; i++)
            {
                if (buf[i] == 0x50 && buf[i + 1] == 0x4B && buf[i + 2] == 0x03 && buf[i + 3] == 0x04)
                    count++;
            }
            carry = Math.Min(3, end);
            Array.Copy(buf, end - carry, buf, 0, carry);
        }
        return count;
    }

    private static void CollectDeclaredNestedJarPaths(string text, HashSet<string> declared)
    {
        foreach (Match m in Regex.Matches(text, @"""([^""]+?\.jar)""", RegexOptions.IgnoreCase))
        {
            declared.Add(m.Groups[1].Value.Replace('\\', '/').TrimStart('/'));
        }
    }

    public static void InspectLauncherIndexProvenance(string filePath, ModMetadata metadata)
    {
        string? modsDir = Path.GetDirectoryName(filePath);
        if (string.IsNullOrEmpty(modsDir)) return;
        string fileName = Path.GetFileName(filePath);

        // 1. Prism Launcher / Modrinth App / Packwiz (.index/*.pw.toml)
        foreach (string indexDir in new[] { Path.Combine(modsDir, ".index"), Path.Combine(Path.GetDirectoryName(modsDir) ?? "", ".index") })
        {
            if (!Directory.Exists(indexDir)) continue;
            foreach (string toml in Directory.GetFiles(indexDir, "*.pw.toml", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    string text = File.ReadAllText(toml);
                    var fnMatch = Regex.Match(text, @"(?m)^\s*filename\s*=\s*""([^""]+)""");
                    if (!fnMatch.Success || !fnMatch.Groups[1].Value.Equals(fileName, StringComparison.OrdinalIgnoreCase))
                        continue;

                    var urlMatch = Regex.Match(text, @"(?s)\[download\].*?\burl\s*=\s*""([^""]+)""");
                    if (urlMatch.Success)
                    {
                        metadata.LauncherSourceUrl = urlMatch.Groups[1].Value;
                        metadata.LauncherSourceMethod = "Launcher Index (.pw.toml)";
                        return;
                    }
                    var mrId = Regex.Match(text, @"(?m)^\s*mod-id\s*=\s*""([^""]+)""");
                    if (mrId.Success)
                    {
                        metadata.LauncherSourceUrl = $"https://modrinth.com/mod/{mrId.Groups[1].Value}";
                        metadata.LauncherSourceMethod = "Launcher Index (.pw.toml Modrinth)";
                        return;
                    }
                    var cfId = Regex.Match(text, @"(?m)^\s*project-id\s*=\s*(\d+)");
                    if (cfId.Success)
                    {
                        metadata.LauncherSourceUrl = $"https://www.curseforge.com/projects/{cfId.Groups[1].Value}";
                        metadata.LauncherSourceMethod = "Launcher Index (.pw.toml CurseForge)";
                        return;
                    }
                }
                catch { }
            }
        }

        // 2. CurseForge instance metadata (minecraftinstance.json in parent directory)
        string? parentDir = Path.GetDirectoryName(modsDir);
        if (!string.IsNullOrEmpty(parentDir))
        {
            string cfJson = Path.Combine(parentDir, "minecraftinstance.json");
            if (File.Exists(cfJson))
            {
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(cfJson));
                    if (doc.RootElement.TryGetProperty("installedAddons", out var addons) && addons.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var addon in addons.EnumerateArray())
                        {
                            string? fn = addon.TryGetProperty("fileNameOnDisk", out var fnd) ? fnd.GetString() : null;
                            if (string.IsNullOrEmpty(fn) && addon.TryGetProperty("installedFile", out var inf) && inf.TryGetProperty("fileName", out var fnp))
                                fn = fnp.GetString();

                            if (!string.Equals(fn, fileName, StringComparison.OrdinalIgnoreCase))
                                continue;

                            string? dlUrl = null;
                            if (addon.TryGetProperty("installedFile", out var inf2) && inf2.TryGetProperty("downloadUrl", out var durl))
                                dlUrl = durl.GetString();
                            if (string.IsNullOrEmpty(dlUrl) && addon.TryGetProperty("addonID", out var aid))
                                dlUrl = $"https://www.curseforge.com/projects/{aid}";

                            if (!string.IsNullOrEmpty(dlUrl))
                            {
                                metadata.LauncherSourceUrl = dlUrl;
                                metadata.LauncherSourceMethod = "CurseForge Instance Metadata";
                                return;
                            }
                        }
                    }
                }
                catch { }
            }
        }
    }

    private static async Task<string> ReadEntryTextAsync(ZipArchiveEntry entry, CancellationToken ct)
    {
        using var stream = entry.Open();
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return await reader.ReadToEndAsync(ct);
    }

    private static void ParseManifest(string text, ModMetadata metadata)
    {
        var lines = text.Split(new[] { "\r\n", "\r", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            int colon = line.IndexOf(':');
            if (colon > 0 && colon < line.Length - 1)
            {
                string key = line[..colon].Trim();
                string val = line[(colon + 1)..].Trim();
                metadata.ManifestAttributes[key] = val;

                if (key.Equals("Premain-Class", StringComparison.OrdinalIgnoreCase) ||
                    key.Equals("Agent-Class", StringComparison.OrdinalIgnoreCase))
                {
                    metadata.HasSuspiciousEntrypoints = true;
                    AddUnique(metadata.SuspiciousNotes, $"JAR defines Java Instrumentation Agent entrypoint: {key}={val}");
                }
                else if (key.Equals("TweakClass", StringComparison.OrdinalIgnoreCase))
                {
                    AddUnique(metadata.SuspiciousNotes, $"JAR defines LaunchWrapper TweakClass: {val}");
                }
            }
        }
    }

    private static void ParseFabricModJson(string jsonText, ModMetadata metadata)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            var root = doc.RootElement;
            metadata.Loader = "Fabric";

            if (root.TryGetProperty("id", out var idProp)) metadata.ModId = idProp.GetString();
            if (root.TryGetProperty("name", out var nameProp)) metadata.ModName = nameProp.GetString();
            if (root.TryGetProperty("version", out var verProp)) metadata.Version = verProp.GetString();
            if (root.TryGetProperty("description", out var descProp)) metadata.Description = descProp.GetString();

            if (root.TryGetProperty("authors", out var authorsProp) && authorsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var author in authorsProp.EnumerateArray())
                {
                    if (author.ValueKind == JsonValueKind.String)
                        metadata.Authors.Add(author.GetString() ?? "");
                    else if (author.ValueKind == JsonValueKind.Object && author.TryGetProperty("name", out var aName))
                        metadata.Authors.Add(aName.GetString() ?? "");
                }
            }

            if (root.TryGetProperty("depends", out var dependsProp) && dependsProp.ValueKind == JsonValueKind.Object)
            {
                foreach (var dep in dependsProp.EnumerateObject())
                {
                    metadata.Dependencies.Add($"{dep.Name} ({dep.Value})");
                    if (dep.Name.Equals("minecraft", StringComparison.OrdinalIgnoreCase))
                        metadata.MinecraftVersionRequirement = dep.Value.ToString();
                }
            }

            if (root.TryGetProperty("entrypoints", out var entrypointsProp) && entrypointsProp.ValueKind == JsonValueKind.Object)
            {
                foreach (var ep in entrypointsProp.EnumerateObject())
                {
                    if (ep.Value.ValueKind == JsonValueKind.Array)
                    {
                        foreach (var v in ep.Value.EnumerateArray())
                            metadata.Entrypoints.Add($"{ep.Name}: {v}");
                    }
                    else
                    {
                        metadata.Entrypoints.Add($"{ep.Name}: {ep.Value}");
                    }
                }
            }

            if (root.TryGetProperty("mixins", out var mixinsProp) && mixinsProp.ValueKind == JsonValueKind.Array)
            {
                foreach (var m in mixinsProp.EnumerateArray())
                    metadata.MixinConfigs.Add(m.ToString());
            }
        }
        catch (Exception ex)
        {
            AddUnique(metadata.SuspiciousNotes, $"Failed to parse fabric.mod.json: {ex.Message}");
        }
    }

    private static void ParseQuiltModJson(string jsonText, ModMetadata metadata)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            var root = doc.RootElement;
            metadata.Loader = "Quilt";

            if (root.TryGetProperty("quilt_loader", out var ql))
            {
                if (ql.TryGetProperty("id", out var idProp)) metadata.ModId = idProp.GetString();
                if (ql.TryGetProperty("version", out var verProp)) metadata.Version = verProp.GetString();

                if (ql.TryGetProperty("metadata", out var meta))
                {
                    if (meta.TryGetProperty("name", out var nameProp)) metadata.ModName = nameProp.GetString();
                    if (meta.TryGetProperty("description", out var descProp)) metadata.Description = descProp.GetString();
                }
            }
        }
        catch (Exception ex)
        {
            AddUnique(metadata.SuspiciousNotes, $"Failed to parse quilt.mod.json: {ex.Message}");
        }
    }

    private static void ParseModsToml(string tomlText, ModMetadata metadata, string loader)
    {
        metadata.Loader = loader;

        var modIdMatch = Regex.Match(tomlText, @"modId\s*=\s*[""']([^""']+)[""']");
        if (modIdMatch.Success) metadata.ModId = modIdMatch.Groups[1].Value;

        var versionMatch = Regex.Match(tomlText, @"version\s*=\s*[""']([^""']+)[""']");
        if (versionMatch.Success) metadata.Version = versionMatch.Groups[1].Value;

        var displayNameMatch = Regex.Match(tomlText, @"displayName\s*=\s*[""']([^""']+)[""']");
        if (displayNameMatch.Success) metadata.ModName = displayNameMatch.Groups[1].Value;

        var descriptionMatch = Regex.Match(tomlText, @"description\s*=\s*'''([^']+)'''", RegexOptions.Singleline);
        if (descriptionMatch.Success)
            metadata.Description = descriptionMatch.Groups[1].Value.Trim();
        else
        {
            var singleLineDesc = Regex.Match(tomlText, @"description\s*=\s*[""']([^""']+)[""']");
            if (singleLineDesc.Success) metadata.Description = singleLineDesc.Groups[1].Value;
        }

        var authorsMatch = Regex.Match(tomlText, @"authors\s*=\s*[""']([^""']+)[""']");
        if (authorsMatch.Success) metadata.Authors.Add(authorsMatch.Groups[1].Value);
    }

    private static void ParseLegacyForgeJson(string jsonText, ModMetadata metadata)
    {
        try
        {
            using var doc = JsonDocument.Parse(jsonText);
            metadata.Loader = "Forge (Legacy)";

            JsonElement targetElement = doc.RootElement;
            if (targetElement.ValueKind == JsonValueKind.Array && targetElement.GetArrayLength() > 0)
                targetElement = targetElement[0];
            else if (targetElement.ValueKind == JsonValueKind.Object && targetElement.TryGetProperty("modList", out var listProp) &&
                     listProp.ValueKind == JsonValueKind.Array && listProp.GetArrayLength() > 0)
                targetElement = listProp[0];

            if (targetElement.TryGetProperty("modid", out var idProp)) metadata.ModId = idProp.GetString();
            if (targetElement.TryGetProperty("name", out var nameProp)) metadata.ModName = nameProp.GetString();
            if (targetElement.TryGetProperty("version", out var verProp)) metadata.Version = verProp.GetString();
            if (targetElement.TryGetProperty("description", out var descProp)) metadata.Description = descProp.GetString();
        }
        catch (Exception ex)
        {
            AddUnique(metadata.SuspiciousNotes, $"Failed to parse mcmod.info: {ex.Message}");
        }
    }

    public static void InspectZoneIdentifier(string filePath, ModMetadata metadata)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows)) return;

        try
        {
            string adsPath = $"{filePath}:Zone.Identifier";
            if (!File.Exists(adsPath)) return;

            string[] lines = File.ReadAllLines(adsPath);
            string? hostUrl = null;
            string? referrerUrl = null;

            foreach (var line in lines)
            {
                var trimmed = line.Trim();
                if (trimmed.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase))
                    hostUrl = trimmed["HostUrl=".Length..].Trim();
                else if (trimmed.StartsWith("ReferrerUrl=", StringComparison.OrdinalIgnoreCase))
                    referrerUrl = trimmed["ReferrerUrl=".Length..].Trim();
            }

            string? primaryUrl = !string.IsNullOrEmpty(hostUrl) ? hostUrl : referrerUrl;
            if (!string.IsNullOrEmpty(primaryUrl))
            {
                metadata.DownloadSourceUrl = primaryUrl;

                if (Uri.TryCreate(primaryUrl, UriKind.Absolute, out var uri))
                {
                    metadata.DownloadSourceDomain = uri.Host;
                    string host = uri.Host.ToLowerInvariant();

                    if (host.Contains("modrinth.com"))
                        metadata.DownloadSourceCategory = "Modrinth (Verified Mod Platform)";
                    else if (host.Contains("curseforge.com") || host.Contains("forgecdn.net"))
                        metadata.DownloadSourceCategory = "CurseForge (Verified Mod Platform)";
                    else if (host.Contains("github.com") || host.Contains("githubusercontent.com") || host.Contains("gitlab.com"))
                        metadata.DownloadSourceCategory = "GitHub/GitLab (Source Repository)";
                    else if (CheatDetectionDatabase.IsKnownCheatDomain(host, out string matchedCheat))
                    {
                        metadata.DownloadSourceCategory = $"Known Cheat Domain ({matchedCheat})";
                        AddUnique(metadata.SuspiciousNotes, $"Download provenance points to known cheat distribution domain: {uri.Host} ({matchedCheat})");
                    }
                    else if (host.Contains("discordapp.com") || host.Contains("discord.gg") || host.Contains("discord.com") || host.Contains("discordapp.net"))
                    {
                        metadata.DownloadSourceCategory = "Discord (Unverified Chat Attachment)";
                        AddUnique(metadata.SuspiciousNotes, $"Mod was downloaded directly from Discord attachment: {uri.Host}");
                    }
                    else if (host.Contains("mediafire.com") || host.Contains("mega.nz") || host.Contains("mega.io") ||
                             host.Contains("anonfiles.com") || host.Contains("gofile.io") || host.Contains("pixeldrain.com") ||
                             host.Contains("catbox.moe") || host.Contains("workupload.com") || host.Contains("dropbox.com") ||
                             host.Contains("drive.google.com") || host.Contains("t.me") || host.Contains("telegram.org"))
                    {
                        metadata.DownloadSourceCategory = "File Sharing Host (Unverified)";
                        AddUnique(metadata.SuspiciousNotes, $"Mod was downloaded from generic file locker or messaging CDN: {uri.Host}");
                    }
                    else if (host.Contains("anydesk.com"))
                    {
                        metadata.DownloadSourceCategory = "Remote Desktop Transfer (AnyDesk)";
                        AddUnique(metadata.SuspiciousNotes, $"File transfer provenance indicates AnyDesk download: {uri.Host}");
                    }
                    else
                    {
                        metadata.DownloadSourceCategory = "External Web Host";
                    }
                }
                else
                {
                    metadata.DownloadSourceCategory = "Unknown URL Format";
                }
            }
        }
        catch { }
    }

    public static double ComputeShannonEntropy(ReadOnlySpan<byte> data)
    {
        if (data.Length == 0) return 0.0;
        Span<int> counts = stackalloc int[256];
        for (int i = 0; i < data.Length; i++)
            counts[data[i]]++;
        double entropy = 0.0;
        double invLen = 1.0 / data.Length;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] * invLen;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static void InspectHighEntropyUnreferencedAssets(ZipArchive archive, BytecodeAnalysisResult bytecodeResult, ModMetadata metadata)
    {
        var candidateAssets = archive.Entries
            .Where(e =>
                (e.FullName.StartsWith("assets/", StringComparison.OrdinalIgnoreCase) ||
                 e.FullName.StartsWith("META-INF/", StringComparison.OrdinalIgnoreCase)) &&
                (e.FullName.EndsWith(".bin", StringComparison.OrdinalIgnoreCase) ||
                 e.FullName.EndsWith(".dat", StringComparison.OrdinalIgnoreCase) ||
                 e.FullName.EndsWith(".enc", StringComparison.OrdinalIgnoreCase)) &&
                e.Length >= 8192 && e.Length <= 8 * 1024 * 1024)
            .Take(8)
            .ToList();

        if (candidateAssets.Count == 0) return;

        // Gather text references from json/toml/cfg/manifest entries inside the JAR
        var refSb = new StringBuilder();
        foreach (var txtEntry in archive.Entries.Where(e => TextResourceRegex.IsMatch(e.FullName) && e.Length <= 256 * 1024).Take(40))
        {
            try
            {
                using var s = txtEntry.Open();
                using var sr = new StreamReader(s, Encoding.UTF8);
                refSb.Append(sr.ReadToEnd());
                refSb.Append('\n');
            }
            catch { }
        }
        string textRefs = refSb.ToString();

        foreach (var asset in candidateAssets)
        {
            string leaf = Path.GetFileName(asset.FullName);
            string stem = Path.GetFileNameWithoutExtension(asset.FullName);
            bool referenced = (leaf.Length >= 4 && textRefs.Contains(leaf, StringComparison.OrdinalIgnoreCase)) ||
                              (stem.Length >= 4 && bytecodeResult.EmbeddedStrings.Any(s => s.Contains(stem, StringComparison.OrdinalIgnoreCase)));
            if (referenced) continue;

            try
            {
                using var s = asset.Open();
                int toRead = (int)Math.Min(65536, asset.Length);
                byte[] sample = new byte[toRead];
                int read = 0;
                while (read < toRead)
                {
                    int n = s.Read(sample, read, toRead - read);
                    if (n <= 0) break;
                    read += n;
                }
                double ent = ComputeShannonEntropy(sample.AsSpan(0, read));
                if (ent >= 7.9)
                {
                    AddUnique(metadata.HighEntropyUnreferencedAssets, $"{asset.FullName} (entropy {ent:F2}, {asset.Length:N0} B)");
                    AddUnique(metadata.SecurityBehaviorFlags, $"Unreferenced high-entropy binary blob '{asset.FullName}' (Shannon entropy {ent:F2} >= 7.90, {asset.Length:N0} B) — possible encrypted payload or hash-busting padding.");
                }
            }
            catch { }
        }
    }

    private static void CheckDualModAndMainEntrypoint(ModMetadata metadata)
    {
        bool hasModInit = metadata.Entrypoints.Count > 0 ||
                          metadata.Loader.StartsWith("Fabric", StringComparison.OrdinalIgnoreCase) ||
                          metadata.Loader.StartsWith("Quilt", StringComparison.OrdinalIgnoreCase) ||
                          metadata.Loader.StartsWith("Forge", StringComparison.OrdinalIgnoreCase) ||
                          metadata.Loader.StartsWith("NeoForge", StringComparison.OrdinalIgnoreCase);

        bool hasMainOrAgent =
            metadata.ManifestAttributes.ContainsKey("Main-Class") ||
            metadata.ManifestAttributes.ContainsKey("Premain-Class") ||
            metadata.ManifestAttributes.ContainsKey("Agent-Class") ||
            metadata.ManifestAttributes.ContainsKey("Launcher-Agent-Class");

        if (hasModInit && hasMainOrAgent)
        {
            metadata.HasDualModAndMainEntrypoint = true;
            var hitKeys = new[] { "Main-Class", "Premain-Class", "Agent-Class", "Launcher-Agent-Class" }
                .Where(k => metadata.ManifestAttributes.ContainsKey(k))
                .Select(k => $"{k}={metadata.ManifestAttributes[k]}");
            AddUnique(metadata.SecurityBehaviorFlags, $"Dual mod + standalone/agent entrypoint ({string.Join(", ", hitKeys)}) inside {metadata.Loader} JAR.");
        }
    }

    private static void AddUnique(List<string> list, string value)
    {
        if (!string.IsNullOrEmpty(value) && !list.Contains(value))
            list.Add(value);
    }
}
