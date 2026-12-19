using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Archive;

public enum BytecodeCapabilityType
{
    CrystalAutomation,
    CombatAutomation,
    PacketManipulation,
    ClientGameplayAutomation,
    InputSimulation,
    HooksAndMixins,
    NativeLibraryLoading,
    ExternalProcessIntegration,
    None
}

public class BytecodeCapabilityFinding
{
    public BytecodeCapabilityType CapabilityType { get; set; }
    public string ClassName { get; set; } = string.Empty;
    public string ObservedSymbolOrMethod { get; set; } = string.Empty;
    public string CapabilityDescription { get; set; } = string.Empty;
    public string EvidentiaryScope { get; set; } = "Establishes structural bytecode capability; does NOT establish actual in-game use without runtime packet/session correlation.";
    public ConfidenceLevel Confidence { get; set; } = ConfidenceLevel.Certain;
}

public class BytecodeAnalysisResult
{
    public int TotalClassesAnalyzed { get; set; }
    public int OuterClassesCount { get; set; }
    public int MalformedClassesCount { get; set; }
    public int NumericClassCount { get; set; }
    public int NonAsciiClassCount { get; set; }
    public int InvisibleClassCount { get; set; }
    public int FullwidthClassCount { get; set; }
    public int JapaneseClassCount { get; set; }
    public int SingleLetterClassCount { get; set; }
    public int TwoLetterClassCount { get; set; }
    public int ConfusionCharClassCount { get; set; }
    public int SingleLetterPackageSegmentCount { get; set; }
    public int DeepObfuscatedPathClassCount { get; set; }
    public int FullwidthStringOccurrences { get; set; }
    public int JdkNamespaceSquatCount { get; set; }
    public List<string> FullwidthStringExamples { get; set; } = new();
    public List<string> MatchedObfuscators { get; set; } = new();
    public List<string> MatchedCheatStrings { get; set; } = new();
    public List<string> SecurityFlags { get; set; } = new();
    public List<BytecodeCapabilityFinding> DetectedCapabilities { get; set; } = new();
    public List<string> MixinTargets { get; set; } = new();
    public List<string> MethodInvocations { get; set; } = new();
    public List<string> EmbeddedStrings { get; set; } = new();
    public bool HasProcessExec { get; set; }
    public bool HasShellCommandStrings { get; set; }
    public bool HasHttpDownloadAndWrite { get; set; }
    public bool HasHttpPostExfiltration { get; set; }
    public bool HasWebhookUrl { get; set; }
    public bool HasDynamicClassDefinition { get; set; }
    public bool HasJvmAttachApi { get; set; }
    public bool HasCryptoDynamicLoader { get; set; }
    public bool HasDynamicMixinInjection { get; set; }
    public bool HasScriptEngineEval { get; set; }
    public bool HasReflectiveClassloaderBypass { get; set; }
    public bool HasUnsafeMemoryAccess { get; set; }
    public bool HasInstrumentationApi { get; set; }
    public List<string> CombatMixinTargetHits { get; set; } = new();
    public bool HasAutomationCapabilities => DetectedCapabilities.Any(c =>
        c.CapabilityType == BytecodeCapabilityType.CrystalAutomation ||
        c.CapabilityType == BytecodeCapabilityType.CombatAutomation ||
        c.CapabilityType == BytecodeCapabilityType.PacketManipulation ||
        c.CapabilityType == BytecodeCapabilityType.InputSimulation);
}

/// <summary>
/// Safe static bytecode analyzer that inspects Java class file constant pools, method tables,
/// security/evasion primitives, and obfuscation statistics in memory without executing code.
/// </summary>
public static class StaticBytecodeAnalyzer
{
    private const uint JavaMagic = 0xCAFEBABE;
    private const int MaxClassBytesToParse = 512 * 1024;
    private const int MaxClassesToAnalyzePerJar = 400;

    private static readonly Regex DigitsOnlyRegex = new(@"^[0-9]+$", RegexOptions.Compiled);
    private static readonly Regex SingleLetterRegex = new(@"^[a-zA-Z]$", RegexOptions.Compiled);
    private static readonly Regex TwoLetterRegex = new(@"^[a-zA-Z]{2}$", RegexOptions.Compiled);
    private static readonly Regex ConfusionCharRegex = new(@"^[Il1O0]+$|^_+$", RegexOptions.Compiled);
    private static readonly Regex FullwidthCharRegex = new(@"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]", RegexOptions.Compiled);
    private static readonly Regex FullwidthRunRegex = new(@"[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]{2,}", RegexOptions.Compiled);
    private static readonly Regex JapaneseKanaRegex = new(@"[\u3040-\u309F\u30A0-\u30FF]", RegexOptions.Compiled);

    private static readonly string[] ShellKeywords =
    {
        "cmd.exe", "powershell", "-encodedcommand", "mshta", "certutil", "bitsadmin",
        "regsvr32", "wscript.shell", "invoke-webrequest", "downloadstring", "downloadfile", "start-process"
    };

    private static readonly string[] WebhookUrls =
    {
        "discord.com/api/webhooks", "discordapp.com/api/webhooks", "api.telegram.org/bot", "hooks.slack.com/services"
    };

    private static readonly string[] LegitimateSunPrefixes =
    {
        "com/sun/jna/", "com/sun/mail/", "com/sun/jdi/", "com/sun/istack/", "com/sun/xml/",
        "com/sun/activation/", "com/sun/crypto/", "com/sun/org/", "com/sun/net/", "com/sun/management/",
        "com/sun/security/", "com/sun/jndi/", "com/sun/tools/", "com/sun/nio/", "com/sun/imageio/",
        "com/sun/awt/", "com/sun/swing/", "com/sun/beans/", "com/sun/java/", "com/sun/javafx/"
    };

    /// <summary>
    /// Analyzes class files within a ZIP/JAR archive and extracts structural capabilities,
    /// constant-pool cheat indicators, security behaviors, and obfuscation statistics.
    /// </summary>
    public static BytecodeAnalysisResult AnalyzeArchive(ZipArchive archive)
    {
        var result = new BytecodeAnalysisResult();
        AnalyzeArchiveInto(archive, depth: 0, entryPrefix: string.Empty, result);
        FinalizeObfuscationAndSecuritySummary(result);
        return result;
    }

    /// <summary>
    /// Recursively analyzes entries from a ZIP/JAR into an existing BytecodeAnalysisResult.
    /// </summary>
    public static void AnalyzeArchiveInto(ZipArchive archive, int depth, string entryPrefix, BytecodeAnalysisResult result)
    {
        foreach (var entry in archive.Entries)
        {
            if (result.TotalClassesAnalyzed >= MaxClassesToAnalyzePerJar)
                break;

            if (!entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase))
                continue;

            if (entry.Length > MaxClassBytesToParse || entry.Length < 10)
                continue;

            string displayPath = string.IsNullOrEmpty(entryPrefix) ? entry.FullName : $"{entryPrefix}!/{entry.FullName}";
            if (depth == 0) result.OuterClassesCount++;

            try
            {
                using var entryStream = entry.Open();
                using var memoryStream = new MemoryStream();
                entryStream.CopyTo(memoryStream);
                byte[] classBytes = memoryStream.ToArray();

                if (classBytes.Length < 10) continue;
                uint magic = (uint)((classBytes[0] << 24) | (classBytes[1] << 16) | (classBytes[2] << 8) | classBytes[3]);
                if (magic != JavaMagic) continue;

                AnalyzeClassNameStatistics(entry.FullName, result);

                var (poolStrings, methodCalls, mixinTargets, malformed) = ParseClassBytecodeDetailed(classBytes);
                if (malformed) result.MalformedClassesCount++;

                if (poolStrings.Count > 0 || methodCalls.Count > 0)
                {
                    result.TotalClassesAnalyzed++;
                    InspectClassForCapabilities(displayPath, poolStrings, methodCalls, mixinTargets, result);
                    InspectClassForSecurityAndCheats(displayPath, poolStrings, result);
                }
            }
            catch
            {
                result.MalformedClassesCount++;
            }
        }
    }

    public static void FinalizeObfuscationAndSecuritySummary(BytecodeAnalysisResult result)
    {
        if (result.HasProcessExec && result.TotalClassesAnalyzed >= 10)
        {
            double obfPct = (double)result.DeepObfuscatedPathClassCount / result.TotalClassesAnalyzed;
            if (obfPct >= 0.25)
                AddUnique(result.SecurityFlags, "Runtime.exec()/ProcessBuilder in obfuscated JAR: capable of spawning arbitrary OS commands.");
        }
        if (result.HasProcessExec && result.HasShellCommandStrings)
            AddUnique(result.SecurityFlags, "Shell downloader or command execution strings paired with process-spawning APIs.");
        if (result.HasHttpDownloadAndWrite)
            AddUnique(result.SecurityFlags, "HTTP remote file download + local disk write primitives detected in class bytecode.");
        if (result.HasHttpPostExfiltration)
            AddUnique(result.SecurityFlags, "HTTP POST outbound data transfer paired with environment/system property collection.");
        if (result.HasWebhookUrl)
            AddUnique(result.SecurityFlags, "Embedded Discord/Telegram/Slack webhook URL detected in bytecode.");
        if (result.HasJvmAttachApi)
            AddUnique(result.SecurityFlags, "JVM Attach API (VirtualMachine.attach / loadAgent) referenced in mod bytecode.");
        if (result.HasDynamicClassDefinition && result.TotalClassesAnalyzed >= 10 &&
            (double)result.DeepObfuscatedPathClassCount / result.TotalClassesAnalyzed >= 0.25)
            AddUnique(result.SecurityFlags, "Dynamic runtime class definition (defineClass) inside heavily obfuscated bytecode.");
        if (result.HasCryptoDynamicLoader)
            AddUnique(result.SecurityFlags, "Encrypted/encoded dynamic payload loading markers (AES/Cipher + Base64 + defineClass/URLClassLoader).");
        if (result.HasDynamicMixinInjection)
            AddUnique(result.SecurityFlags, "Dynamic Mixin configuration injection (Mixins.addConfiguration) detected in bytecode.");
        if (result.HasScriptEngineEval)
            AddUnique(result.SecurityFlags, "Embedded Java ScriptEngine dynamic evaluation (ScriptEngineManager / eval) detected.");
        if (result.HasReflectiveClassloaderBypass)
            AddUnique(result.SecurityFlags, "Reflective classloader/MethodHandles URL injection primitive (addUrlFwd / lenni0451 reflect) detected.");
        if (result.JdkNamespaceSquatCount >= 3)
            AddUnique(result.SecurityFlags, $"JDK namespace squatting: {result.JdkNamespaceSquatCount} class(es) placed under com/sun/ outside standard JDK packages.");
        if (result.InvisibleClassCount >= 2)
            AddUnique(result.SecurityFlags, $"Invisible/zero-width Unicode characters detected in {result.InvisibleClassCount} class name(s) (anti-audit obfuscation).");
        if (result.HasInstrumentationApi)
            AddUnique(result.SecurityFlags, "Java Instrumentation API (retransformClasses / redefineClasses) referenced inside mod JAR.");

        double pathObfRatio = result.TotalClassesAnalyzed > 0
            ? (double)result.DeepObfuscatedPathClassCount / result.TotalClassesAnalyzed
            : 0.0;
        bool heavilyObfuscated = result.TotalClassesAnalyzed >= 6 &&
            (pathObfRatio >= 0.30 || result.NonAsciiClassCount >= 3 || result.InvisibleClassCount >= 2 ||
             result.HasCryptoDynamicLoader || result.MatchedObfuscators.Count > 0);
        bool hasCombatOrInjectionTrait = result.HasAutomationCapabilities ||
            result.CombatMixinTargetHits.Count > 0 ||
            result.HasDynamicClassDefinition ||
            result.HasInstrumentationApi ||
            result.HasUnsafeMemoryAccess;

        if (heavilyObfuscated && hasCombatOrInjectionTrait)
        {
            var traits = new List<string>();
            if (result.HasAutomationCapabilities) traits.Add("automation/combat bytecode");
            if (result.CombatMixinTargetHits.Count > 0) traits.Add($"combat/packet targets ({string.Join(", ", result.CombatMixinTargetHits.Take(4))})");
            if (result.HasDynamicClassDefinition || result.HasCryptoDynamicLoader) traits.Add("dynamic/encrypted class loading");
            if (result.HasInstrumentationApi) traits.Add("JVM Instrumentation");
            if (result.HasUnsafeMemoryAccess) traits.Add("Unsafe/VarHandle memory access");
            AddUnique(result.SecurityFlags, $"Behavioral combat/evasion + obfuscation pattern (potential private/unlisted pure-Java client): {string.Join("; ", traits)}.");
        }
    }

    private static void AnalyzeClassNameStatistics(string entryPath, BytecodeAnalysisResult result)
    {
        string noExt = entryPath.EndsWith(".class", StringComparison.OrdinalIgnoreCase)
            ? entryPath[..^6]
            : entryPath;
        string[] segs = noExt.Split('/');
        string leaf = segs[^1];

        if (DigitsOnlyRegex.IsMatch(leaf)) result.NumericClassCount++;
        if (leaf.Any(c => c > 0x7F)) result.NonAsciiClassCount++;
        if (leaf.Any(c => c is >= '\u200B' and <= '\u200F' or >= '\u202A' and <= '\u202E' or >= '\u2060' and <= '\u206F' or '\uFEFF' or '\u00AD' or '\u034F'))
            result.InvisibleClassCount++;
        if (FullwidthCharRegex.IsMatch(leaf)) result.FullwidthClassCount++;
        if (JapaneseKanaRegex.IsMatch(leaf)) result.JapaneseClassCount++;
        if (SingleLetterRegex.IsMatch(leaf)) result.SingleLetterClassCount++;
        if (TwoLetterRegex.IsMatch(leaf)) result.TwoLetterClassCount++;
        if (ConfusionCharRegex.IsMatch(leaf)) result.ConfusionCharClassCount++;

        int run = 0;
        int maxRun = 0;
        for (int i = 0; i < segs.Length; i++)
        {
            if (segs[i].Length == 1)
            {
                run++;
                if (run > maxRun) maxRun = run;
                if (i < segs.Length - 1) result.SingleLetterPackageSegmentCount++;
            }
            else
            {
                run = 0;
            }
        }
        if (maxRun >= 3) result.DeepObfuscatedPathClassCount++;

        if (entryPath.StartsWith("com/sun/", StringComparison.Ordinal) && segs.Length > 3)
        {
            bool isLegitSun = LegitimateSunPrefixes.Any(p => entryPath.StartsWith(p, StringComparison.Ordinal));
            if (!isLegitSun) result.JdkNamespaceSquatCount++;
        }
    }

    /// <summary>
    /// Parses constant pool strings, method invocations, and mixin targets from a Java class file.
    /// </summary>
    public static (HashSet<string> Strings, List<string> MethodInvocations, List<string> MixinTargets) ParseClassBytecode(byte[] classBytes)
    {
        var (strings, calls, mixins, _) = ParseClassBytecodeDetailed(classBytes);
        return (strings, calls, mixins);
    }

    public static (HashSet<string> Strings, List<string> MethodInvocations, List<string> MixinTargets, bool Malformed) ParseClassBytecodeDetailed(byte[] classBytes)
    {
        var strings = new HashSet<string>(StringComparer.Ordinal);
        var methodCalls = new List<string>();
        var mixinTargets = new List<string>();
        bool malformed = false;

        if (classBytes.Length < 10) return (strings, methodCalls, mixinTargets, true);

        uint magic = (uint)((classBytes[0] << 24) | (classBytes[1] << 16) | (classBytes[2] << 8) | classBytes[3]);
        if (magic != JavaMagic) return (strings, methodCalls, mixinTargets, true);

        int offset = 8;
        if (offset + 2 > classBytes.Length) return (strings, methodCalls, mixinTargets, true);

        int constantPoolCount = (classBytes[offset] << 8) | classBytes[offset + 1];
        offset += 2;

        var cpStrings = new Dictionary<int, string>();
        var cpClasses = new Dictionary<int, int>();
        var cpNameAndTypes = new Dictionary<int, (int NameIndex, int DescIndex)>();
        var cpMethodRefs = new Dictionary<int, (int ClassIndex, int NameAndTypeIndex)>();

        for (int i = 1; i < constantPoolCount && offset < classBytes.Length; i++)
        {
            byte tag = classBytes[offset++];
            switch (tag)
            {
                case 1:
                    if (offset + 2 > classBytes.Length) { malformed = true; return (strings, methodCalls, mixinTargets, malformed); }
                    int length = (classBytes[offset] << 8) | classBytes[offset + 1];
                    offset += 2;

                    if (offset + length <= classBytes.Length && length > 0)
                    {
                        string str = DecodeModifiedUtf8(classBytes, offset, length);
                        strings.Add(str);
                        cpStrings[i] = str;
                    }
                    offset += length;
                    break;
                case 3:
                case 4:
                    offset += 4;
                    break;
                case 5:
                case 6:
                    offset += 8;
                    i++;
                    break;
                case 7:
                    if (offset + 2 <= classBytes.Length)
                        cpClasses[i] = (classBytes[offset] << 8) | classBytes[offset + 1];
                    offset += 2;
                    break;
                case 8:
                case 16:
                case 19:
                case 20:
                    offset += 2;
                    break;
                case 9:
                    offset += 4;
                    break;
                case 10:
                case 11:
                    if (offset + 4 <= classBytes.Length)
                    {
                        int clsIdx = (classBytes[offset] << 8) | classBytes[offset + 1];
                        int ntIdx = (classBytes[offset + 2] << 8) | classBytes[offset + 3];
                        cpMethodRefs[i] = (clsIdx, ntIdx);
                    }
                    offset += 4;
                    break;
                case 12:
                    if (offset + 4 <= classBytes.Length)
                    {
                        int nameIdx = (classBytes[offset] << 8) | classBytes[offset + 1];
                        int descIdx = (classBytes[offset + 2] << 8) | classBytes[offset + 3];
                        cpNameAndTypes[i] = (nameIdx, descIdx);
                    }
                    offset += 4;
                    break;
                case 15:
                    offset += 3;
                    break;
                case 17:
                case 18:
                    offset += 4;
                    break;
                default:
                    malformed = true;
                    return (strings, methodCalls, mixinTargets, malformed);
            }
        }

        foreach (var kvp in cpMethodRefs)
        {
            var (clsIdx, ntIdx) = kvp.Value;
            string clsName = cpClasses.TryGetValue(clsIdx, out int nameIdx) && cpStrings.TryGetValue(nameIdx, out string? cName) ? cName : string.Empty;
            string mName = string.Empty;
            string mDesc = string.Empty;
            if (cpNameAndTypes.TryGetValue(ntIdx, out var nt))
            {
                cpStrings.TryGetValue(nt.NameIndex, out mName!);
                cpStrings.TryGetValue(nt.DescIndex, out mDesc!);
            }
            if (!string.IsNullOrEmpty(clsName) && !string.IsNullOrEmpty(mName))
                methodCalls.Add($"{clsName}.{mName}{mDesc}");
        }

        foreach (var str in strings)
        {
            if (str.StartsWith("Lorg/spongepowered/asm/mixin/Mixin;", StringComparison.Ordinal) ||
                str.StartsWith("org/spongepowered/asm/mixin", StringComparison.Ordinal))
            {
                mixinTargets.Add(str);
            }
        }

        return (strings, methodCalls, mixinTargets, malformed);
    }

    private static string DecodeModifiedUtf8(byte[] b, int off, int len)
    {
        var sb = new StringBuilder(len);
        int end = off + len;
        int i = off;
        while (i < end)
        {
            int c = b[i];
            if (c < 0x80) { sb.Append((char)c); i++; }
            else if ((c & 0xE0) == 0xC0 && i + 1 < end) { sb.Append((char)(((c & 0x1F) << 6) | (b[i + 1] & 0x3F))); i += 2; }
            else if ((c & 0xF0) == 0xE0 && i + 2 < end) { sb.Append((char)(((c & 0x0F) << 12) | ((b[i + 1] & 0x3F) << 6) | (b[i + 2] & 0x3F))); i += 3; }
            else { sb.Append('\u0001'); i++; }
        }
        return sb.ToString();
    }

    private static void InspectClassForSecurityAndCheats(string className, HashSet<string> poolStrings, BytecodeAnalysisResult result)
    {
        bool hasRuntime = poolStrings.Contains("java/lang/Runtime") && poolStrings.Contains("getRuntime") && poolStrings.Contains("exec");
        bool hasProcBuilder = poolStrings.Contains("java/lang/ProcessBuilder") && poolStrings.Contains("start");
        if (hasRuntime || hasProcBuilder) result.HasProcessExec = true;

        bool hasHttpLiteral = poolStrings.Any(s => s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase));
        bool hasNetConnect = (poolStrings.Contains("openConnection") && poolStrings.Contains("java/net/HttpURLConnection")) ||
                             (poolStrings.Contains("openStream") && hasHttpLiteral) ||
                             poolStrings.Contains("java/net/http/HttpClient");
        bool hasFileWrite = poolStrings.Contains("java/io/FileOutputStream") ||
                            poolStrings.Contains("transferFrom") ||
                            (poolStrings.Contains("java/nio/file/Files") && (poolStrings.Contains("copy") || poolStrings.Contains("write") || poolStrings.Contains("newOutputStream") || poolStrings.Contains("writeString")));
        if (hasNetConnect && hasFileWrite) result.HasHttpDownloadAndWrite = true;

        bool hasHttpPost = (poolStrings.Contains("openConnection") && poolStrings.Contains("setDoOutput") && poolStrings.Contains("getOutputStream")) ||
                           (poolStrings.Contains("java/net/http/HttpClient") && (poolStrings.Contains("POST") || poolStrings.Contains("ofString") || poolStrings.Contains("ofByteArray")));
        if (hasHttpPost && (poolStrings.Contains("getProperty") || poolStrings.Contains("getenv"))) result.HasHttpPostExfiltration = true;

        bool hasDefine = poolStrings.Contains("defineClass") || poolStrings.Contains("defineHiddenClass");
        if (hasDefine) result.HasDynamicClassDefinition = true;

        if (poolStrings.Contains("com/sun/tools/attach/VirtualMachine") ||
            poolStrings.Contains("sun/tools/attach/HotSpotVirtualMachine") ||
            (poolStrings.Contains("loadAgent") && poolStrings.Contains("attach")))
        {
            result.HasJvmAttachApi = true;
        }

        bool hasCrypto = poolStrings.Contains("javax/crypto/spec/SecretKeySpec") || poolStrings.Contains("javax/crypto/Cipher");
        bool hasBase64 = poolStrings.Contains("java/util/Base64");
        bool hasUrlLoader = poolStrings.Contains("java/net/URLClassLoader");
        if (hasCrypto && (hasDefine || hasUrlLoader))
            result.HasCryptoDynamicLoader = true;

        if (poolStrings.Contains("org/spongepowered/asm/mixin/Mixins") && poolStrings.Contains("addConfiguration"))
            result.HasDynamicMixinInjection = true;

        if (poolStrings.Contains("javax/script/ScriptEngineManager") ||
            (poolStrings.Contains("javax/script/ScriptEngine") && poolStrings.Contains("eval")))
            result.HasScriptEngineEval = true;

        if (poolStrings.Contains("addUrlFwd") || poolStrings.Any(s => s.StartsWith("net/lenni0451/reflect/", StringComparison.Ordinal)))
            result.HasReflectiveClassloaderBypass = true;

        if (poolStrings.Contains("sun/misc/Unsafe") ||
            poolStrings.Contains("jdk/internal/misc/Unsafe") ||
            poolStrings.Contains("java/lang/invoke/VarHandle"))
        {
            result.HasUnsafeMemoryAccess = true;
        }

        if (poolStrings.Contains("java/lang/instrument/Instrumentation") ||
            (poolStrings.Contains("retransformClasses") || poolStrings.Contains("redefineClasses")))
        {
            result.HasInstrumentationApi = true;
        }

        // Java 22+ Foreign Function & Memory (Panama) native linker
        if (poolStrings.Contains("java/lang/foreign/Linker") && poolStrings.Contains("downcallHandle"))
        {
            AddUnique(result.SecurityFlags, $"Java Foreign Function & Memory (Panama Linker) native call API in {className}");
        }

        // Self-attach property & self-deletion (deleteOnExit on own code source)
        if (poolStrings.Contains("jdk.attach.allowAttachSelf"))
        {
            AddUnique(result.SecurityFlags, $"References jdk.attach.allowAttachSelf in {className}");
        }
        if (poolStrings.Contains("deleteOnExit") && poolStrings.Contains("getCodeSource"))
        {
            AddUnique(result.SecurityFlags, $"Self-deletion pattern (deleteOnExit + getCodeSource) in {className}");
        }
        if (poolStrings.Any(s => s.Contains("UEsDBBQ", StringComparison.Ordinal) || s.Contains("UEsDBAo", StringComparison.Ordinal)))
        {
            AddUnique(result.SecurityFlags, $"Embedded Base64-encoded ZIP/JAR header (PK) in {className}");
        }
        if (poolStrings.Any(s => s.Contains("yv66vg", StringComparison.Ordinal)))
        {
            AddUnique(result.SecurityFlags, $"Embedded Base64-encoded Java class (CAFEBABE) in {className}");
        }

        // Universal combat/hitbox/reach/crystal/anchor/packet-spoof target tracking (only triggers finding when paired with obfuscation on unverified JARs)
        string[] combatTargetTokens =
        {
            "getBoundingBox", "getTargetingMargin", "doAttack", "method_1536",
            "PlayerMoveC2SPacket", "class_2828", "EndCrystalEntity", "class_1511",
            "RespawnAnchorBlock", "class_4969", "EntityInteractPacket", "PlayerInteractEntityC2SPacket"
        };
        foreach (string tok in combatTargetTokens)
        {
            if (poolStrings.Any(s => s.Contains(tok, StringComparison.Ordinal)))
                AddUnique(result.CombatMixinTargetHits, tok);
        }

        foreach (string rawStr in poolStrings)
        {
            if (rawStr.Length < 5) continue;

            // Detect full-width Unicode string obfuscation in constant pools
            foreach (Match fw in FullwidthRunRegex.Matches(rawStr))
            {
                result.FullwidthStringOccurrences++;
                if (result.FullwidthStringExamples.Count < 5)
                {
                    string decoded = CheatDetectionDatabase.NormalizeUnicodeEvasion(fw.Value);
                    AddUnique(result.FullwidthStringExamples, $"{fw.Value} -> {decoded}");
                }
            }

            string lower = rawStr.ToLowerInvariant();
            if (ShellKeywords.Any(k => lower.Contains(k, StringComparison.Ordinal)))
                result.HasShellCommandStrings = true;

            if (WebhookUrls.Any(w => lower.Contains(w, StringComparison.Ordinal)))
                result.HasWebhookUrl = true;

            foreach (var (obfName, needles) in CheatDetectionDatabase.KnownJavaObfuscators)
            {
                if (needles.Any(n => rawStr.Contains(n, StringComparison.Ordinal)))
                    AddUnique(result.MatchedObfuscators, obfName);
            }

            // Match constant pool strings (after Unicode folding) against known cheat signatures & combat keywords (deduped by key)
            if (rawStr.Length >= 6 && rawStr.Length <= 260 && result.MatchedCheatStrings.Count < 15)
            {
                var sig = CheatDetectionDatabase.MatchClassOrPackage(rawStr);
                if (sig != null)
                {
                    string prefix = $"{sig.Name} (";
                    if (!result.MatchedCheatStrings.Any(existing => existing.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                        AddUnique(result.MatchedCheatStrings, $"{sig.Name} ({CheatDetectionDatabase.NormalizeUnicodeEvasion(rawStr)} in {className})");
                }
                else
                {
                    var kw = CheatDetectionDatabase.MatchCombatBytecodeKeyword(rawStr);
                    if (kw != null)
                    {
                        string prefix = $"Keyword '{kw}' (";
                        if (!result.MatchedCheatStrings.Any(existing => existing.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)))
                            AddUnique(result.MatchedCheatStrings, $"Keyword '{kw}' ({CheatDetectionDatabase.NormalizeUnicodeEvasion(rawStr)} in {className})");
                    }
                }
            }
        }
    }

    private static void InspectClassForCapabilities(
        string className,
        HashSet<string> poolStrings,
        List<string> methodCalls,
        List<string> mixinTargets,
        BytecodeAnalysisResult result)
    {
        bool hasCrystalPlacement = false;
        bool hasCombatAutomation = false;
        bool hasPacketManipulation = false;
        bool hasInputSimulation = false;

        foreach (var call in methodCalls)
        {
            if (!hasCrystalPlacement &&
                ((call.Contains("EndCrystalEntity") || call.Contains("END_CRYSTAL")) ||
                 (call.Contains("interactBlock") && poolStrings.Any(s => s.Contains("crystal") || s.Contains("autoCrystal")))))
            {
                hasCrystalPlacement = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.CrystalAutomation,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Automated end-crystal placement or detonation method invocation detected in bytecode.",
                    Confidence = ConfidenceLevel.Certain
                });
            }

            if (!hasCombatAutomation &&
                (call.Contains("attackEntity") || call.Contains("attack(") || call.Contains("rotateToEntity") ||
                 call.Contains("hitboxMultiplier") || call.Contains("reachDistance")) &&
                poolStrings.Any(s => s.Contains("killAura") || s.Contains("triggerBot") || s.Contains("reach") || s.Contains("aimAssist")))
            {
                hasCombatAutomation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.CombatAutomation,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Automated attack targeting, reach modification, or attack routine invocation.",
                    Confidence = ConfidenceLevel.Certain
                });
            }

            if (!hasPacketManipulation &&
                (call.Contains("sendPacket") || call.Contains("onPacketSend") || call.Contains("onPacketReceive")) &&
                poolStrings.Any(s => s.Contains("PlayerMoveC2SPacket") || s.Contains("C03PacketPlayer") || s.Contains("spoof") || s.Contains("cancel")))
            {
                hasPacketManipulation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.PacketManipulation,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Synthetic network packet creation, spoofing, or cancellation method invocation.",
                    Confidence = ConfidenceLevel.Certain
                });
            }

            if (!hasInputSimulation &&
                (call.Contains("java/awt/Robot.mousePress") || call.Contains("java/awt/Robot.keyPress") ||
                 (!call.Contains("Callback", StringComparison.Ordinal) &&
                  (call.EndsWith(".glfwSetCursorPos", StringComparison.Ordinal) ||
                   call.Contains(".glfwSetCursorPos(", StringComparison.Ordinal)))))
            {
                hasInputSimulation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.InputSimulation,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Synthetic hardware input simulation or automated cursor manipulation method call.",
                    Confidence = ConfidenceLevel.Certain
                });
            }

            if (call.Contains("java/lang/System.loadLibrary") || call.Contains("java/lang/System.load") || call.Contains("com/sun/jna/Native.register"))
            {
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.NativeLibraryLoading,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Dynamically loads native library binary into process address space at runtime.",
                    Confidence = ConfidenceLevel.Certain
                });
            }

            if (call.Contains("java/lang/ProcessBuilder") || call.Contains("java/lang/Runtime.exec"))
            {
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.ExternalProcessIntegration,
                    ClassName = className,
                    ObservedSymbolOrMethod = call,
                    CapabilityDescription = "Spawns or interfaces with external operating system subprocesses.",
                    Confidence = ConfidenceLevel.High
                });
            }
        }

        foreach (var str in poolStrings)
        {
            string folded = CheatDetectionDatabase.NormalizeUnicodeEvasion(str);
            if (!hasCrystalPlacement && (folded.Contains("autoCrystal") || folded.Contains("crystalAura") || folded.Contains("crystalPlace")))
            {
                hasCrystalPlacement = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.CrystalAutomation,
                    ClassName = className,
                    ObservedSymbolOrMethod = folded,
                    CapabilityDescription = "Automated end-crystal placement or detonation string detected in constant pool.",
                    Confidence = ConfidenceLevel.High
                });
            }

            if (!hasCombatAutomation && (folded.Contains("killAura") || folded.Contains("triggerBot") || folded.Contains("triggerbot") || folded.Contains("reachDistance")))
            {
                hasCombatAutomation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.CombatAutomation,
                    ClassName = className,
                    ObservedSymbolOrMethod = folded,
                    CapabilityDescription = "Automated attack targeting or reach modifier constant pool identifier.",
                    Confidence = ConfidenceLevel.High
                });
            }

            if (!hasPacketManipulation && (folded.Contains("PlayerMoveC2SPacket") || folded.Contains("C03PacketPlayer") || folded.Contains("C0APacketAnimation")))
            {
                hasPacketManipulation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.PacketManipulation,
                    ClassName = className,
                    ObservedSymbolOrMethod = folded,
                    CapabilityDescription = "Synthetic network packet identifier in constant pool.",
                    Confidence = ConfidenceLevel.High
                });
            }

            if (!hasInputSimulation && folded.Contains("java/awt/Robot", StringComparison.Ordinal))
            {
                hasInputSimulation = true;
                result.DetectedCapabilities.Add(new BytecodeCapabilityFinding
                {
                    CapabilityType = BytecodeCapabilityType.InputSimulation,
                    ClassName = className,
                    ObservedSymbolOrMethod = folded,
                    CapabilityDescription = "Synthetic hardware input simulation constant pool identifier.",
                    Confidence = ConfidenceLevel.High
                });
            }

            if (folded.StartsWith("net/minecraft/client/", StringComparison.Ordinal) &&
                (folded.Contains("MinecraftClient") || folded.Contains("ClientPlayerEntity") || folded.Contains("ClientPlayerInteractionManager")))
            {
                AddUnique(result.MixinTargets, folded);
            }
        }
    }

    private static void AddUnique(List<string> list, string value)
    {
        if (!string.IsNullOrEmpty(value) && !list.Contains(value))
            list.Add(value);
    }
}
