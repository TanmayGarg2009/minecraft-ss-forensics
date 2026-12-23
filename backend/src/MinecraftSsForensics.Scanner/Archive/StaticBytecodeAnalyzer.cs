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
    public HashSet<string> InternalClassNames { get; set; } = new(StringComparer.Ordinal);
    public List<SingleFeatureRuleHit> SingleFeatureRuleHits { get; set; } = new();
    public int LookalikePackageClassCount { get; set; }
    public bool HasReflectionXorOrBase64 { get; set; }
    public bool HasAutomationCapabilities => DetectedCapabilities.Any(c =>
        c.CapabilityType == BytecodeCapabilityType.CrystalAutomation ||
        c.CapabilityType == BytecodeCapabilityType.CombatAutomation ||
        c.CapabilityType == BytecodeCapabilityType.PacketManipulation ||
        c.CapabilityType == BytecodeCapabilityType.InputSimulation);
}

public sealed record SingleFeatureRuleHit(
    string RuleId,
    string Category,
    string EvidenceDetail,
    Severity Severity);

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

                var deepInfo = ParseClassBytecodeInstructions(classBytes);
                if (!string.IsNullOrEmpty(deepInfo.ThisClassName))
                    result.InternalClassNames.Add(deepInfo.ThisClassName);
                else
                    result.InternalClassNames.Add(entry.FullName.EndsWith(".class", StringComparison.OrdinalIgnoreCase) ? entry.FullName[..^6] : entry.FullName);

                if (poolStrings.Count > 0 || methodCalls.Count > 0)
                {
                    result.TotalClassesAnalyzed++;
                    InspectClassForCapabilities(displayPath, poolStrings, methodCalls, mixinTargets, result);
                    InspectClassForSecurityAndCheats(displayPath, poolStrings, result);
                    InspectClassForSingleFeatureRules(displayPath, poolStrings, deepInfo, result);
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

        if (result.LookalikePackageClassCount > 0)
        {
            AddUnique(result.SecurityFlags, $"Lookalike package prefix spoofing ({result.LookalikePackageClassCount} class(es), e.g. net/fabric/ instead of net/fabricmc/).");
            AddSingleFeatureHit(result, "MOD-LOOKALIKE-PACKAGE", "Lookalike Package", $"{result.LookalikePackageClassCount} class(es) under spoofed loader/vendor package prefix.", Severity.Medium);
        }
        if (result.HasReflectionXorOrBase64)
        {
            AddUnique(result.SecurityFlags, "Reflective Method/Field access paired with setAccessible(true) and XOR/Base64 string decryption routine.");
            AddSingleFeatureHit(result, "MOD-REFLECTION-OBFUSCATED", "Reflection+Obfuscation", "Reflection setAccessible(true) paired with XOR/Base64 string decryption.", Severity.High);
        }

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

        if ((entryPath.StartsWith("net/fabric/", StringComparison.Ordinal) && !entryPath.StartsWith("net/fabricmc/", StringComparison.Ordinal)) ||
            entryPath.StartsWith("net/minecraf/", StringComparison.Ordinal) ||
            entryPath.StartsWith("com/mojan/", StringComparison.Ordinal) ||
            entryPath.StartsWith("org/spongepowere/", StringComparison.Ordinal))
        {
            result.LookalikePackageClassCount++;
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

    public sealed class ClassInstructionInfo
    {
        public string ThisClassName { get; set; } = string.Empty;
        public HashSet<string> PutFieldTargets { get; } = new(StringComparer.Ordinal);
        public HashSet<string> InvokedMethods { get; } = new(StringComparer.Ordinal);
        public int XorOpcodeCount { get; set; }
        public bool HasMixinAnnotation { get; set; }
        public bool HasInjectCancellable { get; set; }
        public bool HasModifyReturnValue { get; set; }
        public bool HasMixinInvoker { get; set; }
        public bool HasAtReturn { get; set; }
        public HashSet<string> AllAnnotationStrings { get; } = new(StringComparer.Ordinal);
    }

    /// <summary>
    /// Decodes JVM class header, fields, method Code attributes (PUTFIELD/PUTSTATIC/INVOKEVIRTUAL/INVOKESTATIC/
    /// INVOKEINTERFACE/IXOR/LXOR), and Mixin annotation attributes without executing bytecode.
    /// Safely bounds every offset and variable-length opcode.
    /// </summary>
    public static ClassInstructionInfo ParseClassBytecodeInstructions(byte[] b)
    {
        var info = new ClassInstructionInfo();
        if (b == null || b.Length < 24) return info;

        uint magic = (uint)((b[0] << 24) | (b[1] << 16) | (b[2] << 8) | b[3]);
        if (magic != JavaMagic) return info;

        int pos = 8;
        int cpCount = (b[pos] << 8) | b[pos + 1];
        pos += 2;

        var cpUtf8 = new string?[cpCount];
        var cpClass = new int[cpCount];
        var cpNt = new (int Name, int Desc)[cpCount];
        var cpRef = new (byte Tag, int Cls, int Nt)[cpCount];

        for (int i = 1; i < cpCount && pos < b.Length; i++)
        {
            byte tag = b[pos++];
            switch (tag)
            {
                case 1:
                    if (pos + 2 > b.Length) return info;
                    int len = (b[pos] << 8) | b[pos + 1];
                    pos += 2;
                    if (pos + len > b.Length) return info;
                    cpUtf8[i] = DecodeModifiedUtf8(b, pos, len);
                    pos += len;
                    break;
                case 3:
                case 4:
                    pos += 4;
                    break;
                case 5:
                case 6:
                    pos += 8;
                    i++;
                    break;
                case 7:
                    if (pos + 2 > b.Length) return info;
                    cpClass[i] = (b[pos] << 8) | b[pos + 1];
                    pos += 2;
                    break;
                case 8:
                case 16:
                case 19:
                case 20:
                    pos += 2;
                    break;
                case 9:
                case 10:
                case 11:
                    if (pos + 4 > b.Length) return info;
                    cpRef[i] = (tag, (b[pos] << 8) | b[pos + 1], (b[pos + 2] << 8) | b[pos + 3]);
                    pos += 4;
                    break;
                case 12:
                    if (pos + 4 > b.Length) return info;
                    cpNt[i] = ((b[pos] << 8) | b[pos + 1], (b[pos + 2] << 8) | b[pos + 3]);
                    pos += 4;
                    break;
                case 15:
                    pos += 3;
                    break;
                case 17:
                case 18:
                    pos += 4;
                    break;
                default:
                    return info;
            }
        }

        string ResolveClass(int idx) => idx > 0 && idx < cpCount && cpClass[idx] > 0 && cpClass[idx] < cpCount
            ? cpUtf8[cpClass[idx]] ?? string.Empty : string.Empty;
        string ResolveRef(int idx)
        {
            if (idx <= 0 || idx >= cpCount) return string.Empty;
            var r = cpRef[idx];
            if (r.Cls <= 0 || r.Nt <= 0 || r.Nt >= cpCount) return string.Empty;
            var nt = cpNt[r.Nt];
            string cls = ResolveClass(r.Cls);
            string member = nt.Name > 0 && nt.Name < cpCount ? cpUtf8[nt.Name] ?? string.Empty : string.Empty;
            return cls.Length > 0 && member.Length > 0 ? $"{cls}.{member}" : member;
        }

        if (pos + 8 > b.Length) return info;
        pos += 2; // access_flags
        int thisCls = (b[pos] << 8) | b[pos + 1];
        info.ThisClassName = ResolveClass(thisCls);
        pos += 4; // this_class + super_class
        int ifaceCount = (b[pos] << 8) | b[pos + 1];
        pos += 2 + ifaceCount * 2;
        if (pos + 2 > b.Length) return info;

        // Fields
        int fieldCount = (b[pos] << 8) | b[pos + 1];
        pos += 2;
        for (int f = 0; f < fieldCount && pos + 8 <= b.Length; f++)
        {
            pos += 6; // access, name, desc
            int ac = (b[pos] << 8) | b[pos + 1];
            pos += 2;
            if (!SkipOrScanAttributes(b, ref pos, ac, cpUtf8, cpRef, ResolveRef, info, isMethod: false))
                return info;
        }

        if (pos + 2 > b.Length) return info;
        int methodCount = (b[pos] << 8) | b[pos + 1];
        pos += 2;
        for (int m = 0; m < methodCount && pos + 8 <= b.Length; m++)
        {
            pos += 6; // access, name, desc
            int ac = (b[pos] << 8) | b[pos + 1];
            pos += 2;
            if (!SkipOrScanAttributes(b, ref pos, ac, cpUtf8, cpRef, ResolveRef, info, isMethod: true))
                return info;
        }

        if (pos + 2 <= b.Length)
        {
            int classAttrCount = (b[pos] << 8) | b[pos + 1];
            pos += 2;
            SkipOrScanAttributes(b, ref pos, classAttrCount, cpUtf8, cpRef, ResolveRef, info, isMethod: false);
        }

        return info;
    }

    private static bool SkipOrScanAttributes(
        byte[] b,
        ref int pos,
        int attrCount,
        string?[] cpUtf8,
        (byte Tag, int Cls, int Nt)[] cpRef,
        Func<int, string> resolveRef,
        ClassInstructionInfo info,
        bool isMethod)
    {
        for (int a = 0; a < attrCount; a++)
        {
            if (pos + 6 > b.Length) return false;
            int nameIdx = (b[pos] << 8) | b[pos + 1];
            uint attrLen = ((uint)b[pos + 2] << 24) | ((uint)b[pos + 3] << 16) | ((uint)b[pos + 4] << 8) | b[pos + 5];
            pos += 6;
            if (attrLen > (uint)(b.Length - pos)) return false;

            string attrName = nameIdx > 0 && nameIdx < cpUtf8.Length ? cpUtf8[nameIdx] ?? string.Empty : string.Empty;
            int attrEnd = pos + (int)attrLen;

            if (isMethod && attrName == "Code" && attrLen >= 12)
            {
                int codePos = pos + 4; // max_stack, max_locals
                uint codeLen = ((uint)b[codePos] << 24) | ((uint)b[codePos + 1] << 16) | ((uint)b[codePos + 2] << 8) | b[codePos + 3];
                codePos += 4;
                if (codeLen <= (uint)(attrEnd - codePos))
                {
                    ScanJvmOpcodes(b, codePos, codePos + (int)codeLen, cpRef, resolveRef, info);
                }
            }
            else if (attrName is "RuntimeVisibleAnnotations" or "RuntimeInvisibleAnnotations" && attrLen >= 2)
            {
                ScanAnnotationStrings(b, pos, attrEnd, cpUtf8, info);
            }

            pos = attrEnd;
        }
        return true;
    }

    private static void ScanJvmOpcodes(
        byte[] b,
        int start,
        int end,
        (byte Tag, int Cls, int Nt)[] cpRef,
        Func<int, string> resolveRef,
        ClassInstructionInfo info)
    {
        int i = start;
        while (i < end)
        {
            byte op = b[i++];
            switch (op)
            {
                case 0x82: // ixor
                case 0x83: // lxor
                    info.XorOpcodeCount++;
                    break;
                case 0xB3: // putstatic
                case 0xB5: // putfield
                    if (i + 2 <= end)
                    {
                        int idx = (b[i] << 8) | b[i + 1];
                        if (idx > 0 && idx < cpRef.Length)
                        {
                            string target = resolveRef(idx);
                            if (target.Length > 0) info.PutFieldTargets.Add(target);
                        }
                    }
                    i += 2;
                    break;
                case 0xB6: // invokevirtual
                case 0xB7: // invokespecial
                case 0xB8: // invokestatic
                    if (i + 2 <= end)
                    {
                        int idx = (b[i] << 8) | b[i + 1];
                        if (idx > 0 && idx < cpRef.Length)
                        {
                            string target = resolveRef(idx);
                            if (target.Length > 0) info.InvokedMethods.Add(target);
                        }
                    }
                    i += 2;
                    break;
                case 0xB9: // invokeinterface
                case 0xBA: // invokedynamic
                    if (i + 2 <= end && op == 0xB9)
                    {
                        int idx = (b[i] << 8) | b[i + 1];
                        if (idx > 0 && idx < cpRef.Length)
                        {
                            string target = resolveRef(idx);
                            if (target.Length > 0) info.InvokedMethods.Add(target);
                        }
                    }
                    i += 4;
                    break;
                case 0x10: // bipush
                case 0x12: // ldc
                case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: // *load
                case 0x36: case 0x37: case 0x38: case 0x39: case 0x3A: // *store
                case 0xA9: // ret
                case 0xBC: // newarray
                    i += 1;
                    break;
                case 0x11: // sipush
                case 0x13: case 0x14: // ldc_w, ldc2_w
                case 0x84: // iinc
                case >= 0x99 and <= 0xA8: // if*, goto, jsr
                case 0xB2: case 0xB4: // getstatic, getfield
                case 0xBB: case 0xBD: case 0xC0: case 0xC1: // new, anewarray, checkcast, instanceof
                case 0xC6: case 0xC7: // ifnull, ifnonnull
                    i += 2;
                    break;
                case 0xC5: // multianewarray
                    i += 3;
                    break;
                case 0xC8: case 0xC9: // goto_w, jsr_w
                    i += 4;
                    break;
                case 0xAA: // tableswitch
                {
                    int pad = (4 - ((i - start) & 3)) & 3;
                    i += pad;
                    if (i + 12 > end) return;
                    int low = (b[i + 4] << 24) | (b[i + 5] << 16) | (b[i + 6] << 8) | b[i + 7];
                    int high = (b[i + 8] << 24) | (b[i + 9] << 16) | (b[i + 10] << 8) | b[i + 11];
                    i += 12;
                    long count = (long)high - low + 1;
                    if (count < 0 || count > 4096) return;
                    i += (int)(count * 4);
                    break;
                }
                case 0xAB: // lookupswitch
                {
                    int pad = (4 - ((i - start) & 3)) & 3;
                    i += pad;
                    if (i + 8 > end) return;
                    int npairs = (b[i + 4] << 24) | (b[i + 5] << 16) | (b[i + 6] << 8) | b[i + 7];
                    i += 8;
                    if (npairs < 0 || npairs > 4096) return;
                    i += npairs * 8;
                    break;
                }
                case 0xC4: // wide
                    if (i >= end) return;
                    byte wop = b[i++];
                    i += wop == 0x84 ? 4 : 2;
                    break;
            }
        }
    }

    private static void ScanAnnotationStrings(byte[] b, int pos, int end, string?[] cpUtf8, ClassInstructionInfo info)
    {
        if (pos + 2 > end) return;
        int numAnn = (b[pos] << 8) | b[pos + 1];
        pos += 2;
        for (int a = 0; a < numAnn && pos < end; a++)
        {
            ParseSingleAnnotation(b, ref pos, end, cpUtf8, info, depth: 0);
        }
    }

    private static void ParseSingleAnnotation(byte[] b, ref int pos, int end, string?[] cpUtf8, ClassInstructionInfo info, int depth)
    {
        if (depth > 4 || pos + 4 > end) { pos = end; return; }
        int typeIdx = (b[pos] << 8) | b[pos + 1];
        int pairCount = (b[pos + 2] << 8) | b[pos + 3];
        pos += 4;
        string annType = typeIdx > 0 && typeIdx < cpUtf8.Length ? cpUtf8[typeIdx] ?? string.Empty : string.Empty;
        if (annType.Length > 0)
        {
            info.AllAnnotationStrings.Add(annType);
            if (annType.Contains("mixin/Mixin;", StringComparison.Ordinal)) info.HasMixinAnnotation = true;
            if (annType.Contains("ModifyReturnValue;", StringComparison.Ordinal)) info.HasModifyReturnValue = true;
            if (annType.Contains("mixin/gen/Invoker;", StringComparison.Ordinal)) info.HasMixinInvoker = true;
        }

        bool inInject = annType.Contains("injection/Inject;", StringComparison.Ordinal);
        bool inAt = annType.Contains("injection/At;", StringComparison.Ordinal);

        for (int p = 0; p < pairCount && pos + 2 <= end; p++)
        {
            int elemNameIdx = (b[pos] << 8) | b[pos + 1];
            pos += 2;
            string elemName = elemNameIdx > 0 && elemNameIdx < cpUtf8.Length ? cpUtf8[elemNameIdx] ?? string.Empty : string.Empty;
            SkipOrReadElementValue(b, ref pos, end, cpUtf8, info, inInject, inAt, elemName, depth + 1);
        }
    }

    private static void SkipOrReadElementValue(byte[] b, ref int pos, int end, string?[] cpUtf8, ClassInstructionInfo info, bool inInject, bool inAt, string elemName, int depth)
    {
        if (depth > 5 || pos >= end) { pos = end; return; }
        byte tag = b[pos++];
        switch ((char)tag)
        {
            case 'B': case 'C': case 'D': case 'F': case 'I': case 'J': case 'S': case 'Z': case 's': case 'c':
                if (pos + 2 > end) { pos = end; return; }
                int valIdx = (b[pos] << 8) | b[pos + 1];
                pos += 2;
                if (tag == 's' && valIdx > 0 && valIdx < cpUtf8.Length && cpUtf8[valIdx] is string sv)
                {
                    info.AllAnnotationStrings.Add(sv);
                    if (inAt && elemName == "value" && sv.Equals("RETURN", StringComparison.Ordinal))
                        info.HasAtReturn = true;
                }
                else if (tag == 'Z' && inInject && elemName == "cancellable")
                {
                    info.HasInjectCancellable = true;
                }
                break;
            case 'e':
                if (pos + 4 > end) { pos = end; return; }
                pos += 4;
                break;
            case '@':
                ParseSingleAnnotation(b, ref pos, end, cpUtf8, info, depth + 1);
                break;
            case '[':
                if (pos + 2 > end) { pos = end; return; }
                int arrLen = (b[pos] << 8) | b[pos + 1];
                pos += 2;
                for (int i = 0; i < arrLen && pos < end; i++)
                    SkipOrReadElementValue(b, ref pos, end, cpUtf8, info, inInject, inAt, elemName, depth + 1);
                break;
            default:
                pos = end;
                break;
        }
    }

    /// <summary>
    /// Dual-mapping (1.20.4–1.21.11 Intermediary verified against Fabric Maven/Mojang + 26.1+ Mojmap)
    /// single-feature cheat rule engine. Never flags class-level WorldRenderer/GameRenderer/MinecraftClient
    /// Mixins alone — requires method/field targets paired with instruction intent.
    /// </summary>
    private static void InspectClassForSingleFeatureRules(
        string className,
        HashSet<string> poolStrings,
        ClassInstructionInfo ins,
        BytecodeAnalysisResult result)
    {
        bool hasAnyString(params string[] tokens) =>
            tokens.Any(t => poolStrings.Any(s => s.Contains(t, StringComparison.Ordinal)));

        bool hasAnyPutField(params string[] tokens) =>
            tokens.Any(t => ins.PutFieldTargets.Any(pf => pf.Contains(t, StringComparison.Ordinal)));

        bool hasAnyInvoke(params string[] tokens) =>
            tokens.Any(t => ins.InvokedMethods.Any(im => im.Contains(t, StringComparison.Ordinal)));

        // 1. Hitbox / Reach (Very High Signal)
        // Verified: class_1297;method_5871 (getTargetingMargin), class_1657;method_55755 (getEntityInteractionRange),
        //           class_1657;field_47820 (PlayerEntity.ENTITY_INTERACTION_RANGE), class_5134;field_47759 (Attributes.ENTITY_INTERACTION_RANGE)
        bool targetsReachMethod =
            (ins.HasModifyReturnValue || (ins.HasMixinAnnotation && ins.HasAtReturn)) &&
            (ins.AllAnnotationStrings.Any(s =>
                s.Contains("method_5871", StringComparison.Ordinal) ||
                s.Contains("getTargetingMargin", StringComparison.Ordinal) ||
                s.Contains("getPickRadius", StringComparison.Ordinal) ||
                s.Contains("method_55755", StringComparison.Ordinal) ||
                s.Contains("getEntityInteractionRange", StringComparison.Ordinal) ||
                s.Contains("entityInteractionRange", StringComparison.Ordinal)));

        bool writesReachField = hasAnyPutField(
            "class_1657.field_47820", "field_47820",
            "class_5134.field_47759", "ENTITY_INTERACTION_RANGE");

        if (targetsReachMethod || writesReachField)
        {
            AddSingleFeatureHit(result, "MOD-SINGLE-FEATURE-REACH", "Hitbox / Reach",
                targetsReachMethod
                    ? $"{className}: @At(RETURN)/@ModifyReturnValue targeting getTargetingMargin/getEntityInteractionRange."
                    : $"{className}: PUTFIELD/PUTSTATIC write to ENTITY_INTERACTION_RANGE (field_47820 / field_47759).",
                Severity.Critical);
        }

        // 2. Timer / Velocity / Speed (Very High Signal)
        // Verified: class_9779$class_9781;field_51958 (lastFrameDuration/dynamicDeltaTicks), field_51965 (targetMillisPerTick),
        //           class_1297;method_5750 (setVelocityClient), class_1309;method_6091 (travel) + class_2828 (PlayerMoveC2SPacket)
        bool writesTimer = hasAnyPutField(
            "class_9781.field_51958", "class_9779$class_9781.field_51958",
            "field_51958", "field_51965", "lastFrameDuration", "dynamicDeltaTicks", "targetMillisPerTick", "msPerTick");
        bool cancelsVelocity = (ins.HasInjectCancellable || ins.HasModifyReturnValue) &&
                               ins.AllAnnotationStrings.Any(s =>
                                   s.Contains("method_5750", StringComparison.Ordinal) ||
                                   s.Contains("setVelocityClient", StringComparison.Ordinal) ||
                                   s.Contains("lerpMotion", StringComparison.Ordinal));
        bool mutatesTravelAndMovePkt =
            ins.HasMixinAnnotation &&
            ins.AllAnnotationStrings.Any(s => s.Contains("method_6091", StringComparison.Ordinal) || s.Contains("travel", StringComparison.Ordinal)) &&
            hasAnyPutField("class_2828.", "PlayerMoveC2SPacket", "ServerboundMovePlayerPacket", "field_12894", "onGround");

        if (writesTimer || cancelsVelocity || mutatesTravelAndMovePkt)
        {
            string why = writesTimer
                ? $"{className}: PUTFIELD write to RenderTickCounter.Dynamic/DeltaTracker timer field (field_51958 / field_51965)."
                : cancelsVelocity
                    ? $"{className}: cancellable @Inject targeting Entity.setVelocityClient (method_5750)."
                    : $"{className}: LivingEntity.travel (method_6091) Mixin paired with PlayerMoveC2SPacket mutation.";
            AddSingleFeatureHit(result, "MOD-SINGLE-FEATURE-TIMER-SPEED", "Timer / Velocity / Speed", why, Severity.Critical);
        }

        // 3. Standalone ESP / StorageESP / Tracers (Paired High Signal; class-level WorldRenderer Mixin alone NEVER triggers!)
        // Verified: method_5851 (isGlowing), method_27022 (hasOutline), class_4618;method_23286 (setColor),
        //           NO_DEPTH_TEST (1.21.5+ RenderPipeline), disableDepthTest (<=1.21.4)
        bool outlineEsp =
            (hasAnyString("method_5851", "isGlowing", "isCurrentlyGlowing", "method_27022", "hasOutline", "shouldEntityAppearGlowing") &&
             (ins.HasModifyReturnValue || ins.HasAtReturn) &&
             hasAnyInvoke("class_4618.method_23286", "OutlineVertexConsumerProvider.setColor", "method_23286", "setColor"));

        bool storageEsp =
            hasAnyString("class_761", "WorldRenderer", "LevelRenderer", "WorldRenderEvents") &&
            (hasAnyString("disableDepthTest") || (hasAnyString("DepthTestFunction") && hasAnyString("NO_DEPTH_TEST"))) &&
            hasAnyString("ChestBlockEntity", "ShulkerBoxBlockEntity", "MobSpawnerBlockEntity", "class_2595", "class_2627", "class_2636");

        if (outlineEsp || storageEsp)
        {
            AddSingleFeatureHit(result, "MOD-SINGLE-FEATURE-ESP", "Standalone ESP / StorageESP",
                outlineEsp
                    ? $"{className}: Entity glowing/hasOutline return override paired with OutlineVertexConsumerProvider.setColor (method_23286)."
                    : $"{className}: WorldRenderer + NO_DEPTH_TEST/disableDepthTest paired with container BlockEntity iteration.",
                Severity.High);
        }

        // 4. Mod-Based AutoClicker / TriggerBot / Crystal-Anchor Macros (Paired High Signal)
        // Verified: class_310;method_1536 (doAttack), method_1583 (doItemUse), field_1752 (itemUseCooldown),
        //           field_1765 (crosshairTarget), class_636;method_2918 (attackEntity), class_304;method_1420 (onKeyPressed)
        bool invokesCombatAction =
            hasAnyInvoke("class_310.method_1536", "class_310.method_1583", "class_636.method_2918", "class_304.method_1420",
                "doAttack", "doItemUse", "startAttack", "startUseItem", "attackEntity", "onKeyPressed") ||
            (ins.HasMixinInvoker && ins.AllAnnotationStrings.Any(s =>
                s.Contains("method_1536", StringComparison.Ordinal) || s.Contains("method_1583", StringComparison.Ordinal) ||
                s.Contains("doAttack", StringComparison.Ordinal) || s.Contains("doItemUse", StringComparison.Ordinal)));

        bool inTickContext = hasAnyString("ClientTickEvents", "END_CLIENT_TICK", "START_CLIENT_TICK", "method_1574", "tick(");
        bool resetsUseCooldown = hasAnyPutField("class_310.field_1752", "field_1752", "itemUseCooldown", "rightClickDelay");
        bool checksCombatTarget = hasAnyString("field_1765", "crosshairTarget", "hitResult", "class_1511", "EndCrystalEntity",
            "class_4969", "RespawnAnchorBlock", "class_1657", "PlayerEntity");

        if (invokesCombatAction && inTickContext && checksCombatTarget && (resetsUseCooldown || hasAnyString("EndCrystalEntity", "class_1511", "RespawnAnchorBlock", "class_4969")))
        {
            AddSingleFeatureHit(result, "MOD-SINGLE-FEATURE-AUTOCLICKER", "AutoClicker / Crystal-Anchor Macro",
                $"{className}: Tick-driven doAttack/doItemUse/attackEntity/onKeyPressed paired with crosshair/crystal/anchor targeting" +
                (resetsUseCooldown ? " and itemUseCooldown (field_1752) write." : "."),
                Severity.High);
        }

        // 5. Reflection-only evasion (Method/Field + setAccessible + XOR loop or Base64)
        bool hasReflect = (poolStrings.Contains("java/lang/reflect/Method") || poolStrings.Contains("java/lang/reflect/Field")) &&
                          poolStrings.Contains("setAccessible");
        if (hasReflect && (ins.XorOpcodeCount >= 3 || poolStrings.Contains("java/util/Base64")))
        {
            result.HasReflectionXorOrBase64 = true;
        }
    }

    private static void AddSingleFeatureHit(BytecodeAnalysisResult result, string ruleId, string category, string detail, Severity severity)
    {
        if (!result.SingleFeatureRuleHits.Any(h => h.RuleId == ruleId && h.EvidenceDetail == detail))
            result.SingleFeatureRuleHits.Add(new SingleFeatureRuleHit(ruleId, category, detail, severity));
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
