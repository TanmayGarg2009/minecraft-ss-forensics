using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Process;

/// <summary>
/// Read-only memory abstraction allowing unit tests on any OS to verify gHotSpotVMStructs
/// parsing, ClassLoaderDataGraph walking, and live-vs-disk diffing with synthetic memory buffers.
/// </summary>
public interface IProcessMemoryReader
{
    bool TryRead(ulong address, Span<byte> buffer);
}

public sealed record HotSpotStructLayout(
    ulong ClassLoaderDataGraphHeadAddress,
    ulong ClassLoaderDataKlassesOffset,
    ulong ClassLoaderDataNextOffset,
    ulong KlassNameOffset,
    ulong KlassNextLinkOffset,
    ulong SymbolLengthOffset,
    bool SymbolLengthIsInt32,
    ulong SymbolBodyOffset,
    ulong? SymbolTableAddress,
    int StructEntryCount);

/// <summary>
/// Dynamically enumerates loaded HotSpot classes from a live javaw.exe via jvm.dll's exported
/// gHotSpotVMStructs table using strictly read-only ReadProcessMemory (JDK 17, 21, 25; zero hardcoded
/// struct offsets; immune to -XX:+DisableAttachMechanism and locked hsperfdata).
/// Also inspects MEM_IMAGE executable pages via QueryWorkingSetEx for Copy-on-Write (Shared == 0)
/// self-destruct scars while excluding HotSpot's MEM_PRIVATE RWX JIT CodeCache.
/// </summary>
public static class HotSpotMetaspaceScanner
{
    private const uint PROCESS_QUERY_INFORMATION = 0x0400;
    private const uint PROCESS_VM_READ = 0x0010;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_IMAGE = 0x1000000;
    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;

    private static readonly string[] RequiredExports =
    {
        "gHotSpotVMStructs",
        "gHotSpotVMStructEntryTypeNameOffset",
        "gHotSpotVMStructEntryFieldNameOffset",
        "gHotSpotVMStructEntryTypeStringOffset",
        "gHotSpotVMStructEntryIsStaticOffset",
        "gHotSpotVMStructEntryOffsetOffset",
        "gHotSpotVMStructEntryAddressOffset",
        "gHotSpotVMStructEntryArrayStride"
    };

    private static readonly string[] IgnoredRuntimePrefixes =
    {
        "java/", "javax/", "jdk/", "sun/", "com/sun/", "org/w3c/", "org/xml/", "org/ietf/",
        "org/jcp/", "org/omg/", "net/minecraft/", "com/mojang/", "org/apache/", "com/google/",
        "io/netty/", "it/unimi/", "org/lwjgl/", "org/slf4j/", "org/objectweb/", "org/spongepowered/",
        "net/fabricmc/", "net/minecraftforge/", "net/neoforged/", "cpw/mods/", "org/quiltmc/",
        "com/electronwill/", "oshi/", "joptsimple/", "com/ibm/", "org/joml/", "org/checkerframework/",
        "org/jetbrains/", "kotlin/", "kotlinx/", "scala/", "com/fasterxml/", "org/yaml/",
        "org/intellij/", "net/java/", "ca/weblite/", "com/moandjiezana/", "io/github/llamalad7/",
        "com/llamalad7/", "net/minecrell/", "org/fusesource/", "jline/", "com/jcraft/",
        "org/tukaani/", "org/apache/", "org/junit/", "junit/", "["
    };

    /// <summary>
    /// Resolves PE export RVAs inside a mapped remote module image (read-only).
    /// </summary>
    public static Dictionary<string, ulong> ResolveRemotePeExports(
        IProcessMemoryReader reader,
        ulong moduleBase,
        IReadOnlyCollection<string> targetExportNames)
    {
        var result = new Dictionary<string, ulong>(StringComparer.Ordinal);
        Span<byte> dos = stackalloc byte[64];
        if (!reader.TryRead(moduleBase, dos) || dos[0] != (byte)'M' || dos[1] != (byte)'Z')
            return result;

        int peOffset = BitConverter.ToInt32(dos.Slice(0x3C, 4));
        if (peOffset < 64 || peOffset > 4096) return result;

        Span<byte> peHdr = stackalloc byte[264];
        if (!reader.TryRead(moduleBase + (ulong)peOffset, peHdr)) return result;
        if (peHdr[0] != (byte)'P' || peHdr[1] != (byte)'E' || peHdr[2] != 0 || peHdr[3] != 0)
            return result;

        ushort optMagic = BitConverter.ToUInt16(peHdr.Slice(24, 2));
        bool isPe64 = optMagic == 0x20B;
        int dataDirOffset = isPe64 ? 24 + 112 : 24 + 96;
        if (dataDirOffset + 8 > peHdr.Length) return result;

        uint exportRva = BitConverter.ToUInt32(peHdr.Slice(dataDirOffset, 4));
        uint exportSize = BitConverter.ToUInt32(peHdr.Slice(dataDirOffset + 4, 4));
        if (exportRva == 0 || exportSize < 40) return result;

        Span<byte> expDir = stackalloc byte[40];
        if (!reader.TryRead(moduleBase + exportRva, expDir)) return result;

        uint numFuncs = BitConverter.ToUInt32(expDir.Slice(20, 4));
        uint numNames = BitConverter.ToUInt32(expDir.Slice(24, 4));
        uint addrFuncsRva = BitConverter.ToUInt32(expDir.Slice(28, 4));
        uint addrNamesRva = BitConverter.ToUInt32(expDir.Slice(32, 4));
        uint addrOrdsRva = BitConverter.ToUInt32(expDir.Slice(36, 4));

        if (numNames == 0 || numNames > 65536 || numFuncs == 0 || numFuncs > 65536)
            return result;

        var wanted = new HashSet<string>(targetExportNames, StringComparer.Ordinal);
        byte[] namesTable = new byte[numNames * 4];
        byte[] ordsTable = new byte[numNames * 2];
        byte[] funcsTable = new byte[numFuncs * 4];
        if (!reader.TryRead(moduleBase + addrNamesRva, namesTable) ||
            !reader.TryRead(moduleBase + addrOrdsRva, ordsTable) ||
            !reader.TryRead(moduleBase + addrFuncsRva, funcsTable))
        {
            return result;
        }

        Span<byte> nameBuf = stackalloc byte[96];
        for (uint i = 0; i < numNames && result.Count < wanted.Count; i++)
        {
            uint nameRva = BitConverter.ToUInt32(namesTable, (int)(i * 4));
            if (nameRva == 0) continue;
            if (!reader.TryRead(moduleBase + nameRva, nameBuf)) continue;
            int nul = nameBuf.IndexOf((byte)0);
            if (nul <= 0) continue;
            string expName = Encoding.ASCII.GetString(nameBuf[..nul]);
            if (!wanted.Contains(expName)) continue;

            ushort ord = BitConverter.ToUInt16(ordsTable, (int)(i * 2));
            if (ord >= numFuncs) continue;
            uint fnRva = BitConverter.ToUInt32(funcsTable, ord * 4);
            // Skip forwarded exports
            if (fnRva >= exportRva && fnRva < exportRva + exportSize) continue;
            result[expName] = moduleBase + fnRva;
        }

        return result;
    }

    /// <summary>
    /// Parses gHotSpotVMStructs dynamically from exported symbol addresses with zero hardcoded field offsets.
    /// </summary>
    public static HotSpotStructLayout? ParseVmStructs(
        IProcessMemoryReader reader,
        IReadOnlyDictionary<string, ulong> exports)
    {
        foreach (string req in RequiredExports)
        {
            if (!exports.ContainsKey(req)) return null;
        }

        if (!TryReadUInt64(reader, exports["gHotSpotVMStructs"], out ulong tablePtr) || tablePtr == 0) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryTypeNameOffset"], out ulong typeNameOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryFieldNameOffset"], out ulong fieldNameOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryTypeStringOffset"], out ulong typeStringOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryIsStaticOffset"], out ulong isStaticOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryOffsetOffset"], out ulong offsetOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryAddressOffset"], out ulong addressOff)) return null;
        if (!TryReadUInt64(reader, exports["gHotSpotVMStructEntryArrayStride"], out ulong stride)) return null;

        if (stride < 24 || stride > 128) return null;

        ulong? cldgHeadAddr = null;
        ulong? cldKlassesOff = null;
        ulong? cldNextOff = null;
        ulong? klassNameOff = null;
        ulong? klassNextLinkOff = null;
        ulong? symLenOff = null;
        bool symLenInt32 = false;
        ulong? symBodyOff = null;
        ulong? symTableAddr = null;

        int entries = 0;
        byte[] entryBuf = new byte[stride];

        for (int i = 0; i < 4096; i++)
        {
            ulong entryAddr = tablePtr + (ulong)i * stride;
            if (!reader.TryRead(entryAddr, entryBuf)) break;

            ulong typeNamePtr = BitConverter.ToUInt64(entryBuf, (int)typeNameOff);
            ulong fieldNamePtr = BitConverter.ToUInt64(entryBuf, (int)fieldNameOff);
            if (typeNamePtr == 0 && fieldNamePtr == 0) break;

            entries++;
            string typeName = ReadCString(reader, typeNamePtr, 80);
            string fieldName = ReadCString(reader, fieldNamePtr, 80);
            if (typeName.Length == 0 || fieldName.Length == 0) continue;

            int isStatic = BitConverter.ToInt32(entryBuf, (int)isStaticOff);
            ulong offsetVal = BitConverter.ToUInt64(entryBuf, (int)offsetOff);
            ulong addrVal = BitConverter.ToUInt64(entryBuf, (int)addressOff);

            if (typeName == "ClassLoaderDataGraph" && fieldName == "_head" && isStatic != 0 && addrVal != 0)
            {
                cldgHeadAddr = addrVal;
            }
            else if (typeName == "ClassLoaderData" && fieldName == "_klasses" && isStatic == 0)
            {
                cldKlassesOff = offsetVal;
            }
            else if (typeName == "ClassLoaderData" && fieldName == "_next" && isStatic == 0)
            {
                cldNextOff = offsetVal;
            }
            else if (typeName == "Klass" && fieldName == "_name" && isStatic == 0)
            {
                klassNameOff = offsetVal;
            }
            else if (typeName == "Klass" && fieldName == "_next_link" && isStatic == 0)
            {
                klassNextLinkOff = offsetVal;
            }
            else if (typeName == "Symbol" && fieldName == "_length" && isStatic == 0)
            {
                symLenOff = offsetVal;
                ulong typeStrPtr = BitConverter.ToUInt64(entryBuf, (int)typeStringOff);
                string typeStr = ReadCString(reader, typeStrPtr, 48);
                symLenInt32 = typeStr.Equals("int", StringComparison.OrdinalIgnoreCase) ||
                              typeStr.Equals("jint", StringComparison.OrdinalIgnoreCase);
            }
            else if (typeName == "Symbol" && (fieldName == "_body" || fieldName == "_body[0]") && isStatic == 0)
            {
                symBodyOff = offsetVal;
            }
            else if (typeName == "SymbolTable" && fieldName == "_the_table" && isStatic != 0 && addrVal != 0)
            {
                symTableAddr = addrVal;
            }
        }

        if (!cldgHeadAddr.HasValue || !cldKlassesOff.HasValue || !cldNextOff.HasValue ||
            !klassNameOff.HasValue || !klassNextLinkOff.HasValue || !symLenOff.HasValue || !symBodyOff.HasValue)
        {
            return null;
        }

        return new HotSpotStructLayout(
            cldgHeadAddr.Value,
            cldKlassesOff.Value,
            cldNextOff.Value,
            klassNameOff.Value,
            klassNextLinkOff.Value,
            symLenOff.Value,
            symLenInt32,
            symBodyOff.Value,
            symTableAddr,
            entries);
    }

    /// <summary>
    /// Walks ClassLoaderDataGraph -> Klass -> Symbol to enumerate loaded internal JVM class names.
    /// Bounded cleanly so corrupted or actively mutated pointers never loop infinitely.
    /// </summary>
    public static List<string> EnumerateLoadedClasses(
        IProcessMemoryReader reader,
        HotSpotStructLayout layout,
        int maxClasses = 60_000,
        int maxLoaders = 8_192)
    {
        var classes = new List<string>(4096);
        var seenLoaders = new HashSet<ulong>();
        var seenKlasses = new HashSet<ulong>();
        var seenNames = new HashSet<string>(StringComparer.Ordinal);
        var sw = Stopwatch.StartNew();

        if (!TryReadUInt64(reader, layout.ClassLoaderDataGraphHeadAddress, out ulong cldPtr) || cldPtr == 0)
            return classes;

        for (int loaderIdx = 0; loaderIdx < maxLoaders && cldPtr != 0 && sw.ElapsedMilliseconds < 2_500; loaderIdx++)
        {
            if (!seenLoaders.Add(cldPtr)) break;

            if (TryReadUInt64(reader, cldPtr + layout.ClassLoaderDataKlassesOffset, out ulong klassPtr) && klassPtr != 0)
            {
                for (int kIdx = 0; kIdx < maxClasses && klassPtr != 0 && classes.Count < maxClasses; kIdx++)
                {
                    if (!seenKlasses.Add(klassPtr)) break;

                    if (TryReadUInt64(reader, klassPtr + layout.KlassNameOffset, out ulong symPtr) && symPtr != 0)
                    {
                        string name = ReadHotSpotSymbol(reader, symPtr, layout);
                        if (name.Length > 0 && seenNames.Add(name))
                            classes.Add(name);
                    }

                    if (!TryReadUInt64(reader, klassPtr + layout.KlassNextLinkOffset, out klassPtr))
                        break;
                }
            }

            if (!TryReadUInt64(reader, cldPtr + layout.ClassLoaderDataNextOffset, out cldPtr))
                break;
        }

        return classes;
    }

    /// <summary>
    /// Cross-checks live Metaspace classes against verified Modrinth/CurseForge JARs (and their JiJ children)
    /// to surface unexplained orphan classes (deleted mods left loaded in memory, fileless mods, JVMTI redefinitions).
    /// </summary>
    public static (int NonRuntimeClassCount, int MatchedVerifiedCount, List<string> OrphanClasses) DiffAgainstVerifiedDiskClasses(
        IEnumerable<string> liveClassNames,
        IReadOnlySet<string> verifiedDiskInternalClasses)
    {
        int nonRuntime = 0;
        int matched = 0;
        var orphans = new List<string>();

        foreach (string raw in liveClassNames)
        {
            string cls = raw.Trim();
            if (cls.Length == 0 || cls.Contains("$$Lambda", StringComparison.Ordinal) ||
                cls.Contains("/$Proxy", StringComparison.Ordinal) ||
                cls.Contains("CGLIB$$", StringComparison.Ordinal) ||
                cls.Contains("mixin/generated/", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (IgnoredRuntimePrefixes.Any(p => cls.StartsWith(p, StringComparison.Ordinal)))
                continue;

            nonRuntime++;
            if (verifiedDiskInternalClasses.Contains(cls))
            {
                matched++;
            }
            else if (orphans.Count < 150)
            {
                orphans.Add(cls);
            }
        }

        return (nonRuntime, matched, orphans);
    }

    [SupportedOSPlatform("windows")]
    public static MetaspaceProcessAuditRecord AuditLiveJavaProcess(
        DiscoveredProcess proc,
        IReadOnlySet<string> verifiedDiskInternalClasses,
        IReadOnlySet<string> openJarPathsOnProcess,
        List<FindingRecord> findings)
    {
        var audit = new MetaspaceProcessAuditRecord
        {
            ProcessId = proc.ProcessId,
            ProcessName = proc.ProcessName,
            Status = "Skipped"
        };

        if (!OperatingSystem.IsWindows())
        {
            audit.DiagnosticNote = "HotSpot gHotSpotVMStructs inspection requires Windows.";
            return audit;
        }

        var jvmMod = proc.LoadedModules.FirstOrDefault(m =>
            m.ModuleName.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase) && m.BaseAddressRaw > 0);
        if (jvmMod == null)
        {
            bool isOpenJ9 = proc.LoadedModules.Any(m => m.ModuleName.StartsWith("j9vm", StringComparison.OrdinalIgnoreCase));
            audit.Status = "UnsupportedJvm";
            audit.DiagnosticNote = isOpenJ9
                ? "Non-HotSpot JVM detected (OpenJ9); gHotSpotVMStructs unavailable."
                : "jvm.dll base address unavailable (standard user or non-HotSpot runtime).";
            return audit;
        }

        IntPtr hProc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.ProcessId);
        if (hProc == IntPtr.Zero)
        {
            audit.Status = "AccessDenied";
            audit.DiagnosticNote = $"OpenProcess(VM_READ) failed (Win32 error {Marshal.GetLastWin32Error()}); run as Administrator for live Metaspace auditing.";
            return audit;
        }

        try
        {
            var reader = new Win32ProcessMemoryReader(hProc);
            var exports = ResolveRemotePeExports(reader, jvmMod.BaseAddressRaw, RequiredExports);
            if (exports.Count < RequiredExports.Length)
            {
                audit.Status = "UnsupportedJvm";
                audit.DiagnosticNote = $"jvm.dll exported {exports.Count}/{RequiredExports.Length} gHotSpotVMStructs symbols (stripped or non-standard JVM build).";
            }
            else
            {
                var layout = ParseVmStructs(reader, exports);
                if (layout == null)
                {
                    audit.Status = "Degraded";
                    audit.DiagnosticNote = "Recognized gHotSpotVMStructs table but required HotSpot fields were absent (future JDK layout change).";
                }
                else
                {
                    var liveClasses = EnumerateLoadedClasses(reader, layout);
                    audit.TotalClassesEnumerated = liveClasses.Count;
                    var (gameClasses, matched, orphans) = DiffAgainstVerifiedDiskClasses(liveClasses, verifiedDiskInternalClasses);
                    audit.GameClassLoaderClasses = gameClasses;
                    audit.VerifiedDiskClassesMatched = matched;
                    audit.OrphanGameClasses = orphans;
                    audit.Status = "Complete";
                    audit.DiagnosticNote = $"Dynamically resolved {layout.StructEntryCount} VMStruct entries (0 hardcoded offsets); enumerated {liveClasses.Count} loaded classes ({matched} verified disk match, {orphans.Count} unverified/orphan).";

                    if (orphans.Count > 0)
                    {
                        var cheatMatchedOrphans = orphans
                            .Select(o => (Class: o, Sig: Cheats.CheatDetectionDatabase.MatchClassOrPackage(o)))
                            .Where(x => x.Sig != null)
                            .Take(10)
                            .ToList();

                        if (cheatMatchedOrphans.Count > 0)
                        {
                            findings.Add(new FindingRecord
                            {
                                RuleId = "PROC-METASPACE-ORPHAN-CLASS",
                                DetectionName = $"Live HotSpot Metaspace Cheat Class: {cheatMatchedOrphans[0].Sig!.Name}",
                                FindingTitle = $"Live Metaspace Cheat Class Loaded: {cheatMatchedOrphans[0].Sig!.Name}",
                                Category = FindingCategory.ProcessInjection,
                                EvidenceCategory = EvidenceCategory.Injected,
                                Classification = FindingClassification.ConfirmedCheatArtifact,
                                Severity = Severity.Critical,
                                EvidenceStrength = EvidenceStrength.Strong,
                                Confidence = ConfidenceLevel.Certain,
                                DetectionMethod = DetectionMethod.RuntimeObservation,
                                EvidenceTier = EvidenceTier.VerifiedProof,
                                EvidenceTierExplicitlySet = true,
                                EvidenceBasis = "Verified Proof — class live in javaw.exe HotSpot Metaspace (gHotSpotVMStructs).",
                                EvidenceSource = "HotSpot:gHotSpotVMStructs",
                                TargetProcessId = proc.ProcessId,
                                TargetProcessName = proc.ProcessName,
                                IsInScanWindow = true,
                                ObservedTimestamp = DateTimeOffset.UtcNow,
                                Interpretation = $"Live javaw.exe (PID {proc.ProcessId}) Metaspace holds {cheatMatchedOrphans.Count} class(es) matching known cheat signatures: {string.Join(", ", cheatMatchedOrphans.Select(x => $"{x.Sig!.Name} ({x.Class})"))}.",
                                WhyItMatters = "Classes remain in HotSpot Metaspace even if the loader JAR is deleted from disk, renamed, or loaded via -XX:+DisableAttachMechanism.",
                                WhatIsProven = "Target JVM currently has these classes loaded in live Metaspace.",
                                WhatIsNotProven = "Verify whether individual cheat modules were toggled during a match."
                            });
                        }
                        else if (verifiedDiskInternalClasses.Count > 0 && orphans.Count >= 5)
                        {
                            // Group orphan packages to keep output concise and flag unverified/fileless packages
                            var pkgCounts = orphans
                                .Select(o => { int idx = o.LastIndexOf('/'); return idx > 0 ? o[..idx] : o; })
                                .GroupBy(p => p, StringComparer.Ordinal)
                                .OrderByDescending(g => g.Count())
                                .Take(8)
                                .Select(g => $"{g.Key} ({g.Count()})")
                                .ToList();

                            // Only report if open handles do not explain all mods
                            if (openJarPathsOnProcess.Count == 0 && orphans.Count >= 10)
                            {
                                audit.HandleDiscrepancyJars.Add($"No open .jar handles matched {orphans.Count} unverified Metaspace class(es)");
                                findings.Add(new FindingRecord
                                {
                                    RuleId = "PROC-HANDLE-STRIPPING",
                                    DetectionName = $"Unverified Metaspace Classes With No Matching Open JAR Handles (PID {proc.ProcessId})",
                                    FindingTitle = "Live Classes Present Without Open JAR Handles",
                                    Category = FindingCategory.ProcessInjection,
                                    EvidenceCategory = EvidenceCategory.ActiveInScanWindow,
                                    Classification = FindingClassification.Suspicious,
                                    Severity = Severity.Medium,
                                    EvidenceStrength = EvidenceStrength.Moderate,
                                    Confidence = ConfidenceLevel.High,
                                    DetectionMethod = DetectionMethod.RuntimeObservation,
                                    EvidenceTier = EvidenceTier.VerifiedProof,
                                    EvidenceTierExplicitlySet = true,
                                    EvidenceBasis = "Verified Proof — live HotSpot Metaspace class diff vs open process handles.",
                                    EvidenceSource = "HotSpot:Metaspace+Handles",
                                    TargetProcessId = proc.ProcessId,
                                    TargetProcessName = proc.ProcessName,
                                    IsInScanWindow = true,
                                    ObservedTimestamp = DateTimeOffset.UtcNow,
                                    Interpretation = $"javaw.exe (PID {proc.ProcessId}) contains {orphans.Count} loaded class(es) absent from verified Modrinth/CurseForge JARs with no matching open JAR handle: {string.Join(", ", pkgCounts)}.",
                                    AlternativeLegitimateExplanations = "Unlisted/custom legitimate mods whose ZIP file handles Fabric/Forge closed after initial loading.",
                                    WhatIsProven = "Those classes are actively loaded in Metaspace and absent from hash-verified disk JARs.",
                                    WhatIsNotProven = "Handle closure alone does not prove DuplicateHandle/DUPLICATE_CLOSE_SOURCE evasion without corroborating injection markers."
                                });
                            }
                        }
                    }
                }
            }

            // Copy-on-Write (.text) self-destruct scar check on MEM_IMAGE executable pages (excludes MEM_PRIVATE JIT CodeCache)
            audit.CowModifiedImagePages = ScanCopyOnWriteImagePages(hProc, proc.LoadedModules);
            if (audit.CowModifiedImagePages.Count > 0)
            {
                bool hitsCriticalDll = audit.CowModifiedImagePages.Any(m =>
                    m.StartsWith("jvm.dll", StringComparison.OrdinalIgnoreCase) ||
                    m.StartsWith("opengl32.dll", StringComparison.OrdinalIgnoreCase) ||
                    m.StartsWith("ntdll.dll", StringComparison.OrdinalIgnoreCase) ||
                    m.StartsWith("ws2_32.dll", StringComparison.OrdinalIgnoreCase));

                findings.Add(new FindingRecord
                {
                    RuleId = "PROC-COW-TEXT-PATCH",
                    DetectionName = $"Copy-on-Write Modified Executable Pages in javaw.exe ({audit.CowModifiedImagePages.Count})",
                    FindingTitle = $"CoW .text Page Modification(s) in PID {proc.ProcessId}",
                    Category = FindingCategory.ProcessInjection,
                    EvidenceCategory = EvidenceCategory.Injected,
                    Classification = hitsCriticalDll ? FindingClassification.StrongIndicator : FindingClassification.NeedsReview,
                    Severity = hitsCriticalDll ? Severity.High : Severity.Medium,
                    EvidenceStrength = hitsCriticalDll ? EvidenceStrength.Strong : EvidenceStrength.Moderate,
                    Confidence = ConfidenceLevel.High,
                    DetectionMethod = DetectionMethod.RuntimeObservation,
                    EvidenceTier = EvidenceTier.VerifiedProof,
                    EvidenceTierExplicitlySet = true,
                    EvidenceBasis = "Verified Proof — QueryWorkingSetEx MEM_IMAGE executable pages with Shared == 0 (JIT CodeCache excluded).",
                    EvidenceSource = "Win32:QueryWorkingSetEx",
                    TargetProcessId = proc.ProcessId,
                    TargetProcessName = proc.ProcessName,
                    IsInScanWindow = true,
                    ObservedTimestamp = DateTimeOffset.UtcNow,
                    Interpretation = $"MEM_IMAGE executable pages transitioned to private Copy-on-Write (Shared=0) inside javaw.exe (PID {proc.ProcessId}): {string.Join(", ", audit.CowModifiedImagePages.Take(10))}.",
                    WhyItMatters = "Inline API hooks and even in-place self-destruct restoration permanently flip MEM_IMAGE code pages from Shared=1 to Shared=0 until process exit.",
                    AlternativeLegitimateExplanations = "Legitimate EDR/antivirus user-mode hooks, Steam/Discord/OBS graphics overlays, or GPU shader driver shims.",
                    WhatIsProven = "Those mapped executable pages were written to after initial image mapping.",
                    WhatIsNotProven = "CoW page state alone cannot distinguish an AV/overlay hook from a cheat hook without inspecting page bytes."
                });
            }

            audit.ExternalHandleHolders = proc.ExternalHandleAccessors
                .Select(h => $"{h.SourceName} (PID {h.SourcePid}, 0x{h.GrantedAccessMask:X})")
                .Take(20)
                .ToList();
        }
        catch (Exception ex)
        {
            audit.Status = "Degraded";
            audit.DiagnosticNote = $"Live HotSpot audit error: {ex.Message}";
        }
        finally
        {
            CloseHandle(hProc);
        }

        return audit;
    }

    [SupportedOSPlatform("windows")]
    private static List<string> ScanCopyOnWriteImagePages(IntPtr hProc, IReadOnlyList<LoadedModuleInfo> modules)
    {
        var flagged = new List<string>();
        var targetModules = modules
            .Where(m => m.BaseAddressRaw > 0 && m.ModuleMemorySize > 0 &&
                        (m.ModuleName.Equals("jvm.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("opengl32.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("ntdll.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("kernel32.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("user32.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("ws2_32.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("glfw.dll", StringComparison.OrdinalIgnoreCase) ||
                         m.ModuleName.Equals("lwjgl_opengl.dll", StringComparison.OrdinalIgnoreCase)))
            .ToList();

        uint mbiSize = (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        const int pageSize = 4096;
        int infoStride = Marshal.SizeOf<PSAPI_WORKING_SET_EX_INFORMATION>();

        foreach (var mod in targetModules)
        {
            ulong cursor = mod.BaseAddressRaw;
            ulong end = mod.BaseAddressRaw + (ulong)mod.ModuleMemorySize;
            int modCowPages = 0;

            while (cursor < end && VirtualQueryEx(hProc, (IntPtr)cursor, out var mbi, mbiSize) != 0)
            {
                ulong rBase = (ulong)mbi.BaseAddress;
                ulong rSize = (ulong)mbi.RegionSize;
                if (rSize == 0 || rBase >= end) break;

                bool isExec = mbi.Protect is PAGE_EXECUTE or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY;
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && isExec)
                {
                    ulong cappedSize = Math.Min(rSize, end - rBase);
                    int pageCount = (int)Math.Min(512UL, cappedSize / pageSize);
                    if (pageCount > 0)
                    {
                        var entries = new PSAPI_WORKING_SET_EX_INFORMATION[pageCount];
                        for (int p = 0; p < pageCount; p++)
                            entries[p].VirtualAddress = (IntPtr)(rBase + (ulong)(p * pageSize));

                        GCHandle handle = GCHandle.Alloc(entries, GCHandleType.Pinned);
                        try
                        {
                            if (QueryWorkingSetEx(hProc, handle.AddrOfPinnedObject(), (uint)(pageCount * infoStride)))
                            {
                                for (int p = 0; p < pageCount; p++)
                                {
                                    ulong flags = entries[p].VirtualAttributesFlags;
                                    bool valid = (flags & 0x1UL) != 0;
                                    bool shared = (flags & (1UL << 15)) != 0;
                                    if (valid && !shared) modCowPages++;
                                }
                            }
                        }
                        finally
                        {
                            handle.Free();
                        }
                    }
                }

                ulong next = rBase + rSize;
                if (next <= cursor) break;
                cursor = next;
            }

            if (modCowPages > 0)
                flagged.Add($"{mod.ModuleName} ({modCowPages} CoW page(s))");
        }

        return flagged;
    }

    private static string ReadHotSpotSymbol(IProcessMemoryReader reader, ulong symPtr, HotSpotStructLayout layout)
    {
        int len;
        if (layout.SymbolLengthIsInt32)
        {
            Span<byte> buf4 = stackalloc byte[4];
            if (!reader.TryRead(symPtr + layout.SymbolLengthOffset, buf4)) return string.Empty;
            len = BitConverter.ToInt32(buf4);
        }
        else
        {
            Span<byte> buf2 = stackalloc byte[2];
            if (!reader.TryRead(symPtr + layout.SymbolLengthOffset, buf2)) return string.Empty;
            len = BitConverter.ToUInt16(buf2);
        }

        if (len <= 0 || len > 512) return string.Empty;
        byte[] body = new byte[len];
        if (!reader.TryRead(symPtr + layout.SymbolBodyOffset, body)) return string.Empty;

        for (int i = 0; i < len; i++)
        {
            byte b = body[i];
            if (b < 0x20 || b == 0x7F) return string.Empty;
        }
        return Encoding.UTF8.GetString(body);
    }

    private static string ReadCString(IProcessMemoryReader reader, ulong address, int maxLen)
    {
        if (address == 0) return string.Empty;
        int cap = Math.Min(maxLen, 128);
        Span<byte> buf = stackalloc byte[cap];
        if (reader.TryRead(address, buf))
        {
            int nul = buf.IndexOf((byte)0);
            if (nul < 0) nul = buf.Length;
            return nul == 0 ? string.Empty : Encoding.ASCII.GetString(buf[..nul]);
        }

        // Safe boundary-aware fallback if string sits near end of a mapped page/region
        Span<byte> one = stackalloc byte[1];
        int len = 0;
        while (len < cap && reader.TryRead(address + (ulong)len, one))
        {
            if (one[0] == 0) break;
            buf[len++] = one[0];
        }
        return len == 0 ? string.Empty : Encoding.ASCII.GetString(buf[..len]);
    }

    private static bool TryReadUInt64(IProcessMemoryReader reader, ulong address, out ulong value)
    {
        value = 0;
        Span<byte> buf = stackalloc byte[8];
        if (!reader.TryRead(address, buf)) return false;
        value = BitConverter.ToUInt64(buf);
        return true;
    }

    private sealed class Win32ProcessMemoryReader : IProcessMemoryReader
    {
        private readonly IntPtr _hProcess;
        public Win32ProcessMemoryReader(IntPtr hProcess) => _hProcess = hProcess;

        public bool TryRead(ulong address, Span<byte> buffer)
        {
            if (buffer.Length == 0 || address == 0) return false;
            byte[] tmp = new byte[buffer.Length];
            if (!ReadProcessMemory(_hProcess, (IntPtr)address, tmp, (nuint)tmp.Length, out nuint bytesRead) ||
                bytesRead != (nuint)tmp.Length)
            {
                return false;
            }
            tmp.CopyTo(buffer);
            return true;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public ushort PartitionId;
        public UIntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PSAPI_WORKING_SET_EX_INFORMATION
    {
        public IntPtr VirtualAddress;
        public ulong VirtualAttributesFlags;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, nuint nSize, out nuint lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);

    [DllImport("psapi.dll", SetLastError = true)]
    private static extern bool QueryWorkingSetEx(IntPtr hProcess, IntPtr pv, uint cb);
}
