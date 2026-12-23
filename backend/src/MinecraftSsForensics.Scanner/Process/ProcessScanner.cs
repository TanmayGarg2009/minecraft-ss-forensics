using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Management;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;
using MinecraftSsForensics.Scanner.Cheats;
using MinecraftSsForensics.Scanner.Hashing;
using MinecraftSsForensics.Scanner.Identities;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Process;

public record JavaEnvironmentFinding(
    string VariableName,
    string Scope,
    string RedactedValue,
    bool ContainsAgentOrOverride);

public interface IProcessScanner
{
    List<DiscoveredProcess> ScanProcesses(bool inspectModules = true);
}

public class ProcessScanner : IProcessScanner
{
    private readonly IFileHasher _hasher;

    private static readonly HashSet<string> TargetProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "javaw", "java", "minecraft", "minecraftlauncher", "prismlauncher", "modrinthapp", "curseforge",
        "lunar client", "badlion client", "feather", "sklauncher", "tlauncher", "atlauncher",
        "gdlauncher", "multimc", "labymod"
    };

    private static readonly Regex GameDirRegex = new(
        @"--gameDir\s+(?:""([^""]+)""|(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ClientJarRegex = new(
        @"-Dminecraft\.client\.jar=(?:""([^""]+)""|(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex LibraryPathRegex = new(
        @"-Djava\.library\.path=(?:""([^""]+)""|(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex JnaFileNameRegex = new(
        @"^(?:jna\d+|jnidispatch|lwjgl[a-z0-9_]*|openal(?:32|64)?|glfw[0-9]*|jemalloc|tinyfd|jinput-[a-z0-9_\-]+|libopus4j|librnnoise4j|libspeex4j|liblame4j|zstd-jni(?:[0-9_\-\.]+)?|lz4-java(?:[0-9_\-\.]+)?|sqlite-[a-z0-9_\-\.]+)\.dll$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly HashSet<string> ScriptHostProcessNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "autohotkey", "autohotkey64", "autohotkey32", "autohotkeyu64",
        "wscript", "cscript", "lua", "luajit"
    };

    private static readonly string[] MacroCommandKeywords =
    {
        "autoclick", "clicker", "lbutton", "rbutton", "sendinput", "mouse_event",
        "totem", "crystal", "anchor", "minecraft", "javaw", ".ahk", ".lua", ".vbs"
    };

    private static readonly HashSet<string> KnownAudioOrCompressionNativeNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "libopus4j.dll", "librnnoise4j.dll", "libspeex4j.dll", "liblame4j.dll"
    };

    private static readonly Regex JavaAgentRegex = new(
        @"-javaagent:(?:""([^""]+)""|(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex NativeAgentRegex = new(
        @"(?:-agentpath:(?:""([^""]+)""|(\S+))|-agentlib:([^\s=]+)(?:=([^\s""]+))?|-Xrunjdwp:(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BootClasspathRegex = new(
        @"(?:-Xbootclasspath(?:/[ap])?:(?:""([^""]+)""|(\S+))|--patch-module\s+(?:""([^""]+)""|(\S+)))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex AdditionalModsRegex = new(
        @"-D(fabric\.addMods|loader\.addMods|fabric\.gameJarPath|loader\.gameJarPath)=(?:""([^""]+)""|(\S+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ArgFileRegex = new(
        @"(?:^|\s)@(?:""([^""]+)""|([^\s@""]+))",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public ProcessScanner(IFileHasher? hasher = null)
    {
        _hasher = hasher ?? new StreamingFileHasher();
    }

    public static List<JavaEnvironmentFinding> ScanJavaEnvironmentVariables()
    {
        var results = new List<JavaEnvironmentFinding>();
        string[] varNames = { "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "JAVA_OPTIONS" };
        EnvironmentVariableTarget[] scopes = { EnvironmentVariableTarget.Process, EnvironmentVariableTarget.User, EnvironmentVariableTarget.Machine };

        foreach (var scope in scopes)
        {
            foreach (var name in varNames)
            {
                try
                {
                    string? raw = Environment.GetEnvironmentVariable(name, scope);
                    if (string.IsNullOrWhiteSpace(raw)) continue;

                    string redacted = CommandLineRedactor.Redact(raw);
                    bool hasAgentOrOverride =
                        raw.Contains("-javaagent", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("-agentpath", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("-agentlib", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("-Xbootclasspath", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("addMods", StringComparison.OrdinalIgnoreCase) ||
                        raw.Contains("allowAttachSelf", StringComparison.OrdinalIgnoreCase);

                    results.Add(new JavaEnvironmentFinding(name, scope.ToString(), redacted, hasAgentOrOverride));
                }
                catch
                {
                    // Scope unavailable
                }
            }
        }

        return results;
    }

    public List<DiscoveredProcess> ScanProcesses(bool inspectModules = true)
        => ScanProcesses(inspectModules, inspectMemoryStrings: false);

    public List<DiscoveredProcess> ScanProcesses(bool inspectModules, bool inspectMemoryStrings)
    {
        var discovered = new List<DiscoveredProcess>();

        // Single upfront batch WMI snapshot so renamed/hidden JVM binaries and parent/cmdline metadata resolve cleanly in one call
        var wmiMeta = TryGetAllProcessDetails();

        // Query active processes
        var processes = System.Diagnostics.Process.GetProcesses();

        foreach (var proc in processes)
        {
            try
            {
                string procName = proc.ProcessName.ToLowerInvariant();
                bool isTarget = TargetProcessNames.Contains(procName);
                wmiMeta.TryGetValue(proc.Id, out var wmiRow);

                bool looksLikeMinecraftCmd = !string.IsNullOrWhiteSpace(wmiRow.CommandLine) &&
                    MinecraftProcessClassifier.IsMinecraftProcess(proc.ProcessName, wmiRow.CommandLine);
                var cheatSig = !isTarget ? (CheatDetectionDatabase.MatchFileName(procName + ".exe") ?? CheatDetectionDatabase.MatchFileName(procName)) : null;

                bool isScriptHost = ScriptHostProcessNames.Contains(procName);
                string? macroHit = null;
                if (isScriptHost && !string.IsNullOrWhiteSpace(wmiRow.CommandLine))
                {
                    macroHit = MacroCommandKeywords.FirstOrDefault(k =>
                        wmiRow.CommandLine.Contains(k, StringComparison.OrdinalIgnoreCase));
                    // For wscript/cscript require explicit script/clicker token beyond just extension
                    if ((procName is "wscript" or "cscript") && macroHit is ".ahk" or ".lua" or ".vbs")
                    {
                        bool hasPvpToken = wmiRow.CommandLine.Contains("click", StringComparison.OrdinalIgnoreCase) ||
                                           wmiRow.CommandLine.Contains("minecraft", StringComparison.OrdinalIgnoreCase) ||
                                           wmiRow.CommandLine.Contains("totem", StringComparison.OrdinalIgnoreCase) ||
                                           wmiRow.CommandLine.Contains("shadow", StringComparison.OrdinalIgnoreCase);
                        if (!hasPvpToken) macroHit = null;
                    }
                }

                if (!isTarget && !looksLikeMinecraftCmd && cheatSig == null && macroHit == null)
                {
                    continue;
                }

                var item = new DiscoveredProcess
                {
                    ProcessId = proc.Id,
                    ProcessName = proc.ProcessName,
                    CollectionTimeUtc = DateTimeOffset.UtcNow,
                    IsGameProcess = false,
                    IsLauncherProcess = !procName.Equals("javaw") && !procName.Equals("java") && !looksLikeMinecraftCmd && isTarget,
                    IsCheatProcess = cheatSig != null,
                    MatchedCheatName = cheatSig?.Name,
                    IsMacroScriptProcess = macroHit != null,
                    MatchedMacroDetails = macroHit != null ? $"Scripting host '{proc.ProcessName}' matched '{macroHit}'" : null
                };

                try
                {
                    item.StartTime = proc.StartTime;
                    item.ExecutablePath = proc.MainModule?.FileName ?? wmiRow.ExecutablePath;
                }
                catch (Exception ex)
                {
                    item.StartTime = null;
                    item.ExecutablePath = wmiRow.ExecutablePath;
                    item.HasAccessDenied = true;
                    item.AccessLimitationNote = $"Process metadata restricted: {ex.Message}";
                }

                // Compute binary hash and composite process instance identity (immune to PID recycling)
                string? imageSha256 = null;
                if (!string.IsNullOrEmpty(item.ExecutablePath) && File.Exists(item.ExecutablePath))
                {
                    imageSha256 = TryComputeFileSha256(item.ExecutablePath);
                }
                item.ImageSha256 = imageSha256;
                item.Architecture = TryGetArchitecture(proc);

                string hostId = Environment.MachineName.ToLowerInvariant();
                var procInstId = ProcessInstanceId.Create(hostId, proc.Id, item.StartTime.HasValue ? new DateTimeOffset(item.StartTime.Value) : null, imageSha256);
                item.ProcessInstanceId = procInstId.ToString();

                // Query command line and parent process (batch WMI primary, single WMI / PEB fallback)
                // Keep raw command line strictly local for parsing filesystem paths (--gameDir, -javaagent), while storing only redacted text.
                string? rawCmdLine = !string.IsNullOrWhiteSpace(wmiRow.CommandLine) ? wmiRow.CommandLine : null;
                int? parentId = wmiRow.ParentProcessId;
                if (rawCmdLine == null && !parentId.HasValue)
                {
                    (rawCmdLine, parentId) = TryGetProcessDetails(proc.Id);
                }
                if (string.IsNullOrWhiteSpace(rawCmdLine) && OperatingSystem.IsWindows())
                {
                    rawCmdLine = TryGetProcessCommandLineFromPeb(proc.Id);
                }
                string? cmdLine = !string.IsNullOrWhiteSpace(rawCmdLine) ? CommandLineRedactor.Redact(rawCmdLine) : null;
                item.RedactedCommandLine = cmdLine;
                item.IsGameProcess = MinecraftProcessClassifier.IsMinecraftProcess(item.ProcessName, rawCmdLine);
                item.CurrentWorkingDirectory = TryGetProcessCurrentDirectory(proc.Id);
                item.ParentProcessId = parentId;
                if (parentId.HasValue)
                {
                    try { item.ParentProcessName = System.Diagnostics.Process.GetProcessById(parentId.Value).ProcessName; }
                    catch { /* Parent already exited */ }
                }

                // Parse Java agents, native agents, bootclasspath/addMods overrides, and @argfile contents from raw paths
                if (!string.IsNullOrEmpty(rawCmdLine))
                {
                    ParseJvmArguments(rawCmdLine, item.CurrentWorkingDirectory, item);
                    if (!item.IsGameProcess && item.ArgFilesReferenced.Count > 0)
                    {
                        item.IsGameProcess = MinecraftProcessClassifier.IsMinecraftProcess(item.ProcessName, item.RedactedCommandLine);
                    }
                }

                // If game process, extract java version if present
                if (item.IsGameProcess && !string.IsNullOrEmpty(item.ExecutablePath))
                {
                    item.JavaVersion = TryExtractJavaVersion(item.ExecutablePath);
                }

                // Inspect loaded modules, open handles, and bounded memory strings if requested
                if (inspectModules)
                {
                    if (item.HasAccessDenied)
                    {
                        item.ModuleEnumerationStatus = ModuleEnumerationStatus.AccessDenied;
                        item.ModuleEnumerationNote = "Process access restricted; module enumeration could not be attempted.";
                        item.MemoryStringScanNote = "AccessDenied";
                    }
                    else
                    {
                        item.LoadedModules = InspectModules(proc, item);
                        if (item.IsGameProcess)
                        {
                            ScanOpenFileHandles(proc, item);
                            ScanExternalHandlesTargetingGameProcess(item, wmiMeta);
                            ScanUnbackedThreads(proc, item);
                            if (item.ModuleEnumerationStatus != ModuleEnumerationStatus.AccessDenied)
                                ScanReflectiveInjections(proc, item, item.LoadedModules);
                            CheckOpenGlRenderHooks(proc, item);
                            CheckLoadedModulesForZeroedPeHeaders(proc, item);
                            item.HasActiveJvmAttachPipe = ScanJvmAttachPipes(proc.Id).Count > 0;
                            if (inspectMemoryStrings)
                            {
                                ScanProcessMemoryStrings(proc, item);
                                if (item.MemoryCheatStringHits.Count > 0)
                                    CrossCheckMemoryHitsAgainstLatestLogs(item);
                            }
                            else
                            {
                                item.MemoryStringScanNote = "Skipped by scan scope (--skip-string-scan).";
                            }
                        }
                    }
                }
                else
                {
                    item.ModuleEnumerationStatus = ModuleEnumerationStatus.NotAttempted;
                    item.ModuleEnumerationNote = "Module enumeration disabled by scan scope.";
                    item.MemoryStringScanNote = "Skipped (module/process inspection disabled).";
                }

                discovered.Add(item);
            }
            catch
            {
                // Process terminated or inaccessible
            }
        }

        return discovered;
    }

    private List<LoadedModuleInfo> InspectModules(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        var modules = new List<LoadedModuleInfo>();
        string procInstanceId = item.ProcessInstanceId ?? $"proc:local:{proc.Id}:0:unknown";

        try
        {
            var procModules = proc.Modules;
            foreach (ProcessModule mod in procModules)
            {
                try
                {
                    string path = mod.FileName;
                    string name = mod.ModuleName;

                    bool isSystem = path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ||
                                    path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase) ||
                                    path.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), StringComparison.OrdinalIgnoreCase);

                    string? jvmBinDir = !string.IsNullOrEmpty(item.ExecutablePath) ? Path.GetDirectoryName(item.ExecutablePath) : null;
                    bool isJavaRuntime = !string.IsNullOrEmpty(jvmBinDir) &&
                                         path.StartsWith(jvmBinDir, StringComparison.OrdinalIgnoreCase);

                    string tempPath = Path.GetTempPath().TrimEnd(Path.DirectorySeparatorChar);
                    bool isTemp = path.StartsWith(tempPath, StringComparison.OrdinalIgnoreCase) ||
                                  path.Contains(@"\AppData\Local\Temp\", StringComparison.OrdinalIgnoreCase);

                    ulong baseAddrRaw = 0;
                    string? baseAddressHex = null;
                    try { baseAddrRaw = (ulong)mod.BaseAddress.ToInt64(); baseAddressHex = "0x" + baseAddrRaw.ToString("x"); } catch { }

                    var modInfo = new LoadedModuleInfo
                    {
                        ModuleName = name,
                        FilePath = path,
                        BaseAddressHex = baseAddressHex,
                        BaseAddressRaw = baseAddrRaw,
                        ModuleMemorySize = mod.ModuleMemorySize,
                        CollectionTimeUtc = DateTimeOffset.UtcNow,
                        ModuleEnumerationStatus = ModuleEnumerationStatus.Complete,
                        IsStandardSystemModule = isSystem,
                        IsJavaRuntimeModule = isJavaRuntime,
                        IsSuspiciousLocation = isTemp
                    };

                    // Check digital signature and Authenticode trust if file exists
                    if (File.Exists(path))
                    {
                        var trust = AuthenticodeTrustValidator.VerifyFileTrust(path);
                        modInfo.IsSigned = trust.IsSigned;
                        modInfo.IsTrustedSignature = trust.IsTrusted;
                        modInfo.SignerSubject = trust.SignerSubject;
                        modInfo.TrustStatusExplanation = trust.StatusExplanation;

                        try
                        {
                            var fileInfo = new FileInfo(path);
                            modInfo.FileSizeBytes = fileInfo.Length;
                            modInfo.LastWriteTimeUtc = new DateTimeOffset(fileInfo.LastWriteTimeUtc, TimeSpan.Zero);
                        }
                        catch { /* Ignored */ }

                        // Perform strict Java native library extraction provenance check for temp / launcher instance natives
                        bool isInstanceNativesDir =
                            path.Contains(@"\bin\natives", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\natives\", StringComparison.OrdinalIgnoreCase);

                        bool isLauncherManagedNative =
                            path.Contains(@"\metadata\natives\", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\polyplus\natives\", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\.djl.ai\", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\onnxruntime-java", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\eos-natives-", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains(@"\eos-jni-shim-", StringComparison.OrdinalIgnoreCase);

                        if (isTemp || isInstanceNativesDir || isLauncherManagedNative)
                        {
                            var (isNativeLib, explanation) = CheckJavaNativeProvenance(path, name);
                            modInfo.IsRecognizedJavaNativeLibrary = isNativeLib;
                            modInfo.ProvenanceAssessment = explanation;
                        }
                        else if (isSystem || isJavaRuntime)
                        {
                            modInfo.ProvenanceAssessment = isJavaRuntime ? "Java runtime binary" : "Standard Windows system library";
                        }

                        // Inspect non-system, non-runtime, unsigned/user-dir DLLs inside javaw.exe for JNI/JVMTI/OpenGL cheat hooks
                        bool shouldInspectNativePe = item.IsGameProcess && !isSystem && !isJavaRuntime && !modInfo.IsTrustedSignature;
                        if (isTemp || shouldInspectNativePe)
                        {
                            modInfo.Sha256 = TryComputeFileSha256(path);
                        }

                        if (shouldInspectNativePe && !modInfo.IsRecognizedJavaNativeLibrary)
                        {
                            var pe = PeBinaryAnalyzer.AnalyzeFile(path);
                            if (pe.IsValidPe)
                            {
                                // Bare SetThreadContext (used by MinGW libwinpthread-1.dll & ImGui bindings) is NOT injection evidence alone.
                                // Require JNI/JVMTI attach imports OR >=2 real cross-process injection APIs (or WriteProcessMemory/CreateRemoteThread/VirtualAllocEx).
                                var strongInjectionApis = pe.InjectionImports
                                    .Where(api => !api.Equals("SetThreadContext", StringComparison.OrdinalIgnoreCase))
                                    .ToList();
                                bool hasInjectionPair = strongInjectionApis.Count >= 2 ||
                                    (strongInjectionApis.Any(a => a.Equals("WriteProcessMemory", StringComparison.OrdinalIgnoreCase) || a.Equals("NtWriteVirtualMemory", StringComparison.OrdinalIgnoreCase)) &&
                                     pe.InjectionImports.Count >= 2);

                                modInfo.JvmAttachOrHookImports.AddRange(pe.JvmAttachImports);
                                if (hasInjectionPair)
                                    modInfo.JvmAttachOrHookImports.AddRange(pe.InjectionImports);

                                modInfo.NativeHookStrings.AddRange(pe.NativeHookStrings);
                                modInfo.MatchedPeCheatStrings.AddRange(pe.MatchedCheatStrings);
                                if (modInfo.JvmAttachOrHookImports.Count > 0 || pe.NativeHookStrings.Count > 0 || pe.MatchedCheatStrings.Count > 0)
                                {
                                    modInfo.ProvenanceAssessment =
                                        $"Unsigned non-runtime DLL in Minecraft process contains native hook/JNI or cheat indicators: {string.Join(", ", modInfo.JvmAttachOrHookImports.Concat(pe.NativeHookStrings).Concat(pe.MatchedCheatStrings).Distinct())}.";
                                }
                            }
                        }
                    }

                    var modInstId = new ModuleInstanceId(procInstanceId, baseAddressHex ?? "0x0", modInfo.FileSizeBytes ?? 0, modInfo.Sha256);
                    modInfo.ModuleInstanceId = modInstId.ToString();

                    modules.Add(modInfo);
                }
                catch (Exception ex)
                {
                    // Individual module read error -> mark partial
                    item.ModuleEnumerationStatus = ModuleEnumerationStatus.Partial;
                    item.ModuleEnumerationNote = $"One or more modules could not be read: {ex.Message}";
                }
            }
        }
        catch (System.ComponentModel.Win32Exception winEx)
        {
            if (winEx.NativeErrorCode == 5) // ERROR_ACCESS_DENIED
            {
                item.ModuleEnumerationStatus = ModuleEnumerationStatus.AccessDenied;
                item.ModuleEnumerationNote = "Access denied: elevated permissions required to enumerate modules of this process.";
            }
            else if (winEx.NativeErrorCode == 299) // ERROR_PARTIAL_COPY (32-bit to 64-bit boundary)
            {
                item.ModuleEnumerationStatus = ModuleEnumerationStatus.UnsupportedArchitecture;
                item.ModuleEnumerationNote = "Cross-architecture module query restriction (32-bit / 64-bit boundary).";
            }
            else
            {
                item.ModuleEnumerationStatus = ModuleEnumerationStatus.AccessDenied;
                item.ModuleEnumerationNote = $"Win32 error {winEx.NativeErrorCode}: {winEx.Message}";
            }
        }
        catch (InvalidOperationException)
        {
            item.ModuleEnumerationStatus = ModuleEnumerationStatus.ProcessExited;
            item.ModuleEnumerationNote = "Process exited before module enumeration could complete.";
        }
        catch (Exception ex)
        {
            item.ModuleEnumerationStatus = ModuleEnumerationStatus.AccessDenied;
            item.ModuleEnumerationNote = $"Module enumeration failed: {ex.Message}";
        }

        // ScanReflectiveInjections runs after ScanUnbackedThreads inside ScanProcesses so RWX regions
        // can be corroborated against unbacked thread start addresses (Guardrail #3).
        return modules;
    }

    /// <summary>
    /// Distinguishes legitimate Java native library extraction (JNA, LWJGL, OpenAL)
    /// from suspicious DLL injection into javaw.exe without blanket whitelisting.
    /// Unsigned temporary DLLs exporting generic JNI entrypoints (JNI_OnLoad) without authentic
    /// publisher metadata are flagged as capability indicators, not legitimate Java native libraries.
    /// </summary>
    public static (bool IsLegitimateNative, string Assessment) CheckJavaNativeProvenance(string filePath, string fileName)
    {
        string cleanName = Path.GetFileName(fileName);
        bool matchesNamingPattern = JnaFileNameRegex.IsMatch(cleanName);

        if (!File.Exists(filePath))
        {
            if (matchesNamingPattern)
                return (true, $"Matches standard Java native library naming convention ({cleanName}), but file is unreadable on disk.");
            return (false, "Unsigned module mapped from temporary directory with no disk artifact.");
        }

        try
        {
            var versionInfo = FileVersionInfo.GetVersionInfo(filePath);
            string desc = versionInfo.FileDescription ?? string.Empty;
            string product = versionInfo.ProductName ?? string.Empty;
            string company = versionInfo.CompanyName ?? string.Empty;

            bool hasJnaMetadata = desc.Contains("Java(TM) Native Access", StringComparison.OrdinalIgnoreCase) ||
                                  desc.Contains("JNA", StringComparison.OrdinalIgnoreCase) ||
                                  product.Contains("JNA", StringComparison.OrdinalIgnoreCase) ||
                                  company.Contains("Timothy Wall", StringComparison.OrdinalIgnoreCase);

            bool hasLwjglMetadata = desc.Contains("LWJGL", StringComparison.OrdinalIgnoreCase) ||
                                    product.Contains("LWJGL", StringComparison.OrdinalIgnoreCase);

            bool hasOpenAlMetadata = desc.Contains("OpenAL", StringComparison.OrdinalIgnoreCase) ||
                                     product.Contains("OpenAL", StringComparison.OrdinalIgnoreCase);

            bool hasJinputMetadata = desc.Contains("JInput", StringComparison.OrdinalIgnoreCase) ||
                                     product.Contains("JInput", StringComparison.OrdinalIgnoreCase);

            bool hasGlfwMetadata = desc.Contains("GLFW", StringComparison.OrdinalIgnoreCase) ||
                                   product.Contains("GLFW", StringComparison.OrdinalIgnoreCase) ||
                                   company.Contains("GLFW", StringComparison.OrdinalIgnoreCase);

            if (hasJnaMetadata || hasLwjglMetadata || hasOpenAlMetadata || hasJinputMetadata || hasGlfwMetadata)
            {
                return (true, $"Verified legitimate Java native library extraction ({product} / {desc})");
            }

            var peResult = PeExportParser.ParseExports(filePath);

            // Inspect PE Export table for recognized JNA / LWJGL export symbols combined with naming pattern
            if (peResult.HasRecognizedJavaExports && matchesNamingPattern)
            {
                return (true, $"Pattern-matched Java native library ({cleanName}) with verified PE export symbol ({peResult.MatchedJavaSymbol})");
            }

            // Recognize extracted audio/compression/mod-runtime natives (VoiceChat, C2ME math, DJL/ONNX, EOS, shader compilers, MinGW runtimes)
            // ONLY if clean of JNI attach/injection/hook/cheat markers.
            // Deliberately excludes imgui-java*.dll so cheat JARs embedding ImGui still correlate & escalate!
            string lowerPath = filePath.ToLowerInvariant().Replace('/', '\\');
            bool isVoiceOrCompressionNative =
                KnownAudioOrCompressionNativeNames.Contains(cleanName) ||
                cleanName.StartsWith("zstd-jni", StringComparison.OrdinalIgnoreCase) ||
                cleanName.StartsWith("lz4-java", StringComparison.OrdinalIgnoreCase) ||
                cleanName.StartsWith("sqlite-", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Contains("c2me-opts-natives-", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("libwinpthread-1.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("libgcc_s_seh-1.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("libstdc++-6.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("tokenizers.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("onnxruntime.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("onnxruntime4j_jni.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("eos_jni.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("EOSSDK-Win64-Shipping.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("shaderc.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("spirv-cross.dll", StringComparison.OrdinalIgnoreCase) ||
                cleanName.Equals("plusrenderer_ffi.dll", StringComparison.OrdinalIgnoreCase) ||
                lowerPath.Contains(@"\metadata\natives\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\polyplus\natives\", StringComparison.Ordinal) ||
                lowerPath.Contains(@"\.djl.ai\tokenizers\", StringComparison.Ordinal);

            if (isVoiceOrCompressionNative && !cleanName.Contains("imgui", StringComparison.OrdinalIgnoreCase))
            {
                var pe = PeBinaryAnalyzer.AnalyzeFile(filePath);
                var strongInj = pe.InjectionImports
                    .Where(api => !api.Equals("SetThreadContext", StringComparison.OrdinalIgnoreCase))
                    .ToList();
                if (pe.IsValidPe &&
                    pe.JvmAttachImports.Count == 0 &&
                    strongInj.Count < 2 &&
                    pe.NativeHookStrings.Count == 0 &&
                    pe.MatchedCheatStrings.Count == 0)
                {
                    return (true, $"Recognized launcher/mod native runtime library ({cleanName}) with zero JNI attach or injection markers");
                }
                return (false, $"Native DLL '{cleanName}' failed security check: contains JNI attach, hook, injection, or cheat indicators.");
            }

            // Unsigned DLL in temp/natives exporting bare JNI_OnLoad without JNA/LWJGL JNI bindings
            // or authentic publisher metadata is a known native JVM attachment indicator
            if (peResult.HasJniOnLoad)
            {
                return (false, "Unsigned native DLL exporting bare JNI attachment entrypoint (JNI_OnLoad) without verified publisher or LWJGL/JNA metadata (potential injection artifact)");
            }

            if (matchesNamingPattern)
            {
                var peCheck = PeBinaryAnalyzer.AnalyzeFile(filePath);
                if (peCheck.IsValidPe &&
                    (peCheck.MatchedCheatStrings.Count > 0 || peCheck.JvmAttachImports.Count > 0 || peCheck.InjectionImports.Count > 0))
                {
                    return (false, $"Pattern-matched native filename '{cleanName}' contains cheat, JVM attach, or process-injection markers.");
                }
                // Has valid naming pattern and clean PE check
                return (true, $"Pattern-matched Java native library ({cleanName}); standard temp-extract directory");
            }
        }
        catch
        {
            if (matchesNamingPattern)
                return (true, $"Pattern-matched Java native library ({cleanName})");
        }

        // Suspicious: unsigned DLL in temp that is NOT a known Java native library
        return (false, "Unsigned DLL executing from temporary directory without Java native library provenance (potential injection artifact)");
    }

    private static Dictionary<int, (string? CommandLine, int? ParentProcessId, string? ExecutablePath)> TryGetAllProcessDetails()
    {
        var map = new Dictionary<int, (string?, int?, string?)>();
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var searcher = new ManagementObjectSearcher(
                    "SELECT ProcessId, ParentProcessId, CommandLine, ExecutablePath FROM Win32_Process");
                using var objects = searcher.Get();
                foreach (ManagementObject obj in objects)
                {
                    if (obj["ProcessId"] == null || !int.TryParse(obj["ProcessId"].ToString(), out int pid))
                        continue;

                    string? cmd = obj["CommandLine"]?.ToString();
                    string? exe = obj["ExecutablePath"]?.ToString();
                    int? parentId = null;
                    if (obj["ParentProcessId"] != null && int.TryParse(obj["ParentProcessId"].ToString(), out int ppid))
                        parentId = ppid;

                    map[pid] = (cmd, parentId, exe);
                }
            }
        }
        catch
        {
            // Fall back cleanly to per-process WMI / PEB query
        }
        return map;
    }

    private static (string? CommandLine, int? ParentProcessId) TryGetProcessDetails(int processId)
    {
        try
        {
            if (OperatingSystem.IsWindows())
            {
                using var searcher = new ManagementObjectSearcher(
                    $"SELECT CommandLine, ParentProcessId FROM Win32_Process WHERE ProcessId = {processId}");
                using var objects = searcher.Get();

                foreach (ManagementObject obj in objects)
                {
                    string? cmd = obj["CommandLine"]?.ToString();
                    int? parentId = null;
                    if (obj["ParentProcessId"] != null && int.TryParse(obj["ParentProcessId"].ToString(), out int pid))
                    {
                        parentId = pid;
                    }

                    return (cmd, parentId);
                }
            }
        }
        catch
        {
            // WMI access denied or not available
        }
        return (null, null);
    }

    private static string? TryGetArchitecture(System.Diagnostics.Process proc)
    {
        if (!OperatingSystem.IsWindows())
            return RuntimeInformation.ProcessArchitecture.ToString();

        try
        {
            if (!IsWow64Process(proc.Handle, out bool isWow64))
                return null;

            return isWow64 ? "X86" : Environment.Is64BitOperatingSystem ? "X64" : "X86";
        }
        catch
        {
            return null;
        }
    }

    private static string? TryExtractJavaVersion(string javaExePath)
    {
        try
        {
            var fileVersion = FileVersionInfo.GetVersionInfo(javaExePath);
            return fileVersion.ProductVersion ?? fileVersion.FileVersion;
        }
        catch
        {
            return null;
        }
    }

    private static string? TryComputeFileSha256(string filePath)
    {
        try
        {
            if (!File.Exists(filePath)) return null;
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sha = System.Security.Cryptography.SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(fs)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    #region Win32 PEB & Memory Structures & P/Invoke

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_BASIC_INFORMATION
    {
        public IntPtr ExitStatus;
        public IntPtr PebBaseAddress;
        public IntPtr AffinityMask;
        public IntPtr BasePriority;
        public UIntPtr UniqueProcessId;
        public IntPtr InheritedFromUniqueProcessId;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("ntdll.dll", SetLastError = true)]
    private static extern int NtQueryInformationProcess(
        IntPtr ProcessHandle,
        int ProcessInformationClass,
        ref PROCESS_BASIC_INFORMATION ProcessInformation,
        int ProcessInformationLength,
        out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int dwDesiredAccess, bool bInheritHandle, int dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, [Out] byte[] lpBuffer, int dwSize, out IntPtr lpNumberOfBytesRead);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr hProcess, out bool wow64Process);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, uint dwLength);

    private const int PROCESS_QUERY_INFORMATION = 0x0400;
    private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    private const int PROCESS_VM_READ = 0x0010;
    private const int PROCESS_DUP_HANDLE = 0x0040;
    private const uint MEM_COMMIT = 0x1000;
    private const uint MEM_PRIVATE = 0x20000;
    private const uint MEM_MAPPED = 0x40000;
    private const uint MEM_IMAGE = 0x1000000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern int GetProcessId(IntPtr Process);
    private const uint PAGE_READONLY = 0x02;
    private const uint PAGE_READWRITE = 0x04;
    private const uint PAGE_WRITECOPY = 0x08;
    private const uint PAGE_EXECUTE = 0x10;
    private const uint PAGE_EXECUTE_READ = 0x20;
    private const uint PAGE_EXECUTE_READWRITE = 0x40;
    private const uint PAGE_EXECUTE_WRITECOPY = 0x80;
    private const uint PAGE_GUARD = 0x100;

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(
        IntPtr ProcessHandle,
        int ProcessInformationClass,
        out IntPtr ProcessInformation,
        int ProcessInformationLength,
        out int ReturnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQuerySystemInformation(
        int SystemInformationClass,
        IntPtr SystemInformation,
        int SystemInformationLength,
        out int ReturnLength);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryObject(
        IntPtr Handle,
        int ObjectInformationClass,
        IntPtr ObjectInformation,
        int ObjectInformationLength,
        out int ReturnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(
        IntPtr hSourceProcessHandle,
        IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle,
        out IntPtr lpTargetHandle,
        uint dwDesiredAccess,
        bool bInheritHandle,
        uint dwOptions);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll")]
    private static extern uint GetFileType(IntPtr hFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandleW(
        IntPtr hFile,
        [Out] StringBuilder lpszFilePath,
        uint cchFilePath,
        uint dwFlags);

    [DllImport("psapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetMappedFileNameW(
        IntPtr hProcess,
        IntPtr lpv,
        [Out] StringBuilder lpFilename,
        uint nSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint dwFlags, uint th32ProcessID);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32First(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool Thread32Next(IntPtr hSnapshot, ref THREADENTRY32 lpte);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenThread(uint dwDesiredAccess, bool bInheritHandle, uint dwThreadId);

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationThread(
        IntPtr threadHandle,
        int threadInformationClass,
        out IntPtr threadInformation,
        int threadInformationLength,
        out int returnLength);

    [StructLayout(LayoutKind.Sequential)]
    private struct THREADENTRY32
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ThreadID;
        public uint th32OwnerProcessID;
        public int tpBasePri;
        public int tpDeltaPri;
        public uint dwFlags;
    }

    private const uint TH32CS_SNAPTHREAD = 0x00000004;
    private const uint THREAD_QUERY_LIMITED_INFORMATION = 0x0800;

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX
    {
        public IntPtr Object;
        public IntPtr UniqueProcessId;
        public IntPtr HandleValue;
        public uint GrantedAccess;
        public ushort CreatorBackTraceIndex;
        public ushort ObjectTypeIndex;
        public uint HandleAttributes;
        public uint Reserved;
    }

    private static void ParseJvmArguments(string initialCmdLine, string? workingDir, DiscoveredProcess item)
    {
        var sb = new StringBuilder(initialCmdLine);

        foreach (Match argMatch in ArgFileRegex.Matches(initialCmdLine))
        {
            if (item.ArgFilesReferenced.Count >= 3) break;
            string rawArgPath = !string.IsNullOrEmpty(argMatch.Groups[1].Value) ? argMatch.Groups[1].Value : argMatch.Groups[2].Value;
            if (string.IsNullOrWhiteSpace(rawArgPath)) continue;

            try
            {
                string resolved = rawArgPath.Trim();
                if (!Path.IsPathRooted(resolved) && !string.IsNullOrWhiteSpace(workingDir))
                    resolved = Path.Combine(workingDir, resolved);

                if (File.Exists(resolved))
                {
                    var fi = new FileInfo(resolved);
                    if (fi.Length <= 1024 * 1024)
                    {
                        item.ArgFilesReferenced.Add(resolved);
                        string argContent = File.ReadAllText(resolved);
                        sb.Append(' ').Append(argContent);
                    }
                }
            }
            catch { }
        }

        string effective = sb.ToString();
        if (item.ArgFilesReferenced.Count > 0)
        {
            item.RedactedCommandLine = CommandLineRedactor.Redact(effective);
        }

        foreach (Match m in JavaAgentRegex.Matches(effective))
        {
            string agentPath = !string.IsNullOrEmpty(m.Groups[1].Value) ? m.Groups[1].Value : m.Groups[2].Value;
            if (!string.IsNullOrWhiteSpace(agentPath) && !item.JavaAgents.Contains(agentPath.Trim(), StringComparer.OrdinalIgnoreCase))
                item.JavaAgents.Add(agentPath.Trim());
        }

        foreach (Match m in NativeAgentRegex.Matches(effective))
        {
            string val = m.Value.Trim();
            if (val.Contains("jdwp", StringComparison.OrdinalIgnoreCase) || val.Contains("Xrunjdwp", StringComparison.OrdinalIgnoreCase))
                item.HasDebugAgent = true;

            string agentTarget = !string.IsNullOrEmpty(m.Groups[1].Value) ? m.Groups[1].Value
                : !string.IsNullOrEmpty(m.Groups[2].Value) ? m.Groups[2].Value
                : val;
            if (!item.NativeAgents.Contains(agentTarget, StringComparer.OrdinalIgnoreCase))
                item.NativeAgents.Add(agentTarget);
        }

        foreach (Match m in BootClasspathRegex.Matches(effective))
        {
            string val = !string.IsNullOrEmpty(m.Groups[1].Value) ? m.Groups[1].Value
                : !string.IsNullOrEmpty(m.Groups[2].Value) ? m.Groups[2].Value
                : !string.IsNullOrEmpty(m.Groups[3].Value) ? m.Groups[3].Value
                : m.Groups[4].Value;
            if (!string.IsNullOrWhiteSpace(val) && !item.BootClasspathOverrides.Contains(val.Trim(), StringComparer.OrdinalIgnoreCase))
                item.BootClasspathOverrides.Add(val.Trim());
        }

        foreach (Match m in AdditionalModsRegex.Matches(effective))
        {
            string key = m.Groups[1].Value;
            string rawPaths = !string.IsNullOrEmpty(m.Groups[2].Value) ? m.Groups[2].Value : m.Groups[3].Value;
            foreach (var part in rawPaths.Split(new[] { ';', ',' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string entry = $"{key}={part}";
                if (!item.AdditionalModsPaths.Contains(entry, StringComparer.OrdinalIgnoreCase))
                    item.AdditionalModsPaths.Add(entry);
            }
        }

        if (effective.Contains("jdk.attach.allowAttachSelf=true", StringComparison.OrdinalIgnoreCase))
            item.AllowsSelfAttach = true;

        var gdMatch = GameDirRegex.Match(effective);
        if (gdMatch.Success)
        {
            string gd = (!string.IsNullOrEmpty(gdMatch.Groups[1].Value) ? gdMatch.Groups[1].Value : gdMatch.Groups[2].Value).Trim();
            if (!string.IsNullOrWhiteSpace(gd))
            {
                if (!Path.IsPathRooted(gd) && !string.IsNullOrWhiteSpace(workingDir))
                    gd = Path.Combine(workingDir, gd);
                item.GameDirectory = gd;
            }
        }

        var cjMatch = ClientJarRegex.Match(effective);
        if (cjMatch.Success)
        {
            string cj = (!string.IsNullOrEmpty(cjMatch.Groups[1].Value) ? cjMatch.Groups[1].Value : cjMatch.Groups[2].Value).Trim();
            if (!string.IsNullOrWhiteSpace(cj))
                item.ClientJarPath = cj;
        }

        // Infer game directory from natives path (<instance>/bin/natives-...) if --gameDir was absent
        if (string.IsNullOrWhiteSpace(item.GameDirectory))
        {
            var lpMatch = LibraryPathRegex.Match(effective);
            if (lpMatch.Success)
            {
                string lp = (!string.IsNullOrEmpty(lpMatch.Groups[1].Value) ? lpMatch.Groups[1].Value : lpMatch.Groups[2].Value).Trim();
                int idx = lp.IndexOf(@"\bin\natives", StringComparison.OrdinalIgnoreCase);
                if (idx > 0)
                    item.GameDirectory = lp[..idx];
            }
        }
    }

    public static string? TryGetProcessCommandLineFromPeb(int processId)
    {
        if (!OperatingSystem.IsWindows()) return null;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, processId);
        if (hProcess == IntPtr.Zero) return null;

        try
        {
            if (IsWow64Process(hProcess, out bool isWow64) && isWow64)
            {
                if (NtQueryInformationProcess(hProcess, 26, out IntPtr wow64Peb, IntPtr.Size, out _) != 0 || wow64Peb == IntPtr.Zero)
                    return null;
                byte[] pBuf32 = new byte[4];
                if (!ReadProcessMemory(hProcess, wow64Peb + 0x10, pBuf32, 4, out _)) return null;
                uint procParams32 = BitConverter.ToUInt32(pBuf32, 0);
                if (procParams32 == 0) return null;
                byte[] cmdHdr32 = new byte[8];
                if (!ReadProcessMemory(hProcess, (IntPtr)(procParams32 + 0x40), cmdHdr32, 8, out _)) return null;
                ushort len32 = BitConverter.ToUInt16(cmdHdr32, 0);
                uint buf32 = BitConverter.ToUInt32(cmdHdr32, 4);
                if (len32 == 0 || len32 > 32768 || buf32 == 0) return null;
                byte[] strBytes32 = new byte[len32];
                if (!ReadProcessMemory(hProcess, (IntPtr)buf32, strBytes32, len32, out _)) return null;
                return Encoding.Unicode.GetString(strBytes32).TrimEnd('\0', ' ');
            }

            var pbi = new PROCESS_BASIC_INFORMATION();
            if (NtQueryInformationProcess(hProcess, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0)
                return null;
            if (pbi.PebBaseAddress == IntPtr.Zero) return null;

            byte[] ptrBuf = new byte[8];
            if (!ReadProcessMemory(hProcess, pbi.PebBaseAddress + 0x20, ptrBuf, 8, out _)) return null;
            long procParams = BitConverter.ToInt64(ptrBuf, 0);
            if (procParams == 0) return null;

            byte[] cmdHeader = new byte[16];
            if (!ReadProcessMemory(hProcess, (IntPtr)(procParams + 0x70), cmdHeader, 16, out _)) return null;
            ushort length = BitConverter.ToUInt16(cmdHeader, 0);
            long bufferAddr = BitConverter.ToInt64(cmdHeader, 8);
            if (length == 0 || length > 32768 || bufferAddr == 0) return null;

            byte[] strBytes = new byte[length];
            if (!ReadProcessMemory(hProcess, (IntPtr)bufferAddr, strBytes, length, out _)) return null;
            return Encoding.Unicode.GetString(strBytes).TrimEnd('\0', ' ');
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Safely resolves the process working directory from the remote Process Environment Block (PEB).
    /// Supports both native 64-bit processes and 32-bit WoW64 processes without intrusive hooking.
    /// </summary>
    public static string? TryGetProcessCurrentDirectory(int processId)
    {
        if (!OperatingSystem.IsWindows()) return null;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, processId);
        if (hProcess == IntPtr.Zero) return null;

        try
        {
            if (IsWow64Process(hProcess, out bool isWow64) && isWow64)
            {
                if (NtQueryInformationProcess(hProcess, 26, out IntPtr wow64Peb, IntPtr.Size, out _) != 0 || wow64Peb == IntPtr.Zero)
                    return null;
                byte[] pBuf32 = new byte[4];
                if (!ReadProcessMemory(hProcess, wow64Peb + 0x10, pBuf32, 4, out _)) return null;
                uint procParams32 = BitConverter.ToUInt32(pBuf32, 0);
                if (procParams32 == 0) return null;
                byte[] curDir32 = new byte[8];
                if (!ReadProcessMemory(hProcess, (IntPtr)(procParams32 + 0x24), curDir32, 8, out _)) return null;
                ushort len32 = BitConverter.ToUInt16(curDir32, 0);
                uint buf32 = BitConverter.ToUInt32(curDir32, 4);
                if (len32 == 0 || len32 > 1024 || buf32 == 0) return null;
                byte[] strBytes32 = new byte[len32];
                if (!ReadProcessMemory(hProcess, (IntPtr)buf32, strBytes32, len32, out _)) return null;
                string raw32 = Encoding.Unicode.GetString(strBytes32).TrimEnd('\0', ' ', '\r', '\n');
                return !string.IsNullOrWhiteSpace(raw32) ? raw32 : null;
            }

            var pbi = new PROCESS_BASIC_INFORMATION();
            if (NtQueryInformationProcess(hProcess, 0, ref pbi, Marshal.SizeOf<PROCESS_BASIC_INFORMATION>(), out _) != 0)
            {
                return null;
            }

            IntPtr peb = pbi.PebBaseAddress;
            if (peb == IntPtr.Zero) return null;

            byte[] ptrBuf = new byte[8];
            if (!ReadProcessMemory(hProcess, peb + 0x20, ptrBuf, 8, out _) || BitConverter.ToInt64(ptrBuf, 0) == 0)
            {
                return null;
            }

            IntPtr procParams = (IntPtr)BitConverter.ToInt64(ptrBuf, 0);

            byte[] curDirHeader = new byte[16];
            if (!ReadProcessMemory(hProcess, procParams + 0x38, curDirHeader, 16, out _))
            {
                return null;
            }

            ushort length = BitConverter.ToUInt16(curDirHeader, 0);
            long bufferAddr = BitConverter.ToInt64(curDirHeader, 8);
            if (length == 0 || length > 1024 || bufferAddr == 0)
            {
                return null;
            }

            byte[] strBytes = new byte[length];
            if (!ReadProcessMemory(hProcess, (IntPtr)bufferAddr, strBytes, length, out _))
            {
                return null;
            }

            string rawPath = Encoding.Unicode.GetString(strBytes).TrimEnd('\0', ' ', '\r', '\n');
            return !string.IsNullOrWhiteSpace(rawPath) ? rawPath : null;
        }
        catch
        {
            return null;
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private static void ScanOpenFileHandles(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        if (!OperatingSystem.IsWindows()) return;

        var sw = Stopwatch.StartNew();
        IntPtr hProc = OpenProcess(PROCESS_DUP_HANDLE, false, proc.Id);
        if (hProc == IntPtr.Zero) return;

        int bufferSize = 1024 * 1024;
        IntPtr buffer = IntPtr.Zero;

        try
        {
            int status;
            for (int attempt = 0; attempt < 5; attempt++)
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                status = NtQuerySystemInformation(64 /* SystemExtendedHandleInformation */, buffer, bufferSize, out _);
                if (status == 0) break;

                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;

                if ((uint)status == 0xC0000004 && bufferSize <= 32 * 1024 * 1024)
                {
                    bufferSize *= 2;
                    continue;
                }
                return;
            }

            if (buffer == IntPtr.Zero) return;

            long count = IntPtr.Size == 8 ? Marshal.ReadInt64(buffer) : Marshal.ReadInt32(buffer);
            int entryOffset = IntPtr.Size == 8 ? 16 : 8;
            int entrySize = Marshal.SizeOf<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
            IntPtr selfProc = GetCurrentProcess();
            var pathBuf = new StringBuilder(520);
            int inspectedFileHandles = 0;
            IntPtr typeBuf = Marshal.AllocHGlobal(256);

            try
            {
                for (long i = 0; i < count && inspectedFileHandles < 1200 && sw.ElapsedMilliseconds < 1500; i++)
                {
                    var entry = Marshal.PtrToStructure<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(buffer + entryOffset + (int)(i * entrySize));
                    if (entry.UniqueProcessId.ToInt64() != proc.Id) continue;

                    if (!DuplicateHandle(hProc, entry.HandleValue, selfProc, out IntPtr dupHandle, 0, false, 0x00000002 /* DUPLICATE_SAME_ACCESS */))
                        continue;

                    try
                    {
                        if (NtQueryObject(dupHandle, 2 /* ObjectTypeInformation */, typeBuf, 256, out _) != 0)
                            continue;
                        ushort typeLen = (ushort)Marshal.ReadInt16(typeBuf);
                        IntPtr typeStrPtr = Marshal.ReadIntPtr(typeBuf, IntPtr.Size);
                        if (typeLen == 0 || typeStrPtr == IntPtr.Zero) continue;
                        string? typeName = Marshal.PtrToStringUni(typeStrPtr, Math.Min(typeLen / 2, 32));
                        if (!string.Equals(typeName, "File", StringComparison.OrdinalIgnoreCase)) continue;

                        if (GetFileType(dupHandle) != 1 /* FILE_TYPE_DISK */) continue;

                        pathBuf.Clear();
                        uint chars = GetFinalPathNameByHandleW(dupHandle, pathBuf, (uint)pathBuf.Capacity, 0);
                        if (chars == 0 || chars >= pathBuf.Capacity) continue;

                        string filePath = pathBuf.ToString();
                        if (filePath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                            filePath = @"\\" + filePath[8..];
                        else if (filePath.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
                            filePath = filePath[4..];

                        if ((filePath.EndsWith(".jar", StringComparison.OrdinalIgnoreCase) ||
                             filePath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                             filePath.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) &&
                            !filePath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) &&
                            !filePath.Contains(@"\.fabric\processedMods\", StringComparison.OrdinalIgnoreCase) &&
                            !filePath.Contains(@"\.fabric\remappedJars\", StringComparison.OrdinalIgnoreCase))
                        {
                            inspectedFileHandles++;
                            if (!item.OpenHandleJarPaths.Contains(filePath, StringComparer.OrdinalIgnoreCase))
                                item.OpenHandleJarPaths.Add(filePath);
                        }
                        else if (filePath.EndsWith("latest.log", StringComparison.OrdinalIgnoreCase) &&
                                 !item.OpenLogPaths.Contains(filePath, StringComparer.OrdinalIgnoreCase))
                        {
                            inspectedFileHandles++;
                            item.OpenLogPaths.Add(filePath);
                        }
                    }
                    finally
                    {
                        CloseHandle(dupHandle);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(typeBuf);
            }
        }
        catch
        {
            // Non-fatal bounded enumeration
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseHandle(hProc);
        }
    }

    private static void ScanProcessMemoryStrings(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        if (!OperatingSystem.IsWindows() || !item.IsGameProcess) return;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.Id);
        if (hProcess == IntPtr.Zero)
        {
            item.MemoryStringScanNote = "AccessDenied: unable to open target process with VM_READ.";
            return;
        }

        const long MaxTotalBytes = 256L * 1024 * 1024;
        const int MaxRegionBytes = 16 * 1024 * 1024;
        const int ChunkSize = 256 * 1024;
        const int OverlapSize = 128;

        // Collect address ranges of unsigned / non-runtime DLLs loaded into javaw.exe (MEM_IMAGE)
        var nonTrustedModuleRanges = item.LoadedModules
            .Where(m => m.BaseAddressRaw > 0 && m.ModuleMemorySize > 0 && !m.IsStandardSystemModule && !m.IsJavaRuntimeModule && !m.IsTrustedSignature)
            .Select(m => (Start: m.BaseAddressRaw, End: m.BaseAddressRaw + (ulong)m.ModuleMemorySize))
            .ToList();

        long totalScanned = 0;
        var sw = Stopwatch.StartNew();
        var seenIndicators = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            IntPtr currentAddr = IntPtr.Zero;
            uint mbiSize = (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            byte[] chunkBuf = new byte[ChunkSize];

            while (VirtualQueryEx(hProcess, currentAddr, out var mbi, mbiSize) != 0 &&
                   totalScanned < MaxTotalBytes &&
                   sw.ElapsedMilliseconds < 3500 &&
                   item.MemoryCheatStringHits.Count < 30)
            {
                ulong regionBase = (ulong)mbi.BaseAddress;
                long regionSize = (long)mbi.RegionSize;
                ulong nextAddr = regionBase + (ulong)regionSize;
                if (nextAddr <= regionBase) break;
                currentAddr = (IntPtr)nextAddr;

                bool readableProtect =
                    (mbi.Protect & PAGE_GUARD) == 0 &&
                    ((mbi.Protect & 0xFF) is PAGE_READONLY or PAGE_READWRITE or PAGE_WRITECOPY or PAGE_EXECUTE_READ or PAGE_EXECUTE_READWRITE or PAGE_EXECUTE_WRITECOPY);

                bool isTargetImage = mbi.Type == MEM_IMAGE &&
                    nonTrustedModuleRanges.Any(r => regionBase >= r.Start && regionBase < r.End);

                if (mbi.State != MEM_COMMIT ||
                    (mbi.Type != MEM_PRIVATE && mbi.Type != MEM_MAPPED && !isTargetImage) ||
                    !readableProtect ||
                    regionSize <= 0 ||
                    regionSize > MaxRegionBytes)
                {
                    continue;
                }

                long offset = 0;
                while (offset < regionSize && totalScanned < MaxTotalBytes && sw.ElapsedMilliseconds < 3500 && item.MemoryCheatStringHits.Count < 30)
                {
                    int toRead = (int)Math.Min(ChunkSize, regionSize - offset);
                    if (!ReadProcessMemory(hProcess, (IntPtr)(regionBase + (ulong)offset), chunkBuf, toRead, out IntPtr bytesReadPtr))
                        break;

                    int bytesRead = (int)(long)bytesReadPtr;
                    if (bytesRead <= 0) break;
                    totalScanned += bytesRead;

                    InspectMemoryChunkForCheatStrings(chunkBuf, bytesRead, regionBase + (ulong)offset, seenIndicators, item.MemoryCheatStringHits);
                    offset += Math.Max(1, bytesRead - OverlapSize);
                }
            }

            item.MemoryStringScanNote = $"Completed read-only bounded scan ({totalScanned / (1024.0 * 1024.0):F1} MB in {sw.ElapsedMilliseconds} ms).";
        }
        catch
        {
            item.MemoryStringScanNote = $"Partial read-only scan ({totalScanned / (1024.0 * 1024.0):F1} MB before target page change/exit).";
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private static void InspectMemoryChunkForCheatStrings(
        byte[] buffer,
        int length,
        ulong baseAddr,
        HashSet<string> seenIndicators,
        List<string> hits)
    {
        var ascii = new StringBuilder(64);
        for (int i = 0; i < length && hits.Count < 25; i++)
        {
            byte b = buffer[i];
            if (b >= 0x20 && b <= 0x7E)
            {
                ascii.Append((char)b);
                if (ascii.Length > 256) ascii.Remove(0, 128);
            }
            else if (ascii.Length >= 8)
            {
                string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(ascii.ToString());
                if (hit != null && seenIndicators.Add(hit))
                {
                    hits.Add($"Indicator '{hit}' near 0x{baseAddr + (ulong)(i - ascii.Length):X} [ASCII]");
                }
                ascii.Clear();
            }
            else
            {
                ascii.Clear();
            }
        }
        if (ascii.Length >= 8 && hits.Count < 25)
        {
            string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(ascii.ToString());
            if (hit != null && seenIndicators.Add(hit))
            {
                hits.Add($"Indicator '{hit}' near 0x{baseAddr + (ulong)(length - ascii.Length):X} [ASCII]");
            }
        }

        var wide = new StringBuilder(64);
        for (int i = 0; i + 1 < length && hits.Count < 25; i += 2)
        {
            byte lo = buffer[i];
            byte hi = buffer[i + 1];
            if (hi == 0 && lo >= 0x20 && lo <= 0x7E)
            {
                wide.Append((char)lo);
                if (wide.Length > 256) wide.Remove(0, 128);
            }
            else if (wide.Length >= 8)
            {
                string? hit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(wide.ToString());
                if (hit != null && seenIndicators.Add(hit))
                {
                    hits.Add($"Indicator '{hit}' near 0x{baseAddr + (ulong)(i - wide.Length * 2):X} [UTF-16LE]");
                }
                wide.Clear();
            }
            else
            {
                wide.Clear();
            }
        }
    }

    public static bool IsTrustedWindowsSystemOrDriverPath(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            return false;

        string normalized = filePath.Replace('/', '\\').Trim();
        if (normalized.StartsWith(@"\\?\", StringComparison.Ordinal))
            normalized = normalized[4..];

        // Reject relative traversal tricks before prefix checks
        if (normalized.Contains(@"\..\", StringComparison.Ordinal) ||
            normalized.EndsWith(@"\..", StringComparison.Ordinal))
            return false;

        string? winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrWhiteSpace(winDir))
        {
            string normWin = winDir.Replace('/', '\\').TrimEnd('\\');
            if (normalized.StartsWith(normWin + @"\System32\", StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(normWin + @"\SysWOW64\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        // Also recognize standard <Drive>:\Windows\System32\ (including DriverStore\FileRepository\) and SysWOW64\
        if (normalized.Length > 14 && char.IsLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\')
        {
            string tail = normalized[2..];
            if (tail.StartsWith(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) ||
                tail.StartsWith(@"\Windows\SysWOW64\", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Suppresses false-positive PEB-unlinked MEM_IMAGE alerts strictly for validly Authenticode-signed DLLs
    /// residing inside trusted Windows system/driver directories (e.g., System32, SysWOW64, DriverStore\FileRepository
    /// GPU drivers from Microsoft, NVIDIA, Intel, and AMD). Unsigned, invalid, or external DLLs are never suppressed.
    /// </summary>
    public static bool ShouldSuppressPebUnlinkedImage(
        string? imagePath,
        bool isAuthenticodeSignedAndTrusted,
        string? signerSubject = null)
    {
        if (!isAuthenticodeSignedAndTrusted)
            return false;

        if (!IsTrustedWindowsSystemOrDriverPath(imagePath))
            return false;

        // If a signer subject is absent on a DriverStore/System32 file, WinVerifyTrust catalog verification
        // still established trust via isAuthenticodeSignedAndTrusted == true.
        _ = signerSubject;
        return true;
    }

    /// <summary>
    /// Isolated, safe, read-only memory scan looking for unbacked executable regions containing an MZ header.
    /// Distinguishes reflective manual PE mapping from HotSpot JVM JIT code cache pages (which do not start with MZ).
    /// </summary>
    private static void ScanReflectiveInjections(System.Diagnostics.Process proc, DiscoveredProcess item, List<LoadedModuleInfo> modules)
    {
        if (!OperatingSystem.IsWindows() || !item.IsGameProcess) return;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.Id);
        if (hProcess == IntPtr.Zero) return;

        try
        {
            IntPtr currentAddr = IntPtr.Zero;
            uint mbiSize = (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            int injectionCount = 0;
            var sw = Stopwatch.StartNew();
            var loadedBases = new HashSet<ulong>(modules.Where(m => m.BaseAddressRaw > 0).Select(m => m.BaseAddressRaw));
            var loadedPaths = new HashSet<string>(
                modules.Where(m => !string.IsNullOrWhiteSpace(m.FilePath) && !m.FilePath.StartsWith("<", StringComparison.Ordinal))
                       .Select(m => m.FilePath),
                StringComparer.OrdinalIgnoreCase);
            var seenImageBases = new HashSet<ulong>();
            var mappedSb = new StringBuilder(512);
            var unbackedThreadAddrs = item.UnbackedThreads.Select(t => t.StartAddressRaw).ToList();

            while (VirtualQueryEx(hProcess, currentAddr, out var mbi, mbiSize) != 0 &&
                   sw.ElapsedMilliseconds < 2000 &&
                   (injectionCount < 10 || item.PebUnlinkedImagePaths.Count < 64))
            {
                ulong regionBase = (ulong)mbi.BaseAddress;
                long regionSize = (long)mbi.RegionSize;

                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_IMAGE && item.PebUnlinkedImagePaths.Count < 64)
                {
                    ulong allocBase = (ulong)mbi.AllocationBase;
                    if (allocBase > 0 && seenImageBases.Add(allocBase) && !loadedBases.Contains(allocBase))
                    {
                        mappedSb.Clear();
                        if (GetMappedFileNameW(hProcess, mbi.AllocationBase, mappedSb, (uint)mappedSb.Capacity) > 0)
                        {
                            string resolvedImg = LogsAndHistory.HistoricalEvidenceScanner.ResolveDevicePath(mappedSb.ToString().Trim());
                            if (resolvedImg.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) &&
                                !loadedPaths.Contains(resolvedImg) &&
                                !item.PebUnlinkedImagePaths.Contains(resolvedImg, StringComparer.OrdinalIgnoreCase))
                            {
                                bool suppressSignedSystem = false;
                                if (IsTrustedWindowsSystemOrDriverPath(resolvedImg) && File.Exists(resolvedImg))
                                {
                                    var trust = AuthenticodeTrustValidator.VerifyFileTrust(resolvedImg);
                                    suppressSignedSystem = ShouldSuppressPebUnlinkedImage(
                                        resolvedImg, trust.IsSigned && trust.IsTrusted, trust.SignerSubject);
                                }

                                if (!suppressSignedSystem)
                                    item.PebUnlinkedImagePaths.Add(resolvedImg);
                            }
                        }
                    }
                }

                // Guardrail #3: never flag bare private RWX regions (HotSpot JIT / JNA) without corroboration
                // by MZ header, manual-map/JNI/MinHook/ImGui/cheat markers (including adjacent private R/RW pages),
                // or an unbacked thread starting inside the region.
                if (mbi.State == MEM_COMMIT && mbi.Type == MEM_PRIVATE && injectionCount < 10)
                {
                    bool isExec = (mbi.Protect == PAGE_EXECUTE_READWRITE) ||
                                  (mbi.Protect == PAGE_EXECUTE_READ) ||
                                  (mbi.Protect == PAGE_EXECUTE);

                    if (isExec && regionSize >= 4096)
                    {
                        byte[] sample = new byte[64];
                        if (ReadProcessMemory(hProcess, mbi.BaseAddress, sample, sample.Length, out var bytesRead) && (long)bytesRead >= 2)
                        {
                            bool hasMz = sample[0] == 0x4D && sample[1] == 0x5A;
                            bool hasUnbackedThread = unbackedThreadAddrs.Any(a => a >= regionBase && a < regionBase + (ulong)regionSize);
                            string? erasedHeaderEvidence = null;

                            if (!hasMz && regionSize >= 16384 && regionSize <= 32 * 1024 * 1024)
                            {
                                erasedHeaderEvidence = ProbePrivateExecAndAdjacentRdata(hProcess, mbi.BaseAddress, regionSize);
                            }

                            if (hasMz || erasedHeaderEvidence != null || hasUnbackedThread)
                            {
                                injectionCount++;
                                string baseAddrHex = $"0x{regionBase:X}";
                                string reason = hasMz
                                    ? $"Unbacked private executable memory region ({regionSize / 1024} KB) containing PE DOS header (MZ). Known reflective DLL injection indicator."
                                    : erasedHeaderEvidence != null
                                        ? $"Unbacked private executable memory region ({regionSize / 1024} KB) corroborated by {erasedHeaderEvidence}. Potential header-stripped manual-mapped DLL."
                                        : $"Unbacked private executable memory region ({regionSize / 1024} KB) hosts an active unbacked thread start address.";

                                var modInfo = new LoadedModuleInfo
                                {
                                    ModuleName = hasMz ? $"[Manual Mapped PE: {baseAddrHex}]" : $"[Unbacked Hook Region: {baseAddrHex}]",
                                    FilePath = $"<VirtualMemory:{baseAddrHex}>",
                                    BaseAddressHex = baseAddrHex,
                                    BaseAddressRaw = regionBase,
                                    ModuleMemorySize = regionSize,
                                    FileSizeBytes = regionSize,
                                    CollectionTimeUtc = DateTimeOffset.UtcNow,
                                    ModuleEnumerationStatus = ModuleEnumerationStatus.Complete,
                                    IsStandardSystemModule = false,
                                    IsSuspiciousLocation = true,
                                    IsRecognizedJavaNativeLibrary = false,
                                    ProvenanceAssessment = reason
                                };

                                var modInstId = new ModuleInstanceId(item.ProcessInstanceId ?? $"proc:local:{proc.Id}", baseAddrHex, regionSize, "reflective-pe");
                                modInfo.ModuleInstanceId = modInstId.ToString();

                                modules.Add(modInfo);
                            }
                        }
                    }
                }

                ulong nextAddr = regionBase + (ulong)regionSize;
                if (nextAddr <= regionBase) break;
                currentAddr = (IntPtr)nextAddr;
            }
        }
        catch
        {
            // Suppress non-fatal memory inspection exceptions
        }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    private static string? ProbePrivateExecAndAdjacentRdata(IntPtr hProcess, IntPtr baseAddr, long regionSize)
    {
        string? hit = ProbeSingleMemoryRegionForManualMapMarkers(hProcess, baseAddr, regionSize);
        if (hit != null) return hit;

        // Check up to 2 adjacent committed MEM_PRIVATE R/RW pages (split .text RX + .rdata R/RW layout)
        uint mbiSize = (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
        ulong cursor = (ulong)baseAddr + (ulong)regionSize;
        for (int hop = 0; hop < 2; hop++)
        {
            if (VirtualQueryEx(hProcess, (IntPtr)cursor, out var nextMbi, mbiSize) == 0)
                break;
            long nextSize = (long)nextMbi.RegionSize;
            if (nextMbi.State != MEM_COMMIT || nextMbi.Type != MEM_PRIVATE || nextSize <= 0 || nextSize > 16 * 1024 * 1024)
                break;

            bool isReadableData = (nextMbi.Protect & PAGE_GUARD) == 0 &&
                                  ((nextMbi.Protect & 0xFF) is PAGE_READONLY or PAGE_READWRITE or PAGE_WRITECOPY);
            if (isReadableData)
            {
                string? adjHit = ProbeSingleMemoryRegionForManualMapMarkers(hProcess, nextMbi.BaseAddress, nextSize);
                if (adjHit != null)
                    return $"{adjHit} (adjacent private .rdata region)";
            }

            ulong nextCursor = (ulong)nextMbi.BaseAddress + (ulong)nextSize;
            if (nextCursor <= cursor) break;
            cursor = nextCursor;
        }
        return null;
    }

    private static string? ProbeSingleMemoryRegionForManualMapMarkers(IntPtr hProcess, IntPtr regionAddr, long regionSize)
    {
        int probeLen = (int)Math.Min(256 * 1024, regionSize);
        byte[] probe = new byte[probeLen];
        if (!ReadProcessMemory(hProcess, regionAddr, probe, probeLen, out var readPtr) || (long)readPtr < 1024)
            return null;

        string asciiText = Encoding.ASCII.GetString(probe, 0, (int)(long)readPtr);
        bool hasJniHook = asciiText.Contains("JNI_GetCreatedJavaVMs", StringComparison.Ordinal) ||
                          asciiText.Contains("RetransformClasses", StringComparison.Ordinal) ||
                          asciiText.Contains("RedefineClasses", StringComparison.Ordinal) ||
                          asciiText.Contains("MH_CreateHook", StringComparison.Ordinal) ||
                          asciiText.Contains("imgui", StringComparison.OrdinalIgnoreCase);

        string? cheatTok = CheatDetectionDatabase.HighSpecificityMemoryIndicators.FirstOrDefault(tok =>
            asciiText.Contains(tok, StringComparison.OrdinalIgnoreCase));

        if (cheatTok != null)
            return $"cheat token '{cheatTok}'";
        if (hasJniHook)
            return "native JNI/JVMTI/MinHook/ImGui markers";
        return null;
    }

    private static void ScanExternalHandlesTargetingGameProcess(
        DiscoveredProcess gameProc,
        Dictionary<int, (string? CommandLine, int? ParentProcessId, string? ExecutablePath)> wmiMeta)
    {
        if (!OperatingSystem.IsWindows() || !gameProc.IsGameProcess)
            return;

        IntPtr hSelfTarget = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, gameProc.ProcessId);
        if (hSelfTarget == IntPtr.Zero)
            return;

        int bufferSize = 1024 * 1024;
        IntPtr buffer = IntPtr.Zero;
        IntPtr typeBuf = Marshal.AllocHGlobal(256);

        try
        {
            if (NtQueryObject(hSelfTarget, 2 /* ObjectTypeInformation */, typeBuf, 256, out _) != 0)
                return;

            for (int attempt = 0; attempt < 5; attempt++)
            {
                buffer = Marshal.AllocHGlobal(bufferSize);
                int status = NtQuerySystemInformation(64 /* SystemExtendedHandleInformation */, buffer, bufferSize, out _);
                if (status == 0) break;

                Marshal.FreeHGlobal(buffer);
                buffer = IntPtr.Zero;
                if ((uint)status == 0xC0000004 && bufferSize <= 32 * 1024 * 1024)
                {
                    bufferSize *= 2;
                    continue;
                }
                return;
            }

            if (buffer == IntPtr.Zero) return;

            long count = IntPtr.Size == 8 ? Marshal.ReadInt64(buffer) : Marshal.ReadInt32(buffer);
            int entryOffset = IntPtr.Size == 8 ? 16 : 8;
            int entrySize = Marshal.SizeOf<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>();
            int selfPid = Environment.ProcessId;
            IntPtr selfProc = GetCurrentProcess();

            // Determine exact kernel ObjectTypeIndex for Process objects from our own handle to gameProc
            ushort? processTypeIndex = null;
            for (long i = 0; i < count; i++)
            {
                var e = Marshal.PtrToStructure<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(buffer + entryOffset + (int)(i * entrySize));
                if (e.UniqueProcessId.ToInt64() == selfPid && e.HandleValue == hSelfTarget)
                {
                    processTypeIndex = e.ObjectTypeIndex;
                    break;
                }
            }
            if (!processTypeIndex.HasValue) return;

            var sw = Stopwatch.StartNew();
            var skipNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
            {
                "svchost", "csrss", "lsass", "services", "wininit", "dwm", "explorer", "SearchHost",
                "RuntimeBroker", "conhost", "MsMpEng", "SecurityHealthService", "audiodg",
                "Discord", "obs64", "Medal", "nvcontainer", "amdrsserv", "sklauncher", "javaw", "java"
            };
            var sourceProcHandles = new Dictionary<int, IntPtr>();
            var recordedPids = new HashSet<int>();

            try
            {
                for (long i = 0; i < count && sw.ElapsedMilliseconds < 900 && gameProc.ExternalHandleAccessors.Count < 15; i++)
                {
                    var entry = Marshal.PtrToStructure<SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX>(buffer + entryOffset + (int)(i * entrySize));
                    if (entry.ObjectTypeIndex != processTypeIndex.Value) continue;

                    int sourcePid = (int)entry.UniqueProcessId.ToInt64();
                    if (sourcePid <= 4 || sourcePid == selfPid || sourcePid == gameProc.ProcessId || recordedPids.Contains(sourcePid))
                        continue;

                    // Focus on VM Read/Write/Operation/CreateThread rights (external cheats/injectors)
                    bool hasRead = (entry.GrantedAccess & 0x0010) != 0;
                    bool hasWriteOrThread = (entry.GrantedAccess & 0x002A) != 0; // VM_WRITE (0x20) | VM_OPERATION (0x08) | CREATE_THREAD (0x02)
                    if (!hasRead && !hasWriteOrThread) continue;

                    if (!sourceProcHandles.TryGetValue(sourcePid, out IntPtr hSource))
                    {
                        hSource = OpenProcess(PROCESS_DUP_HANDLE | PROCESS_QUERY_LIMITED_INFORMATION, false, sourcePid);
                        sourceProcHandles[sourcePid] = hSource;
                    }
                    if (hSource == IntPtr.Zero) continue;

                    if (!DuplicateHandle(hSource, entry.HandleValue, selfProc, out IntPtr dupHandle, PROCESS_QUERY_LIMITED_INFORMATION, false, 0))
                        continue;

                    try
                    {
                        int targetPid = GetProcessId(dupHandle);
                        if (targetPid != gameProc.ProcessId) continue;

                        recordedPids.Add(sourcePid);
                        wmiMeta.TryGetValue(sourcePid, out var srcMeta);
                        string? srcPath = srcMeta.ExecutablePath;
                        string srcName = !string.IsNullOrWhiteSpace(srcPath) ? Path.GetFileNameWithoutExtension(srcPath) : $"pid_{sourcePid}";
                        if (skipNames.Contains(srcName)) continue;

                        if (string.IsNullOrWhiteSpace(srcPath))
                        {
                            try { srcPath = System.Diagnostics.Process.GetProcessById(sourcePid).MainModule?.FileName; } catch { }
                        }

                        bool isTrusted = false;
                        string? srcSha = null;
                        if (!string.IsNullOrWhiteSpace(srcPath) && File.Exists(srcPath))
                        {
                            var trust = AuthenticodeTrustValidator.VerifyFileTrust(srcPath);
                            isTrusted = trust.IsTrusted;
                            if (isTrusted && (srcPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase) ||
                                              srcPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), StringComparison.OrdinalIgnoreCase)))
                            {
                                continue;
                            }
                            srcSha = TryComputeFileSha256(srcPath);
                        }

                        gameProc.ExternalHandleAccessors.Add(new ExternalProcessHandleAccess(
                            sourcePid,
                            srcName,
                            srcPath,
                            srcSha,
                            isTrusted,
                            entry.GrantedAccess,
                            hasWriteOrThread));
                    }
                    finally
                    {
                        CloseHandle(dupHandle);
                    }
                }
            }
            finally
            {
                foreach (var h in sourceProcHandles.Values)
                    if (h != IntPtr.Zero) CloseHandle(h);
            }
        }
        catch { /* Non-fatal */ }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            Marshal.FreeHGlobal(typeBuf);
            CloseHandle(hSelfTarget);
        }
    }

    /// <summary>
    /// Enumerates threads inside the game process and flags threads whose Win32 start address
    /// originates from unbacked private executable memory (manual-mapped thread or shellcode).
    /// </summary>
    private static void ScanUnbackedThreads(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        if (!OperatingSystem.IsWindows() || !item.IsGameProcess) return;

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.Id);
        if (hProcess == IntPtr.Zero) return;

        IntPtr hSnap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if (hSnap == IntPtr.Zero || hSnap == new IntPtr(-1))
        {
            CloseHandle(hProcess);
            return;
        }

        try
        {
            var te = new THREADENTRY32 { dwSize = (uint)Marshal.SizeOf<THREADENTRY32>() };
            if (!Thread32First(hSnap, ref te)) return;

            uint mbiSize = (uint)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            uint targetPid = (uint)proc.Id;
            var seenPages = new HashSet<ulong>();

            do
            {
                if (te.th32OwnerProcessID != targetPid) continue;
                if (item.UnbackedThreads.Count >= 10) break;

                IntPtr hThread = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, te.th32ThreadID);
                if (hThread == IntPtr.Zero) continue;

                try
                {
                    if (NtQueryInformationThread(hThread, 9 /* ThreadQuerySetWin32StartAddress */, out IntPtr startAddr, IntPtr.Size, out _) != 0 ||
                        startAddr == IntPtr.Zero)
                    {
                        continue;
                    }

                    ulong addrRaw = (ulong)startAddr;
                    bool inLoadedModule = item.LoadedModules.Any(m =>
                        !m.FilePath.StartsWith("<", StringComparison.Ordinal) &&
                        m.BaseAddressRaw > 0 &&
                        m.ModuleMemorySize > 0 &&
                        addrRaw >= m.BaseAddressRaw &&
                        addrRaw < m.BaseAddressRaw + (ulong)m.ModuleMemorySize);

                    if (inLoadedModule) continue;

                    if (VirtualQueryEx(hProcess, startAddr, out var mbi, mbiSize) == 0) continue;
                    bool isPrivateExec = mbi.State == MEM_COMMIT &&
                                         mbi.Type == MEM_PRIVATE &&
                                         (mbi.Protect == PAGE_EXECUTE || mbi.Protect == PAGE_EXECUTE_READ || mbi.Protect == PAGE_EXECUTE_READWRITE || mbi.Protect == PAGE_EXECUTE_WRITECOPY);
                    if (!isPrivateExec) continue;

                    ulong allocBase = (ulong)mbi.AllocationBase;
                    if (!seenPages.Add(allocBase)) continue;

                    string? cheatHit = null;
                    int probeSize = (int)Math.Min(16384L, (long)mbi.RegionSize);
                    if (probeSize >= 128)
                    {
                        byte[] probe = new byte[probeSize];
                        if (ReadProcessMemory(hProcess, mbi.AllocationBase, probe, probeSize, out IntPtr readPtr) && (long)readPtr > 32)
                        {
                            string ascii = Encoding.ASCII.GetString(probe, 0, (int)(long)readPtr);
                            cheatHit = CheatDetectionDatabase.MatchHighSpecificityMemoryIndicator(ascii);
                        }
                    }

                    item.UnbackedThreads.Add(new UnbackedThreadObservation(
                        (int)te.th32ThreadID,
                        addrRaw,
                        $"0x{addrRaw:X}",
                        mbi.Protect,
                        mbi.Type,
                        (long)mbi.RegionSize,
                        cheatHit));
                }
                finally
                {
                    CloseHandle(hThread);
                }
            }
            while (Thread32Next(hSnap, ref te));
        }
        catch { }
        finally
        {
            CloseHandle(hSnap);
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Compares live opengl32.dll!wglSwapBuffers prologue bytes inside javaw.exe against on-disk bytes
    /// to detect inline JMP/detour hooks installed by ImGui/ESP overlays or unsigned modules.
    /// </summary>
    private static void CheckOpenGlRenderHooks(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        if (!OperatingSystem.IsWindows() || !item.IsGameProcess) return;

        var openGl = item.LoadedModules.FirstOrDefault(m =>
            m.ModuleName.Equals("opengl32.dll", StringComparison.OrdinalIgnoreCase) &&
            m.BaseAddressRaw > 0 &&
            File.Exists(m.FilePath));
        if (openGl == null) return;

        if (!PeExportParser.TryGetExportLocation(openGl.FilePath, "wglSwapBuffers", out uint funcRva, out long fileOffset))
            return;

        byte[] diskPrologue = new byte[16];
        try
        {
            using var fs = new FileStream(openGl.FilePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Position = fileOffset;
            if (fs.Read(diskPrologue, 0, diskPrologue.Length) < 8) return;
        }
        catch { return; }

        IntPtr hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, false, proc.Id);
        if (hProcess == IntPtr.Zero) return;

        try
        {
            ulong remoteFuncAddr = openGl.BaseAddressRaw + funcRva;
            byte[] livePrologue = new byte[16];
            if (!ReadProcessMemory(hProcess, (IntPtr)remoteFuncAddr, livePrologue, livePrologue.Length, out IntPtr bytesRead) ||
                (long)bytesRead < 8)
            {
                return;
            }

            if (livePrologue.AsSpan(0, 6).SequenceEqual(diskPrologue.AsSpan(0, 6)))
                return;

            string? hookKind = null;
            ulong targetAddr = 0;

            if (livePrologue[0] == 0xE9)
            {
                hookKind = "Inline E9 JMP Detour";
                targetAddr = (ulong)((long)remoteFuncAddr + 5 + BitConverter.ToInt32(livePrologue, 1));
            }
            else if (livePrologue[0] == 0xFF && livePrologue[1] == 0x25)
            {
                hookKind = "Indirect FF 25 JMP Detour";
                ulong ptrSlot = (ulong)((long)remoteFuncAddr + 6 + BitConverter.ToInt32(livePrologue, 2));
                byte[] ptrBuf = new byte[8];
                if (ReadProcessMemory(hProcess, (IntPtr)ptrSlot, ptrBuf, 8, out _))
                    targetAddr = BitConverter.ToUInt64(ptrBuf, 0);
            }
            else if (livePrologue[0] == 0x48 && livePrologue[1] == 0xB8 && livePrologue[10] == 0xFF && livePrologue[11] == 0xE0)
            {
                hookKind = "64-bit MOV RAX; JMP RAX Detour";
                targetAddr = BitConverter.ToUInt64(livePrologue, 2);
            }
            else if (livePrologue[0] == 0x49 && livePrologue[1] == 0xBB && livePrologue[10] == 0x41 && livePrologue[11] == 0xFF && livePrologue[12] == 0xE3)
            {
                hookKind = "64-bit MOV R11; JMP R11 Detour";
                targetAddr = BitConverter.ToUInt64(livePrologue, 2);
            }
            else if (livePrologue[0] == 0xEB)
            {
                hookKind = "Short EB Hotpatch Detour";
                sbyte rel8 = (sbyte)livePrologue[1];
                targetAddr = (ulong)((long)remoteFuncAddr + 2 + rel8);
            }
            else if (livePrologue[0] == 0x48 && livePrologue[1] == 0xFF && livePrologue[2] == 0x25)
            {
                hookKind = "Indirect REX FF 25 JMP Detour";
                ulong ptrSlot = (ulong)((long)remoteFuncAddr + 7 + BitConverter.ToInt32(livePrologue, 3));
                byte[] ptrBuf = new byte[8];
                if (ReadProcessMemory(hProcess, (IntPtr)ptrSlot, ptrBuf, 8, out _))
                    targetAddr = BitConverter.ToUInt64(ptrBuf, 0);
            }
            else
            {
                // Ignore harmless non-detour differences cleanly to avoid false positives
                return;
            }

            LoadedModuleInfo? targetMod = targetAddr > 0
                ? item.LoadedModules.FirstOrDefault(m =>
                    !m.FilePath.StartsWith("<", StringComparison.Ordinal) &&
                    m.BaseAddressRaw > 0 &&
                    m.ModuleMemorySize > 0 &&
                    targetAddr >= m.BaseAddressRaw &&
                    targetAddr < m.BaseAddressRaw + (ulong)m.ModuleMemorySize)
                : null;

            bool isTrustedOverlay = targetMod != null && (targetMod.IsTrustedSignature || targetMod.IsStandardSystemModule);
            item.RenderHooks.Add(new RenderHookObservation(
                "opengl32.dll!wglSwapBuffers",
                hookKind,
                Convert.ToHexString(livePrologue),
                targetAddr > 0 ? $"0x{targetAddr:X}" : null,
                targetMod?.ModuleName ?? (targetAddr > 0 ? "<Unbacked / Unknown Memory>" : null),
                targetMod?.FilePath,
                isTrustedOverlay,
                targetMod?.SignerSubject));
        }
        catch { }
        finally
        {
            CloseHandle(hProcess);
        }
    }

    /// <summary>
    /// Detects active HotSpot JVM AttachListener pipes (\\.\pipe\javatool* or java_pid<pid>),
    /// indicating dynamic runtime agent attachment (e.g., VirtualMachine.attach / JVMTI injection).
    /// </summary>
    public static List<string> ScanJvmAttachPipes(int? targetPid = null)
    {
        var matches = new List<string>();
        if (!OperatingSystem.IsWindows()) return matches;

        try
        {
            foreach (string pipe in Directory.GetFiles(@"\\.\pipe\"))
            {
                string name = Path.GetFileName(pipe);
                if (name.StartsWith("javatool", StringComparison.OrdinalIgnoreCase) ||
                    (targetPid.HasValue && name.Equals($"java_pid{targetPid.Value}", StringComparison.OrdinalIgnoreCase)))
                {
                    matches.Add(pipe);
                }
            }
        }
        catch { }

        return matches;
    }

    /// <summary>
    /// Read-only check verifying non-system loaded module bases in Minecraft have not had their
    /// 64-byte DOS PE header wiped to all 0x00 bytes (anti-dump stealth technique).
    /// </summary>
    private static void CheckLoadedModulesForZeroedPeHeaders(System.Diagnostics.Process proc, DiscoveredProcess item)
    {
        if (!OperatingSystem.IsWindows() || item.LoadedModules.Count == 0) return;

        IntPtr hProc = OpenProcess(0x0400 | 0x0010, false, proc.Id);
        if (hProc == IntPtr.Zero) return;

        try
        {
            byte[] hdr = new byte[64];
            foreach (var mod in item.LoadedModules)
            {
                if (mod.IsStandardSystemModule || mod.BaseAddressRaw == 0 || mod.FilePath.StartsWith("<VirtualMemory:", StringComparison.Ordinal))
                    continue;

                if (ReadProcessMemory(hProc, new IntPtr(unchecked((long)mod.BaseAddressRaw)), hdr, hdr.Length, out IntPtr read) && (long)read == 64)
                {
                    bool allZero = true;
                    for (int i = 0; i < 64; i++)
                    {
                        if (hdr[i] != 0)
                        {
                            allZero = false;
                            break;
                        }
                    }

                    if (allZero && !item.ZeroedPeHeaderModules.Contains(mod.FilePath))
                    {
                        item.ZeroedPeHeaderModules.Add(mod.FilePath);
                    }
                }
            }
        }
        catch { }
        finally
        {
            CloseHandle(hProc);
        }
    }

    /// <summary>
    /// Enumerates active Windows named pipes (\\.\pipe\) read-only and matches known cheat/injector pipe tokens.
    /// </summary>
    public static List<string> ScanSuspiciousNamedPipes()
    {
        var matches = new List<string>();
        if (!OperatingSystem.IsWindows()) return matches;

        try
        {
            foreach (string pipe in Directory.GetFiles(@"\\.\pipe\"))
            {
                string lower = pipe.ToLowerInvariant();
                foreach (var token in CheatDetectionDatabase.KnownCheatNamedPipeTokens)
                {
                    if (lower.Contains(token, StringComparison.Ordinal))
                    {
                        matches.Add(pipe);
                        break;
                    }
                }
            }
        }
        catch { }

        return matches;
    }

    /// <summary>
    /// Cross-checks extracted memory indicator hits against active/open latest.log files to flag chat/nickname false positives.
    /// </summary>
    public static void CrossCheckMemoryHitsAgainstLatestLogs(DiscoveredProcess item, IEnumerable<string>? additionalLogPaths = null)
    {
        if (item.MemoryCheatStringHits.Count == 0) return;

        var logCandidates = new HashSet<string>(item.OpenLogPaths, StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(item.CurrentWorkingDirectory))
        {
            logCandidates.Add(Path.Combine(item.CurrentWorkingDirectory, "logs", "latest.log"));
        }
        if (additionalLogPaths != null)
        {
            foreach (var p in additionalLogPaths)
                if (!string.IsNullOrWhiteSpace(p)) logCandidates.Add(p);
        }

        // Extract plain indicator tokens from hit labels like "Indicator 'killaura' near 0x... [ASCII]"
        var tokens = new List<string>();
        foreach (var hit in item.MemoryCheatStringHits)
        {
            int q1 = hit.IndexOf('\'');
            int q2 = q1 >= 0 ? hit.IndexOf('\'', q1 + 1) : -1;
            if (q1 >= 0 && q2 > q1 + 1)
                tokens.Add(hit[(q1 + 1)..q2]);
        }
        if (tokens.Count == 0) return;

        foreach (var logPath in logCandidates)
        {
            try
            {
                if (!File.Exists(logPath)) continue;
                using var fs = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (fs.Length > 512 * 1024) fs.Seek(-512 * 1024, SeekOrigin.End);
                using var sr = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);

                string? line;
                while ((line = sr.ReadLine()) != null)
                {
                    bool isChatOrPlayerContext =
                        line.Contains("[CHAT]", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("joined the game", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("left the game", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("UUID of player", StringComparison.OrdinalIgnoreCase) ||
                        line.Contains("<");
                    if (!isChatOrPlayerContext) continue;

                    string foldedLine = CheatDetectionDatabase.NormalizeUnicodeEvasion(line);
                    foreach (var tok in tokens)
                    {
                        if (foldedLine.Contains(tok, StringComparison.OrdinalIgnoreCase) &&
                            !item.ChatFilteredMemoryHits.Contains(tok, StringComparer.OrdinalIgnoreCase))
                        {
                            item.ChatFilteredMemoryHits.Add(tok);
                        }
                    }
                }
            }
            catch { }
        }
    }

    #endregion
}
