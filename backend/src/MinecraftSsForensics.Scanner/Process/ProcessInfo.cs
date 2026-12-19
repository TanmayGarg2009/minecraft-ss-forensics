using System;
using System.Collections.Generic;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Process;

public class DiscoveredProcess
{
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string? ExecutablePath { get; set; }
    public string? ImageSha256 { get; set; }
    public string? ProcessInstanceId { get; set; }
    public int? ParentProcessId { get; set; }
    public string? ParentProcessName { get; set; }
    public DateTime? StartTime { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public bool HasStartTime => StartTime.HasValue;
    public string? RedactedCommandLine { get; set; }
    public string? CurrentWorkingDirectory { get; set; }
    public string? GameDirectory { get; set; }
    public string? ClientJarPath { get; set; }
    public string? JavaVersion { get; set; }
    public string? Architecture { get; set; }
    public bool IsGameProcess { get; set; }
    public bool IsLauncherProcess { get; set; }
    public bool IsCheatProcess { get; set; }
    public string? MatchedCheatName { get; set; }
    public bool IsMacroScriptProcess { get; set; }
    public string? MatchedMacroDetails { get; set; }
    public List<string> JavaAgents { get; set; } = new();
    public List<string> NativeAgents { get; set; } = new();
    public List<string> BootClasspathOverrides { get; set; } = new();
    public List<string> AdditionalModsPaths { get; set; } = new();
    public List<string> ArgFilesReferenced { get; set; } = new();
    public List<string> AdditionalClasspathJars { get; set; } = new();
    public bool AllowsSelfAttach { get; set; }
    public bool HasDebugAgent { get; set; }
    public List<string> OpenHandleJarPaths { get; set; } = new();
    public List<string> OpenLogPaths { get; set; } = new();
    public List<string> MemoryCheatStringHits { get; set; } = new();
    public List<string> ChatFilteredMemoryHits { get; set; } = new();
    public string? MemoryStringScanNote { get; set; }
    public List<ExternalProcessHandleAccess> ExternalHandleAccessors { get; set; } = new();
    public List<UnbackedThreadObservation> UnbackedThreads { get; set; } = new();
    public List<RenderHookObservation> RenderHooks { get; set; } = new();
    public List<string> PebUnlinkedImagePaths { get; set; } = new();
    public List<string> ZeroedPeHeaderModules { get; set; } = new();
    public bool HasActiveJvmAttachPipe { get; set; }
    public List<LoadedModuleInfo> LoadedModules { get; set; } = new();
    public bool HasAccessDenied { get; set; }
    public string? AccessLimitationNote { get; set; }
    public ModuleEnumerationStatus ModuleEnumerationStatus { get; set; } = ModuleEnumerationStatus.Complete;
    public string? ModuleEnumerationNote { get; set; }
    public string? AmbiguityReason { get; set; }
}

public record ExternalProcessHandleAccess(
    int SourcePid,
    string SourceName,
    string? SourcePath,
    string? SourceSha256,
    bool SourceIsTrusted,
    uint GrantedAccessMask,
    bool HasVmWriteOrThreadRights);

public record UnbackedThreadObservation(
    int ThreadId,
    ulong StartAddressRaw,
    string StartAddressHex,
    uint AllocationProtect,
    uint MemoryType,
    long RegionSizeBytes,
    string? CheatStringHit);

public record RenderHookObservation(
    string FunctionName,
    string HookKind,
    string PrologueHex,
    string? TargetAddressHex,
    string? TargetModuleName,
    string? TargetModulePath,
    bool TargetIsTrustedOverlay,
    string? TargetSignerSubject);

public class LoadedModuleInfo
{
    public string ModuleName { get; set; } = string.Empty;
    public string FilePath { get; set; } = string.Empty;
    public string? BaseAddressHex { get; set; }
    public ulong BaseAddressRaw { get; set; }
    public long ModuleMemorySize { get; set; }
    public string? ModuleInstanceId { get; set; }
    public long? FileSizeBytes { get; set; }
    public string? Sha256 { get; set; }
    public DateTimeOffset CollectionTimeUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset? LastWriteTimeUtc { get; set; }
    public bool IsSigned { get; set; }
    public bool IsTrustedSignature { get; set; }
    public string? SignerSubject { get; set; }
    public string? TrustStatusExplanation { get; set; }
    public bool IsStandardSystemModule { get; set; }
    public bool IsSuspiciousLocation { get; set; }
    public bool IsJavaRuntimeModule { get; set; }
    public List<string> JvmAttachOrHookImports { get; set; } = new();
    public List<string> NativeHookStrings { get; set; } = new();
    public List<string> MatchedPeCheatStrings { get; set; } = new();

    /// <summary>
    /// Distinguishes legitimate Java native library extraction (JNA, LWJGL, OpenAL)
    /// from unauthorized process injection into javaw.exe.
    /// </summary>
    public bool IsRecognizedJavaNativeLibrary { get; set; }
    public string ProvenanceAssessment { get; set; } = "Standard system module";
    public ModuleEnumerationStatus ModuleEnumerationStatus { get; set; } = ModuleEnumerationStatus.Complete;
    public string? ModuleEnumerationNote { get; set; }
}
