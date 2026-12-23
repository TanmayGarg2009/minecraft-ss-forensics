using System;
using System.Collections.Generic;

namespace MinecraftSsForensics.Scanner.Models;

/// <summary>
/// Compressed (.log.gz) or live (latest.log) Minecraft session summary extracted for
/// cross-checking deleted mod JARs, session duration, Mixin activity, and multiplayer joins.
/// </summary>
public class SessionLogSummaryRecord
{
    public string InstanceId { get; set; } = string.Empty;
    public string InstanceName { get; set; } = string.Empty;
    public string LogFileName { get; set; } = string.Empty;
    public string LogPath { get; set; } = string.Empty;
    public DateTimeOffset? SessionDateUtc { get; set; }
    public string? StartTimeText { get; set; }
    public string? EndTimeText { get; set; }
    public double? EstimatedDurationMinutes { get; set; }
    public string? MinecraftVersion { get; set; }
    public string? Loader { get; set; }
    public List<string> LoadedModIds { get; set; } = new();
    public List<string> LoadedModVersions { get; set; } = new();
    public List<string> MixinEntries { get; set; } = new();
    public List<string> ServerJoinEvents { get; set; } = new();
    public bool JoinedMultiplayer { get; set; }
    public bool IsCorruptOrTruncated { get; set; }
    public List<string> SuspiciousTraceLines { get; set; } = new();
}

/// <summary>
/// Live HotSpot Metaspace (gHotSpotVMStructs) &amp; Copy-on-Write (.text) audit summary for a running JVM.
/// </summary>
public class MetaspaceProcessAuditRecord
{
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string? JvmVersionHint { get; set; }
    public string Status { get; set; } = "Skipped"; // Complete, Degraded, UnsupportedJvm, AccessDenied, Skipped
    public string DiagnosticNote { get; set; } = string.Empty;
    public int TotalClassesEnumerated { get; set; }
    public int GameClassLoaderClasses { get; set; }
    public int VerifiedDiskClassesMatched { get; set; }
    public List<string> OrphanGameClasses { get; set; } = new();
    public List<string> CowModifiedImagePages { get; set; } = new();
    public List<string> HandleDiscrepancyJars { get; set; } = new();
    public List<string> ExternalHandleHolders { get; set; } = new();
}

/// <summary>
/// Deleted artifact observed via existing Volume Shadow Copies (VSS) or raw NTFS $MFT inspection.
/// </summary>
public class RecoveredDeletedArtifactRecord
{
    public string Source { get; set; } = string.Empty; // VSS, RawMFT-Resident, RawMFT-NonResident, RawMFT-MetadataOnly
    public string OriginalPath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public long FileSizeBytes { get; set; }
    public bool BytesRecovered { get; set; }
    public bool VolumeTrimEnabled { get; set; }
    public string? Sha256 { get; set; }
    public string? Sha512 { get; set; }
    public DateTimeOffset? DeletedOrModifiedUtc { get; set; }
    public string VerificationSummary { get; set; } = string.Empty;
    public string? MatchedCheatOrBehavior { get; set; }
    public bool IsVerifiedOnModCatalog { get; set; }
}

/// <summary>
/// Structured Amcache.hve entry parsed read-only via RegfHiveParser.
/// </summary>
public class AmcacheEntryRecord
{
    public string TableName { get; set; } = string.Empty; // InventoryApplicationFile, InventoryDriverBinary
    public string FilePath { get; set; } = string.Empty;
    public string FileName { get; set; } = string.Empty;
    public string? Sha1 { get; set; }
    public bool Sha1CappedAt30MiB { get; set; }
    public long? FileSizeBytes { get; set; }
    public string? ProgramId { get; set; }
    public string? Publisher { get; set; }
    public string? ProductName { get; set; }
    public DateTimeOffset? LinkDateUtc { get; set; }
    public DateTimeOffset? KeyLastWriteUtc { get; set; }
    public bool MatchedPcaLog { get; set; }
    public bool ExistsOnDisk { get; set; }
    public bool IsSuspicious { get; set; }
}

/// <summary>
/// Read-only SRUM (SRUDB.dat) execution / network telemetry summary entry.
/// </summary>
public class SrumEntryRecord
{
    public string TableType { get; set; } = string.Empty; // AppResourceUsage, NetworkDataUsage
    public string AppPath { get; set; } = string.Empty;
    public DateTimeOffset? TimestampUtc { get; set; }
    public long BytesSent { get; set; }
    public long BytesReceived { get; set; }
    public long ForegroundCycleTime { get; set; }
    public long BackgroundCycleTime { get; set; }
    public long BytesRead { get; set; }
    public long BytesWritten { get; set; }
    public bool ExistsOnDisk { get; set; }
    public bool IsSuspicious { get; set; }
}
