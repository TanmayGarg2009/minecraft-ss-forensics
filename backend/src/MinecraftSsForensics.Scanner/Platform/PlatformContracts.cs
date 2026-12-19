using System.Collections.Generic;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Platform;

public interface IPlatformCollector
{
    string PlatformName { get; }
    bool IsSupported { get; }
    void Collect(List<FindingRecord> findings, List<string> limitations, IReadOnlyList<string> minecraftRoots);
}

public interface IOsProcessInspector
{
    void InspectActiveJavaProcesses(List<ProcessTelemetryItem> processes, List<FindingRecord> findings, List<string> limitations);
}

public interface IOsPersistenceInspector
{
    void InspectPersistenceAndHistory(List<FindingRecord> findings, List<string> limitations);
}

public static class PlatformCollectorFactory
{
    public static IReadOnlyList<IPlatformCollector> CreateForCurrentOs()
    {
        if (System.OperatingSystem.IsMacOS())
            return new IPlatformCollector[] { new MacOs.MacOsForensicCollector() };
        if (System.OperatingSystem.IsLinux())
            return new IPlatformCollector[] { new Linux.LinuxForensicCollector() };
        return System.Array.Empty<IPlatformCollector>();
    }
}
