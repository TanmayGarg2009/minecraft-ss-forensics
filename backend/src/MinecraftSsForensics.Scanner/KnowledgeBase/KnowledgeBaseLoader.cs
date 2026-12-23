using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text.Json;

namespace MinecraftSsForensics.Scanner.KnowledgeBase;

/// <summary>
/// Loads the embedded versioned Knowledge Base snapshot and resolves RuleId -> kb_id links
/// so every report finding can display expandable manual verification guidance offline.
/// The exact same JSON files live in repo-root knowledge-base/ for companion web consumption.
/// </summary>
public static class KnowledgeBaseLoader
{
    private static readonly Lazy<KnowledgeBaseBundle> LazyBundle = new(LoadEmbeddedBundle);
    private static readonly Lazy<Dictionary<string, BypassKbEntry>> LazyById = new(() =>
        LazyBundle.Value.Bypasses.Entries.ToDictionary(e => e.Id, StringComparer.OrdinalIgnoreCase));
    private static readonly Lazy<Dictionary<string, BypassKbEntry>> LazyByRuleId = new(BuildRuleMap);

    public static KnowledgeBaseBundle Bundle => LazyBundle.Value;

    public static BypassKbEntry? FindById(string? kbId)
    {
        if (string.IsNullOrWhiteSpace(kbId)) return null;
        return LazyById.Value.TryGetValue(kbId, out var entry) ? entry : null;
    }

    public static BypassKbEntry? ResolveForRule(string? ruleId)
    {
        if (string.IsNullOrWhiteSpace(ruleId)) return null;
        if (LazyByRuleId.Value.TryGetValue(ruleId, out var exact))
            return exact;

        if (ruleId.StartsWith("ANTIFORENSIC-PREFETCH", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-prefetch-tampering");
        if (ruleId.StartsWith("ANTIFORENSIC-DEFENDER", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-defender-tampering");
        if (ruleId.StartsWith("ANTIFORENSIC-SERVICE", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-service-restart-tampering");
        if (ruleId.StartsWith("SYSMON-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-sysmon-telemetry");
        if (ruleId.StartsWith("KERNEL-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-dkom-pool-tags");
        if (ruleId.StartsWith("MAC-DYLD", StringComparison.OrdinalIgnoreCase) || ruleId.StartsWith("MAC-SUSP-DYLIB", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-macos-dyld-inject");
        if (ruleId.StartsWith("MAC-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-macos-persistence-history");
        if (ruleId.StartsWith("LINUX-MEMFD", StringComparison.OrdinalIgnoreCase) || ruleId.StartsWith("LINUX-DELETED", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-linux-memfd-deleted");
        if (ruleId.StartsWith("LINUX-LD-PRELOAD", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-linux-ldpreload-ptrace");
        if (ruleId.StartsWith("LINUX-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-linux-persistence-trash");
        if (ruleId.StartsWith("EXEC-PREFETCH-DELETED", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-dcomlaunch-jar");
        if (ruleId.StartsWith("EXEC-PS-", StringComparison.OrdinalIgnoreCase) || ruleId.StartsWith("EXEC-POWERSHELL", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-fileless-lotl");
        if (ruleId.StartsWith("MOD-BEHAVIORAL", StringComparison.OrdinalIgnoreCase) || ruleId.StartsWith("MOD-OBFUSCATED", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-bytecode-obfuscation");
        if (ruleId.StartsWith("MOD-JAVA-AGENT", StringComparison.OrdinalIgnoreCase) || ruleId.StartsWith("PROC-SUSP-JAVA-AGENT", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-javaagent-injection");
        if (ruleId.StartsWith("REG-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-registry-execution");
        if (ruleId.StartsWith("ALT-", StringComparison.OrdinalIgnoreCase))
            return FindById("kb-alt-accounts");

        return null;
    }

    public static string SerializeBundleJson(bool indented = false) =>
        JsonSerializer.Serialize(Bundle, new JsonSerializerOptions { WriteIndented = indented });

    private static Dictionary<string, BypassKbEntry> BuildRuleMap()
    {
        var map = new Dictionary<string, BypassKbEntry>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in LazyBundle.Value.Bypasses.Entries)
        {
            foreach (var rule in entry.RelatedRuleIds)
            {
                if (!string.IsNullOrWhiteSpace(rule) && !map.ContainsKey(rule))
                    map[rule] = entry;
            }
        }
        return map;
    }

    private static KnowledgeBaseBundle LoadEmbeddedBundle()
    {
        var asm = typeof(KnowledgeBaseLoader).Assembly;
        return new KnowledgeBaseBundle
        {
            BundleVersion = "5.1.1",
            GeneratedAt = "2026-12-23",
            Bypasses = LoadJsonResource<BypassKnowledgeBaseDocument>(asm, "kb.bypasses.json") ?? new(),
            Cheats = LoadJsonResource<CheatsKnowledgeBaseDocument>(asm, "kb.cheats.json") ?? new(),
            OsGuides = LoadJsonResource<OsGuidesKnowledgeBaseDocument>(asm, "kb.os-guides.json") ?? new(),
            Tools = LoadJsonResource<ToolsKnowledgeBaseDocument>(asm, "kb.tools.json") ?? new()
        };
    }

    private static T? LoadJsonResource<T>(Assembly asm, string logicalName)
    {
        using var stream = asm.GetManifestResourceStream(logicalName);
        if (stream == null) return default;
        return JsonSerializer.Deserialize<T>(stream);
    }
}
