using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using MinecraftSsForensics.Scanner.LogsAndHistory;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Collectors;

public sealed class AltAccountRecord
{
    public string Username { get; set; } = string.Empty;
    public string Uuid { get; set; } = string.Empty;
    public string AccountType { get; set; } = "Unknown";
    public string LauncherSource { get; set; } = string.Empty;
    public DateTimeOffset? LastUsedUtc { get; set; }
    public string SourceFileName { get; set; } = string.Empty;
}

/// <summary>
/// Cross-platform, privacy-safe Minecraft alt-account discovery scanner.
/// Reads ONLY display usernames, UUIDs, account types, launcher names, and last-used timestamps.
/// NEVER reads, stores, logs, or serializes OAuth, access, refresh, client, or session tokens.
/// </summary>
public class AltAccountScanner
{
    public List<AltAccountRecord> ScanAltAccounts(
        IReadOnlyList<DiscoveredInstallation>? discoveredInstallations = null,
        string? customUserProfile = null,
        string? customAppData = null,
        string? customLocalAppData = null)
    {
        var results = new List<AltAccountRecord>();
        var byIdentity = new Dictionary<string, AltAccountRecord>(StringComparer.OrdinalIgnoreCase);
        var seenSourceFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        bool TryClaimFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path)) return false;
            try
            {
                string canonical = Path.GetFullPath(path).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
                return seenSourceFiles.Add(canonical);
            }
            catch
            {
                return seenSourceFiles.Add(path);
            }
        }

        void AddRecord(AltAccountRecord rec)
        {
            if (string.IsNullOrWhiteSpace(rec.Username) && string.IsNullOrWhiteSpace(rec.Uuid))
                return;
            // Strict privacy guardrail: never allow token-shaped strings into username/uuid
            if (rec.Username.Length > 64 || rec.Username.Contains('.') || rec.Uuid.Length > 64)
                return;

            string normUuid = (rec.Uuid ?? string.Empty).Replace("-", string.Empty).Trim();
            string identityKey = string.IsNullOrWhiteSpace(normUuid)
                ? $"name|{rec.LauncherSource}|{rec.Username.Trim()}"
                : $"id|{rec.Username.Trim()}|{normUuid}";

            if (byIdentity.TryGetValue(identityKey, out var existing))
            {
                existing.LauncherSource = MergeLauncherLabels(existing.LauncherSource, rec.LauncherSource);
                if (string.Equals(existing.AccountType, "UserCache", StringComparison.OrdinalIgnoreCase) &&
                    !string.Equals(rec.AccountType, "UserCache", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(rec.AccountType))
                {
                    existing.AccountType = rec.AccountType;
                    existing.SourceFileName = rec.SourceFileName;
                }
                if (rec.LastUsedUtc.HasValue && (!existing.LastUsedUtc.HasValue || rec.LastUsedUtc.Value > existing.LastUsedUtc.Value))
                {
                    existing.LastUsedUtc = rec.LastUsedUtc;
                }
                return;
            }

            byIdentity[identityKey] = rec;
            results.Add(rec);
        }

        string home = customUserProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        string appData = customAppData ?? GetDefaultAppData(home);
        string localAppData = customLocalAppData ?? GetDefaultLocalAppData(home);

        // 1. Official Launcher accounts & profiles
        foreach (string mcRoot in GetCandidateMcRoots(home, appData))
        {
            string la = Path.Combine(mcRoot, "launcher_accounts.json");
            if (TryClaimFile(la)) TryParseLauncherAccountsJson(la, "Official Launcher", AddRecord);
            string lams = Path.Combine(mcRoot, "launcher_accounts_microsoft_store.json");
            if (TryClaimFile(lams)) TryParseLauncherAccountsJson(lams, "Official Launcher (MS Store)", AddRecord);
            string lp = Path.Combine(mcRoot, "launcher_profiles.json");
            if (TryClaimFile(lp)) TryParseLauncherProfilesJson(lp, "Official Launcher", AddRecord);
            string laby = Path.Combine(mcRoot, "LabyMod", "accounts.json");
            if (TryClaimFile(laby)) TryParseAccountsJson(laby, "LabyMod", AddRecord);
            // SKlauncher 3.2 encrypted accounts.bin presence note (never decrypt credentials)
            string skBin = Path.Combine(mcRoot, "sklauncher", "accounts.bin");
            if (File.Exists(skBin) && TryClaimFile(skBin))
            {
                AddRecord(new AltAccountRecord
                {
                    Username = "(encrypted accounts.bin present)",
                    AccountType = "SKlauncher v3.2",
                    LauncherSource = "SKlauncher",
                    LastUsedUtc = File.GetLastWriteTimeUtc(skBin),
                    SourceFileName = "accounts.bin"
                });
            }
        }

        // 2. Discovered installations usercache.json (preferred so specific launcher label wins over fallback)
        if (discoveredInstallations != null)
        {
            foreach (var inst in discoveredInstallations)
            {
                if (!string.IsNullOrWhiteSpace(inst.GameDirectory))
                {
                    string uc = Path.Combine(inst.GameDirectory, "usercache.json");
                    if (TryClaimFile(uc))
                        TryParseUserCacheJson(uc, inst.LauncherType, AddRecord);
                }
            }
        }

        // Fallback root usercache.json only for paths not already claimed by a discovered installation
        foreach (string mcRoot in GetCandidateMcRoots(home, appData))
        {
            string uc = Path.Combine(mcRoot, "usercache.json");
            if (TryClaimFile(uc))
                TryParseUserCacheJson(uc, "Minecraft Cache", AddRecord);
        }

        // 3. Prism Launcher & MultiMC
        foreach (string baseDir in new[] { appData, localAppData, Path.Combine(home, ".local", "share"), Path.Combine(home, ".var", "app", "org.prismlauncher.PrismLauncher", "data") })
        {
            TryParsePrismOrMultiMcJson(Path.Combine(baseDir, "PrismLauncher", "accounts.json"), "Prism Launcher", AddRecord);
            TryParsePrismOrMultiMcJson(Path.Combine(baseDir, "MultiMC", "accounts.json"), "MultiMC", AddRecord);
        }

        // 4. Modrinth App SQLite (app.db)
        foreach (string modrinthDir in new[]
        {
            Path.Combine(appData, "ModrinthApp"),
            Path.Combine(appData, "com.modrinth.theseus"),
            Path.Combine(localAppData, "ModrinthApp"),
            Path.Combine(home, ".local", "share", "ModrinthApp"),
            Path.Combine(home, ".config", "ModrinthApp")
        }.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            TryParseModrinthAppDb(Path.Combine(modrinthDir, "app.db"), AddRecord);
        }

        // 5. Lunar Client, Feather, ATLauncher, SKlauncher v4.0+, TLauncher, Badlion
        TryParseAccountsJson(Path.Combine(home, ".lunarclient", "settings", "game", "accounts.json"), "Lunar Client", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, ".feather", "accounts.json"), "Feather Client", AddRecord);
        TryParseAccountsJson(Path.Combine(home, ".feather", "accounts.json"), "Feather Client", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, "ATLauncher", "configs", "accounts.json"), "ATLauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, "ATLauncher", "accounts.json"), "ATLauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(home, ".atlauncher", "accounts.json"), "ATLauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, ".sklauncher", "accounts.json"), "SKlauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(home, ".sklauncher", "accounts.json"), "SKlauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, ".tlauncher", "accounts.json"), "TLauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(home, ".tlauncher", "accounts.json"), "TLauncher", AddRecord);
        TryParseAccountsJson(Path.Combine(appData, "Badlion Client", "accounts.json"), "Badlion Client", AddRecord);

        return results.OrderBy(r => r.LauncherSource).ThenBy(r => r.Username).ToList();
    }

    public static void TryParseLauncherAccountsJson(string path, string launcherName, Action<AltAccountRecord> add)
    {
        if (!File.Exists(path)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("accounts", out var accounts) || accounts.ValueKind != JsonValueKind.Object)
                return;

            DateTimeOffset mtime = File.GetLastWriteTimeUtc(path);
            foreach (var prop in accounts.EnumerateObject())
            {
                var acc = prop.Value;
                if (acc.ValueKind != JsonValueKind.Object) continue;

                string username = string.Empty;
                string uuid = string.Empty;
                if (acc.TryGetProperty("minecraftProfile", out var mp) && mp.ValueKind == JsonValueKind.Object)
                {
                    if (mp.TryGetProperty("name", out var n)) username = n.GetString() ?? string.Empty;
                    if (mp.TryGetProperty("id", out var id)) uuid = id.GetString() ?? string.Empty;
                }
                if (string.IsNullOrWhiteSpace(username) && acc.TryGetProperty("username", out var u))
                    username = u.GetString() ?? string.Empty;
                if (string.IsNullOrWhiteSpace(uuid) && acc.TryGetProperty("remoteId", out var rid))
                    uuid = rid.GetString() ?? string.Empty;

                string type = acc.TryGetProperty("type", out var t) ? t.GetString() ?? "MSA" : "MSA";
                DateTimeOffset? lastUsed = mtime;
                if (acc.TryGetProperty("lastUsed", out var lu) && lu.ValueKind == JsonValueKind.String &&
                    DateTimeOffset.TryParse(lu.GetString(), out var parsedLu))
                {
                    lastUsed = parsedLu.ToUniversalTime();
                }

                add(new AltAccountRecord
                {
                    Username = username,
                    Uuid = uuid,
                    AccountType = type,
                    LauncherSource = launcherName,
                    LastUsedUtc = lastUsed,
                    SourceFileName = Path.GetFileName(path)
                });
            }
        }
        catch { }
    }

    public static void TryParseLauncherProfilesJson(string path, string launcherName, Action<AltAccountRecord> add)
    {
        if (!File.Exists(path)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("authenticationDatabase", out var db) || db.ValueKind != JsonValueKind.Object)
                return;

            DateTimeOffset mtime = File.GetLastWriteTimeUtc(path);
            foreach (var entry in db.EnumerateObject())
            {
                if (entry.Value.ValueKind != JsonValueKind.Object) continue;
                if (entry.Value.TryGetProperty("profiles", out var profiles) && profiles.ValueKind == JsonValueKind.Object)
                {
                    foreach (var p in profiles.EnumerateObject())
                    {
                        string display = p.Value.TryGetProperty("displayName", out var dn) ? dn.GetString() ?? string.Empty : string.Empty;
                        add(new AltAccountRecord
                        {
                            Username = display,
                            Uuid = p.Name,
                            AccountType = "Mojang/Legacy",
                            LauncherSource = launcherName,
                            LastUsedUtc = mtime,
                            SourceFileName = Path.GetFileName(path)
                        });
                    }
                }
            }
        }
        catch { }
    }

    public static void TryParsePrismOrMultiMcJson(string path, string launcherName, Action<AltAccountRecord> add)
    {
        if (!File.Exists(path)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (!doc.RootElement.TryGetProperty("accounts", out var arr) || arr.ValueKind != JsonValueKind.Array)
                return;

            DateTimeOffset mtime = File.GetLastWriteTimeUtc(path);
            foreach (var acc in arr.EnumerateArray())
            {
                if (acc.ValueKind != JsonValueKind.Object) continue;
                string username = string.Empty, uuid = string.Empty;
                if (acc.TryGetProperty("profile", out var prof) && prof.ValueKind == JsonValueKind.Object)
                {
                    if (prof.TryGetProperty("name", out var n)) username = n.GetString() ?? string.Empty;
                    if (prof.TryGetProperty("id", out var id)) uuid = id.GetString() ?? string.Empty;
                }
                string type = acc.TryGetProperty("type", out var t) ? t.GetString() ?? "Unknown" : "Unknown";
                add(new AltAccountRecord
                {
                    Username = username,
                    Uuid = uuid,
                    AccountType = type,
                    LauncherSource = launcherName,
                    LastUsedUtc = mtime,
                    SourceFileName = Path.GetFileName(path)
                });
            }
        }
        catch { }
    }

    public static void TryParseAccountsJson(string path, string launcherName, Action<AltAccountRecord> add)
    {
        if (!File.Exists(path)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            DateTimeOffset mtime = File.GetLastWriteTimeUtc(path);

            JsonElement root = doc.RootElement;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("accounts", out var inner))
                root = inner;

            IEnumerable<JsonElement> items = root.ValueKind switch
            {
                JsonValueKind.Array => root.EnumerateArray(),
                JsonValueKind.Object => root.EnumerateObject().Select(p => p.Value),
                _ => Array.Empty<JsonElement>()
            };

            foreach (var item in items)
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                string username = TryGetString(item, "username", "name", "displayName", "minecraftUsername");
                if (string.IsNullOrWhiteSpace(username) && item.TryGetProperty("minecraftProfile", out var mp) && mp.ValueKind == JsonValueKind.Object)
                    username = TryGetString(mp, "name");
                string uuid = TryGetString(item, "uuid", "id", "remoteId", "minecraftUuid");
                if (string.IsNullOrWhiteSpace(uuid) && item.TryGetProperty("minecraftProfile", out var mp2) && mp2.ValueKind == JsonValueKind.Object)
                    uuid = TryGetString(mp2, "id");
                string type = TryGetString(item, "type", "accountType");
                if (string.IsNullOrWhiteSpace(type)) type = "Cached";

                add(new AltAccountRecord
                {
                    Username = username,
                    Uuid = uuid,
                    AccountType = type,
                    LauncherSource = launcherName,
                    LastUsedUtc = mtime,
                    SourceFileName = Path.GetFileName(path)
                });
            }
        }
        catch { }
    }

    public static void TryParseUserCacheJson(string path, string launcherName, Action<AltAccountRecord> add)
    {
        if (!File.Exists(path)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            if (doc.RootElement.ValueKind != JsonValueKind.Array) return;
            foreach (var el in doc.RootElement.EnumerateArray())
            {
                if (el.ValueKind != JsonValueKind.Object) continue;
                string name = TryGetString(el, "name");
                string uuid = TryGetString(el, "uuid");
                DateTimeOffset? lastUsed = null;
                string exp = TryGetString(el, "expiresOn");
                if (!string.IsNullOrWhiteSpace(exp) && DateTimeOffset.TryParse(exp, out var dt))
                    lastUsed = dt.ToUniversalTime().AddMonths(-1); // Minecraft usercache expires 1 month after last use

                add(new AltAccountRecord
                {
                    Username = name,
                    Uuid = uuid,
                    AccountType = "UserCache",
                    LauncherSource = launcherName,
                    LastUsedUtc = lastUsed,
                    SourceFileName = "usercache.json"
                });
            }
        }
        catch { }
    }

    public static void TryParseModrinthAppDb(string dbPath, Action<AltAccountRecord> add)
    {
        if (!File.Exists(dbPath)) return;
        string tempDir = Path.Combine(Path.GetTempPath(), $"ss_mr_{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(tempDir);
            string tempDb = Path.Combine(tempDir, "app.db");
            CopyShared(dbPath, tempDb);
            CopyShared(dbPath + "-wal", tempDb + "-wal");
            CopyShared(dbPath + "-shm", tempDb + "-shm");

            string connStr = new SqliteConnectionStringBuilder
            {
                DataSource = tempDb,
                Mode = SqliteOpenMode.ReadOnly,
                Pooling = false
            }.ToString();
            using var conn = new SqliteConnection(connStr);
            conn.Open();

            // Discover username/uuid columns strictly; NEVER select access_token or refresh_token!
            using var tblCmd = conn.CreateCommand();
            tblCmd.CommandText = "SELECT name FROM sqlite_master WHERE type='table' AND (name='minecraft_users' OR name='users')";
            var tables = new List<string>();
            using (var r = tblCmd.ExecuteReader())
            {
                while (r.Read()) tables.Add(r.GetString(0));
            }

            foreach (string table in tables)
            {
                var cols = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                using (var colCmd = conn.CreateCommand())
                {
                    colCmd.CommandText = $"PRAGMA table_info({table})";
                    using var cr = colCmd.ExecuteReader();
                    while (cr.Read()) cols.Add(cr.GetString(1));
                }

                string? userCol = cols.Contains("username") ? "username" : (cols.Contains("name") ? "name" : null);
                string? uuidCol = cols.Contains("uuid") ? "uuid" : (cols.Contains("id") ? "id" : null);
                if (userCol == null) continue;

                using var q = conn.CreateCommand();
                q.CommandText = uuidCol != null
                    ? $"SELECT {userCol}, {uuidCol} FROM {table}"
                    : $"SELECT {userCol}, '' FROM {table}";
                using var reader = q.ExecuteReader();
                while (reader.Read())
                {
                    string u = reader.IsDBNull(0) ? string.Empty : reader.GetString(0);
                    string id = reader.IsDBNull(1) ? string.Empty : reader.GetString(1);
                    add(new AltAccountRecord
                    {
                        Username = u,
                        Uuid = id,
                        AccountType = "MSA",
                        LauncherSource = "Modrinth App",
                        LastUsedUtc = File.GetLastWriteTimeUtc(dbPath),
                        SourceFileName = "app.db"
                    });
                }
            }
        }
        catch { }
        finally
        {
            try { if (Directory.Exists(tempDir)) Directory.Delete(tempDir, true); } catch { }
        }
    }

    public static string MergeLauncherLabels(string existing, string incoming)
    {
        var labels = existing.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Concat(incoming.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            .Where(l => !string.IsNullOrWhiteSpace(l))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (labels.Count > 1)
        {
            var specific = labels.Where(l => !l.Equals("Minecraft Cache", StringComparison.OrdinalIgnoreCase)).ToList();
            if (specific.Count > 0) labels = specific;
        }

        return string.Join(", ", labels);
    }

    private static string TryGetString(JsonElement el, params string[] keys)
    {
        foreach (string k in keys)
        {
            if (el.TryGetProperty(k, out var val) && val.ValueKind == JsonValueKind.String)
                return val.GetString() ?? string.Empty;
        }
        return string.Empty;
    }

    private static void CopyShared(string src, string dst)
    {
        if (!File.Exists(src)) return;
        try
        {
            using var inFs = new FileStream(src, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var outFs = new FileStream(dst, FileMode.Create, FileAccess.Write);
            inFs.CopyTo(outFs);
        }
        catch { }
    }

    private static string GetDefaultAppData(string home) =>
        OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData)
            : OperatingSystem.IsMacOS()
                ? Path.Combine(home, "Library", "Application Support")
                : Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") ?? Path.Combine(home, ".config");

    private static string GetDefaultLocalAppData(string home) =>
        OperatingSystem.IsWindows()
            ? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)
            : OperatingSystem.IsMacOS()
                ? Path.Combine(home, "Library", "Application Support")
                : Environment.GetEnvironmentVariable("XDG_DATA_HOME") ?? Path.Combine(home, ".local", "share");

    private static IEnumerable<string> GetCandidateMcRoots(string home, string appData)
    {
        var list = new List<string>
        {
            Path.Combine(appData, ".minecraft"),
            Path.Combine(home, "Library", "Application Support", "minecraft"),
            Path.Combine(home, ".minecraft"),
            Path.Combine(home, ".var", "app", "com.mojang.Minecraft", ".minecraft")
        };
        return list.Distinct(StringComparer.OrdinalIgnoreCase);
    }
}
