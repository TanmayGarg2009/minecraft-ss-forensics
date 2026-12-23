using System.Text.Json;

namespace MinecraftSsForensics.Scanner.LogsAndHistory;

/// <summary>One independently identified Minecraft game directory.</summary>
public class DiscoveredInstallation
{
    public string InstanceId { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string LauncherType { get; set; } = "Unknown";
    public string GameDirectory { get; set; } = string.Empty;
    public string RootPath { get => GameDirectory; set => GameDirectory = value; }
    public string ModsPath { get; set; } = string.Empty;
    public string ConfigPath { get; set; } = string.Empty;
    public string LogsPath { get; set; } = string.Empty;
    public string? GameVersion { get; set; }
    public string? Loader { get; set; }
    public string? LoaderVersion { get; set; }
    public string DiscoverySource { get; set; } = string.Empty;
    public string DiscoveryConfidence { get; set; } = "Medium";
    public bool DirectoryExists { get; set; }
    public bool IsAccessible { get; set; }
    public string? AvailabilityNote { get; set; }
    public List<string> ConfiguredJavaArgs { get; set; } = new();
    public bool HasModsFolder => Directory.Exists(ModsPath);
    public bool HasLogsFolder => Directory.Exists(LogsPath);
}

/// <summary>
/// Discovers known Minecraft launcher directories from bounded, standard per-user locations and
/// launcher metadata. It does not recursively search unrelated disks or user directories.
/// </summary>
public class InstallationLocator
{
    private readonly string _appData;
    private readonly string _localAppData;
    private readonly string _userProfile;

    public InstallationLocator(string? appData = null, string? localAppData = null, string? userProfile = null)
    {
        _appData = appData ?? Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        _localAppData = localAppData ?? Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _userProfile = userProfile ?? Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    public List<DiscoveredInstallation> DiscoverInstallations(string? customPath = null, bool onlyCustomPath = false)
    {
        var candidates = new List<DiscoveredInstallation>();
        if (!string.IsNullOrWhiteSpace(customPath))
        {
            candidates.Add(CreateInstance("Custom Instance", "Custom", customPath, "UserProvidedPath", "Certain"));
            if (onlyCustomPath)
                return candidates;
        }

        string standard = Path.Combine(_appData, ".minecraft");
        if (Directory.Exists(standard))
        {
            candidates.Add(CreateInstance("Default Minecraft (.minecraft)", "Official Launcher", standard,
                "OfficialDefaultDirectory", "High"));
            ReadOfficialLauncherProfiles(standard, candidates);
        }

        AddPrismInstances(Path.Combine(_appData, "PrismLauncher", "instances"), "Prism Launcher", candidates);
        AddPrismInstances(Path.Combine(_appData, "MultiMC", "instances"), "MultiMC", candidates);
        AddPrismInstances(Path.Combine(_localAppData, "PrismLauncher", "instances"), "Prism Launcher", candidates);
        AddPrismInstances(Path.Combine(_localAppData, "MultiMC", "instances"), "MultiMC", candidates);

        AddModrinthProfiles(Path.Combine(_appData, "com.modrinth.theseus", "profiles"), candidates);
        AddModrinthProfiles(Path.Combine(_appData, "ModrinthApp", "profiles"), candidates);
        AddModrinthProfiles(Path.Combine(_localAppData, "com.modrinth.theseus", "profiles"), candidates);
        AddModrinthProfiles(Path.Combine(_localAppData, "ModrinthApp", "profiles"), candidates);

        AddDirectoryInstances(Path.Combine(_userProfile, "curseforge", "minecraft", "Instances"), "CurseForge", candidates,
            "CurseForgeInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_userProfile, "Documents", "CurseForge", "Minecraft", "Instances"), "CurseForge", candidates,
            "CurseForgeInstancesDirectory", "Medium");

        string feather = Path.Combine(_appData, ".feather");
        if (Directory.Exists(feather))
        {
            var instance = CreateInstance("Feather Client", "Feather", feather, "FeatherDefaultDirectory", "Medium");
            instance.ModsPath = Path.Combine(feather, "user-mods");
            candidates.Add(instance);
        }

        string lunar = Path.Combine(_userProfile, ".lunarclient", "offline", "multiver");
        AddDirectoryInstances(lunar, "Lunar Client", candidates, "LunarOfflineInstances", "Low");

        AddDirectoryInstances(Path.Combine(_appData, ".sklauncher", "instances"), "SKlauncher", candidates,
            "SkLauncherInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_appData, "ATLauncher", "instances"), "ATLauncher", candidates,
            "AtLauncherInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_appData, "GDLauncher", "instances"), "GDLauncher", candidates,
            "GdLauncherInstancesDirectory", "Medium");
        AddDirectoryInstances(Path.Combine(_appData, "gdlauncher_carbon", "instances"), "GDLauncher Carbon", candidates,
            "GdLauncherCarbonInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_appData, "gdlauncher_next", "data", "instances"), "GDLauncher Next", candidates,
            "GdLauncherNextInstancesDirectory", "High");

        // Polyfrost OneClient (clusters/<instance>/mods + shared .minecraft)
        string oneClientRoot = Path.Combine(_appData, "Polyfrost", "OneClient");
        if (Directory.Exists(oneClientRoot))
        {
            AddDirectoryInstances(Path.Combine(oneClientRoot, "clusters"), "OneClient", candidates,
                "OneClientClustersDirectory", "High");
            AddDirectoryInstances(Path.Combine(oneClientRoot, "instances"), "OneClient", candidates,
                "OneClientInstancesDirectory", "High");
            string oneClientMc = Path.Combine(oneClientRoot, ".minecraft");
            if (Directory.Exists(oneClientMc))
            {
                var inst = CreateInstance("OneClient Shared (.minecraft)", "OneClient", oneClientMc,
                    "OneClientSharedDirectory", "Medium");
                ReadVersionMetadata(inst);
                candidates.Add(inst);
            }
        }

        // Additional widely used third-party launchers
        AddDirectoryInstances(Path.Combine(_appData, "xmcl", "instances"), "XMCL", candidates, "XmclInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_localAppData, "xmcl", "instances"), "XMCL", candidates, "XmclInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_appData, ".hmcl", "versions"), "HMCL", candidates, "HmclVersionsDirectory", "Medium");
        AddDirectoryInstances(Path.Combine(_userProfile, ".hmcl", "versions"), "HMCL", candidates, "HmclVersionsDirectory", "Medium");
        AddDirectoryInstances(Path.Combine(_appData, "Salwyrr", "instances"), "Salwyrr", candidates, "SalwyrrInstancesDirectory", "Medium");
        AddDirectoryInstances(Path.Combine(_appData, "Crystal-Launcher", "instances"), "Crystal Launcher", candidates, "CrystalLauncherDirectory", "Medium");
        AddDirectoryInstances(Path.Combine(_appData, "ModrinthApp", "profiles"), "Modrinth App", candidates, "ModrinthProfilesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_appData, "PCL2", "versions"), "PCL2", candidates, "Pcl2VersionsDirectory", "Medium");

        // Non-default fixed drives (common when users install CurseForge/Prism/Modrinth/OneClient on D:\, E:\, etc.)
        if (OperatingSystem.IsWindows())
        {
            AddMultiDriveShallowLauncherRoots(candidates);
        }

        string tlauncherLegacy = Path.Combine(_appData, ".tlauncher", "legacy", "Minecraft", "game");
        if (Directory.Exists(tlauncherLegacy))
            candidates.Add(CreateInstance("TLauncher Legacy", "TLauncher", tlauncherLegacy, "TLauncherDefaultDirectory", "Medium"));

        string badlion = Path.Combine(_appData, "Badlion Client");
        if (Directory.Exists(badlion))
            candidates.Add(CreateInstance("Badlion Client", "Badlion", badlion, "BadlionDefaultDirectory", "Medium"));

        string labymod = Path.Combine(_appData, ".labymod");
        if (Directory.Exists(labymod))
            candidates.Add(CreateInstance("LabyMod", "LabyMod", labymod, "LabyModDefaultDirectory", "Medium"));
        string labymodV4 = Path.Combine(_appData, "LabyMod");
        if (Directory.Exists(labymodV4))
            candidates.Add(CreateInstance("LabyMod v4", "LabyMod", labymodV4, "LabyModDefaultDirectory", "Medium"));

        // Cross-platform macOS & Linux launcher roots (discovered dynamically from user profile / XDG)
        AddCrossPlatformInstallations(candidates);

        return DeduplicateAndRefresh(candidates);
    }

    private void AddCrossPlatformInstallations(List<DiscoveredInstallation> candidates)
    {
        if (string.IsNullOrWhiteSpace(_userProfile))
            return;

        // macOS ~/Library/Application Support/...
        string macAppSupport = Path.Combine(_userProfile, "Library", "Application Support");
        if (Directory.Exists(macAppSupport))
        {
            string macMc = Path.Combine(macAppSupport, "minecraft");
            if (Directory.Exists(macMc))
            {
                candidates.Add(CreateInstance("Default Minecraft (macOS)", "Official Launcher", macMc,
                    "MacOsDefaultDirectory", "High"));
                ReadOfficialLauncherProfiles(macMc, candidates);
            }
            AddPrismInstances(Path.Combine(macAppSupport, "PrismLauncher", "instances"), "Prism Launcher", candidates);
            AddPrismInstances(Path.Combine(macAppSupport, "MultiMC", "instances"), "MultiMC", candidates);
            AddModrinthProfiles(Path.Combine(macAppSupport, "ModrinthApp", "profiles"), candidates);
            AddModrinthProfiles(Path.Combine(macAppSupport, "com.modrinth.theseus", "profiles"), candidates);
            AddDirectoryInstances(Path.Combine(macAppSupport, "atlauncher", "instances"), "ATLauncher", candidates,
                "AtLauncherInstancesDirectory", "High");
            AddDirectoryInstances(Path.Combine(macAppSupport, "gdlauncher_next", "instances"), "GDLauncher", candidates,
                "GdLauncherInstancesDirectory", "Medium");
            AddDirectoryInstances(Path.Combine(macAppSupport, "Polyfrost", "OneClient", "clusters"), "OneClient", candidates,
                "OneClientClustersDirectory", "High");
            AddDirectoryInstances(Path.Combine(macAppSupport, "xmcl", "instances"), "XMCL", candidates,
                "XmclInstancesDirectory", "High");
            string macSk = Path.Combine(macAppSupport, "sklauncher", "instances");
            AddDirectoryInstances(macSk, "SKlauncher", candidates, "SkLauncherInstancesDirectory", "High");
            string macFeather = Path.Combine(macAppSupport, "feather");
            if (Directory.Exists(macFeather))
            {
                var inst = CreateInstance("Feather Client (macOS)", "Feather", macFeather, "FeatherDefaultDirectory", "Medium");
                inst.ModsPath = Path.Combine(macFeather, "user-mods");
                candidates.Add(inst);
            }
        }

        // Linux standard ~/.minecraft, XDG, Flatpak, Snap, and launcher roots
        string linuxMc = Path.Combine(_userProfile, ".minecraft");
        if (Directory.Exists(linuxMc))
        {
            candidates.Add(CreateInstance("Default Minecraft (.minecraft)", "Official Launcher", linuxMc,
                "LinuxDefaultDirectory", "High"));
            ReadOfficialLauncherProfiles(linuxMc, candidates);
        }

        string xdgData = Environment.GetEnvironmentVariable("XDG_DATA_HOME") is { Length: > 0 } xd
            ? xd
            : Path.Combine(_userProfile, ".local", "share");
        AddPrismInstances(Path.Combine(xdgData, "PrismLauncher", "instances"), "Prism Launcher", candidates);
        AddPrismInstances(Path.Combine(xdgData, "MultiMC", "instances"), "MultiMC", candidates);
        AddModrinthProfiles(Path.Combine(xdgData, "ModrinthApp", "profiles"), candidates);
        AddModrinthProfiles(Path.Combine(xdgData, "com.modrinth.theseus", "profiles"), candidates);
        AddDirectoryInstances(Path.Combine(xdgData, "ATLauncher", "instances"), "ATLauncher", candidates,
            "AtLauncherInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_userProfile, ".sklauncher", "instances"), "SKlauncher", candidates,
            "SkLauncherInstancesDirectory", "High");
        AddDirectoryInstances(Path.Combine(_userProfile, ".atlauncher", "instances"), "ATLauncher", candidates,
            "AtLauncherInstancesDirectory", "High");

        // Flatpak launchers
        string flatpakRoot = Path.Combine(_userProfile, ".var", "app");
        if (Directory.Exists(flatpakRoot))
        {
            string flatpakMc = Path.Combine(flatpakRoot, "com.mojang.Minecraft", ".minecraft");
            if (Directory.Exists(flatpakMc))
            {
                candidates.Add(CreateInstance("Minecraft (Flatpak)", "Official Launcher (Flatpak)", flatpakMc,
                    "FlatpakDefaultDirectory", "High"));
                ReadOfficialLauncherProfiles(flatpakMc, candidates);
            }
            AddPrismInstances(Path.Combine(flatpakRoot, "org.prismlauncher.PrismLauncher", "data", "PrismLauncher", "instances"),
                "Prism Launcher (Flatpak)", candidates);
            AddModrinthProfiles(Path.Combine(flatpakRoot, "com.modrinth.ModrinthApp", "data", "ModrinthApp", "profiles"),
                candidates);
            AddDirectoryInstances(Path.Combine(flatpakRoot, "com.atlauncher.ATLauncher", "data", "instances"),
                "ATLauncher (Flatpak)", candidates, "FlatpakAtLauncherDirectory", "High");
        }

        // Snap Prism/MultiMC/Minecraft
        string snapRoot = Path.Combine(_userProfile, "snap");
        if (Directory.Exists(snapRoot))
        {
            string snapMc = Path.Combine(snapRoot, "mc-installer", "current", ".minecraft");
            if (Directory.Exists(snapMc))
                candidates.Add(CreateInstance("Minecraft (Snap)", "Official Launcher (Snap)", snapMc, "SnapDefaultDirectory", "Medium"));
            AddPrismInstances(Path.Combine(snapRoot, "prismlauncher", "current", ".local", "share", "PrismLauncher", "instances"),
                "Prism Launcher (Snap)", candidates);
        }
    }

    public DiscoveredInstallation CreateRuntimeDiscoveredInstance(string gameDirectory, string? launcherHint = null)
    {
        string launcher = !string.IsNullOrWhiteSpace(launcherHint)
            ? launcherHint
            : InferLauncherType(gameDirectory);

        string name = $"{Path.GetFileName(gameDirectory.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))} (Active Session)";
        var inst = CreateInstance(name, launcher, gameDirectory, "ActiveProcessCommandLine", "Certain");
        ReadVersionMetadata(inst);
        return inst;
    }

    /// <summary>
    /// Dynamically discovers instances from arbitrary custom/unlisted launchers by walking up from a
    /// running javaw.exe path or --gameDir and checking sibling clusters/, instances/, profiles/,
    /// modpacks/, and versions/ folders, plus any real mods/ directories referenced by Prefetch or open handles.
    /// Zero hardcoded usernames or drive letters.
    /// </summary>
    public List<DiscoveredInstallation> DiscoverSiblingInstancesFromRuntimeHints(
        IEnumerable<string?> seedPaths,
        IEnumerable<string>? referencedModPaths = null)
    {
        var discovered = new List<DiscoveredInstallation>();
        var visitedRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string[] containerNames = { "clusters", "instances", "profiles", "modpacks", "versions" };

        foreach (string? raw in seedPaths)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string current;
            try { current = Path.GetFullPath(raw).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar); }
            catch { continue; }
            if (File.Exists(current))
                current = Path.GetDirectoryName(current) ?? string.Empty;

            for (int depth = 0; depth < 6 && !string.IsNullOrWhiteSpace(current); depth++)
            {
                string leaf = Path.GetFileName(current);
                if (leaf.Equals("AppData", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Roaming", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Local", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Users", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Program Files", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Program Files (x86)", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Windows", StringComparison.OrdinalIgnoreCase))
                {
                    break;
                }

                if (visitedRoots.Add(current))
                {
                    string launcher = InferLauncherType(current);
                    foreach (string container in containerNames)
                    {
                        string containerDir = Path.Combine(current, container);
                        if (!Directory.Exists(containerDir)) continue;

                        try
                        {
                            foreach (string sub in Directory.EnumerateDirectories(containerDir).Take(48))
                            {
                                string gameDir = FindGameDirectory(sub, "minecraft", ".minecraft", sub);
                                bool looksLikeInstance = Directory.Exists(Path.Combine(gameDir, "mods")) ||
                                                         Directory.Exists(Path.Combine(gameDir, "logs")) ||
                                                         File.Exists(Path.Combine(gameDir, "options.txt")) ||
                                                         File.Exists(Path.Combine(sub, "cluster.json")) ||
                                                         File.Exists(Path.Combine(sub, "profile.json")) ||
                                                         File.Exists(Path.Combine(sub, "instance.cfg"));
                                if (!looksLikeInstance) continue;

                                var inst = CreateInstance(Path.GetFileName(sub), launcher == "RunningProcess" ? Path.GetFileName(current) : launcher,
                                    gameDir, $"RuntimeSiblingDiscovery:{container}", "High");
                                ReadVersionMetadata(inst);
                                discovered.Add(inst);
                            }
                        }
                        catch { }
                    }
                }

                string? parent = Path.GetDirectoryName(current);
                if (string.IsNullOrEmpty(parent) || string.Equals(parent, current, StringComparison.OrdinalIgnoreCase))
                    break;
                current = parent;
            }
        }

        if (referencedModPaths != null)
        {
            foreach (string rawPath in referencedModPaths)
            {
                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                string normalized = rawPath.Replace('/', '\\');
                int modsIdx = normalized.IndexOf(@"\mods\", StringComparison.OrdinalIgnoreCase);
                if (modsIdx <= 2) continue;

                string gameDir = normalized[..modsIdx];
                if (!Directory.Exists(gameDir) || !Directory.Exists(Path.Combine(gameDir, "mods")))
                    continue;
                if (!visitedRoots.Add(gameDir))
                    continue;

                string instName = Path.GetFileName(gameDir.TrimEnd('\\', '/'));
                if (string.IsNullOrWhiteSpace(instName) || instName.Equals(".minecraft", StringComparison.OrdinalIgnoreCase))
                    instName = $"{Path.GetFileName(Path.GetDirectoryName(gameDir) ?? "Minecraft")} (.minecraft)";

                var inst = CreateInstance(instName, InferLauncherType(gameDir), gameDir, "ReferencedModsPathDiscovery", "High");
                ReadVersionMetadata(inst);
                discovered.Add(inst);
            }
        }

        return DeduplicateAndRefresh(discovered);
    }

    private static string InferLauncherType(string path) =>
        path.Contains("OneClient", StringComparison.OrdinalIgnoreCase) || path.Contains("Polyfrost", StringComparison.OrdinalIgnoreCase) ? "OneClient"
        : path.Contains(".sklauncher", StringComparison.OrdinalIgnoreCase) ? "SKlauncher"
        : path.Contains("PrismLauncher", StringComparison.OrdinalIgnoreCase) ? "Prism Launcher"
        : path.Contains("MultiMC", StringComparison.OrdinalIgnoreCase) ? "MultiMC"
        : path.Contains("Modrinth", StringComparison.OrdinalIgnoreCase) ? "Modrinth App"
        : path.Contains("theseus", StringComparison.OrdinalIgnoreCase) ? "Modrinth App"
        : path.Contains("CurseForge", StringComparison.OrdinalIgnoreCase) ? "CurseForge"
        : path.Contains("ATLauncher", StringComparison.OrdinalIgnoreCase) ? "ATLauncher"
        : path.Contains("GDLauncher", StringComparison.OrdinalIgnoreCase) ? "GDLauncher"
        : path.Contains("xmcl", StringComparison.OrdinalIgnoreCase) ? "XMCL"
        : path.Contains(".hmcl", StringComparison.OrdinalIgnoreCase) ? "HMCL"
        : path.Contains("PCL2", StringComparison.OrdinalIgnoreCase) ? "PCL2"
        : path.Contains("Salwyrr", StringComparison.OrdinalIgnoreCase) ? "Salwyrr"
        : path.Contains("Lunar", StringComparison.OrdinalIgnoreCase) ? "Lunar Client"
        : path.Contains("Feather", StringComparison.OrdinalIgnoreCase) ? "Feather"
        : path.Contains("Badlion", StringComparison.OrdinalIgnoreCase) ? "Badlion"
        : path.Contains("LabyMod", StringComparison.OrdinalIgnoreCase) ? "LabyMod"
        : path.Contains("tlauncher", StringComparison.OrdinalIgnoreCase) ? "TLauncher"
        : "RunningProcess";

    private void AddMultiDriveShallowLauncherRoots(List<DiscoveredInstallation> candidates)
    {
        try
        {
            string sysDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string root = drive.RootDirectory.FullName;
                if (string.Equals(root, sysDrive, StringComparison.OrdinalIgnoreCase)) continue;

                AddDirectoryInstances(Path.Combine(root, "CurseForge", "minecraft", "Instances"), "CurseForge", candidates, "SecondaryDriveCurseForge", "High");
                AddModrinthProfiles(Path.Combine(root, "ModrinthApp", "profiles"), candidates);
                AddPrismInstances(Path.Combine(root, "PrismLauncher", "instances"), "Prism Launcher", candidates);
                AddPrismInstances(Path.Combine(root, "MultiMC", "instances"), "MultiMC", candidates);
                AddDirectoryInstances(Path.Combine(root, "ATLauncher", "instances"), "ATLauncher", candidates, "SecondaryDriveAtLauncher", "High");
                AddDirectoryInstances(Path.Combine(root, "GDLauncher", "instances"), "GDLauncher", candidates, "SecondaryDriveGdLauncher", "Medium");
                AddDirectoryInstances(Path.Combine(root, "Polyfrost", "OneClient", "clusters"), "OneClient", candidates, "SecondaryDriveOneClient", "High");
                string gamesMc = Path.Combine(root, "Games", "Minecraft");
                if (Directory.Exists(gamesMc))
                {
                    if (Directory.Exists(Path.Combine(gamesMc, "mods")))
                        candidates.Add(CreateInstance($"Minecraft ({root.TrimEnd('\\')})", "Custom", gamesMc, "SecondaryDriveGames", "Medium"));
                    else
                        AddDirectoryInstances(gamesMc, "Custom", candidates, "SecondaryDriveGames", "Low");
                }
            }
        }
        catch { }
    }

    private void ReadOfficialLauncherProfiles(string minecraftRoot, List<DiscoveredInstallation> candidates)
    {
        string profilesFile = Path.Combine(minecraftRoot, "launcher_profiles.json");
        if (!File.Exists(profilesFile))
            return;

        try
        {
            using var document = JsonDocument.Parse(File.ReadAllText(profilesFile), new JsonDocumentOptions { MaxDepth = 32 });
            if (!document.RootElement.TryGetProperty("profiles", out var profiles) || profiles.ValueKind != JsonValueKind.Object)
                return;

            foreach (var profile in profiles.EnumerateObject())
            {
                var value = profile.Value;
                if (value.ValueKind != JsonValueKind.Object)
                    continue;

                string? gameDir = GetString(value, "gameDir");
                string directory = string.IsNullOrWhiteSpace(gameDir) ? minecraftRoot : ExpandUserPath(gameDir);
                string name = GetString(value, "name") ?? profile.Name;
                var instance = CreateInstance(name, "Official Launcher", directory,
                    "launcher_profiles.json", string.IsNullOrWhiteSpace(gameDir) ? "Medium" : "High");
                instance.GameVersion = GetString(value, "lastVersionId");
                string? jArgs = GetString(value, "javaArgs");
                if (!string.IsNullOrWhiteSpace(jArgs))
                    instance.ConfiguredJavaArgs.Add(jArgs);
                candidates.Add(instance);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            candidates.Add(CreateUnavailable("Official Launcher profile metadata", "Official Launcher", minecraftRoot,
                "launcher_profiles.json", ex.Message));
        }
    }

    private void AddPrismInstances(string instancesPath, string launcher, List<DiscoveredInstallation> candidates)
    {
        if (!Directory.Exists(instancesPath))
            return;

        IEnumerable<string> directories;
        try { directories = Directory.EnumerateDirectories(instancesPath).ToArray(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            candidates.Add(CreateUnavailable($"{launcher} instances", launcher, instancesPath, "InstancesDirectory", ex.Message));
            return;
        }

        foreach (string root in directories)
        {
            string cfgPath = Path.Combine(root, "instance.cfg");
            string name = Path.GetFileName(root);
            string? version = null;
            string? loader = null;
            string? loaderVersion = null;
            string? configuredJvmArgs = null;
            try
            {
                if (File.Exists(cfgPath))
                {
                    var config = ParseKeyValueFile(cfgPath);
                    if (config.TryGetValue("name", out var configuredName)) name = configuredName;
                    if (config.TryGetValue("IntendedVersion", out var intendedVersion)) version = intendedVersion;
                    if (config.TryGetValue("JvmArgs", out var jvmArgsVal)) configuredJvmArgs = jvmArgsVal;
                    if (config.TryGetValue("ComponentList", out var componentList))
                        (version, loader, loaderVersion) = ParseMmcComponents(root, version, componentList);
                }
                if (File.Exists(Path.Combine(root, "mmc-pack.json")))
                    (version, loader, loaderVersion) = ParseMmcPack(Path.Combine(root, "mmc-pack.json"), version);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                candidates.Add(CreateUnavailable(name, launcher, root, cfgPath, ex.Message));
                continue;
            }

            string game = FindGameDirectory(root, "minecraft", ".minecraft", root);
            var instance = CreateInstance(name, launcher, game, File.Exists(cfgPath) ? "instance.cfg" : "InstancesDirectory",
                File.Exists(cfgPath) ? "High" : "Medium");
            instance.GameVersion = version;
            instance.Loader = loader;
            instance.LoaderVersion = loaderVersion;
            if (!string.IsNullOrWhiteSpace(configuredJvmArgs))
                instance.ConfiguredJavaArgs.Add(configuredJvmArgs);
            candidates.Add(instance);
        }
    }

    private void AddModrinthProfiles(string profilesPath, List<DiscoveredInstallation> candidates)
    {
        if (!Directory.Exists(profilesPath))
            return;

        IEnumerable<string> directories;
        try { directories = Directory.EnumerateDirectories(profilesPath).ToArray(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            candidates.Add(CreateUnavailable("Modrinth profiles", "Modrinth App", profilesPath, "ProfilesDirectory", ex.Message));
            return;
        }

        foreach (string root in directories)
        {
            string metadataPath = Path.Combine(root, "profile.json");
            try
            {
                string? name = null;
                string? version = null;
                string? loader = null;
                string? loaderVersion = null;
                if (File.Exists(metadataPath))
                {
                    using var document = JsonDocument.Parse(File.ReadAllText(metadataPath), new JsonDocumentOptions { MaxDepth = 32 });
                    var metadata = document.RootElement;
                    name = GetString(metadata, "name");
                    version = GetString(metadata, "gameVersion") ?? GetString(metadata, "game_version");
                    loader = GetString(metadata, "loader");
                    loaderVersion = GetString(metadata, "loaderVersion") ?? GetString(metadata, "loader_version");
                }

                var instance = CreateInstance(name ?? Path.GetFileName(root), "Modrinth App", root,
                    File.Exists(metadataPath) ? "profile.json" : "ProfilesDirectory", File.Exists(metadataPath) ? "High" : "Medium");
                instance.GameVersion = version;
                instance.Loader = loader;
                instance.LoaderVersion = loaderVersion;
                candidates.Add(instance);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                candidates.Add(CreateUnavailable(Path.GetFileName(root), "Modrinth App", root, metadataPath, ex.Message));
            }
        }
    }

    private void AddDirectoryInstances(string parent, string launcher, List<DiscoveredInstallation> candidates, string source, string confidence)
    {
        if (!Directory.Exists(parent))
            return;

        try
        {
            foreach (string directory in Directory.EnumerateDirectories(parent))
            {
                var instance = CreateInstance(Path.GetFileName(directory), launcher,
                    FindGameDirectory(directory, "minecraft", ".minecraft", directory), source, confidence);
                ReadVersionMetadata(instance);
                candidates.Add(instance);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            candidates.Add(CreateUnavailable($"{launcher} instances", launcher, parent, source, ex.Message));
        }
    }

    private static (string? GameVersion, string? Loader, string? LoaderVersion) ParseMmcPack(string path, string? currentVersion)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(path), new JsonDocumentOptions { MaxDepth = 32 });
        string? gameVersion = currentVersion;
        string? loader = null;
        string? loaderVersion = null;
        if (document.RootElement.TryGetProperty("components", out var components) && components.ValueKind == JsonValueKind.Array)
        {
            foreach (var component in components.EnumerateArray())
            {
                string? uid = GetString(component, "uid");
                string? version = GetString(component, "version");
                if (uid == "net.minecraft") gameVersion = version ?? gameVersion;
                else if (uid != null && (uid.Contains("fabric", StringComparison.OrdinalIgnoreCase) || uid.Contains("forge", StringComparison.OrdinalIgnoreCase) || uid.Contains("quilt", StringComparison.OrdinalIgnoreCase) || uid.Contains("neoforge", StringComparison.OrdinalIgnoreCase)))
                {
                    loader = uid.Contains("fabric", StringComparison.OrdinalIgnoreCase) ? "Fabric" : uid.Contains("quilt", StringComparison.OrdinalIgnoreCase) ? "Quilt" : uid.Contains("neoforge", StringComparison.OrdinalIgnoreCase) ? "NeoForge" : "Forge";
                    loaderVersion = version;
                }
            }
        }
        return (gameVersion, loader, loaderVersion);
    }

    private static (string? GameVersion, string? Loader, string? LoaderVersion) ParseMmcComponents(string root, string? currentVersion, string raw)
    {
        string? loader = null;
        string? loaderVersion = null;
        foreach (string component in raw.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (component.Contains("fabric", StringComparison.OrdinalIgnoreCase)) { loader = "Fabric"; loaderVersion = component; }
            else if (component.Contains("quilt", StringComparison.OrdinalIgnoreCase)) { loader = "Quilt"; loaderVersion = component; }
            else if (component.Contains("forge", StringComparison.OrdinalIgnoreCase)) { loader = "Forge"; loaderVersion = component; }
        }
        if (File.Exists(Path.Combine(root, "mmc-pack.json")))
            return ParseMmcPack(Path.Combine(root, "mmc-pack.json"), currentVersion);
        return (currentVersion, loader, loaderVersion);
    }

    private static Dictionary<string, string> ParseKeyValueFile(string path)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (string line in File.ReadLines(path))
        {
            int separator = line.IndexOf('=');
            if (separator <= 0) continue;
            values[line[..separator].Trim()] = line[(separator + 1)..].Trim();
        }
        return values;
    }

    private static string FindGameDirectory(string root, params string[] candidates)
    {
        foreach (string relative in candidates)
        {
            string path = relative == root ? root : Path.Combine(root, relative);
            if (!Directory.Exists(path))
                continue;

            if (relative == "minecraft" || relative == ".minecraft" ||
                Directory.Exists(Path.Combine(path, "mods")) ||
                Directory.Exists(Path.Combine(path, "versions")) ||
                Directory.Exists(Path.Combine(path, "logs")) ||
                Directory.Exists(Path.Combine(path, "saves")) ||
                File.Exists(Path.Combine(path, "options.txt")))
            {
                return path;
            }
        }
        return Directory.Exists(root) ? root : Path.Combine(root, ".minecraft");
    }

    private static DiscoveredInstallation CreateInstance(string name, string launcher, string directory, string source, string confidence)
    {
        string fullPath;
        try { fullPath = Path.GetFullPath(directory); }
        catch { fullPath = directory; }
        bool exists = Directory.Exists(fullPath);
        bool accessible = exists;
        string? note = exists ? null : "Game directory is not present.";
        if (exists)
        {
            try { _ = Directory.EnumerateFileSystemEntries(fullPath).Take(1).ToArray(); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { accessible = false; note = ex.GetType().Name; }
        }
        return new DiscoveredInstallation
        {
            InstanceId = $"instance:{launcher.ToLowerInvariant()}:{Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(fullPath.ToLowerInvariant())))[..12].ToLowerInvariant()}",
            Name = name,
            LauncherType = launcher,
            GameDirectory = fullPath,
            ModsPath = Path.Combine(fullPath, launcher == "Feather" ? "user-mods" : "mods"),
            ConfigPath = Path.Combine(fullPath, "config"),
            LogsPath = Path.Combine(fullPath, "logs"),
            DiscoverySource = source,
            DiscoveryConfidence = confidence,
            DirectoryExists = exists,
            IsAccessible = accessible,
            AvailabilityNote = note
        };
    }

    private static DiscoveredInstallation CreateUnavailable(string name, string launcher, string path, string source, string reason) => new()
    {
        InstanceId = $"instance:{launcher.ToLowerInvariant()}:{Guid.NewGuid():N}",
        Name = name,
        LauncherType = launcher,
        GameDirectory = path,
        ModsPath = Path.Combine(path, "mods"),
        ConfigPath = Path.Combine(path, "config"),
        LogsPath = Path.Combine(path, "logs"),
        DiscoverySource = source,
        DiscoveryConfidence = "Low",
        DirectoryExists = Directory.Exists(path),
        IsAccessible = false,
        AvailabilityNote = reason
    };

    private static List<DiscoveredInstallation> DeduplicateAndRefresh(List<DiscoveredInstallation> candidates)
    {
        var results = new List<DiscoveredInstallation>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var candidate in candidates)
        {
            string key;
            try { key = Path.GetFullPath(candidate.GameDirectory).TrimEnd(Path.DirectorySeparatorChar); }
            catch { key = candidate.GameDirectory; }
            if (seen.Add(key))
                results.Add(candidate);
        }
        return results;
    }

    private static void ReadVersionMetadata(DiscoveredInstallation instance)
    {
        // 1. Check versions/*.json
        string versionDir = Path.Combine(instance.GameDirectory, "versions");
        if (Directory.Exists(versionDir))
        {
            try
            {
                foreach (string metadata in Directory.EnumerateFiles(versionDir, "*.json", SearchOption.AllDirectories).Take(64))
                {
                    using var document = JsonDocument.Parse(File.ReadAllText(metadata), new JsonDocumentOptions { MaxDepth = 24 });
                    if (document.RootElement.TryGetProperty("id", out var id) && id.ValueKind == JsonValueKind.String)
                        instance.GameVersion ??= id.GetString();
                    break;
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                instance.AvailabilityNote = $"Version metadata unavailable: {ex.GetType().Name}";
            }
        }

        // 2. Check OneClient cluster.json / Modrinth profile.json / instance folder name
        foreach (string metaName in new[] { "cluster.json", "profile.json" })
        {
            string metaPath = Path.Combine(instance.GameDirectory, metaName);
            if (!File.Exists(metaPath))
            {
                string? parent = Path.GetDirectoryName(instance.GameDirectory);
                if (!string.IsNullOrEmpty(parent))
                    metaPath = Path.Combine(parent, metaName);
            }
            if (!File.Exists(metaPath)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(metaPath), new JsonDocumentOptions { MaxDepth = 24 });
                var r = doc.RootElement;
                instance.GameVersion ??= GetString(r, "mc_version") ?? GetString(r, "game_version") ?? GetString(r, "gameVersion");
                instance.Loader ??= GetString(r, "mod_loader") ?? GetString(r, "loader");
                instance.LoaderVersion ??= GetString(r, "loader_version") ?? GetString(r, "loaderVersion");
            }
            catch { }
        }

        // 3. Infer MC version & loader from logs/latest.log header line (first 30 lines)
        string latestLog = Path.Combine(instance.LogsPath, "latest.log");
        if ((instance.GameVersion == null || instance.Loader == null) && File.Exists(latestLog))
        {
            try
            {
                int linesRead = 0;
                foreach (string line in File.ReadLines(latestLog))
                {
                    if (++linesRead > 30) break;
                    int loadingIdx = line.IndexOf("Loading Minecraft ", StringComparison.OrdinalIgnoreCase);
                    if (loadingIdx >= 0)
                    {
                        string tail = line[(loadingIdx + "Loading Minecraft ".Length)..].Trim();
                        string[] parts = tail.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        if (parts.Length >= 1 && instance.GameVersion == null)
                            instance.GameVersion = parts[0];
                        if (tail.Contains("Fabric", StringComparison.OrdinalIgnoreCase)) instance.Loader ??= "Fabric";
                        else if (tail.Contains("Quilt", StringComparison.OrdinalIgnoreCase)) instance.Loader ??= "Quilt";
                        else if (tail.Contains("NeoForge", StringComparison.OrdinalIgnoreCase)) instance.Loader ??= "NeoForge";
                        else if (tail.Contains("Forge", StringComparison.OrdinalIgnoreCase)) instance.Loader ??= "Forge";
                        break;
                    }
                }
            }
            catch { }
        }
    }

    private static string? GetString(JsonElement element, string propertyName) =>
        element.ValueKind == JsonValueKind.Object && element.TryGetProperty(propertyName, out var property) && property.ValueKind == JsonValueKind.String
            ? property.GetString()
            : null;

    private static string ExpandUserPath(string path) => Environment.ExpandEnvironmentVariables(path);
}
