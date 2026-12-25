using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using MinecraftSsForensics.Scanner.Models;

namespace MinecraftSsForensics.Scanner.Cheats;

public class CheatSignature
{
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "GhostClient"; // GhostClient, Injection, HackedClient, Autoclicker, MacroTool, CombatAdvantageMod
    public List<string> Aliases { get; set; } = new();
    public List<string> KnownFileNames { get; set; } = new();
    public List<string> KnownClassNames { get; set; } = new();
    public List<string> KnownPackagePrefixes { get; set; } = new();
    public List<string> MemoryStrings { get; set; } = new();
    public List<string> RegistryPaths { get; set; } = new();
    public List<string> KnownDomains { get; set; } = new();
    public string Description { get; set; } = string.Empty;
    public FindingClassification DefaultClassification { get; set; } = FindingClassification.ConfirmedCheatArtifact;
}

public static class CheatDetectionDatabase
{
    private static readonly Dictionary<char, char> ConfusableMap = BuildConfusableMap();

    private static Dictionary<char, char> BuildConfusableMap()
    {
        var map = new Dictionary<char, char>();
        const string pairs =
            "0430a 0435e 043Eo 0440p 0441c 0445x 0443y 0456i 0458j 0455s 0501d 051Bq 051Dw 04BBh 04CFl 0261g 0131i " +
            "0410A 0412B 0415E 041AK 041CM 041DH 041EO 0420P 0421C 0422T 0425X 0406I 0408J 0405S 0423Y " +
            "0391A 0392B 0395E 0396Z 0397H 0399I 039AK 039CM 039DN 039FO 03A1P 03A4T 03A5Y 03A7X 03BFo 03BDv 03B9i 03B1a 03C1p 03C5u";

        foreach (string p in pairs.Split(' '))
        {
            if (p.Length != 5) continue;
            map[(char)Convert.ToInt32(p.Substring(0, 4), 16)] = p[4];
        }
        return map;
    }

    public static readonly List<CheatSignature> Signatures = new()
    {
        new CheatSignature
        {
            Name = "Doomsday Client",
            Category = "GhostClient",
            Aliases = new() { "Doomsday", "DoomsdayClient" },
            KnownFileNames = new() { "doomsday.jar", "doomsdayclient.jar", "doomsday.exe" },
            KnownClassNames = new() { "DoomsdayClient", "doomsday.client", "bot.Doomsday" },
            MemoryStrings = new() { "DoomsdayClient", "DoomsdayClient:::bot", "doomsdayclient.com" },
            KnownDomains = new() { "doomsdayclient.com", "doomsday.gg" },
            Description = "Known competitive ghost client featuring automated crystal and combat macros."
        },
        new CheatSignature
        {
            Name = "Prestige Client",
            Category = "GhostClient",
            Aliases = new() { "Prestige", "PsaClient" },
            KnownFileNames = new() { "prestige.jar", "psaclient.jar", "prestige_4.properties" },
            KnownClassNames = new() { "prestige.client", "vip.prestigeclient", "dev.zprestige" },
            KnownPackagePrefixes = new() { "dev.zprestige", "vip.prestigeclient" },
            MemoryStrings = new() { "prestigeclient.vip", "api.prestigeclient.vip", "prestigeclient.vip0", "dev/zprestige", "prestige-refmap.json", "prestige.mixins.json", "assets/minecraft/optifine/cit/profile/prestige/", ".psaclient" },
            KnownDomains = new() { "prestigeclient.vip", "api.prestigeclient.vip" },
            Description = "Obfuscated ghost client utilizing disguised resource pack and config signatures."
        },
        new CheatSignature
        {
            Name = "Vape Client",
            Category = "Injection",
            Aliases = new() { "Vape V4", "Vape Lite", "Kangaroo" },
            KnownFileNames = new() { "vape.exe", "vape-loader.exe", "kangaroo.exe", "vape_v4.exe" },
            MemoryStrings = new() { "vape.gg", "d1.vape.gg", "online.vape.gg", "Vape v4", "Vape Lite", "vape_injection", "vapeclient.v4" },
            KnownDomains = new() { "vape.gg", "forums.vape.gg", "d1.vape.gg", "online.vape.gg" },
            Description = "Commercial injection client injecting dynamic hooks directly into javaw.exe memory."
        },
        new CheatSignature
        {
            Name = "Drip Client",
            Category = "Injection",
            Aliases = new() { "Drip Lite", "Drip" },
            KnownFileNames = new() { "drip.exe", "driplite.exe" },
            MemoryStrings = new() { "drip.gg", "DripLite" },
            KnownDomains = new() { "drip.gg" },
            Description = "Screenshare-evasive external injection cheat."
        },
        new CheatSignature
        {
            Name = "Meteor Client",
            Category = "HackedClient",
            Aliases = new() { "Meteor" },
            KnownFileNames = new() { "meteor-client.jar" },
            KnownPackagePrefixes = new() { "minegame159.meteorclient", "meteordevelopment.meteorclient" },
            MemoryStrings = new() { "meteordevelopment.meteorclient", "minegame159.meteorclient" },
            KnownDomains = new() { "meteorclient.com" },
            Description = "Open-source fabric utility client containing automated crystal PvP, aura, and flight."
        },
        new CheatSignature
        {
            Name = "Wurst Client",
            Category = "HackedClient",
            Aliases = new() { "Wurst" },
            KnownFileNames = new() { "wurst.jar", "wurstclient.jar" },
            KnownPackagePrefixes = new() { "net.wurstclient" },
            MemoryStrings = new() { "net.wurstclient" },
            KnownDomains = new() { "wurstclient.net" },
            Description = "Open-source hacked client package."
        },
        new CheatSignature
        {
            Name = "LiquidBounce",
            Category = "HackedClient",
            Aliases = new() { "LiquidBounce", "FDP Client" },
            KnownFileNames = new() { "liquidbounce.jar", "fdp-client.jar" },
            KnownPackagePrefixes = new() { "net.ccbluex.liquidbounce", "net.ccbluex.fdp" },
            MemoryStrings = new() { "net.ccbluex.liquidbounce", "liquidbounce.net" },
            KnownDomains = new() { "liquidbounce.net" },
            Description = "Custom injection / Forge / Fabric utility client."
        },
        new CheatSignature
        {
            Name = "Aristois",
            Category = "HackedClient",
            Aliases = new() { "Aristois" },
            KnownFileNames = new() { "aristois.jar" },
            KnownPackagePrefixes = new() { "me.deftware" },
            MemoryStrings = new() { "me.deftware", "aristois.net" },
            KnownDomains = new() { "aristois.net" },
            Description = "Multi-version utility client using custom Deftware framework."
        },
        new CheatSignature
        {
            Name = "Future Client",
            Category = "HackedClient",
            Aliases = new() { "Future" },
            KnownFileNames = new() { "future.jar", "futureclient.jar" },
            KnownPackagePrefixes = new() { "net.futureclient" },
            MemoryStrings = new() { "net.futureclient", "futureclient.net" },
            KnownDomains = new() { "futureclient.net" },
            Description = "Proprietary anarchy and PvP hacked client."
        },
        new CheatSignature
        {
            Name = "Rusherhack",
            Category = "HackedClient",
            Aliases = new() { "Rusherhack" },
            KnownFileNames = new() { "rusherhack.jar" },
            KnownPackagePrefixes = new() { "org.rusherhack" },
            MemoryStrings = new() { "org.rusherhack", "rusherhack.org" },
            KnownDomains = new() { "rusherhack.org" },
            Description = "Utility mod with combat and automation features."
        },
        new CheatSignature
        {
            Name = "Slinky",
            Category = "Injection",
            Aliases = new() { "Slinky" },
            KnownFileNames = new() { "slinky.exe", "slinky_library.dll", "slinkyhook.dll" },
            MemoryStrings = new() { "slinky.gg", "slinkyhook", "slinky_library" },
            KnownDomains = new() { "slinky.gg" },
            Description = "Commercial screenshare-bypass DLL injection tool."
        },
        new CheatSignature
        {
            Name = "Argon / Krypton / Asteria Client",
            Category = "GhostClient",
            Aliases = new() { "ArgonClient", "AsteriaClient", "SkidKrypton" },
            KnownFileNames = new() { "argon.jar", "argonclient.jar", "asteria.jar", "kryptonclient.jar", "krypton-client.jar", "skidkrypton.jar" },
            KnownClassNames = new() { "dev.krypton", "skid.krypton", "dev.virel", "dev.gambleclient", "org.chainlibs.module.impl.modules" },
            KnownPackagePrefixes = new() { "dev.krypton", "skid.krypton", "dev.virel", "dev.gambleclient", "org.chainlibs.module.impl.modules", "xyz.greaj" },
            MemoryStrings = new() { "org.chainlibs.module.impl.modules", "dev.krypton", "skid.krypton", "ArgonClient", "AsteriaClient", "phantom-refmap.json" },
            Description = "Known Fabric/ghost PvP client package and module signatures."
        },
        new CheatSignature
        {
            Name = "Novoware / Novoline / Nova Client",
            Category = "HackedClient",
            Aliases = new() { "Novoware", "Novoline", "NovaClient" },
            KnownFileNames = new() { "novoware.jar", "novoware.exe", "novoline.jar", "novaclient.jar" },
            KnownPackagePrefixes = new() { "cc.novoline" },
            MemoryStrings = new() { "novoware", "api.novaclient.lol", "cc.novoline" },
            KnownDomains = new() { "novaclient.lol" },
            Description = "Commercial cheat client and injection loader."
        },
        new CheatSignature
        {
            Name = "Dqrkis / Rise / Moonlight / Opai Client",
            Category = "HackedClient",
            Aliases = new() { "DqrkisClient", "RiseClient", "Moonlight", "Opai" },
            KnownFileNames = new() { "dqrkis.jar", "riseclient.jar", "moonlight.jar" },
            KnownPackagePrefixes = new() { "com.alan.clients", "wtf.moonlight", "today.opai" },
            MemoryStrings = new() { "Dqrkis Client", "dqrkis.xyz", "com.alan.clients", "wtf.moonlight", "today.opai", "riseclient.com" },
            KnownDomains = new() { "dqrkis.xyz", "riseclient.com", "rise.today" },
            Description = "Known hacked/cheat client family and distribution domains."
        },
        new CheatSignature
        {
            Name = "Itami Autoclicker",
            Category = "Autoclicker",
            Aliases = new() { "Itami" },
            KnownFileNames = new() { "itami.exe" },
            MemoryStrings = new() { "Itami Autoclicker" },
            Description = "Open-source C++ external autoclicker."
        },
        new CheatSignature
        {
            Name = "External Autoclicker / Macro Suite",
            Category = "Autoclicker",
            Aliases = new() { "OPAutoClicker", "GSAutoClicker", "ShadowClicker", "VroomClicker", "MangoClicker", "Koid", "DopeClicker", "198Macros", "FoxClicker", "CocaineClicker", "Axenta", "VegaClicker", "WokClicker" },
            KnownFileNames = new() { "opautoclicker*.exe", "gsautoclicker*.exe", "shadowclicker*", "vroomclicker*.exe", "mangoclicker*.exe", "koid*.exe", "dope*.exe", "198macros*", "foxclicker*.exe", "cocaineclicker*.exe", "axenta*.exe", "vegaclicker*.exe", "wokclicker*.exe" },
            MemoryStrings = new() { "ShadowClicker", "Shadow Clicker", "CpsMinValue", "CpsMaxValue", "198Macros", "dopeclicker", "cocaineclicker", "api.198macros.com" },
            KnownDomains = new() { "198macros.com", "api.198macros.com", "pikainjection.xyz" },
            Description = "External autoclicker or automated macro tool."
        },
        new CheatSignature
        {
            Name = "Community Hacked Client Packages (Marlow/Onyx/Nami/Kura/NightX/Moloch)",
            Category = "HackedClient",
            Aliases = new() { "MarlowClient", "OnyxClient", "MedusaWare", "NightX", "Moloch", "Konas", "KuraClient", "LeuxBackdoor", "MiraiClient" },
            KnownFileNames = new() { "marlowclient*.jar", "onyx*.jar", "medusaware*.jar", "nightx*.jar", "konas*.jar", "kura*.jar", "mirai*.jar" },
            KnownPackagePrefixes = new()
            {
                "net.mommymarlow.marlowclient", "net.onyx", "medusa.ware", "net.aspw.client",
                "me.afterdarkness.moloch", "me.darki.konas", "me.windyteam.kura", "dev.dyzjct.kura",
                "me.accessmodifier364.leuxbackdoor", "com.mirai.impl", "halq.misericordia",
                "com.lambda.mixin", "dev.zenhao.melon", "myau.mixin", "dev.supermic.nanosense",
                "me.ninethousand.ninehack", "me.listed.listedhack", "com.ngames.nclient",
                "com.based.lynx", "com.tangykiwi.kiwiclient"
            },
            MemoryStrings = new() { "net/mommymarlow/marlowclient", "net/onyx/", "medusa/ware/module", "net/aspw/client", "pikainjection.xyz" },
            KnownDomains = new() { "pikainjection.xyz" },
            Description = "Known community hacked/ghost client internal Java packages."
        },
        new CheatSignature
        {
            Name = "JNativeHook Autoclicker Artifact",
            Category = "Autoclicker",
            Aliases = new() { "JNativeHook" },
            KnownFileNames = new() { "jnativehook*.dll" },
            KnownPackagePrefixes = new() { "com.github.kwhat.jnativehook" },
            Description = "Global low-level Windows keyboard/mouse hook library frequently unpacked to %TEMP% or embedded in mods/clickers."
        },
        new CheatSignature
        {
            Name = "Walksy Crystal Optimizer",
            Category = "CombatAdvantageMod",
            Aliases = new() { "WalksyCrystalOptimizer", "CrystalOptimizer", "MarlowCrystal", "KindsCrystal" },
            KnownFileNames = new() { "crystal-optimizer*.jar", "walksy-crystal-optimizer*.jar", "walksycrystaloptimizer*.jar", "crystaloptimizer*.jar" },
            KnownClassNames = new() { "walksy.optimizer", "me.walksy.crystaloptimizer", "walksycrystaloptimizer", "WalksyCrystalOptimizerMod" },
            KnownPackagePrefixes = new() { "me.walksy.crystaloptimizer", "walksy.optimizer" },
            KnownDomains = new() { "github.com/walksy" },
            Description = "Open-source combat optimization modification that removes client-side crystal placement tick delays. Prohibited in competitive Crystal PvP under strict gameplay policy.",
            DefaultClassification = FindingClassification.NeedsReview
        },
        new CheatSignature
        {
            Name = "Boze / Mio / Catlean / ThunderHack / Plutonium Client",
            Category = "HackedClient",
            Aliases = new() { "BozeClient", "MioClient", "Catlean", "ThunderHack", "PlutoniumClient", "PhantomClient", "DreamClient", "EntropyClient", "Whiteout" },
            KnownFileNames = new() { "boze*.jar", "mioclient*.jar", "catlean*.jar", "thunderhack*.jar", "plutonium*.jar", "phantomclient*.jar", "dreamclient*.exe", "entropy*.exe", "whiteout*.exe" },
            KnownPackagePrefixes = new() { "dev.boze", "me.mio", "thunder.catlean", "me.catlean", "net.catlean", "com.catlean", "catlean.", "catlean/", "thunder.hack", "me.dec.phantom", "net.entropy" },
            MemoryStrings = new() { "boze.dev", "mioclient", "catlean.su", "catlean/", "catlean.", "thunder.hack", "entropy.club", "whiteout.exe" },
            KnownDomains = new() { "boze.dev", "mioclient.me", "entropy.club", "dreamclient.xyz", "whiteout.lol" },
            Description = "Known commercial or community Minecraft hacked/ghost client family."
        }
    };

    /// <summary>
    /// High-specificity combat automation, self-destruct, and bypass identifiers searched in decoded constant pools and classes.
    /// Avoids single common English words to keep false positives near zero.
    /// </summary>
    public static readonly List<string> CombatCheatBytecodeKeywords = new()
    {
        "autoclicker", "aimassist", "killaura", "crystalaura", "anchoraura", "bedaura",
        "autocrystal", "anchormacro", "doubleanchor", "safeanchor", "airanchor", "anchortweaks",
        "legittotem", "legitretotem", "autodoublehand", "autohitcrystal", "autodtap",
        "selfdestruct", "autoinventorytotem", "inventorytotemlegit", "hovertotem",
        "autoshielddisabler", "shielddisabler", "shieldbreaker", "automace", "stunslam", "maceswap",
        "fakelag", "pingspoof", "packspoof", "silentrotations", "grimbypass", "vulcanbypass",
        "autocrystalplaceclock", "dontplacecrystal", "dontbreakcrystal", "canplacecrystalserver",
        "attackregisteredthisclick", "preventswordblockbreaking", "jdwp.virtualmachine.allmodules",
        "walksyoptimizer", "walksycrystaloptimizermod", "lwfh crystal",
        "reoffhand_totem", "legittridentfly", "antitrap", "rtpbasefinder", "tunnelbasefinder",
        "fakescoreboard", "autoboneorder", "silenthomesetter", "auctionsniper", "elytraswap",
        "keypearl", "nobounce", "fakepunch", "spearswap", "autototem", "autopot", "autoarmor",
        "phantom-refmap.json", "prestige-refmap.json", "prestige.mixins.json",
        "cheat-refmap.json", "licensecheckmixin"
    };

    /// <summary>
    /// Known obfuscator markers in Java bytecode constant pools. Flagged strictly as NeedsReview (never auto-cheat).
    /// </summary>
    public static readonly (string Name, string[] Needles)[] KnownJavaObfuscators =
    {
        ("Skidfuscator", new[] { "dev/skidfuscator", "Skidfuscator", "skidfuscator.dev" }),
        ("Paramorphism", new[] { "dev/paramorphism", "paramorphism-" }),
        ("Radon", new[] { "ItzSomebody/Radon", "me/itzsomebody/radon", "Radon Obfuscator" }),
        ("Caesium", new[] { "sim0n/Caesium", "dev/sim0n/caesium" }),
        ("Bozar", new[] { "vimasig/Bozar", "com/bozar" }),
        ("Branchlock", new[] { "Branchlock", "branchlock.dev" }),
        ("Binscure", new[] { "com/binscure", "Binscure" }),
        ("SuperBlaubeere27", new[] { "superblaubeere27" }),
        ("QProtect", new[] { "mdma.dev/qprotect", "QProtect" }),
        ("ZelixKlassMaster", new[] { "ZKMFLOW", "ZelixKlassMaster", "com/zelix" }),
        ("Stringer", new[] { "StringerJavaObfuscator", "com/licel/stringer" }),
        ("JNIC", new[] { "jnic.obf", "jnic-obfuscator" }),
        ("Scuti", new[] { "ScutiObf", "scuti.obf" })
    };

    /// <summary>
    /// Known cheat and unverified stager domains to cross-reference during consented browser activity, ADS provenance, and local DNS cache auditing.
    /// </summary>
    public static readonly HashSet<string> KnownCheatDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "vape.gg", "forums.vape.gg", "d1.vape.gg", "online.vape.gg", "doomsdayclient.com", "doomsday.gg",
        "prestigeclient.vip", "api.prestigeclient.vip", "pikainjection.xyz",
        "drip.gg", "slinky.gg", "meteorclient.com", "wurstclient.net",
        "liquidbounce.net", "rusherhack.org", "futureclient.net", "aristois.net",
        "skilledclient.com", "cryptclient.com", "spezz.exchange", "intent.store",
        "boze.dev", "mioclient.me", "entropy.club", "dreamclient.xyz", "whiteout.lol",
        "198macros.com", "api.198macros.com", "dqrkis.xyz", "novaclient.lol", "riseclient.com", "rise.today"
    };

    /// <summary>
    /// Normalizes full-width, math/circled Unicode characters (via FormKD), strips invisible/zero-width/bidi characters
    /// and combining accents, and folds common Cyrillic/Greek homoglyphs into plain ASCII.
    /// </summary>
    public static string NormalizeUnicodeEvasion(string input)
    {
        if (string.IsNullOrEmpty(input)) return input;

        bool isPlainAscii = true;
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c > 0x7E || (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F)
            {
                isPlainAscii = false;
                break;
            }
        }
        if (isPlainAscii) return input;

        string safeInput = SanitizeSurrogates(input);
        string decomposed;
        try { decomposed = safeInput.Normalize(NormalizationForm.FormKD); }
        catch (ArgumentException) { decomposed = safeInput; }

        var sb = new StringBuilder(decomposed.Length);
        for (int i = 0; i < decomposed.Length; i++)
        {
            char c = decomposed[i];

            if (c < 0x80)
            {
                if ((c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7F)
                    continue;
                sb.Append(c);
                continue;
            }

            if (IsInvisibleOrFormatChar(c))
                continue;

            // Skip tag block characters (U+E00xx high surrogate 0xDB40 + low surrogate)
            if (c == '\uDB40' && i + 1 < decomposed.Length)
            {
                i++;
                continue;
            }

            UnicodeCategory cat = char.GetUnicodeCategory(c);
            if (cat == UnicodeCategory.NonSpacingMark || cat == UnicodeCategory.EnclosingMark)
                continue;

            if (c >= 0xFF01 && c <= 0xFF5E)
            {
                sb.Append((char)(c - 0xFEE0));
            }
            else if (c == 0x3000)
            {
                sb.Append(' ');
            }
            else if (ConfusableMap.TryGetValue(c, out char folded))
            {
                sb.Append(folded);
            }
            else
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    private static string SanitizeSurrogates(string s)
    {
        bool bad = false;
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < s.Length && char.IsLowSurrogate(s[i + 1])) i++;
                else { bad = true; break; }
            }
            else if (char.IsLowSurrogate(c))
            {
                bad = true; break;
            }
        }
        if (!bad) return s;

        var sb = new StringBuilder(s.Length);
        for (int i = 0; i < s.Length; i++)
        {
            char c = s[i];
            if (char.IsHighSurrogate(c) && i + 1 < s.Length && char.IsLowSurrogate(s[i + 1]))
            {
                sb.Append(c);
                sb.Append(s[i + 1]);
                i++;
            }
            else if (char.IsSurrogate(c))
            {
                sb.Append('\uFFFD');
            }
            else
            {
                sb.Append(c);
            }
        }
        return sb.ToString();
    }

    private static bool IsInvisibleOrFormatChar(char c)
    {
        return c == 0x00AD || c == 0x034F || c == 0x061C || c == 0x115F || c == 0x1160 || c == 0x17B4 || c == 0x17B5 ||
               (c >= 0x180B && c <= 0x180E) || (c >= 0x200B && c <= 0x200F) || (c >= 0x202A && c <= 0x202E) ||
               (c >= 0x2060 && c <= 0x206F) || c == 0x3164 || (c >= 0xFE00 && c <= 0xFE0F) || c == 0xFEFF ||
               c == 0xFFA0 || (c >= 0xFFF9 && c <= 0xFFFB);
    }

    /// <summary>
    /// Short or generic English/brand words that frequently appear in benign software or dev packages.
    /// These ONLY trigger cheat matching when the path also carries Minecraft/mod context or a compound cheat token.
    /// </summary>
    public static readonly HashSet<string> GenericAmbiguousCheatWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "echo", "onyx", "rise", "flux", "drip", "raven", "nova", "aura",
        "vape", "future", "impact", "meteor", "dream", "argon", "krypton",
        "asteria", "boze", "mio", "entropy", "mirai", "kura", "opai", "marlow",
        "moonlight", "phantom", "whiteout", "catlean", "novoline"
    };

    private static readonly HashSet<string> CompoundCheatQualifiers = new(StringComparer.OrdinalIgnoreCase)
    {
        "client", "loader", "injector", "inject", "hack", "cheat", "bypass",
        "autoclicker", "clicker", "macro", "helper", "ghost", "lite", "v4", "v3", "v2", "crack"
    };

    private static readonly HashSet<string> UnambiguousStandaloneExeStems = new(StringComparer.OrdinalIgnoreCase)
    {
        "doomsday", "prestige", "psaclient", "vape", "vapelite", "vape_v4", "vape-loader", "kangaroo",
        "drip", "driplite", "slinky", "slinky_library", "slinkyhook", "itami", "koid", "whiteout",
        "novoware", "shadowclicker", "opautoclicker", "gsautoclicker", "vroomclicker", "mangoclicker",
        "foxclicker", "cocaineclicker", "axenta", "vegaclicker", "wokclicker", "dopeclicker", "198macros"
    };

    private static readonly HashSet<string> KnownAuditToolTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "journalparser", "bamparser", "ocean", "sstool", "minecraftssforensics", "meowmodanalyzer",
        "systeminformer", "processhacker", "winprefetchview", "browsinghistoryview", "usnjournalparser",
        "echoac", "echo-ac", "echo_ac", "ss-tool", "ss_tool"
    };

    private static readonly HashSet<string> TempInstallerTokens = new(StringComparer.OrdinalIgnoreCase)
    {
        "setup", "installer", "install", "update", "updater", "squirrel", "nsis",
        "msiexec", "bootstrapper", "unins000", "uninstall", "vc_redist", "vcredist", "webview2",
        "whql", "dch", "redist", "driver", "dxwebsetup", "dxwsetup",
        "winrar", "7zip", "python", "nodejs", "epicgames", "antigravity",
        "rscode", "codesetup", "chrome", "brave", "firefox", "spotify",
        "roblox", "steam", "oneclient", "modrinth", "stremio", "discord"
    };

    /// <summary>
    /// Detects Inno Setup / NSIS / Squirrel temporary installer directories (e.g. AppData\Local\Temp\is-KI45B.tmp\, \_isetup\).
    /// </summary>
    public static bool IsBenignInstallerTempPath(string? pathOrName)
    {
        if (string.IsNullOrWhiteSpace(pathOrName)) return false;
        string lower = pathOrName.ToLowerInvariant().Replace('/', '\\');
        if (HasMinecraftOrModContext(lower)) return false;
        if (lower.Contains(@"\_isetup\", StringComparison.Ordinal) ||
            lower.Contains(@"\squirreltemp\", StringComparison.Ordinal))
            return true;

        int tempIdx = lower.IndexOf(@"\temp\", StringComparison.Ordinal);
        if (tempIdx >= 0)
        {
            string afterTemp = lower[(tempIdx + 6)..];
            int slash = afterTemp.IndexOf('\\');
            string subDir = slash >= 0 ? afterTemp[..slash] : afterTemp;
            if ((subDir.StartsWith("is-", StringComparison.Ordinal) ||
                 subDir.StartsWith("ns", StringComparison.Ordinal) ||
                 subDir.StartsWith("msi", StringComparison.Ordinal)) &&
                subDir.EndsWith(".tmp", StringComparison.Ordinal))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Deterministically tokenizes a filename stem on separators ('-', '_', '.', ' ', '(', ')', '[', ']', '/', '\')
    /// into lowercase tokens without using regular expressions.
    /// </summary>
    public static List<string> TokenizeFileNameStem(string? fileNameOrStem)
    {
        var tokens = new List<string>();
        if (string.IsNullOrWhiteSpace(fileNameOrStem)) return tokens;

        int start = -1;
        for (int i = 0; i <= fileNameOrStem.Length; i++)
        {
            bool isSep = i == fileNameOrStem.Length || IsTokenSeparator(fileNameOrStem[i]);
            if (!isSep && start < 0)
            {
                start = i;
            }
            else if (isSep && start >= 0)
            {
                int len = i - start;
                if (len > 0)
                    tokens.Add(fileNameOrStem.Substring(start, len).ToLowerInvariant());
                start = -1;
            }
        }
        return tokens;
    }

    private static bool IsTokenSeparator(char c) =>
        c is '-' or '_' or '.' or ' ' or '(' or ')' or '[' or ']' or '/' or '\\' or ':' or ';' or ',' or '+' or '!' or '@';

    /// <summary>
    /// Zero-regex case-insensitive ASCII boundary check verifying neither adjacent character is alphanumeric.
    /// </summary>
    public static bool ContainsBoundedToken(ReadOnlySpan<char> text, ReadOnlySpan<char> token)
    {
        if (token.IsEmpty || text.Length < token.Length) return false;
        int searchFrom = 0;
        while (searchFrom <= text.Length - token.Length)
        {
            int rel = text[searchFrom..].IndexOf(token, StringComparison.OrdinalIgnoreCase);
            if (rel < 0) return false;
            int idx = searchFrom + rel;
            bool leftOk = idx == 0 || !char.IsAsciiLetterOrDigit(text[idx - 1]);
            int after = idx + token.Length;
            bool rightOk = after >= text.Length || !char.IsAsciiLetterOrDigit(text[after]);
            if (leftOk && rightOk) return true;
            searchFrom = idx + 1;
        }
        return false;
    }

    /// <summary>
    /// Deterministic wildcard matcher supporting '*' without regular expressions.
    /// </summary>
    public static bool MatchesSimpleWildcard(ReadOnlySpan<char> text, ReadOnlySpan<char> pattern)
    {
        int t = 0, p = 0, starIdx = -1, matchIdx = 0;
        while (t < text.Length)
        {
            if (p < pattern.Length && char.ToLowerInvariant(pattern[p]) == char.ToLowerInvariant(text[t]))
            {
                t++; p++;
            }
            else if (p < pattern.Length && pattern[p] == '*')
            {
                starIdx = p++;
                matchIdx = t;
            }
            else if (starIdx != -1)
            {
                p = starIdx + 1;
                t = ++matchIdx;
            }
            else
            {
                return false;
            }
        }
        while (p < pattern.Length && pattern[p] == '*') p++;
        return p == pattern.Length;
    }

    /// <summary>
    /// Returns true when a file path or filename carries Minecraft/mod/launcher context.
    /// </summary>
    public static bool HasMinecraftOrModContext(string? pathOrFileName)
    {
        if (string.IsNullOrWhiteSpace(pathOrFileName)) return false;
        string p = pathOrFileName.ToLowerInvariant().Replace('/', '\\');
        if (p.EndsWith(".jar", StringComparison.Ordinal)) return true;
        return p.Contains(@"\mods\", StringComparison.Ordinal) ||
               p.Contains(@"\.minecraft\", StringComparison.Ordinal) ||
               p.Contains(@"\.sklauncher\", StringComparison.Ordinal) ||
               p.Contains(@"\modrinthapp\", StringComparison.Ordinal) ||
               p.Contains(@"\prismlauncher\", StringComparison.Ordinal) ||
               p.Contains(@"\multimc\", StringComparison.Ordinal) ||
               p.Contains(@"\lunarclient\", StringComparison.Ordinal) ||
               p.Contains(@"\badlion\", StringComparison.Ordinal) ||
               p.Contains(@"\feather\", StringComparison.Ordinal) ||
               p.Contains(@"\atlauncher\", StringComparison.Ordinal) ||
               p.Contains("javaw", StringComparison.Ordinal) ||
               p.Contains("minecraft", StringComparison.Ordinal);
    }

    /// <summary>
    /// Identifies known screenshare/forensic audit tools so they are classified as Informational ("Audit/SS Utility").
    /// </summary>
    public static bool IsKnownAuditOrSsTool(string? pathOrName)
    {
        if (string.IsNullOrWhiteSpace(pathOrName)) return false;
        string lower = pathOrName.ToLowerInvariant();
        if (lower.Contains("journal parser", StringComparison.Ordinal) ||
            lower.Contains("bam parser", StringComparison.Ordinal) ||
            lower.Contains("minecraft ss forensics", StringComparison.Ordinal) ||
            lower.Contains("minecraftssforensics", StringComparison.Ordinal) ||
            lower.Contains("meowmodanalyzer", StringComparison.Ordinal) ||
            lower.Contains("sstool", StringComparison.Ordinal))
        {
            return true;
        }

        string leaf = ExtractLeafName(lower);
        string stem = StripLastExtension(leaf);
        foreach (string t in TokenizeFileNameStem(stem))
        {
            if (KnownAuditToolTokens.Contains(t))
                return true;
        }
        return false;
    }

    /// <summary>
    /// Identifies likely ephemeral temp installers/updaters (never overrides explicit cheat hashes or signatures).
    /// </summary>
    public static bool IsTempInstallerOrUpdater(string? pathOrName)
    {
        if (string.IsNullOrWhiteSpace(pathOrName)) return false;
        string lower = pathOrName.ToLowerInvariant().Replace('/', '\\');
        bool inTemp = lower.Contains(@"\appdata\local\temp\", StringComparison.Ordinal) ||
                      lower.Contains(@"\windows\temp\", StringComparison.Ordinal);
        string leaf = ExtractLeafName(lower);
        string stem = StripLastExtension(leaf);
        bool hasInstallerToken = false;
        foreach (string t in TokenizeFileNameStem(stem))
        {
            if (TempInstallerTokens.Contains(t) ||
                (!HasMinecraftOrModContext(lower) && (leaf.EndsWith(".exe", StringComparison.Ordinal) || inTemp) &&
                 (t.StartsWith("setup", StringComparison.Ordinal) || t.EndsWith("setup", StringComparison.Ordinal) ||
                  t.EndsWith("installer", StringComparison.Ordinal) || t.EndsWith("updater", StringComparison.Ordinal) ||
                  t.EndsWith("bootstrapper", StringComparison.Ordinal))))
            {
                hasInstallerToken = true;
                break;
            }
        }
        if (!hasInstallerToken && !HasMinecraftOrModContext(lower) &&
            (leaf.EndsWith(".exe", StringComparison.Ordinal) || inTemp))
        {
            hasInstallerToken =
                stem.EndsWith("setup", StringComparison.Ordinal) ||
                stem.EndsWith("installer", StringComparison.Ordinal) ||
                stem.EndsWith("updater", StringComparison.Ordinal) ||
                stem.EndsWith("bootstrapper", StringComparison.Ordinal) ||
                stem.EndsWith("uninstall", StringComparison.Ordinal);
        }
        return hasInstallerToken || (inTemp && !HasMinecraftOrModContext(lower));
    }

    private static string ExtractLeafName(string path)
    {
        int sep = path.LastIndexOfAny(new[] { '\\', '/' });
        return sep >= 0 ? path[(sep + 1)..] : path;
    }

    private static string StripLastExtension(string leaf)
    {
        int dot = leaf.LastIndexOf('.');
        return dot > 0 ? leaf[..dot] : leaf;
    }

    /// <summary>
    /// Zero-regex, boundary- and context-aware filename/path matcher.
    /// Exact/compound cheat identifiers match on filename tokens anywhere; short/generic words
    /// (echo, onyx, rise, flux, drip, raven, nova, aura, vape, future, impact, meteor) ONLY trigger
    /// with Minecraft/mod context or a compound cheat qualifier token (e.g., loader/client/injector).
    /// </summary>
    public static CheatSignature? MatchFileName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName)) return null;
        string normalized = NormalizeUnicodeEvasion(fileName);
        if (IsKnownAuditOrSsTool(normalized)) return null;

        string clean = ExtractLeafName(normalized).ToLowerInvariant();
        string nameWithoutExt = StripLastExtension(clean);
        var tokens = TokenizeFileNameStem(nameWithoutExt);
        if (tokens.Count == 0) return null;

        bool hasMcContext = HasMinecraftOrModContext(normalized);
        bool hasQualifier = tokens.Any(t => CompoundCheatQualifiers.Contains(t));
        bool isExeOrDll = clean.EndsWith(".exe", StringComparison.Ordinal) || clean.EndsWith(".dll", StringComparison.Ordinal);

        foreach (var sig in Signatures)
        {
            foreach (var k in sig.KnownFileNames)
            {
                string kLower = k.ToLowerInvariant();
                string kStem = StripLastExtension(kLower.Replace("*", ""));
                if (string.IsNullOrEmpty(kStem)) continue;

                bool isAmbiguous = GenericAmbiguousCheatWords.Contains(kStem);
                bool allowUnscopedExact = isExeOrDll && UnambiguousStandaloneExeStems.Contains(kStem) &&
                                          !kStem.Equals("echo", StringComparison.Ordinal) &&
                                          !kStem.Equals("onyx", StringComparison.Ordinal) &&
                                          !kStem.Equals("rise", StringComparison.Ordinal) &&
                                          !kStem.Equals("flux", StringComparison.Ordinal) &&
                                          !kStem.Equals("raven", StringComparison.Ordinal) &&
                                          !kStem.Equals("nova", StringComparison.Ordinal) &&
                                          !kStem.Equals("aura", StringComparison.Ordinal) &&
                                          !kStem.Equals("future", StringComparison.Ordinal) &&
                                          !kStem.Equals("impact", StringComparison.Ordinal) &&
                                          !kStem.Equals("meteor", StringComparison.Ordinal);

                // Gate ambiguous short words unless MC/mod context, compound qualifier, or explicit unambiguous standalone client exe
                if (isAmbiguous && !hasMcContext && !hasQualifier && !allowUnscopedExact)
                    continue;

                if (clean.Equals(kLower, StringComparison.Ordinal))
                    return sig;

                if (kLower.Contains('*') && MatchesSimpleWildcard(clean, kLower))
                {
                    if (!isAmbiguous || hasMcContext || hasQualifier || allowUnscopedExact)
                        return sig;
                }

                // Exact stem match or exact token match (zero substring false positives!)
                if (nameWithoutExt.Equals(kStem, StringComparison.Ordinal))
                    return sig;

                if (tokens.Contains(kStem, StringComparer.Ordinal))
                    return sig;

                if (!isAmbiguous &&
                    (nameWithoutExt.StartsWith(kStem + "-", StringComparison.Ordinal) ||
                     nameWithoutExt.StartsWith(kStem + "_", StringComparison.Ordinal) ||
                     nameWithoutExt.StartsWith(kStem + "client", StringComparison.Ordinal)))
                {
                    return sig;
                }
            }
        }
        return null;
    }

    /// <summary>
    /// Match a package name, class name, or constant-pool string against known cheat client signatures.
    /// Uses dot/slash/token boundaries on class names and memory strings to avoid mid-word collisions
    /// across unrelated mods (while preserving dot-separated, slash-separated, and Unicode-evasive forms).
    /// </summary>
    public static CheatSignature? MatchClassOrPackage(string classOrPackage)
    {
        if (string.IsNullOrWhiteSpace(classOrPackage)) return null;
        string normalized = NormalizeUnicodeEvasion(classOrPackage);
        string dotted = normalized.Replace('/', '.').Replace('\\', '.');

        foreach (var sig in Signatures)
        {
            if (sig.KnownPackagePrefixes.Any(p =>
                dotted.StartsWith(p, StringComparison.OrdinalIgnoreCase) ||
                normalized.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            {
                return sig;
            }

            if (sig.KnownClassNames.Any(c =>
                ContainsBoundedToken(dotted, c) ||
                ContainsBoundedToken(normalized, c)))
            {
                return sig;
            }

            if (sig.MemoryStrings.Any(m =>
                m.Length >= 7 &&
                (m.EndsWith('.') || m.EndsWith('/') || m.EndsWith('\\')
                    ? dotted.Contains(m.Replace('/', '.').Replace('\\', '.'), StringComparison.OrdinalIgnoreCase) ||
                      normalized.Contains(m, StringComparison.OrdinalIgnoreCase)
                    : ContainsBoundedToken(dotted, m) || ContainsBoundedToken(normalized, m))))
            {
                return sig;
            }
        }
        return null;
    }

    /// <summary>
    /// Check whether a class name or constant-pool string contains high-specificity combat cheat keywords.
    /// </summary>
    public static string? MatchCombatBytecodeKeyword(string classOrString)
    {
        if (string.IsNullOrWhiteSpace(classOrString)) return null;
        string lower = NormalizeUnicodeEvasion(classOrString).Replace(" ", "").Replace("_", "").ToLowerInvariant();

        foreach (var kw in CombatCheatBytecodeKeywords)
        {
            string compactKw = kw.Replace(" ", "").Replace("_", "");
            if (lower.Contains(compactKw))
            {
                return kw;
            }
        }
        return null;
    }

    /// <summary>
    /// Matches a domain name against known cheat distribution sites.
    /// </summary>
    public static bool IsKnownCheatDomain(string domain, out string matchedCheat)
    {
        matchedCheat = string.Empty;
        if (string.IsNullOrWhiteSpace(domain)) return false;

        string cleanDomain = domain.Trim().ToLowerInvariant()
            .Replace("https://", "")
            .Replace("http://", "")
            .Split('/')[0]
            .Split(':')[0];
        if (cleanDomain.StartsWith("www.", StringComparison.Ordinal))
            cleanDomain = cleanDomain[4..];

        foreach (var known in KnownCheatDomains)
        {
            if (cleanDomain.Equals(known, StringComparison.OrdinalIgnoreCase) ||
                cleanDomain.EndsWith("." + known, StringComparison.OrdinalIgnoreCase))
            {
                matchedCheat = known;
                return true;
            }
        }

        foreach (var sig in Signatures)
        {
            if (sig.KnownDomains.Any(d =>
                cleanDomain.Equals(d, StringComparison.OrdinalIgnoreCase) ||
                cleanDomain.EndsWith("." + d, StringComparison.OrdinalIgnoreCase)))
            {
                matchedCheat = sig.Name;
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// High-specificity cheat packages, domains, and internal symbols suitable for read-only PE/memory string scans.
    /// Excludes generic English nouns (e.g. "reach", "spark", "donut", "impact", "rise") to avoid JVM/heap false positives.
    /// </summary>
    public static readonly string[] HighSpecificityMemoryIndicators =
    {
        "com/vape/", "vape.gg", "d1.vape.gg", "online.vape.gg", "vapeclient.v4", "vape_v4", "vapelite", "vape_lite",
        "drip.gg", "driplite", "drip_lite", "dripclient",
        "doomsdayclient", "net/wurstclient", "meteorclient",
        "liquidbounce", "rusherhack", "futureclient", "aristois", "prestigeclient",
        "dev/zprestige", "prestige.mixins.json", "prestige-engine.mixins.json", "prestige-client.accesswidener", "prestige-refmap.json", "api.prestigeclient.vip",
        "phantomclient", "phantom-refmap.json", "me/dec/phantom",
        "argonclient", "argon.mixins.json", "boze.dev", "mioclient", "entropy.club", "entropyclient", "dreamclient",
        "pikainjection.xyz", "api.198macros.com", "net/onyx/", "net/mommymarlow/marlowclient",
        "medusa/ware/module", "net/aspw/client", "me/afterdarkness/moloch", "me/darki/konas",
        "slinky.gg", "slinky_library.dll", "slinky_init()", "slinkyhook",
        "phantom.rip", "baritone/", "shadowclicker", "shadow clicker",
        "cocaineclicker", "dopeclicker", "fox clicker", "vroomclicker", "mangoclicker",
        "ozix autoclicker", "luvsy autoclicker", "rappi clicker", "vega clicker", "wok clicker",
        "sukki clicker", "tylow c#", "pluto solutions - injector", "hasherezade process ghosting",
        "xenos64", "extreme injector", "koid.exe", "itami.exe", "whiteout.exe",
        "walksycrystaloptimizermod", "autocrystalplaceclock", "reoffhand_totem", "legittridentfly",
        "fakescoreboard", "tunnelbasefinder", "rtpbasefinder", "autoboneorder",
        "silenthomesetter", "legittotem", "autodoublehand", "autoshielddisabler",
        "jdwp.virtualmachine.allmodules", "killaura", "crystalaura", "anchormacro",
        "autohitcrystal", "silentrotations", "grimbypass", "vulcanbypass",
        "cheat-refmap.json"
    };

    /// <summary>
    /// Known cheat/injector named pipe substrings enumerated safely via \\.\pipe\.
    /// </summary>
    public static readonly string[] KnownCheatNamedPipeTokens =
    {
        "vapeclient", "vape_", "slinky", "doomsday", "prestige", "novoware", "dreamclient", "whiteout", "driplite", "entropy", "phantomclient"
    };

    /// <summary>
    /// Matches high-specificity indicators against extracted ASCII/UTF-16LE process memory or PE strings.
    /// </summary>
    public static string? MatchHighSpecificityMemoryIndicator(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length < 6) return null;
        string lower = NormalizeUnicodeEvasion(text).ToLowerInvariant();
        foreach (var indicator in HighSpecificityMemoryIndicators)
        {
            if (lower.Contains(indicator, StringComparison.Ordinal))
                return indicator;
        }
        return null;
    }

    /// <summary>
    /// Known dual-use input filter drivers and BYOVD-vulnerable kernel drivers relevant to forensic review.
    /// Presence alone is NOT proof of cheating or execution inside Minecraft.
    /// </summary>
    public static readonly (string Token, string Description, bool IsByovd)[] KnownReviewDrivers =
    {
        ("interception", "Interception kernel input filter driver (dual-use: accessibility/macros/autoclickers)", false),
        ("vjoy", "vJoy virtual input device driver", false),
        ("vigembus", "ViGEmBus virtual controller emulation driver", false),
        ("hidhide", "HidHide controller visibility filter driver", false),
        ("winring0", "WinRing0 low-level hardware I/O driver (dual-use monitoring/FanControl or BYOVD vector)", true),
        ("iqvw64e", "Intel Diagnostic Driver (CVE-2015-2291 vulnerable BYOVD driver)", true),
        ("rtcore64", "MSI Afterburner RTCore64 driver (CVE-2019-16098 dual-use or BYOVD vector)", true),
        ("dbutil_2_3", "Dell BIOS Utility driver (CVE-2021-21551 vulnerable BYOVD driver)", true),
        ("gdrv", "Gigabyte GDRV driver (CVE-2018-19320 vulnerable BYOVD driver)", true),
        ("asrdrv", "ASRock hardware driver (CVE-2020-15368 vulnerable BYOVD driver)", true),
        ("capcom", "Capcom.sys driver (CVE/kernel arbitrary execution BYOVD driver)", true),
        ("eneio64", "ENE Technology I/O driver (BYOVD-abused RGB/hardware driver)", true),
        ("kprocesshacker", "KProcessHacker kernel driver (abused for PPL/memory read/write)", true),
        ("mhyprot", "mhyprot vulnerable kernel driver (commonly abused for kernel R/W)", true),
        ("procexp152", "Legacy Process Explorer driver (CVE-2023-42750 BYOVD-abused driver)", true),
        ("physmem", "Direct physical memory access driver (BYOVD risk)", true),
        ("speedfan", "SpeedFan legacy hardware driver (CVE-2017-9902 BYOVD risk)", true),
        ("asio", "ASUS AsIO hardware I/O driver (dual-use or BYOVD risk)", true),
        ("kdmapper", "KDMapper vulnerable-driver exploitation tool artifact", true)
    };
}
