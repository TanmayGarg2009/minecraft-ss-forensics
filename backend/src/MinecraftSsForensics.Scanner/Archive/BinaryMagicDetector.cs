using System;
using System.IO;

namespace MinecraftSsForensics.Scanner.Archive;

/// <summary>
/// Read-only binary header validator used to identify disguised ZIP/JAR archives
/// and PE executables/DLLs stored under unrelated filename extensions.
/// </summary>
public static class BinaryMagicDetector
{
    /// <summary>
    /// Verifies ZIP / JAR local file header (PK 0x03 0x04) or empty archive (PK 0x05 0x06).
    /// </summary>
    public static bool HasZipArchiveHeader(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 4) return false;
            Span<byte> buf = stackalloc byte[4];
            if (fs.Read(buf) < 4) return false;
            return buf[0] == 0x50 && buf[1] == 0x4B &&
                   ((buf[2] == 0x03 && buf[3] == 0x04) || (buf[2] == 0x05 && buf[3] == 0x06));
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Verifies both the DOS MZ magic bytes and the PE\0\0 NT signature via e_lfanew,
    /// avoiding false positives on random binary files that merely start with 'MZ'.
    /// </summary>
    public static bool HasVerifiedPeHeader(string filePath)
    {
        try
        {
            using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (fs.Length < 0x44) return false;

            Span<byte> dos = stackalloc byte[0x40];
            if (fs.Read(dos) < 0x40) return false;
            if (dos[0] != 0x4D || dos[1] != 0x5A) return false; // "MZ"

            int eLfanew = BitConverter.ToInt32(dos.Slice(0x3C, 4));
            if (eLfanew < 0x40 || eLfanew > fs.Length - 4 || eLfanew > 1024 * 1024)
                return false;

            fs.Position = eLfanew;
            Span<byte> nt = stackalloc byte[4];
            if (fs.Read(nt) < 4) return false;
            return nt[0] == 0x50 && nt[1] == 0x45 && nt[2] == 0x00 && nt[3] == 0x00; // "PE\0\0"
        }
        catch
        {
            return false;
        }
    }
}
