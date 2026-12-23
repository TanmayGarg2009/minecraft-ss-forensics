using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Text;

namespace MinecraftSsForensics.Scanner.Collectors;

/// <summary>
/// Parsed Windows Registry value read from a raw <c>regf</c> hive cell (<c>vk</c>).
/// </summary>
public sealed record RegfValue(string Name, uint Type, byte[] Data, string? AsString, ulong? AsUInt64);

/// <summary>
/// Parsed Windows Registry key read from a raw <c>regf</c> hive cell (<c>nk</c>).
/// </summary>
public sealed record RegfKey(
    string Name,
    DateTimeOffset? LastWriteUtc,
    List<RegfValue> Values,
    uint SubkeyListOffset,
    uint SubkeyCount);

/// <summary>
/// Pure, cross-platform, strictly read-only managed parser for Windows <c>regf</c> Registry hive files.
/// Zero OS dependencies and zero unsafe code.
/// </summary>
public sealed class RegfHiveParser
{
    private const uint RegfMagic = 0x66676572; // "regf"
    private const int HbinBase = 0x1000;
    private const int RootCellOffsetHeaderPos = 0x24;
    private const uint InvalidOffset = 0xFFFFFFFF;

    private const ushort NkSignature = 0x6B6E; // "nk"
    private const ushort VkSignature = 0x6B76; // "vk"
    private const ushort LfSignature = 0x666C; // "lf"
    private const ushort LhSignature = 0x686C; // "lh"
    private const ushort LiSignature = 0x696C; // "li"
    private const ushort RiSignature = 0x6972; // "ri"
    private const ushort DbSignature = 0x6264; // "db"

    private const ushort NkCompressedNameFlag = 0x0020;
    private const ushort VkCompressedNameFlag = 0x0001;
    private const uint VkInlineDataFlag = 0x80000000;

    private const uint RegSz = 1;
    private const uint RegExpandSz = 2;
    private const uint RegDword = 4;
    private const uint RegDwordBigEndian = 5;
    private const uint RegMultiSz = 7;
    private const uint RegQword = 11;

    private const int MaxValuesPerKey = 100_000;
    private const int MaxSubkeysPerList = 200_000;
    private const int MaxIndexDepth = 8;
    private const int MaxValueDataBytes = 1024 * 1024; // 1 MiB safety cap per value

    private readonly byte[] _hiveBytes;
    private readonly uint _rootCellOffset;
    private readonly RegfKey _rootKey;

    private RegfHiveParser(byte[] hiveBytes, uint rootCellOffset, RegfKey rootKey)
    {
        _hiveBytes = hiveBytes;
        _rootCellOffset = rootCellOffset;
        _rootKey = rootKey;
    }

    /// <summary>
    /// Root key of the parsed Registry hive.
    /// </summary>
    public RegfKey RootKey => _rootKey;

    /// <summary>
    /// Opens and validates a raw <c>regf</c> Registry hive buffer.
    /// Returns <see langword="null"/> if the header magic, bounds, or root <c>nk</c> cell is invalid.
    /// </summary>
    public static RegfHiveParser? Open(byte[] hiveBytes)
    {
        if (hiveBytes == null || hiveBytes.Length < HbinBase + 8)
            return null;

        uint magic = BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(0, 4));
        if (magic != RegfMagic)
            return null;

        uint rootOffset = BinaryPrimitives.ReadUInt32LittleEndian(hiveBytes.AsSpan(RootCellOffsetHeaderPos, 4));
        if (rootOffset == InvalidOffset)
            return null;

        var parser = new RegfHiveParser(hiveBytes, rootOffset, new RegfKey(string.Empty, null, new List<RegfValue>(), InvalidOffset, 0));
        var rootKey = parser.ReadKey(rootOffset, loadValues: true);
        if (rootKey == null)
            return null;

        return new RegfHiveParser(hiveBytes, rootOffset, rootKey);
    }

    /// <summary>
    /// Navigates to a key by backslash- or slash-separated relative path.
    /// Handles paths with or without the root key name as the leading segment (e.g. <c>Root\InventoryApplicationFile</c> or <c>InventoryApplicationFile</c>).
    /// </summary>
    public RegfKey? GetKeyByPath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
            return _rootKey;

        string[] rawSegments = relativePath.Split(new[] { '\\', '/' }, StringSplitOptions.RemoveEmptyEntries);
        if (rawSegments.Length == 0)
            return _rootKey;

        uint currentOffset = _rootCellOffset;
        int startIndex = 0;

        // If the caller prefixed the root key name (e.g. "Root\...") and there isn't a child literally named that, skip the prefix.
        uint? directFirstMatch = FindDirectSubkeyOffset(_rootKey.SubkeyListOffset, rawSegments[0]);
        if (directFirstMatch == null && rawSegments[0].Equals(_rootKey.Name, StringComparison.OrdinalIgnoreCase))
        {
            startIndex = 1;
        }

        var visitedKeys = new HashSet<uint> { currentOffset };
        for (int i = startIndex; i < rawSegments.Length; i++)
        {
            uint subkeyListOffset = ReadKeySubkeyListOffset(currentOffset);
            if (subkeyListOffset == InvalidOffset)
                return null;

            uint? nextOffset = FindDirectSubkeyOffset(subkeyListOffset, rawSegments[i]);
            if (nextOffset == null || !visitedKeys.Add(nextOffset.Value))
                return null;

            currentOffset = nextOffset.Value;
        }

        return ReadKey(currentOffset, loadValues: true);
    }

    /// <summary>
    /// Enumerates direct child subkeys of <paramref name="key"/> with bounds and cycle protection.
    /// </summary>
    public IEnumerable<RegfKey> GetSubkeys(RegfKey key)
    {
        if (key == null || key.SubkeyListOffset == InvalidOffset)
            yield break;

        var visitedLists = new HashSet<uint>();
        var visitedKeys = new HashSet<uint>();
        var keyOffsets = new List<uint>();

        CollectSubkeyOffsets(key.SubkeyListOffset, visitedLists, visitedKeys, keyOffsets, 0);

        foreach (uint offset in keyOffsets)
        {
            var subkey = ReadKey(offset, loadValues: true);
            if (subkey != null)
                yield return subkey;
        }
    }

    /// <summary>
    /// Converts a key's value list into a case-insensitive lookup dictionary keyed by value name.
    /// </summary>
    public Dictionary<string, RegfValue> GetValueMap(RegfKey key)
    {
        var map = new Dictionary<string, RegfValue>(StringComparer.OrdinalIgnoreCase);
        if (key?.Values == null)
            return map;

        foreach (var value in key.Values)
        {
            map[value.Name] = value;
        }

        return map;
    }

    /// <summary>
    /// Decodes a UTF-16LE Registry string value, stopping at the first null terminator.
    /// </summary>
    public static string DecodeUtf16String(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
            return string.Empty;

        int usableLen = data.Length & ~1;
        string raw = Encoding.Unicode.GetString(data.Slice(0, usableLen));
        int nullIdx = raw.IndexOf('\0');
        return nullIdx >= 0 ? raw.Substring(0, nullIdx) : raw;
    }

    /// <summary>
    /// Decodes a UTF-16LE <c>REG_MULTI_SZ</c> buffer into newline-joined non-empty strings.
    /// </summary>
    public static string DecodeMultiString(ReadOnlySpan<byte> data)
    {
        if (data.Length < 2)
            return string.Empty;

        int usableLen = data.Length & ~1;
        string raw = Encoding.Unicode.GetString(data.Slice(0, usableLen));
        string[] parts = raw.Split('\0', StringSplitOptions.RemoveEmptyEntries);
        return string.Join("\n", parts);
    }

    /// <summary>
    /// Decodes a compressed ASCII/Latin-1 or UTF-16LE Registry key/value name.
    /// </summary>
    public static string DecodeKeyOrValueName(ReadOnlySpan<byte> data, bool isCompressedAscii)
    {
        if (data.Length == 0)
            return string.Empty;

        if (isCompressedAscii)
            return Encoding.Latin1.GetString(data);

        int usableLen = data.Length & ~1;
        return usableLen > 0 ? Encoding.Unicode.GetString(data.Slice(0, usableLen)) : string.Empty;
    }

    /// <summary>
    /// Decodes <c>REG_DWORD</c>, <c>REG_DWORD_BIG_ENDIAN</c>, or <c>REG_QWORD</c> into a 64-bit unsigned integer.
    /// </summary>
    public static ulong? DecodeNumericValue(uint valueType, ReadOnlySpan<byte> data)
    {
        return valueType switch
        {
            RegDword when data.Length >= 4 => BinaryPrimitives.ReadUInt32LittleEndian(data.Slice(0, 4)),
            RegDwordBigEndian when data.Length >= 4 => BinaryPrimitives.ReadUInt32BigEndian(data.Slice(0, 4)),
            RegQword when data.Length >= 8 => BinaryPrimitives.ReadUInt64LittleEndian(data.Slice(0, 8)),
            _ => null
        };
    }

    /// <summary>
    /// Converts a Windows FILETIME tick value to UTC <see cref="DateTimeOffset"/>, returning <see langword="null"/> if out of range.
    /// </summary>
    public static DateTimeOffset? FileTimeToUtc(long fileTime)
    {
        if (fileTime <= 0)
            return null;

        // DateTime.MaxValue in FILETIME ticks (9999-12-31T23:59:59.9999999Z)
        const long maxFileTime = 2_650_467_743_999_999_999L;
        if (fileTime > maxFileTime)
            return null;

        try
        {
            return DateTimeOffset.FromFileTime(fileTime).ToUniversalTime();
        }
        catch
        {
            return null;
        }
    }

    private bool TryGetCellPayload(uint cellOffset, out int payloadStart, out int payloadLength)
    {
        payloadStart = 0;
        payloadLength = 0;

        if (cellOffset == InvalidOffset)
            return false;

        long absOffset = (long)HbinBase + cellOffset;
        if (absOffset < HbinBase || absOffset + 8 > _hiveBytes.Length)
            return false;

        int rawSize = BinaryPrimitives.ReadInt32LittleEndian(_hiveBytes.AsSpan((int)absOffset, 4));
        // Allocated cells store a negative byte size (including the 4-byte size field itself).
        if (rawSize >= 0 || rawSize == int.MinValue)
            return false;

        long totalSize = -(long)rawSize;
        if (totalSize < 8 || absOffset + totalSize > _hiveBytes.Length)
            return false;

        payloadStart = (int)absOffset + 4;
        payloadLength = (int)totalSize - 4;
        return true;
    }

    private uint ReadKeySubkeyListOffset(uint keyCellOffset)
    {
        if (!TryGetCellPayload(keyCellOffset, out int start, out int length) || length < 0x4C)
            return InvalidOffset;

        var payload = _hiveBytes.AsSpan(start, length);
        if (BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0, 2)) != NkSignature)
            return InvalidOffset;

        return BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x1C, 4));
    }

    private string? ReadKeyNameOnly(uint keyCellOffset)
    {
        if (!TryGetCellPayload(keyCellOffset, out int start, out int length) || length < 0x4C)
            return null;

        var payload = _hiveBytes.AsSpan(start, length);
        if (BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0, 2)) != NkSignature)
            return null;

        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x02, 2));
        ushort nameLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x48, 2));
        if (0x4C + nameLen > length)
            return null;

        bool isCompressed = (flags & NkCompressedNameFlag) != 0;
        return DecodeKeyOrValueName(payload.Slice(0x4C, nameLen), isCompressed);
    }

    private uint? FindDirectSubkeyOffset(uint subkeyListOffset, string targetName)
    {
        if (subkeyListOffset == InvalidOffset)
            return null;

        var visitedLists = new HashSet<uint>();
        var visitedKeys = new HashSet<uint>();
        var offsets = new List<uint>();

        CollectSubkeyOffsets(subkeyListOffset, visitedLists, visitedKeys, offsets, 0);

        foreach (uint childOffset in offsets)
        {
            string? childName = ReadKeyNameOnly(childOffset);
            if (childName != null && childName.Equals(targetName, StringComparison.OrdinalIgnoreCase))
                return childOffset;
        }

        return null;
    }

    private void CollectSubkeyOffsets(
        uint listCellOffset,
        HashSet<uint> visitedLists,
        HashSet<uint> visitedKeys,
        List<uint> outputOffsets,
        int depth)
    {
        if (listCellOffset == InvalidOffset || depth > MaxIndexDepth || outputOffsets.Count >= MaxSubkeysPerList)
            return;

        if (!visitedLists.Add(listCellOffset))
            return;

        if (!TryGetCellPayload(listCellOffset, out int start, out int length) || length < 4)
            return;

        var payload = _hiveBytes.AsSpan(start, length);
        ushort sig = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0, 2));
        ushort count = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(2, 2));

        if (sig is LfSignature or LhSignature)
        {
            int maxEntries = Math.Min(count, (length - 4) / 8);
            for (int i = 0; i < maxEntries && outputOffsets.Count < MaxSubkeysPerList; i++)
            {
                uint keyOffset = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(4 + i * 8, 4));
                if (keyOffset != InvalidOffset && visitedKeys.Add(keyOffset))
                    outputOffsets.Add(keyOffset);
            }
        }
        else if (sig == LiSignature)
        {
            int maxEntries = Math.Min(count, (length - 4) / 4);
            for (int i = 0; i < maxEntries && outputOffsets.Count < MaxSubkeysPerList; i++)
            {
                uint keyOffset = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(4 + i * 4, 4));
                if (keyOffset != InvalidOffset && visitedKeys.Add(keyOffset))
                    outputOffsets.Add(keyOffset);
            }
        }
        else if (sig == RiSignature)
        {
            int maxEntries = Math.Min(count, (length - 4) / 4);
            for (int i = 0; i < maxEntries && outputOffsets.Count < MaxSubkeysPerList; i++)
            {
                uint subListOffset = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(4 + i * 4, 4));
                CollectSubkeyOffsets(subListOffset, visitedLists, visitedKeys, outputOffsets, depth + 1);
            }
        }
    }

    private RegfKey? ReadKey(uint cellOffset, bool loadValues)
    {
        if (!TryGetCellPayload(cellOffset, out int start, out int length) || length < 0x4C)
            return null;

        var payload = _hiveBytes.AsSpan(start, length);
        ushort sig = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0, 2));
        if (sig != NkSignature)
            return null;

        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x02, 2));
        long lastWriteFileTime = BinaryPrimitives.ReadInt64LittleEndian(payload.Slice(0x04, 8));
        uint subkeyCount = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x14, 4));
        uint subkeyListOffset = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x1C, 4));
        uint valueCount = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x24, 4));
        uint valueListOffset = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x28, 4));
        ushort nameLength = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x48, 2));

        if (0x4C + nameLength > length)
            return null;

        bool isCompressedName = (flags & NkCompressedNameFlag) != 0;
        string name = DecodeKeyOrValueName(payload.Slice(0x4C, nameLength), isCompressedName);
        DateTimeOffset? lastWriteUtc = FileTimeToUtc(lastWriteFileTime);

        var values = new List<RegfValue>();
        if (loadValues && valueCount > 0 && valueListOffset != InvalidOffset)
        {
            ReadValues(valueListOffset, valueCount, values);
        }

        return new RegfKey(name, lastWriteUtc, values, subkeyListOffset, subkeyCount);
    }

    private void ReadValues(uint valueListOffset, uint valueCount, List<RegfValue> outputValues)
    {
        if (!TryGetCellPayload(valueListOffset, out int start, out int length))
            return;

        uint safeCount = Math.Min(valueCount, (uint)(length / 4));
        safeCount = Math.Min(safeCount, MaxValuesPerKey);

        var visitedValueCells = new HashSet<uint>();
        for (int i = 0; i < safeCount; i++)
        {
            uint vkOffset = BinaryPrimitives.ReadUInt32LittleEndian(_hiveBytes.AsSpan(start + i * 4, 4));
            if (vkOffset == InvalidOffset || !visitedValueCells.Add(vkOffset))
                continue;

            var val = ReadValue(vkOffset);
            if (val != null)
                outputValues.Add(val);
        }
    }

    private RegfValue? ReadValue(uint vkCellOffset)
    {
        if (!TryGetCellPayload(vkCellOffset, out int start, out int length) || length < 0x14)
            return null;

        var payload = _hiveBytes.AsSpan(start, length);
        if (BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0, 2)) != VkSignature)
            return null;

        ushort nameLen = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x02, 2));
        uint rawDataLen = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x04, 4));
        uint dataOffsetOrInline = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x08, 4));
        uint dataType = BinaryPrimitives.ReadUInt32LittleEndian(payload.Slice(0x0C, 4));
        ushort flags = BinaryPrimitives.ReadUInt16LittleEndian(payload.Slice(0x10, 2));

        if (0x14 + nameLen > length)
            return null;

        bool isCompressedName = (flags & VkCompressedNameFlag) != 0;
        string name = nameLen == 0
            ? string.Empty
            : DecodeKeyOrValueName(payload.Slice(0x14, nameLen), isCompressedName);

        byte[] data = ReadValueData(rawDataLen, dataOffsetOrInline, payload.Slice(0x08, 4));
        string? asString = dataType switch
        {
            RegSz or RegExpandSz => DecodeUtf16String(data),
            RegMultiSz => DecodeMultiString(data),
            _ => null
        };
        ulong? asUInt64 = DecodeNumericValue(dataType, data);

        return new RegfValue(name, dataType, data, asString, asUInt64);
    }

    private byte[] ReadValueData(uint rawDataLen, uint dataOffset, ReadOnlySpan<byte> inlineFieldBytes)
    {
        bool isInline = (rawDataLen & VkInlineDataFlag) != 0;
        uint actualLen = rawDataLen & ~VkInlineDataFlag;

        if (actualLen == 0)
            return Array.Empty<byte>();

        if (isInline)
        {
            int inlineBytes = (int)Math.Min(actualLen, 4U);
            return inlineFieldBytes.Slice(0, inlineBytes).ToArray();
        }

        if (actualLen > MaxValueDataBytes)
            actualLen = MaxValueDataBytes;

        if (!TryGetCellPayload(dataOffset, out int dataStart, out int cellLen))
            return Array.Empty<byte>();

        // Handle Big Data ("db") indirect segment list used for values larger than ~16 KiB.
        if (cellLen >= 8 && actualLen > cellLen &&
            BinaryPrimitives.ReadUInt16LittleEndian(_hiveBytes.AsSpan(dataStart, 2)) == DbSignature)
        {
            return ReadBigData(dataStart, cellLen, (int)actualLen);
        }

        int copyLen = Math.Min((int)actualLen, cellLen);
        return _hiveBytes.AsSpan(dataStart, copyLen).ToArray();
    }

    private byte[] ReadBigData(int dbPayloadStart, int dbPayloadLen, int targetLength)
    {
        ushort segCount = BinaryPrimitives.ReadUInt16LittleEndian(_hiveBytes.AsSpan(dbPayloadStart + 2, 2));
        uint segListOffset = BinaryPrimitives.ReadUInt32LittleEndian(_hiveBytes.AsSpan(dbPayloadStart + 4, 4));
        if (segCount == 0 || segListOffset == InvalidOffset || dbPayloadLen < 8)
            return Array.Empty<byte>();

        if (!TryGetCellPayload(segListOffset, out int listStart, out int listLen))
            return Array.Empty<byte>();

        int maxSegments = Math.Min(segCount, listLen / 4);
        var result = new byte[targetLength];
        int written = 0;

        for (int i = 0; i < maxSegments && written < targetLength; i++)
        {
            uint segOffset = BinaryPrimitives.ReadUInt32LittleEndian(_hiveBytes.AsSpan(listStart + i * 4, 4));
            if (!TryGetCellPayload(segOffset, out int segStart, out int segLen))
                break;

            int copyLen = Math.Min(segLen, targetLength - written);
            _hiveBytes.AsSpan(segStart, copyLen).CopyTo(result.AsSpan(written, copyLen));
            written += copyLen;
        }

        if (written == targetLength)
            return result;

        var trimmed = new byte[written];
        Buffer.BlockCopy(result, 0, trimmed, 0, written);
        return trimmed;
    }
}
